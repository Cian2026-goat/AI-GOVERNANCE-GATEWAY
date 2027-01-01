// Command gateway runs the AI governance proxy and creates client API keys.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/audit"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/auth"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/config"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/detect"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/gateway"
)

const (
	envUpstreamKey = "AIGW_UPSTREAM_API_KEY"
	envMACKey      = "AIGW_AUDIT_MAC_KEY"

	usage = `usage: gateway <command> [flags]

commands:
  serve    run the proxy
  newkey   create an API key for a client
  newmac   create the key that fingerprints inputs in the audit log

Secrets are read from the environment, never from flags or files in the repository:
  AIGW_UPSTREAM_API_KEY   the gateway's own key at the provider
  AIGW_AUDIT_MAC_KEY      at least 32 random bytes as hex, to fingerprint inputs in the audit log
                          (for example: openssl rand -hex 32)`
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	switch args[0] {
	case "serve":
		return serve(ctx, args[1:], getenv, stderr)
	case "newkey":
		return newKey(args[1:], stdout, stderr)
	case "newmac":
		return newMAC(stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown command %q\n%s\n", args[0], usage)
	return 2
}

func newKey(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("newkey", flag.ContinueOnError)
	fs.SetOutput(stderr)
	client := fs.String("client", "", "client identifier (a-z, 0-9, '-', '_', '.')")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	key, line, err := auth.NewKey(*client)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	fmt.Fprintf(stdout, "API key for %s (shown once, give it to the client and do not store it):\n  %s\n\n", *client, key)
	fmt.Fprintf(stdout, "Add this line to the keys file (it holds only a fingerprint of the key):\n  %s\n", line)
	return 0
}

func newMAC(stdout, stderr io.Writer) int {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	fmt.Fprintln(stdout, hex.EncodeToString(b))
	fmt.Fprintf(stderr, "Keep this value secret and set it as %s. Changing it later makes old fingerprints incomparable with new ones.\n", envMACKey)
	return 0
}

func serve(ctx context.Context, args []string, getenv func(string) string, stderr io.Writer) int {
	logger := log.New(stderr, "", log.LstdFlags|log.LUTC)
	fail := func(format string, a ...any) int {
		logger.Printf("error: "+format, a...)
		return 2
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	policyPath := fs.String("policy", "policies.yaml", "policy file")
	keysPath := fs.String("keys", "", "client key file (CLIENT_ID SHA256_HEX per line)")
	auditPath := fs.String("audit-log", "", "audit log file (created if missing)")
	upstream := fs.String("upstream", "", "provider chat completions URL (https)")
	listen := fs.String("listen", "127.0.0.1:8080", "address to listen on")
	tlsCert := fs.String("tls-cert", "", "TLS certificate file")
	tlsKey := fs.String("tls-key", "", "TLS private key file")
	insecure := fs.Bool("insecure-upstream", false, "allow an http:// upstream (local development only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *keysPath == "" || *auditPath == "" || *upstream == "" {
		return fail("-keys, -audit-log and -upstream are required")
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return fail("-tls-cert and -tls-key must be given together")
	}

	upstreamKey := getenv(envUpstreamKey)
	if upstreamKey == "" {
		return fail("%s is not set", envUpstreamKey)
	}
	macKey, err := hex.DecodeString(strings.TrimSpace(getenv(envMACKey)))
	if err != nil || len(macKey) < 32 {
		return fail("%s must be at least 32 random bytes written as hex (64 hex characters)", envMACKey)
	}

	cfg, err := config.Load(*policyPath)
	if err != nil {
		return fail("%v", err)
	}
	eng, err := cfg.Engine()
	if err != nil {
		return fail("%v", err)
	}
	keyData, err := os.ReadFile(*keysPath)
	if err != nil {
		return fail("%v", err)
	}
	authn, err := auth.ParseKeys(keyData)
	if err != nil {
		return fail("%v", err)
	}
	alog, err := audit.Open(*auditPath, audit.Options{})
	if err != nil {
		return fail("%v", err)
	}
	defer alog.Close()

	gw, err := gateway.New(gateway.Options{
		Config: cfg, Engine: eng, Scanner: detect.NewScanner(), Audit: alog, Auth: authn,
		Upstream: *upstream, UpstreamKey: upstreamKey, MACKey: macKey,
		AllowInsecureUpstream: *insecure, Logf: logger.Printf,
	})
	if err != nil {
		return fail("%v", err)
	}

	srv := &http.Server{
		Addr:              *listen,
		Handler:           gw.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      time.Duration(cfg.Limits.UpstreamTimeoutSeconds)*time.Second + 30*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          logger,
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail("%v", err)
	}

	logger.Printf("policy %q (sha256 %s), %d client(s), audit log %s", eng.PolicyName(), eng.PolicyDigest(), authn.Clients(), *auditPath)
	for _, r := range cfg.Routes {
		logger.Printf("route %s: %s", r.Match, r.Mode)
		if r.Mode == config.ModeShadow {
			logger.Printf("WARNING: route %s is in shadow mode: decisions are recorded but NOT enforced", r.Match)
		}
	}
	if *insecure {
		logger.Printf("WARNING: -insecure-upstream is set: traffic to the provider is not encrypted")
	}
	if host, _, err := net.SplitHostPort(ln.Addr().String()); err == nil && *tlsCert == "" {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			logger.Printf("WARNING: listening on %s without TLS: put a TLS terminator in front, or use -tls-cert and -tls-key", ln.Addr())
		}
	}
	logger.Printf("listening on %s", ln.Addr())

	errc := make(chan error, 1)
	go func() {
		if *tlsCert != "" {
			errc <- srv.ServeTLS(ln, *tlsCert, *tlsKey)
		} else {
			errc <- srv.Serve(ln)
		}
	}()
	select {
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return fail("%v", err)
		}
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdown); err != nil {
			logger.Printf("shutdown: %v", err)
		}
		logger.Printf("stopped")
	}
	return 0
}
