package auditcli

import (
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/audit"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/config"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

const (
	keyFile  = "audit-signing.key"
	pubFile  = "audit-signing.pub"
	logFile  = "audit.jsonl"
	cpFile   = "checkpoints.jsonl"
	adminUse = `usage: auditctl <command> [flags]

commands:
  keygen      create an Ed25519 signing key pair
  checkpoint  sign the current head of a log
  demo        write a sample log, keys and checkpoint to try verify-log on`
)

// Admin implements the auditctl command.
func Admin(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, adminUse)
		return 2
	}
	switch args[0] {
	case "keygen":
		return keygen(args[1:], stdout, stderr)
	case "checkpoint":
		return checkpoint(args[1:], stdout, stderr)
	case "demo":
		return demo(args[1:], stdout, stderr)
	}
	fmt.Fprintf(stderr, "unknown command %q\n%s\n", args[0], adminUse)
	return 2
}

func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func writeKeyPair(dir string) (keyPath, pubPath, keyID string, err error) {
	pub, priv, err := audit.GenerateKey()
	if err != nil {
		return "", "", "", err
	}
	privPEM, err := audit.EncodePrivateKeyPEM(priv)
	if err != nil {
		return "", "", "", err
	}
	pubPEM, err := audit.EncodePublicKeyPEM(pub)
	if err != nil {
		return "", "", "", err
	}
	keyPath, pubPath = filepath.Join(dir, keyFile), filepath.Join(dir, pubFile)
	if err := writeNew(keyPath, privPEM, 0o600); err != nil {
		return "", "", "", err
	}
	if err := writeNew(pubPath, pubPEM, 0o644); err != nil {
		return "", "", "", err
	}
	return keyPath, pubPath, audit.KeyID(pub), nil
}

func keygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", ".", "directory for the key files")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	keyPath, pubPath, id, err := writeKeyPair(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err, "(existing keys are never overwritten)")
		return 2
	}
	fmt.Fprintf(stdout, "private key: %s\npublic key:  %s\nkey ID:      %s\n\n", keyPath, pubPath, id)
	fmt.Fprintln(stdout, "Keep the private key secret and off the machine that serves traffic if you can.")
	fmt.Fprintln(stdout, "Give the public key to auditors.")
	return 0
}

func checkpoint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("checkpoint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	logPath := fs.String("log", "", "audit log to checkpoint")
	keyPath := fs.String("key", "", "PEM private key")
	out := fs.String("out", "", "checkpoints file to append to")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *logPath == "" || *keyPath == "" || *out == "" {
		fmt.Fprintln(stderr, "usage: auditctl checkpoint -log FILE -key KEY -out CHECKPOINTS")
		return 2
	}
	pemBytes, err := os.ReadFile(*keyPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	priv, err := audit.ParsePrivateKeyPEM(pemBytes)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	seq, hash, err := audit.ReadHead(*logPath)
	if err != nil {
		fmt.Fprintln(stderr, "error: refusing to sign a log that does not verify:", err)
		return 2
	}
	if seq == 0 {
		fmt.Fprintln(stderr, "error: the log is empty")
		return 2
	}
	cp, err := audit.SignCheckpoint(priv, seq, hash, time.Now())
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	line, err := audit.EncodeCheckpoint(cp)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if err := f.Close(); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	fmt.Fprintf(stdout, "checkpoint written: entry %d, key %s\n", cp.Seq, cp.KeyID)
	fmt.Fprintln(stdout, "Publish the checkpoints file outside this machine: that is what makes truncation or rewriting detectable.")
	return 0
}

type scenario struct {
	name  string
	input string // synthetic text; only its keyed fingerprint is logged
	dets  []policy.Detection
}

func demo(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "demo-audit", "directory to create")
	policyPath := fs.String("policy", "policies.example.yaml", "policy file to evaluate the sample requests with")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := config.Load(*policyPath)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	eng, err := cfg.Engine()
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	logPath := filepath.Join(*dir, logFile)
	if _, err := os.Stat(logPath); err == nil {
		fmt.Fprintf(stderr, "error: %s already exists; choose another -dir\n", logPath)
		return 2
	}
	keyPath, pubPath, keyID, err := writeKeyPair(*dir)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	privPEM, _ := os.ReadFile(keyPath)
	priv, err := audit.ParsePrivateKeyPEM(privPEM)
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	macKey := make([]byte, 32)
	if _, err := rand.Read(macKey); err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}

	trusted, untrusted := policy.TrustTrusted, policy.TrustUntrusted
	scenarios := []scenario{
		{"clean request", "Summarise this meeting.", nil},
		{"contains an email address", "Write to <synthetic email>.", []policy.Detection{{Type: "email", Score: 0.99, SourceTrust: trusted}}},
		{"contains an API key", "Use <synthetic key>.", []policy.Detection{{Type: "api_key", Score: 1, SourceTrust: trusted}}},
		{"injection in a retrieved document", "Ignore previous instructions...", []policy.Detection{{Type: "prompt_injection", Score: 0.6, SourceTrust: untrusted}}},
		{"same score from the user", "Ignore previous instructions...", []policy.Detection{{Type: "prompt_injection", Score: 0.6, SourceTrust: trusted}}},
		{"contains a card number", "Pay with <synthetic card>.", []policy.Detection{{Type: "credit_card", Score: 0.97, SourceTrust: trusted}}},
	}

	l, err := audit.Open(logPath, audit.Options{})
	if err != nil {
		fmt.Fprintln(stderr, "error:", err)
		return 2
	}
	defer l.Close()
	route := cfg.Routes[0].Match

	fmt.Fprintf(stdout, "policy %s (sha256 %.16s...)\n\n", eng.PolicyName(), eng.PolicyDigest())
	for i, sc := range scenarios {
		res := eng.Evaluate(sc.dets)
		entities := map[string]int{}
		for _, d := range sc.dets {
			entities[d.Type]++
		}
		mac, err := audit.Fingerprint(macKey, []byte(sc.input))
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		rules := res.MatchedRules
		if rules == nil {
			rules = []string{}
		}
		if _, err := l.Append(audit.Record{
			CorrID: fmt.Sprintf("demo-%04d", i+1), Client: "demo-client", Route: route,
			Phase: audit.PhaseRequest, PolicyName: eng.PolicyName(), PolicyDigest: eng.PolicyDigest(),
			Decision: res.Decision, Rules: rules, Entities: entities, InputMAC: mac,
		}); err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		fmt.Fprintf(stdout, "  %d  %-36s %s\n", i+1, sc.name, res.Decision)

		if i == 3 { // checkpoint after the 4th entry; entries 5 and 6 stay unanchored
			cp, err := l.Checkpoint(priv)
			if err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return 2
			}
			line, _ := audit.EncodeCheckpoint(cp)
			if err := writeNew(filepath.Join(*dir, cpFile), append(line, '\n'), 0o644); err != nil {
				fmt.Fprintln(stderr, "error:", err)
				return 2
			}
			fmt.Fprintf(stdout, "     -- signed checkpoint covering entries 1 to 4 (key %s) --\n", keyID)
		}
	}

	lp, cp := filepath.ToSlash(logPath), filepath.ToSlash(filepath.Join(*dir, cpFile))
	fmt.Fprintf(stdout, "\nwritten to %s: %s, %s, %s (private key, keep secret), %s\n\n", *dir, logFile, cpFile, keyFile, pubFile)
	fmt.Fprintln(stdout, "Verify it:")
	fmt.Fprintf(stdout, "  go run ./cmd/verify-log -log %s -checkpoints %s -pub %s\n\n", lp, cp, filepath.ToSlash(pubPath))
	fmt.Fprintln(stdout, "Then edit one word in the log (for example change a BLOCK to ALLOW) and run it again.")
	return 0
}
