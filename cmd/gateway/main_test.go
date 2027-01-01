package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/audit"
)

const testPolicy = `version: 1
name: main-test
default_decision: ALLOW
routes:
  - match: /v1/chat/completions
    mode: enforce
egress:
  allowed_hosts:
    - 127.0.0.1
limits:
  max_request_bytes: 65536
  max_messages: 16
  rate_per_client_per_minute: 100
  upstream_timeout_seconds: 5
rules:
  - id: pii-email
    detect: email
    action: REDACT
  - id: secret
    detect: api_key
    action: BLOCK
`

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

var goodEnv = map[string]string{envUpstreamKey: "provider-key", envMACKey: strings.Repeat("ab", 32)}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestNewKey(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"newkey", "-client", "app-1"}, env(nil), &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), "aigw_") || !strings.Contains(out.String(), "app-1 ") {
		t.Errorf("output = %s", out.String())
	}
	for _, args := range [][]string{{"newkey"}, {"newkey", "-client", "Bad Name"}, {"explode"}, {}} {
		if code := run(context.Background(), args, env(nil), io.Discard, io.Discard); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}

func TestNewMAC(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"newmac"}, env(nil), &out, &errOut); code != 0 {
		t.Fatalf("exit %d", code)
	}
	v := strings.TrimSpace(out.String())
	if b, err := hex.DecodeString(v); err != nil || len(b) != 32 {
		t.Errorf("output %q is not 32 bytes of hex", v)
	}
	var out2 bytes.Buffer
	run(context.Background(), []string{"newmac"}, env(nil), &out2, io.Discard)
	if strings.TrimSpace(out2.String()) == v {
		t.Error("two calls returned the same key")
	}
	if strings.Contains(errOut.String(), v) {
		t.Error("the key was written to stderr as well")
	}
}

func setup(t *testing.T) (dir, upstream string) {
	t.Helper()
	dir = t.TempDir()
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "policies.yaml"), []byte(testPolicy), 0o600))
	return dir, "https://127.0.0.1/v1/chat/completions"
}

func TestServeRefusesToStartInAnUnsafeState(t *testing.T) {
	dir, up := setup(t)
	var keyOut bytes.Buffer
	run(context.Background(), []string{"newkey", "-client", "app-1"}, env(nil), &keyOut, io.Discard)
	line := strings.TrimSpace(keyOut.String()[strings.LastIndex(keyOut.String(), "\n  ")+3:])
	keys := filepath.Join(dir, "keys.txt")
	_ = os.WriteFile(keys, []byte(line+"\n"), 0o600)
	base := []string{"serve", "-policy", filepath.Join(dir, "policies.yaml"), "-keys", keys,
		"-audit-log", filepath.Join(dir, "audit.jsonl"), "-upstream", up, "-listen", "127.0.0.1:0"}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	tests := map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"missing flags":             {[]string{"serve"}, goodEnv, "are required"},
		"no upstream key":           {base, map[string]string{envMACKey: goodEnv[envMACKey]}, envUpstreamKey},
		"no mac key":                {base, map[string]string{envUpstreamKey: "k"}, envMACKey},
		"short mac key":             {base, map[string]string{envUpstreamKey: "k", envMACKey: "abcd"}, envMACKey},
		"non-hex mac key":           {base, map[string]string{envUpstreamKey: "k", envMACKey: strings.Repeat("zz", 32)}, envMACKey},
		"tls cert without key":      {with("-tls-cert", "c.pem"), goodEnv, "must be given together"},
		"upstream host not allowed": {append(append([]string{}, base[:len(base)-4]...), "-upstream", "https://api.other.example/x", "-listen", "127.0.0.1:0"), goodEnv, "egress allowlist"},
		"http upstream":             {append(append([]string{}, base[:len(base)-4]...), "-upstream", "http://127.0.0.1/x", "-listen", "127.0.0.1:0"), goodEnv, "must use https"},
		"missing policy":            {append(append([]string{}, base...), "-policy", filepath.Join(dir, "nope.yaml")), goodEnv, "nope."},
		"missing keys file":         {append(append([]string{}, base...), "-keys", filepath.Join(dir, "nope.txt")), goodEnv, "nope."},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			var errOut bytes.Buffer
			code := run(context.Background(), tc.args, env(tc.env), io.Discard, &errOut)
			if code != 2 || !strings.Contains(errOut.String(), tc.want) {
				t.Errorf("exit %d, output:\n%s\nwant exit 2 mentioning %q", code, errOut.String(), tc.want)
			}
			if strings.Contains(errOut.String(), "provider-key") {
				t.Error("a secret was printed")
			}
		})
	}
	t.Run("invalid policy file", func(t *testing.T) {
		bad := filepath.Join(dir, "bad.yaml")
		_ = os.WriteFile(bad, []byte(strings.Replace(testPolicy, "default_decision: ALLOW", "default_decision: allow", 1)), 0o600)
		var errOut bytes.Buffer
		code := run(context.Background(), append(append([]string{}, base...), "-policy", bad), env(goodEnv), io.Discard, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "invalid policy file") {
			t.Errorf("exit %d: %s", code, errOut.String())
		}
	})
	t.Run("damaged audit log", func(t *testing.T) {
		damaged := filepath.Join(dir, "damaged.jsonl")
		_ = os.WriteFile(damaged, []byte("not a log entry\n"), 0o600)
		var errOut bytes.Buffer
		code := run(context.Background(), append(append([]string{}, base...), "-audit-log", damaged), env(goodEnv), io.Discard, &errOut)
		if code != 2 || !strings.Contains(errOut.String(), "damaged log") {
			t.Errorf("exit %d: %s", code, errOut.String())
		}
	})
}

// The real server, started the way an operator would start it, in front of a
// fake provider.
func TestServeEndToEnd(t *testing.T) {
	dir, _ := setup(t)
	var gotBody string
	var mu sync.Mutex
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotBody = string(b)
		mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer provider-key" {
			w.WriteHeader(401)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer provider.Close()

	var keyOut bytes.Buffer
	run(context.Background(), []string{"newkey", "-client", "app-1"}, env(nil), &keyOut, io.Discard)
	out := keyOut.String()
	key := strings.TrimSpace(strings.Split(strings.Split(out, "\n")[1], "  ")[1])
	line := strings.TrimSpace(out[strings.LastIndex(out, "\n  ")+3:])
	keys := filepath.Join(dir, "keys.txt")
	_ = os.WriteFile(keys, []byte(line+"\n"), 0o600)

	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()

	auditPath := filepath.Join(dir, "audit.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	var errOut lockedBuffer
	done := make(chan int, 1)
	go func() {
		done <- run(ctx, []string{"serve", "-policy", filepath.Join(dir, "policies.yaml"), "-keys", keys,
			"-audit-log", auditPath, "-upstream", provider.URL + "/v1/chat/completions", "-listen", addr, "-insecure-upstream"},
			env(goodEnv), io.Discard, &errOut)
	}()

	base := "http://" + addr
	deadline := time.Now().Add(5 * time.Second)
	for {
		resp, err := http.Get(base + "/healthz")
		if err == nil {
			resp.Body.Close()
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("the server did not start: %s", errOut.String())
		}
		time.Sleep(20 * time.Millisecond)
	}

	post := func(key, content string) (int, string) {
		body, _ := json.Marshal(map[string]any{"model": "m", "messages": []map[string]string{{"role": "user", "content": content}}})
		req, _ := http.NewRequest("POST", base+"/v1/chat/completions", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, _ := post("", "hello"); code != 401 {
		t.Errorf("no key: %d", code)
	}
	if code, body := post(key, "mail alice@example.org please"); code != 200 || !strings.Contains(body, `"ok":true`) {
		t.Errorf("redacted request: %d %s", code, body)
	}
	mu.Lock()
	if strings.Contains(gotBody, "alice") || !strings.Contains(gotBody, "[EMAIL_1]") {
		t.Errorf("the provider received: %s", gotBody)
	}
	mu.Unlock()
	if code, _ := post(key, "key "+"AK"+"IAIOSFODNN7EXAMPLE"); code != 403 {
		t.Errorf("secret: %d", code)
	}

	cancel()
	select {
	case code := <-done:
		if code != 0 {
			t.Errorf("exit %d: %s", code, errOut.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatal("the server did not stop")
	}
	for _, want := range []string{"policy \"main-test\"", "listening on", "WARNING: -insecure-upstream", "stopped"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("startup log lacks %q:\n%s", want, errOut.String())
		}
	}
	if strings.Contains(errOut.String(), "provider-key") || strings.Contains(errOut.String(), key) {
		t.Error("a secret reached the log")
	}

	b, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := audit.Verify(bytes.NewReader(b), nil, nil)
	if err != nil || rep.Entries != 2 {
		t.Fatalf("audit log: %+v, %v (want 2 entries: the redacted and the blocked request)", rep, err)
	}
	if bytes.Contains(b, []byte("alice")) {
		t.Error("the audit log contains the email address")
	}
	fmt.Fprintln(io.Discard)
}
