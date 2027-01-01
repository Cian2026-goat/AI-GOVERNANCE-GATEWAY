package gateway

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/audit"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/auth"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/config"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/detect"
)

const (
	upstreamKey = "upstream-secret-key-123"
	chatPath    = "/v1/chat/completions"
	shadowPath  = "/shadow/chat/completions"
)

func policyYAML(rate int, extraRules string) string {
	return fmt.Sprintf(`version: 1
name: test-policy
default_decision: ALLOW
routes:
  - match: %s
    mode: enforce
  - match: %s
    mode: shadow
egress:
  allowed_hosts:
    - 127.0.0.1
limits:
  max_request_bytes: 4096
  max_messages: 8
  rate_per_client_per_minute: %d
  upstream_timeout_seconds: 1
rules:
  - id: pii-email
    detect: email
    action: REDACT
  - id: pii-card
    detect: credit_card
    action: REDACT
  - id: secret
    detect: api_key
    action: BLOCK
  - id: approval-phone
    detect: phone
    action: REQUIRE_APPROVAL
%s`, chatPath, shadowPath, rate, extraRules)
}

// upstreamStub is a fake provider that records what it receives.
type upstreamStub struct {
	srv     *httptest.Server
	mu      sync.Mutex
	calls   int
	bodies  []string
	headers []http.Header
	handler func(w http.ResponseWriter, r *http.Request)
}

func newUpstream(t *testing.T) *upstreamStub {
	u := &upstreamStub{}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.calls++
		u.bodies = append(u.bodies, string(b))
		u.headers = append(u.headers, r.Header.Clone())
		h := u.handler
		u.mu.Unlock()
		if h != nil {
			h(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"hello"}}]}`)
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstreamStub) count() int { u.mu.Lock(); defer u.mu.Unlock(); return u.calls }
func (u *upstreamStub) lastBody() string {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.bodies) == 0 {
		return ""
	}
	return u.bodies[len(u.bodies)-1]
}

type env struct {
	t         *testing.T
	gw        *Gateway
	srv       *httptest.Server
	up        *upstreamStub
	logPath   string
	log       *audit.Log
	keyA      string
	keyB      string
	scanner   Scanner
	auditLog  AuditLog
	logged    []string
	loggedMu  sync.Mutex
	now       time.Time
	nowMu     sync.Mutex
	opsLogBuf bytes.Buffer
}

type envOpts struct {
	rate       int
	extraRules string
	scanner    Scanner
	audit      AuditLog
	auth       Authenticator
}

func newEnv(t *testing.T, mutate func(*envOpts)) *env {
	t.Helper()
	o := envOpts{rate: 1000}
	if mutate != nil {
		mutate(&o)
	}
	cfg, err := config.Parse([]byte(policyYAML(o.rate, o.extraRules)))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	eng, err := cfg.Engine()
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, up: newUpstream(t), now: time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)}
	e.logPath = filepath.Join(t.TempDir(), "audit.jsonl")
	e.log, err = audit.Open(e.logPath, audit.Options{NoSync: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.log.Close() })

	ka, la, _ := auth.NewKey("app-a")
	kb, lb, _ := auth.NewKey("app-b")
	e.keyA, e.keyB = ka, kb
	authn, err := auth.ParseKeys([]byte(la + "\n" + lb + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	var a Authenticator = authn
	if o.auth != nil {
		a = o.auth
	}
	var sc Scanner = detect.NewScanner()
	if o.scanner != nil {
		sc = o.scanner
	}
	var al AuditLog = e.log
	if o.audit != nil {
		al = o.audit
	}
	e.scanner, e.auditLog = sc, al
	e.gw, err = New(Options{
		Config: cfg, Engine: eng, Scanner: sc, Audit: al, Auth: a,
		Upstream: e.up.srv.URL + chatPath, UpstreamKey: upstreamKey,
		MACKey: bytes.Repeat([]byte{9}, 32), AllowInsecureUpstream: true,
		Now: func() time.Time { e.nowMu.Lock(); defer e.nowMu.Unlock(); return e.now },
		Logf: func(f string, args ...any) {
			e.loggedMu.Lock()
			e.logged = append(e.logged, fmt.Sprintf(f, args...))
			e.loggedMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	e.srv = httptest.NewServer(e.gw.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

func (e *env) advance(d time.Duration) { e.nowMu.Lock(); e.now = e.now.Add(d); e.nowMu.Unlock() }

func (e *env) opsLog() string {
	e.loggedMu.Lock()
	defer e.loggedMu.Unlock()
	return strings.Join(e.logged, "\n")
}

type reply struct {
	status int
	body   string
	header http.Header
}

func (e *env) post(path, key, contentType, body string, extra ...string) reply {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(body))
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	for i := 0; i+1 < len(extra); i += 2 {
		req.Header.Set(extra[i], extra[i+1])
	}
	resp, err := e.srv.Client().Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return reply{resp.StatusCode, string(b), resp.Header}
}

func (e *env) chat(path, key string, msgs ...string) reply {
	e.t.Helper()
	return e.post(path, key, "application/json", chatBody(msgs...))
}

// chatBody builds a request from role:content pairs, for example "user:hi".
func chatBody(msgs ...string) string {
	var ms []map[string]string
	for _, m := range msgs {
		role, content, _ := strings.Cut(m, ":")
		ms = append(ms, map[string]string{"role": role, "content": content})
	}
	b, _ := json.Marshal(map[string]any{"model": "test-model", "messages": ms})
	return string(b)
}

func (e *env) entries() []audit.Entry {
	e.t.Helper()
	b, err := os.ReadFile(e.logPath)
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := audit.Verify(bytes.NewReader(b), nil, nil); err != nil {
		e.t.Fatalf("the audit log no longer verifies: %v", err)
	}
	var out []audit.Entry
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if l == "" {
			continue
		}
		var en audit.Entry
		if err := json.Unmarshal([]byte(l), &en); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, en)
	}
	return out
}

func (e *env) lastEntry() audit.Entry {
	e.t.Helper()
	en := e.entries()
	if len(en) == 0 {
		e.t.Fatal("no audit entry")
	}
	return en[len(en)-1]
}

func wantStatus(t *testing.T, r reply, status int) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d, want %d; body: %s", r.status, status, r.body)
	}
}

func wantCode(t *testing.T, r reply, code string) {
	t.Helper()
	var v struct {
		Error struct{ Code, Request_id string } `json:"error"`
	}
	if err := json.Unmarshal([]byte(r.body), &v); err != nil || v.Error.Code != code {
		t.Fatalf("error code = %q (%v), want %q; body: %s", v.Error.Code, err, code, r.body)
	}
}

func TestCleanRequestIsForwardedAndRecorded(t *testing.T) {
	e := newEnv(t, nil)
	r := e.post(chatPath, e.keyA, "application/json; charset=utf-8", chatBody("system:Be brief.", "user:Summarise the meeting."),
		"X-Custom", "must-not-leak", "Cookie", "session=secret")
	wantStatus(t, r, 200)
	if !strings.Contains(r.body, "chatcmpl-1") {
		t.Errorf("provider answer not passed through: %s", r.body)
	}
	if e.up.count() != 1 {
		t.Fatalf("upstream calls = %d", e.up.count())
	}
	h := e.up.headers[0]
	if h.Get("Authorization") != "Bearer "+upstreamKey {
		t.Errorf("upstream Authorization = %q", h.Get("Authorization"))
	}
	for _, k := range []string{"X-Custom", "Cookie"} {
		if h.Get(k) != "" {
			t.Errorf("client header %s was forwarded", k)
		}
	}
	if strings.Contains(fmt.Sprint(h), e.keyA) {
		t.Error("the client's key reached the provider")
	}
	if !strings.Contains(e.up.lastBody(), "Summarise the meeting.") {
		t.Errorf("upstream body = %s", e.up.lastBody())
	}
	en := e.lastEntry()
	if en.Decision != "ALLOW" || en.Client != "app-a" || en.Route != chatPath || en.Phase != "request" ||
		en.PolicyName != "test-policy" || len(en.PolicyDigest) != 64 || len(en.InputMAC) != 64 || en.Reason != "" {
		t.Errorf("entry = %+v", en)
	}
	if id := r.header.Get("X-Request-ID"); id == "" || id != en.CorrID {
		t.Errorf("X-Request-ID %q does not match the audit entry %q", id, en.CorrID)
	}
	if r.header.Get("Cache-Control") != "no-store" || r.header.Get("X-Content-Type-Options") != "nosniff" {
		t.Error("missing security headers")
	}
}

func TestRedactionReachesTheProviderMasked(t *testing.T) {
	e := newEnv(t, nil)
	r := e.chat(chatPath, e.keyA, "user:Write to alice@example.org about card 4111 1111 1111 1111 and FR76 3000 6000 0112 3456 7890 189")
	wantStatus(t, r, 200)
	body := e.up.lastBody()
	for _, leaked := range []string{"alice", "4111"} {
		if strings.Contains(body, leaked) {
			t.Errorf("%q reached the provider: %s", leaked, body)
		}
	}
	if !strings.Contains(body, "[EMAIL_1]") || !strings.Contains(body, "[CREDIT_CARD_1]") {
		t.Errorf("placeholders missing: %s", body)
	}
	// Only findings that a REDACT rule matched are masked: the policy has no
	// rule for IBANs, so that is the operator's choice, and it is visible.
	if !strings.Contains(body, "FR76 3000") {
		t.Errorf("an IBAN with no rule should be left alone: %s", body)
	}
	en := e.lastEntry()
	if en.Decision != "REDACT" || en.Entities["email"] != 1 || en.Entities["credit_card"] != 1 || en.Entities["iban"] != 1 {
		t.Errorf("entry = %+v", en)
	}
	if strings.Join(en.Rules, ",") != "pii-email,pii-card" {
		t.Errorf("rules = %v", en.Rules)
	}
}

func TestBlockedRequestNeverReachesTheProvider(t *testing.T) {
	e := newEnv(t, nil)
	secret := "AK" + "IAIOSFODNN7EXAMPLE"
	for name, content := range map[string]string{
		"plain":      "use " + secret,
		"base64":     "data: " + b64("use "+secret),
		"obfuscated": "use AK\u200bIAIOSFODNN7EXAMPLE",
	} {
		t.Run(name, func(t *testing.T) {
			before := e.up.count()
			r := e.chat(chatPath, e.keyA, "user:"+content)
			wantStatus(t, r, 403)
			wantCode(t, r, "blocked")
			if e.up.count() != before {
				t.Fatal("a blocked request was forwarded")
			}
			if en := e.lastEntry(); en.Decision != "BLOCK" || en.Entities["api_key"] != 1 || en.Rules[0] != "secret" {
				t.Errorf("entry = %+v", en)
			}
			if strings.Contains(r.body, secret) {
				t.Error("the response echoes the secret")
			}
		})
	}
}

func b64(s string) string {
	return strings.TrimRight(strings.NewReplacer("+", "-", "/", "_").Replace(base64StdEncode(s)), "=")
}

func TestApprovalIsNotAvailableSoItBlocks(t *testing.T) {
	e := newEnv(t, nil)
	r := e.chat(chatPath, e.keyA, "user:Call me on +33 6 12 34 56 78")
	wantStatus(t, r, 403)
	wantCode(t, r, "approval_unavailable")
	if e.up.count() != 0 {
		t.Fatal("forwarded")
	}
	if en := e.lastEntry(); en.Decision != "REQUIRE_APPROVAL" || en.Reason != "approval-not-implemented" {
		t.Errorf("entry = %+v", en)
	}
}

func TestShadowModeRecordsButDoesNotEnforce(t *testing.T) {
	e := newEnv(t, nil)
	secret := "AK" + "IAIOSFODNN7EXAMPLE"
	r := e.chat(shadowPath, e.keyA, "user:use "+secret+" and write to alice@example.org")
	wantStatus(t, r, 200)
	if e.up.count() != 1 || !strings.Contains(e.up.lastBody(), secret) || !strings.Contains(e.up.lastBody(), "alice@example.org") {
		t.Fatalf("shadow mode must forward the original text: %s", e.up.lastBody())
	}
	if en := e.lastEntry(); en.Decision != "BLOCK" || en.Reason != "shadow-mode" || en.Route != shadowPath {
		t.Errorf("entry = %+v", en)
	}
	// Validation failures are not a policy decision: they apply in shadow mode too.
	wantStatus(t, e.post(shadowPath, e.keyA, "application/json", `{"stream":true}`), 400)
	if e.up.count() != 1 {
		t.Error("an invalid request was forwarded in shadow mode")
	}
	// A clean request in shadow mode carries no reason.
	e.chat(shadowPath, e.keyA, "user:hello")
	if en := e.lastEntry(); en.Decision != "ALLOW" || en.Reason != "" {
		t.Errorf("entry = %+v", en)
	}
}

func TestTrustFollowsTheMessageRole(t *testing.T) {
	extra := `  - id: email-from-untrusted
    detect: email
    source_trust: untrusted
    action: BLOCK
`
	e := newEnv(t, func(o *envOpts) { o.extraRules = extra })
	wantStatus(t, e.chat(chatPath, e.keyA, "user:mail alice@example.org"), 200)
	if !strings.Contains(e.up.lastBody(), "[EMAIL_1]") {
		t.Errorf("trusted email should be redacted: %s", e.up.lastBody())
	}
	r := e.chat(chatPath, e.keyA, "user:summarise", "assistant:the author is alice@example.org")
	wantStatus(t, r, 403)
	if en := e.lastEntry(); en.Decision != "BLOCK" || !contains(en.Rules, "email-from-untrusted") {
		t.Errorf("entry = %+v", en)
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func TestAuthenticationAndRouting(t *testing.T) {
	e := newEnv(t, nil)
	good := chatBody("user:hello")
	for name, tc := range map[string]struct {
		do     func() reply
		status int
	}{
		"no key":       {func() reply { return e.post(chatPath, "", "application/json", good) }, 401},
		"wrong key":    {func() reply { return e.post(chatPath, e.keyA+"x", "application/json", good) }, 401},
		"basic auth":   {func() reply { return e.post(chatPath, "", "application/json", good, "Authorization", "Basic abc") }, 401},
		"unknown path": {func() reply { return e.post("/v1/other", e.keyA, "application/json", good) }, 404},
		"path prefix":  {func() reply { return e.post(chatPath+"/", e.keyA, "application/json", good) }, 404},
		"path case":    {func() reply { return e.post("/V1/chat/completions", e.keyA, "application/json", good) }, 404},
		"GET on route": {func() reply {
			resp, err := http.Get(e.srv.URL + chatPath)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			return reply{status: resp.StatusCode}
		}, 405},
	} {
		t.Run(name, func(t *testing.T) {
			r := tc.do()
			wantStatus(t, r, tc.status)
			if e.up.count() != 0 {
				t.Fatal("forwarded")
			}
			if tc.status == 401 && r.header.Get("WWW-Authenticate") != "Bearer" {
				t.Error("missing WWW-Authenticate")
			}
		})
	}
	if n := len(e.entries()); n != 0 {
		t.Errorf("%d entries written for unauthenticated or unroutable requests; anonymous traffic must not fill the audit log", n)
	}
	if !strings.Contains(e.opsLog(), "authentication failed") {
		t.Error("authentication failures are not in the operational log")
	}
	if strings.Contains(e.opsLog(), e.keyA) {
		t.Error("a key reached the operational log")
	}
}

func TestHealthz(t *testing.T) {
	e := newEnv(t, nil)
	resp, err := http.Get(e.srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("healthz status = %d", resp.StatusCode)
	}
	r := e.post("/healthz", "", "", "")
	wantStatus(t, r, 405)
}

func TestInvalidRequestsAreRefusedAndRecorded(t *testing.T) {
	e := newEnv(t, nil)
	msgs := `[{"role":"user","content":"hi"}]`
	tests := []struct {
		name, body string
		status     int
		reason     string
	}{
		{"not JSON", `not json`, 400, "invalid-request"},
		{"empty body", ``, 400, "invalid-request"},
		{"JSON array", `[]`, 400, "invalid-request"},
		{"two objects", `{"model":"m","messages":` + msgs + `}{"x":1}`, 400, "invalid-request"},
		{"streaming", `{"model":"m","messages":` + msgs + `,"stream":true}`, 400, "invalid-request"},
		{"tools", `{"model":"m","messages":` + msgs + `,"tools":[]}`, 400, "invalid-request"},
		{"stop sequences", `{"model":"m","messages":` + msgs + `,"stop":["x"]}`, 400, "invalid-request"},
		{"unknown field", `{"model":"m","messages":` + msgs + `,"admin":true}`, 400, "invalid-request"},
		{"content parts", `{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"hi"}]}]}`, 400, "invalid-request"},
		{"null content", `{"model":"m","messages":[{"role":"user","content":null}]}`, 400, "invalid-request"},
		{"missing content", `{"model":"m","messages":[{"role":"user"}]}`, 400, "invalid-request"},
		{"missing role", `{"model":"m","messages":[{"content":"x"}]}`, 400, "invalid-request"},
		{"tool calls inside a message", `{"model":"m","messages":[{"role":"assistant","content":"x","tool_calls":[]}]}`, 400, "invalid-request"},
		{"tool role", `{"model":"m","messages":[{"role":"tool","content":"x"}]}`, 400, "invalid-request"},
		{"no model", `{"messages":` + msgs + `}`, 400, "invalid-request"},
		{"model with at sign", `{"model":"a@b.org","messages":` + msgs + `}`, 400, "invalid-request"},
		{"user with at sign", `{"model":"m","messages":` + msgs + `,"user":"alice@example.org"}`, 400, "invalid-request"},
		{"bad name", `{"model":"m","messages":[{"role":"user","name":"a b","content":"x"}]}`, 400, "invalid-request"},
		{"no messages", `{"model":"m","messages":[]}`, 400, "invalid-request"},
		{"too many messages", `{"model":"m","messages":[` + strings.Repeat(`{"role":"user","content":"x"},`, 8) + `{"role":"user","content":"x"}]}`, 400, "invalid-request"},
		{"temperature too high", `{"model":"m","messages":` + msgs + `,"temperature":9}`, 400, "invalid-request"},
		{"n too high", `{"model":"m","messages":` + msgs + `,"n":50}`, 400, "invalid-request"},
		{"n as float", `{"model":"m","messages":` + msgs + `,"n":1.5}`, 400, "invalid-request"},
		{"max_tokens zero", `{"model":"m","messages":` + msgs + `,"max_tokens":0}`, 400, "invalid-request"},
		{"invalid UTF-8", "{\"model\":\"m\",\"messages\":[{\"role\":\"user\",\"content\":\"a\xffb\"}]}", 400, "invalid-encoding"},
		{"body too large", `{"model":"m","messages":[{"role":"user","content":"` + strings.Repeat("a", 5000) + `"}]}`, 413, "body-too-large"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			before := len(e.entries())
			r := e.post(chatPath, e.keyA, "application/json", tc.body)
			wantStatus(t, r, tc.status)
			if e.up.count() != 0 {
				t.Fatal("an invalid request was forwarded")
			}
			en := e.entries()
			if len(en) != before+1 {
				t.Fatalf("entries %d -> %d, want exactly one more", before, len(en))
			}
			if last := en[len(en)-1]; last.Decision != "BLOCK" || last.Reason != tc.reason || last.Client != "app-a" {
				t.Errorf("entry = %+v", last)
			}
			if strings.Contains(r.body, "alice") {
				t.Error("the error echoes client input")
			}
		})
	}
	t.Run("wrong content type", func(t *testing.T) {
		wantStatus(t, e.post(chatPath, e.keyA, "text/plain", chatBody("user:hi")), 415)
		wantStatus(t, e.post(chatPath, e.keyA, "", chatBody("user:hi")), 415)
		if en := e.lastEntry(); en.Reason != "unsupported-media-type" {
			t.Errorf("entry = %+v", en)
		}
	})
}

// A parser differential: the gateway must scan exactly what the provider gets.
func TestDuplicateKeysCannotSmuggleText(t *testing.T) {
	e := newEnv(t, nil)
	body := `{"model":"m","messages":[{"role":"user","content":"harmless"}],` +
		`"messages":[{"role":"user","content":"mail alice@example.org"}]}`
	wantStatus(t, e.post(chatPath, e.keyA, "application/json", body), 200)
	got := e.up.lastBody()
	if strings.Count(got, `"messages"`) != 1 || strings.Contains(got, "alice") || strings.Contains(got, "harmless") {
		t.Errorf("upstream body is not the canonical, scanned request: %s", got)
	}
	// Upper-case field names are matched by Go's decoder; the re-encoded
	// request uses the canonical names either way.
	body = `{"MODEL":"m","Messages":[{"ROLE":"user","Content":"mail alice@example.org"}]}`
	wantStatus(t, e.post(chatPath, e.keyA, "application/json", body), 200)
	if got := e.up.lastBody(); strings.Contains(got, "alice") || !strings.Contains(got, `"messages"`) {
		t.Errorf("upstream body = %s", got)
	}
}

func TestFailuresBlock(t *testing.T) {
	t.Run("audit log unavailable blocks even a clean request", func(t *testing.T) {
		e := newEnv(t, func(o *envOpts) { o.audit = failingAudit{} })
		r := e.chat(chatPath, e.keyA, "user:hello")
		wantStatus(t, r, 503)
		wantCode(t, r, "audit_unavailable")
		if e.up.count() != 0 {
			t.Fatal("forwarded although the decision could not be recorded")
		}
		wantStatus(t, e.chat(chatPath, e.keyA, "user:AK"+"IAIOSFODNN7EXAMPLE"), 503)
		wantStatus(t, e.chat(shadowPath, e.keyA, "user:hello"), 503) // shadow mode does not excuse it
		wantStatus(t, e.post(chatPath, e.keyA, "application/json", "garbage"), 503)
	})
	t.Run("audit log closed under the gateway", func(t *testing.T) {
		e := newEnv(t, nil)
		wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 200)
		e.log.Close()
		r := e.chat(chatPath, e.keyA, "user:hello again")
		wantStatus(t, r, 503)
		if e.up.count() != 1 {
			t.Errorf("upstream calls = %d, want 1", e.up.count())
		}
	})
	scanFailures := map[string]struct {
		scanner Scanner
		status  int
		code    string
		reason  string
	}{
		"scanner error": {scannerFunc(func(string) (*detect.Result, error) { return nil, errors.New("boom") }), 500, "scan_failed", "scan-failed"},
		"scanner panic": {scannerFunc(func(string) (*detect.Result, error) { panic("boom") }), 500, "scan_failed", "scan-failed"},
		"too complex":   {scannerFunc(func(string) (*detect.Result, error) { return nil, detect.ErrTooLarge }), 422, "unscannable", "scan-too-large"},
		"bad encoding":  {scannerFunc(func(string) (*detect.Result, error) { return nil, detect.ErrInvalidUTF8 }), 400, "invalid_encoding", "invalid-encoding"},
	}
	for name, tc := range scanFailures {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, func(o *envOpts) { o.scanner = tc.scanner })
			r := e.chat(chatPath, e.keyA, "user:hello")
			wantStatus(t, r, tc.status)
			wantCode(t, r, tc.code)
			if e.up.count() != 0 {
				t.Fatal("forwarded although the content could not be checked")
			}
			if en := e.lastEntry(); en.Decision != "BLOCK" || en.Reason != tc.reason {
				t.Errorf("entry = %+v", en)
			}
		})
	}
	t.Run("panic outside the scanner", func(t *testing.T) {
		e := newEnv(t, func(o *envOpts) { o.auth = panicAuth{} })
		wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 500)
		if e.up.count() != 0 {
			t.Fatal("forwarded")
		}
		wantStatus(t, e.post("/healthz", "", "", ""), 405) // the server is still alive
	})
	t.Run("real scanner on content it cannot check", func(t *testing.T) {
		e := newEnv(t, nil)
		sc := detect.NewScanner()
		sc.MaxEncodedToken = 100
		e.gw.scanner = sc
		hidden := b64(strings.Repeat("hello world ", 30))
		r := e.chat(chatPath, e.keyA, "user:"+hidden)
		wantStatus(t, r, 422)
		if e.up.count() != 0 {
			t.Fatal("forwarded")
		}
	})
}

type scannerFunc func(string) (*detect.Result, error)

func (f scannerFunc) Scan(s string) (*detect.Result, error) { return f(s) }

type failingAudit struct{}

func (failingAudit) Append(audit.Record) (audit.Entry, error) {
	return audit.Entry{}, errors.New("disk full")
}

type panicAuth struct{}

func (panicAuth) Authenticate(string) (string, bool) { panic("boom") }

func TestUpstreamProblems(t *testing.T) {
	t.Run("provider unreachable", func(t *testing.T) {
		e := newEnv(t, nil)
		e.up.srv.Close()
		r := e.chat(chatPath, e.keyA, "user:hello")
		wantStatus(t, r, 502)
		if en := e.lastEntry(); en.Decision != "ALLOW" {
			t.Errorf("the decision must be recorded before forwarding: %+v", en)
		}
		if strings.Contains(e.opsLog(), upstreamKey) {
			t.Error("the upstream key reached the operational log")
		}
	})
	t.Run("provider too slow", func(t *testing.T) {
		e := newEnv(t, nil)
		e.up.handler = func(w http.ResponseWriter, r *http.Request) { time.Sleep(1500 * time.Millisecond) }
		start := time.Now()
		wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 504)
		if time.Since(start) > 2500*time.Millisecond {
			t.Error("the timeout was not applied")
		}
	})
	t.Run("provider stalls while sending the answer", func(t *testing.T) {
		e := newEnv(t, nil)
		e.up.handler = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, `{"id":`)
			w.(http.Flusher).Flush()
			time.Sleep(1500 * time.Millisecond)
		}
		wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 504)
	})
	t.Run("provider errors become 502", func(t *testing.T) {
		e := newEnv(t, nil)
		e.up.handler = func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(500)
			_, _ = io.WriteString(w, "internal details "+upstreamKey)
		}
		r := e.chat(chatPath, e.keyA, "user:hello")
		wantStatus(t, r, 502)
		if strings.Contains(r.body, "internal details") {
			t.Error("provider error text passed to the client")
		}
	})
	t.Run("provider client errors pass through", func(t *testing.T) {
		e := newEnv(t, nil)
		e.up.handler = func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(429)
			_, _ = io.WriteString(w, `{"error":"slow down"}`)
		}
		r := e.chat(chatPath, e.keyA, "user:hello")
		wantStatus(t, r, 429)
		if !strings.Contains(r.body, "slow down") {
			t.Errorf("body = %s", r.body)
		}
	})
	t.Run("redirects are not followed", func(t *testing.T) {
		e := newEnv(t, nil)
		var hit int32
		other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { atomic.AddInt32(&hit, 1) }))
		defer other.Close()
		e.up.handler = func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, other.URL, http.StatusTemporaryRedirect)
		}
		wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 502)
		if atomic.LoadInt32(&hit) != 0 {
			t.Error("the gateway followed a redirect to a host outside the allowlist")
		}
	})
	t.Run("oversized provider answer", func(t *testing.T) {
		e := newEnv(t, nil)
		e.up.handler = func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write(bytes.Repeat([]byte("x"), maxUpstreamResponse+10))
		}
		wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 502)
	})
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, func(o *envOpts) { o.rate = 3 })
	for i := 0; i < 3; i++ {
		wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 200)
	}
	r := e.chat(chatPath, e.keyA, "user:hello")
	wantStatus(t, r, 429)
	if r.header.Get("Retry-After") == "" {
		t.Error("missing Retry-After")
	}
	if e.up.count() != 3 {
		t.Errorf("upstream calls = %d", e.up.count())
	}
	wantStatus(t, e.chat(chatPath, e.keyB, "user:hello"), 200) // another client is not affected
	if n := len(e.entries()); n != 4 {
		t.Errorf("%d audit entries, want 4 (refused requests are not recorded)", n)
	}
	e.advance(61 * time.Second)
	wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 200)
	// Failed authentication never consumes a client's allowance.
	for i := 0; i < 10; i++ {
		e.post(chatPath, e.keyA+"x", "application/json", chatBody("user:hi"))
	}
	wantStatus(t, e.chat(chatPath, e.keyA, "user:hello"), 200)
}

func TestFingerprintAndLogContainNoContent(t *testing.T) {
	e := newEnv(t, nil)
	text := "my secret plan with alice@example.org"
	e.chat(chatPath, e.keyA, "user:"+text)
	e.chat(chatPath, e.keyA, "user:"+text)
	e.chat(chatPath, e.keyA, "user:"+text+" changed")
	en := e.entries()
	if en[0].InputMAC != en[1].InputMAC || en[0].InputMAC == en[2].InputMAC {
		t.Errorf("fingerprints: %s %s %s", en[0].InputMAC, en[1].InputMAC, en[2].InputMAC)
	}
	b, _ := os.ReadFile(e.logPath)
	for _, leaked := range []string{"alice", "secret plan", "example.org"} {
		if bytes.Contains(b, []byte(leaked)) {
			t.Errorf("the audit log contains %q", leaked)
		}
	}
	// The same words in a different role or split differently must not collide.
	e.chat(chatPath, e.keyA, "system:ab", "user:c")
	e.chat(chatPath, e.keyA, "system:a", "user:bc")
	en = e.entries()
	if en[3].InputMAC == en[4].InputMAC {
		t.Error("fingerprints collide when text moves between messages")
	}
}

func TestRequestIDsAreGeneratedNotAccepted(t *testing.T) {
	e := newEnv(t, nil)
	r1 := e.post(chatPath, e.keyA, "application/json", chatBody("user:a"), "X-Request-ID", "attacker-supplied-id")
	r2 := e.chat(chatPath, e.keyA, "user:b")
	id1, id2 := r1.header.Get("X-Request-ID"), r2.header.Get("X-Request-ID")
	if id1 == id2 || !strings.HasPrefix(id1, "req-") || strings.Contains(id1, "attacker") {
		t.Errorf("ids: %q %q", id1, id2)
	}
}

func TestConcurrentRequestsKeepTheAuditChainValid(t *testing.T) {
	e := newEnv(t, nil)
	var wg sync.WaitGroup
	secret := "AK" + "IAIOSFODNN7EXAMPLE"
	const workers, each = 12, 6
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				key := e.keyA
				if w%2 == 1 {
					key = e.keyB
				}
				text := fmt.Sprintf("hello %d %d", w, i)
				switch i % 3 {
				case 1:
					text = "mail alice@example.org " + text
				case 2:
					text = "key " + secret
				}
				e.post(chatPath, key, "application/json", chatBody("user:"+text))
			}
		}(w)
	}
	wg.Wait()
	en := e.entries() // verifies the chain too
	if len(en) != workers*each {
		t.Fatalf("%d entries, want %d", len(en), workers*each)
	}
	seen := map[string]bool{}
	for _, x := range en {
		if seen[x.CorrID] {
			t.Fatalf("duplicate request id %s", x.CorrID)
		}
		seen[x.CorrID] = true
	}
	if want := workers * each / 3 * 2; e.up.count() != want {
		t.Errorf("upstream calls = %d, want %d (blocked requests must not be forwarded)", e.up.count(), want)
	}
	if strings.Contains(strings.Join(e.up.bodies, "\n"), "alice") {
		t.Error("an email reached the provider")
	}
}

func TestNewRefusesUnsafeConfigurations(t *testing.T) {
	e := newEnv(t, nil)
	cfg, _ := config.Parse([]byte(policyYAML(10, "")))
	eng, _ := cfg.Engine()
	authn, _ := auth.ParseKeys([]byte("app-a " + strings.Repeat("a", 64) + "\n"))
	base := Options{
		Config: cfg, Engine: eng, Scanner: detect.NewScanner(), Audit: e.log, Auth: authn,
		Upstream: "https://127.0.0.1/v1/chat/completions", UpstreamKey: "k", MACKey: bytes.Repeat([]byte{1}, 32),
	}
	if _, err := New(base); err != nil {
		t.Fatalf("a valid configuration was refused: %v", err)
	}
	for name, mutate := range map[string]func(*Options){
		"no config":             func(o *Options) { o.Config = nil },
		"no engine":             func(o *Options) { o.Engine = nil },
		"no scanner":            func(o *Options) { o.Scanner = nil },
		"no audit":              func(o *Options) { o.Audit = nil },
		"no auth":               func(o *Options) { o.Auth = nil },
		"no upstream key":       func(o *Options) { o.UpstreamKey = "" },
		"key with line break":   func(o *Options) { o.UpstreamKey = "a\r\nX-Evil: 1" },
		"short fingerprint key": func(o *Options) { o.MACKey = []byte("short") },
		"host not allowed":      func(o *Options) { o.Upstream = "https://api.other.example/v1/chat/completions" },
		"http without the flag": func(o *Options) { o.Upstream = "http://127.0.0.1/v1/chat/completions" },
		"credentials in URL":    func(o *Options) { o.Upstream = "https://user:pw@127.0.0.1/x" },
		"no host":               func(o *Options) { o.Upstream = "https:///x" },
		"not a URL":             func(o *Options) { o.Upstream = "::" },
	} {
		t.Run(name, func(t *testing.T) {
			o := base
			mutate(&o)
			if g, err := New(o); err == nil || g != nil {
				t.Errorf("New accepted an unsafe configuration")
			}
		})
	}
}

func base64StdEncode(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
