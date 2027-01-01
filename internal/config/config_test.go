package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

const base = `version: 1
name: test-policy
default_decision: ALLOW
routes:
  - match: /v1/chat/completions
    mode: enforce
    on_internal_error: BLOCK
egress:
  allowed_hosts:
    - api.example-llm-provider.com
limits:
  max_request_bytes: 262144
  max_messages: 64
  rate_per_client_per_minute: 60
  upstream_timeout_seconds: 30
rules:
  - id: pii-email
    detect: email
    action: REDACT
  - id: injection-high
    detect: prompt_injection
    min_score: 0.8
    action: BLOCK
  - id: injection-untrusted
    detect: prompt_injection
    source_trust: untrusted
    min_score: 0.5
    action: BLOCK
`

// with returns base with old replaced by new; it fails the test if old is
// absent, so a typo in a test can never make it pass for the wrong reason.
func with(t *testing.T, old, new string) string {
	t.Helper()
	if !strings.Contains(base, old) {
		t.Fatalf("test bug: %q not found in base", old)
	}
	return strings.Replace(base, old, new, 1)
}

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(base))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Policy.Version != 1 || cfg.Policy.Name != "test-policy" || cfg.Policy.Default != policy.Allow {
		t.Errorf("policy header = %+v", cfg.Policy)
	}
	if len(cfg.Policy.Digest) != 64 {
		t.Errorf("digest = %q, want 64 hex characters", cfg.Policy.Digest)
	}
	wantRoutes := []Route{{Match: "/v1/chat/completions", Mode: ModeEnforce}}
	if !reflect.DeepEqual(cfg.Routes, wantRoutes) {
		t.Errorf("routes = %+v", cfg.Routes)
	}
	if !reflect.DeepEqual(cfg.Egress.AllowedHosts, []string{"api.example-llm-provider.com"}) {
		t.Errorf("egress = %+v", cfg.Egress)
	}
	wantLimits := Limits{MaxRequestBytes: 262144, MaxMessages: 64, RatePerClientPerMinute: 60, UpstreamTimeoutSeconds: 30}
	if cfg.Limits != wantLimits {
		t.Errorf("limits = %+v", cfg.Limits)
	}
	if len(cfg.Policy.Rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(cfg.Policy.Rules))
	}
	r := cfg.Policy.Rules[2]
	if r.ID != "injection-untrusted" || r.MinScore != 0.5 || r.Action != policy.Block ||
		r.SourceTrust == nil || *r.SourceTrust != policy.TrustUntrusted {
		t.Errorf("rule 2 = %+v", r)
	}
	if cfg.Policy.Rules[0].SourceTrust != nil {
		t.Errorf("rule without source_trust must apply to any source")
	}
}

func TestParseAcceptsIntegerMinScoreAndShadowMode(t *testing.T) {
	y := with(t, "min_score: 0.8", "min_score: 1")
	y = strings.Replace(y, "mode: enforce", "mode: shadow", 1)
	cfg, err := Parse([]byte(y))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Policy.Rules[1].MinScore != 1 || cfg.Routes[0].Mode != ModeShadow {
		t.Errorf("got %+v / %+v", cfg.Policy.Rules[1], cfg.Routes[0])
	}
}

func TestParseRejects(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		// unknown or duplicated keys
		{"unknown top-level key", base + "extra: 1\n", `unknown key "extra"`},
		{"misspelt rule key", with(t, "min_score: 0.8", "min_scor: 0.8"), `unknown key "min_scor"`},
		{"misspelt limits key", with(t, "max_messages", "max_message"), `unknown key "max_message"`},
		{"duplicate top-level key", base + "version: 1\n", "already defined"},
		{"duplicate nested key", with(t, "    detect: email\n", "    detect: email\n    detect: phone\n"), "already defined"},

		// types are never coerced
		{"version as string", with(t, "version: 1", `version: "1"`), "version: must be an integer"},
		{"version as float", with(t, "version: 1", "version: 1.0"), "version: must be an integer"},
		{"limit as float", with(t, "max_messages: 64", "max_messages: 1.5"), "limits.max_messages: must be an integer"},
		{"limit as string", with(t, "max_messages: 64", `max_messages: "64"`), "limits.max_messages: must be an integer"},
		{"min_score as string", with(t, "min_score: 0.8", `min_score: "0.8"`), "min_score: must be a number"},
		{"rule id as integer", with(t, "id: pii-email", "id: 123"), "id: must be a string"},
		{"routes not a list", with(t, "routes:\n  - match: /v1/chat/completions\n    mode: enforce\n    on_internal_error: BLOCK\n", "routes: nope\n"), "routes: must be a list"},
		{"rule not a mapping", with(t, "rules:\n", "rules:\n  - justastring\n"), "rules[0]: must be a mapping"},
		{"huge integer", with(t, "max_messages: 64", "max_messages: 99999999999999999999"), "must be an integer"},

		// required fields and values
		{"wrong version", with(t, "version: 1", "version: 2"), "unsupported policy version"},
		{"missing version", strings.Replace(base, "version: 1\n", "", 1), "version: required"},
		{"missing default decision", strings.Replace(base, "default_decision: ALLOW\n", "", 1), "default_decision: required"},
		{"lower-case decision", with(t, "default_decision: ALLOW", "default_decision: allow"), "unknown decision"},
		{"unknown action", with(t, "action: REDACT", "action: DENY"), "unknown decision"},
		{"missing action", with(t, "    action: REDACT\n", ""), "action: required"},
		{"min_score above 1", with(t, "min_score: 0.8", "min_score: 1.5"), "outside [0, 1]"},
		{"min_score negative", with(t, "min_score: 0.8", "min_score: -0.1"), "outside [0, 1]"},
		{"bad source_trust", with(t, "source_trust: untrusted", "source_trust: maybe"), "source_trust"},
		{"duplicate rule id", with(t, "id: injection-high", "id: pii-email"), "duplicate id"},
		{"rule id with uppercase", with(t, "id: pii-email", "id: PII-Email"), "invalid id"},
		{"rule id with space", with(t, "id: pii-email", `id: "pii email"`), "invalid id"},
		{"missing rules", base[:strings.Index(base, "rules:")], "rules: required"},

		// failure behaviour cannot be relaxed (ADR 0006)
		{"failure behaviour ALLOW", with(t, "on_internal_error: BLOCK", "on_internal_error: ALLOW"), "only BLOCK is supported"},

		// routes
		{"missing mode", with(t, "    mode: enforce\n", ""), "mode: required"},
		{"unknown mode", with(t, "mode: enforce", "mode: observe"), "is not valid (use enforce or shadow)"},
		{"route without slash", with(t, "match: /v1/chat/completions", "match: v1/chat"), "not a valid path"},
		{"route with space", with(t, "match: /v1/chat/completions", `match: "/v1/chat completions"`), "not a valid path"},
		{"no routes", with(t, "routes:\n  - match: /v1/chat/completions\n    mode: enforce\n    on_internal_error: BLOCK\n", "routes: []\n"), "at least one route"},
		{"duplicate route", with(t, "    on_internal_error: BLOCK\n", "    on_internal_error: BLOCK\n  - match: /v1/chat/completions\n    mode: shadow\n"), "duplicate route"},

		// egress
		{"missing egress", with(t, "egress:\n  allowed_hosts:\n    - api.example-llm-provider.com\n", ""), "egress: required"},
		{"empty egress", with(t, "    - api.example-llm-provider.com\n", ""), "must be a list"},
		{"empty egress list", with(t, "  allowed_hosts:\n    - api.example-llm-provider.com\n", "  allowed_hosts: []\n"), "at least one host"},
		{"host with scheme", with(t, "api.example-llm-provider.com", "https://api.example.com"), "plain host name"},
		{"host with port", with(t, "api.example-llm-provider.com", "api.example.com:443"), "plain host name"},
		{"host with wildcard", with(t, "api.example-llm-provider.com", `"*.example.com"`), "plain host name"},
		{"host with path", with(t, "api.example-llm-provider.com", "api.example.com/v1"), "plain host name"},
		{"host in upper case", with(t, "api.example-llm-provider.com", "API.Example.com"), "lower case"},
		{"host with empty label", with(t, "api.example-llm-provider.com", "api..example.com"), "empty label"},
		{"host with trailing dot", with(t, "api.example-llm-provider.com", "api.example.com."), "must not end with"},
		{"host label starting with dash", with(t, "api.example-llm-provider.com", "-api.example.com"), "starting or ending"},
		{"duplicate host", with(t, "    - api.example-llm-provider.com\n", "    - api.example.com\n    - api.example.com\n"), "duplicate host"},

		// limits
		{"missing limits", with(t, "limits:\n  max_request_bytes: 262144\n  max_messages: 64\n  rate_per_client_per_minute: 60\n  upstream_timeout_seconds: 30\n", ""), "limits: required"},
		{"limit zero", with(t, "max_messages: 64", "max_messages: 0"), "limits.max_messages: must be between"},
		{"limit negative", with(t, "max_messages: 64", "max_messages: -5"), "limits.max_messages: must be between"},
		{"limit missing", with(t, "  max_messages: 64\n", ""), "limits.max_messages: required"},
		{"timeout too large", with(t, "upstream_timeout_seconds: 30", "upstream_timeout_seconds: 99999"), "limits.upstream_timeout_seconds: must be between"},

		// YAML features that are not allowed, and malformed input
		{"two documents", base + "---\nversion: 1\n", "exactly one YAML document"},
		{"trailing document marker", base + "---\n", "exactly one YAML document"},
		{"anchor and alias", with(t, "detect: email", "detect: &d email\n  - id: x\n    detect: *d"), "anchors and aliases"},
		{"merge key", base + "base: &b {a: 1}\nm:\n  <<: *b\n", "not allowed"},
		{"explicit tag", with(t, "version: 1", "version: !!int 1"), "tags"},
		{"empty file", "", "empty"},
		{"whitespace only", "  \n\n", "empty"},
		{"comment only", "# nothing here\n", "empty"},
		{"scalar document", "hello\n", "must be a mapping"},
		{"list document", "- a\n- b\n", "must be a mapping"},
		{"unterminated list", "version: [1\n", "syntax error"},
		{"tab indentation", "version: 1\nrules:\n\t- id: x\n", "syntax error"},
		{"invalid UTF-8", "version: 1\nname: \xff\xfe\n", "UTF-8"},
		{"NUL byte", "version: 1\x00\n", "control characters"},
		{"too large", base + "#" + strings.Repeat("x", MaxFileBytes), "larger than"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := Parse([]byte(tc.yaml))
			if err == nil {
				t.Fatalf("Parse accepted the input, want an error containing %q", tc.wantErr)
			}
			if cfg != nil {
				t.Errorf("Parse returned a config together with an error: %+v", cfg)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v\nwant it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestParseReportsAllProblemsAtOnce(t *testing.T) {
	y := with(t, "version: 1", "version: 2")
	y = strings.Replace(y, "max_messages: 64", "max_messages: 0", 1)
	y += "extra: 1\n"
	_, err := Parse([]byte(y))
	if err == nil {
		t.Fatal("want an error")
	}
	for _, want := range []string{`unknown key "extra"`, "limits.max_messages"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error missing %q:\n%v", want, err)
		}
	}
}

func TestDigestIsStableAndSensitiveToEveryByte(t *testing.T) {
	a, err := Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Parse([]byte(base))
	if a.Policy.Digest != b.Policy.Digest {
		t.Error("digest differs between identical inputs")
	}
	// A comment changes no behaviour but is a different file.
	c, err := Parse([]byte(base + "# note\n"))
	if err != nil {
		t.Fatal(err)
	}
	if a.Policy.Digest == c.Policy.Digest {
		t.Error("digest did not change when the file changed")
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "policies.yaml")
	if err := os.WriteFile(good, []byte(base), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err := Load(good); err != nil || cfg == nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("Load accepted a missing file")
	}
	if _, err := Load(dir); err == nil {
		t.Error("Load accepted a directory")
	}
	big := filepath.Join(dir, "big.yaml")
	if err := os.WriteFile(big, []byte(base+"#"+strings.Repeat("x", MaxFileBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("Load of an oversized file: %v", err)
	}
}

// The shipped example must always load, and behave as documented, so that
// documentation and code cannot drift apart.
func TestExamplePolicyLoadsAndBehaves(t *testing.T) {
	cfg, err := Load(filepath.Join("..", "..", "policies.example.yaml"))
	if err != nil {
		t.Fatalf("policies.example.yaml does not load: %v", err)
	}
	eng, err := cfg.Engine()
	if err != nil {
		t.Fatal(err)
	}
	if eng.PolicyDigest() != cfg.Policy.Digest || eng.PolicyDigest() == "" {
		t.Errorf("engine digest = %q", eng.PolicyDigest())
	}
	tests := []struct {
		name string
		dets []policy.Detection
		want policy.Decision
	}{
		{"clean request", nil, policy.Allow},
		{"email is redacted", []policy.Detection{{Type: "email", Score: 1, SourceTrust: policy.TrustTrusted}}, policy.Redact},
		{"api key is blocked", []policy.Detection{{Type: "api_key", Score: 1, SourceTrust: policy.TrustTrusted}}, policy.Block},
		{"injection from trusted source below threshold", []policy.Detection{{Type: "prompt_injection", Score: 0.6, SourceTrust: policy.TrustTrusted}}, policy.Allow},
		{"same score from untrusted source", []policy.Detection{{Type: "prompt_injection", Score: 0.6, SourceTrust: policy.TrustUntrusted}}, policy.Block},
	}
	for _, tc := range tests {
		if got := eng.Evaluate(tc.dets); got.Decision != tc.want {
			t.Errorf("%s: decision = %v, want %v", tc.name, got.Decision, tc.want)
		}
	}
}

func TestShippedPoliciesLoad(t *testing.T) {
	for _, p := range []string{"policies.example.yaml", filepath.Join("examples", "local", "policies.yaml")} {
		cfg, err := Load(filepath.Join("..", "..", p))
		if err != nil {
			t.Errorf("%s does not load: %v", p, err)
			continue
		}
		if _, err := cfg.Engine(); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(base))
	f.Add([]byte(""))
	f.Add([]byte("version: [1\n"))
	f.Add([]byte("a: &x [*x]\n"))
	f.Add([]byte(base + "---\n" + base))
	if ex, err := os.ReadFile(filepath.Join("..", "..", "policies.example.yaml")); err == nil {
		f.Add(ex)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(data)
		if err != nil {
			if cfg != nil {
				t.Fatal("config returned together with an error")
			}
			return
		}
		// Anything accepted must be a complete, valid, usable configuration.
		if err := cfg.Policy.Validate(); err != nil {
			t.Fatalf("accepted a policy that fails validation: %v", err)
		}
		if _, err := cfg.Engine(); err != nil {
			t.Fatalf("accepted a policy the engine refuses: %v", err)
		}
		if len(cfg.Routes) == 0 || len(cfg.Egress.AllowedHosts) == 0 || cfg.Limits.MaxMessages <= 0 {
			t.Fatalf("accepted an incomplete configuration: %+v", cfg)
		}
	})
}
