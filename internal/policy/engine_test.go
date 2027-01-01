package policy

import (
	"math"
	"reflect"
	"strings"
	"testing"
)

func trust(t Trust) *Trust { return &t }

// examplePolicy mirrors policies.example.yaml.
func examplePolicy() Policy {
	return Policy{
		Version: SupportedVersion,
		Name:    "test-2026-12",
		Default: Allow,
		Rules: []Rule{
			{ID: "pii-email", Detect: "email", Action: Redact},
			{ID: "pii-credit-card", Detect: "credit_card", Action: Redact},
			{ID: "secret-api-key", Detect: "api_key", Action: Block},
			{ID: "injection-high", Detect: "prompt_injection", Action: Block, MinScore: 0.8},
			{ID: "injection-untrusted", Detect: "prompt_injection", Action: Block, MinScore: 0.5, SourceTrust: trust(TrustUntrusted)},
			{ID: "needs-approval", Detect: "wire_transfer", Action: RequireApproval},
		},
	}
}

func mustEngine(t *testing.T, p Policy) *Engine {
	t.Helper()
	e, err := New(p)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return e
}

func TestEvaluate(t *testing.T) {
	tests := []struct {
		name string
		dets []Detection
		want Decision
		ids  []string
	}{
		{"no detections uses default", nil, Allow, nil},
		{"unrelated detection uses default", []Detection{{Type: "other", Score: 1}}, Allow, nil},
		{"single redact", []Detection{{Type: "email", Score: 0.9, SourceTrust: TrustTrusted}}, Redact, []string{"pii-email"}},
		{"block beats redact", []Detection{
			{Type: "email", Score: 1, SourceTrust: TrustTrusted},
			{Type: "api_key", Score: 1, SourceTrust: TrustTrusted},
		}, Block, []string{"pii-email", "secret-api-key"}},
		{"require approval beats redact", []Detection{
			{Type: "email", Score: 1, SourceTrust: TrustTrusted},
			{Type: "wire_transfer", Score: 1, SourceTrust: TrustTrusted},
		}, RequireApproval, []string{"pii-email", "needs-approval"}},
		{"block beats require approval", []Detection{
			{Type: "wire_transfer", Score: 1, SourceTrust: TrustTrusted},
			{Type: "api_key", Score: 1, SourceTrust: TrustTrusted},
		}, Block, []string{"secret-api-key", "needs-approval"}},
		{"score equal to threshold matches", []Detection{{Type: "prompt_injection", Score: 0.8, SourceTrust: TrustTrusted}}, Block, []string{"injection-high"}},
		{"score just below threshold does not match", []Detection{{Type: "prompt_injection", Score: 0.79, SourceTrust: TrustTrusted}}, Allow, nil},
		{"lower threshold for untrusted source", []Detection{{Type: "prompt_injection", Score: 0.6, SourceTrust: TrustUntrusted}}, Block, []string{"injection-untrusted"}},
		{"same score from trusted source passes", []Detection{{Type: "prompt_injection", Score: 0.6, SourceTrust: TrustTrusted}}, Allow, nil},
		{"unset source trust is treated as untrusted", []Detection{{Type: "prompt_injection", Score: 0.6}}, Block, []string{"injection-untrusted"}},
	}
	e := mustEngine(t, examplePolicy())
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := e.Evaluate(tc.dets)
			if got.Decision != tc.want {
				t.Errorf("decision = %v, want %v", got.Decision, tc.want)
			}
			if !reflect.DeepEqual(got.MatchedRules, tc.ids) {
				t.Errorf("matched = %v, want %v", got.MatchedRules, tc.ids)
			}
		})
	}
}

func TestEvaluateFailClosed(t *testing.T) {
	t.Run("nil engine blocks", func(t *testing.T) {
		var e *Engine
		got := e.Evaluate([]Detection{{Type: "email", Score: 1}})
		if got.Decision != Block || got.Reason == "" {
			t.Errorf("got %+v, want Block with a reason", got)
		}
	})
	t.Run("nil engine blocks even with no detections", func(t *testing.T) {
		var e *Engine
		if got := e.Evaluate(nil); got.Decision != Block {
			t.Errorf("decision = %v, want Block", got.Decision)
		}
	})
	t.Run("invalid scores are treated as 1.0", func(t *testing.T) {
		e := mustEngine(t, examplePolicy())
		for _, s := range []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.1, 1.5} {
			got := e.Evaluate([]Detection{{Type: "prompt_injection", Score: s, SourceTrust: TrustTrusted}})
			if got.Decision != Block {
				t.Errorf("score %v: decision = %v, want Block", s, got.Decision)
			}
		}
	})
}

func TestDefaultDecisionAppliesOnlyWhenNothingMatches(t *testing.T) {
	p := examplePolicy()
	p.Default = Block
	e := mustEngine(t, p)
	if got := e.Evaluate(nil); got.Decision != Block {
		t.Errorf("no match: decision = %v, want Block (default)", got.Decision)
	}
	p.Rules = append(p.Rules, Rule{ID: "allow-ping", Detect: "ping", Action: Allow})
	e = mustEngine(t, p)
	if got := e.Evaluate([]Detection{{Type: "ping", Score: 1}}); got.Decision != Allow {
		t.Errorf("matched allow rule: decision = %v, want Allow", got.Decision)
	}
}

func TestEvaluateIsDeterministicAndDoesNotMutateInput(t *testing.T) {
	e := mustEngine(t, examplePolicy())
	dets := []Detection{
		{Type: "wire_transfer", Score: 1, SourceTrust: TrustTrusted},
		{Type: "email", Score: 0.4, SourceTrust: TrustTrusted},
		{Type: "api_key", Score: 1, SourceTrust: TrustUntrusted},
	}
	snapshot := append([]Detection(nil), dets...)
	first := e.Evaluate(dets)
	for i := 0; i < 100; i++ {
		if got := e.Evaluate(dets); !reflect.DeepEqual(got, first) {
			t.Fatalf("run %d differs: %+v vs %+v", i, got, first)
		}
	}
	if !reflect.DeepEqual(dets, snapshot) {
		t.Errorf("input modified: %+v", dets)
	}
	// Matched rules follow policy order, not detection order.
	want := []string{"pii-email", "secret-api-key", "needs-approval"}
	if !reflect.DeepEqual(first.MatchedRules, want) {
		t.Errorf("matched = %v, want %v", first.MatchedRules, want)
	}
}

func TestNewCopiesThePolicy(t *testing.T) {
	p := examplePolicy()
	e := mustEngine(t, p)
	p.Rules[0].Action = Allow
	*p.Rules[4].SourceTrust = TrustTrusted
	got := e.Evaluate([]Detection{{Type: "email", Score: 1, SourceTrust: TrustTrusted}})
	if got.Decision != Redact {
		t.Errorf("decision = %v, want Redact: engine saw a later change to the caller's policy", got.Decision)
	}
	got = e.Evaluate([]Detection{{Type: "prompt_injection", Score: 0.6, SourceTrust: TrustUntrusted}})
	if got.Decision != Block {
		t.Errorf("decision = %v, want Block: trust pointer was shared with the caller", got.Decision)
	}
}

func TestRedactListsTheMatchingDetections(t *testing.T) {
	e := mustEngine(t, examplePolicy())
	dets := []Detection{
		{Type: "other", Score: 1, SourceTrust: TrustTrusted},         // 0: no rule
		{Type: "email", Score: 1, SourceTrust: TrustTrusted},         // 1: redact rule
		{Type: "api_key", Score: 1, SourceTrust: TrustTrusted},       // 2: block rule, not a redact rule
		{Type: "credit_card", Score: 0.5, SourceTrust: TrustTrusted}, // 3: redact rule
		{Type: "email", Score: 1, SourceTrust: TrustUntrusted},       // 4: redact rule
	}
	got := e.Evaluate(dets)
	if got.Decision != Block {
		t.Fatalf("decision = %v, want Block", got.Decision)
	}
	if want := []int{1, 3, 4}; !reflect.DeepEqual(got.Redact, want) {
		t.Errorf("Redact = %v, want %v", got.Redact, want)
	}
	if got := e.Evaluate(nil); got.Redact != nil {
		t.Errorf("Redact = %v for no detections", got.Redact)
	}
	var nilEngine *Engine
	if got := nilEngine.Evaluate(dets); got.Redact != nil {
		t.Errorf("nil engine must not report detections to redact: %v", got.Redact)
	}
}

func TestDefaultRedactIsRejected(t *testing.T) {
	p := examplePolicy()
	p.Default = Redact
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "nothing to redact") {
		t.Errorf("error = %v", err)
	}
}

func TestPolicyName(t *testing.T) {
	if got := mustEngine(t, examplePolicy()).PolicyName(); got != "test-2026-12" {
		t.Errorf("PolicyName = %q", got)
	}
	var e *Engine
	if got := e.PolicyName(); got != "" {
		t.Errorf("nil PolicyName = %q, want empty", got)
	}
}

func TestPolicyDigest(t *testing.T) {
	p := examplePolicy()
	p.Digest = "abc123"
	if got := mustEngine(t, p).PolicyDigest(); got != "abc123" {
		t.Errorf("PolicyDigest = %q", got)
	}
	var e *Engine
	if got := e.PolicyDigest(); got != "" {
		t.Errorf("nil PolicyDigest = %q, want empty", got)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		mutate  func(*Policy)
		wantErr string // empty: valid
	}{
		{"valid", func(p *Policy) {}, ""},
		{"wrong version", func(p *Policy) { p.Version = 2 }, "unsupported policy version"},
		{"invalid default", func(p *Policy) { p.Default = Decision(99) }, "invalid default"},
		{"empty id", func(p *Policy) { p.Rules[0].ID = "" }, "empty id"},
		{"duplicate id", func(p *Policy) { p.Rules[1].ID = p.Rules[0].ID }, "duplicate id"},
		{"empty detect", func(p *Policy) { p.Rules[0].Detect = "" }, "empty detect"},
		{"invalid action", func(p *Policy) { p.Rules[0].Action = Decision(-1) }, "invalid action"},
		{"min score above 1", func(p *Policy) { p.Rules[0].MinScore = 1.2 }, "outside [0, 1]"},
		{"min score negative", func(p *Policy) { p.Rules[0].MinScore = -0.1 }, "outside [0, 1]"},
		{"min score NaN", func(p *Policy) { p.Rules[0].MinScore = math.NaN() }, "outside [0, 1]"},
		{"rule id with uppercase", func(p *Policy) { p.Rules[0].ID = "PII-Email" }, "invalid id"},
		{"rule id with space", func(p *Policy) { p.Rules[0].ID = "pii email" }, "invalid id"},
		{"rule id with newline", func(p *Policy) { p.Rules[0].ID = "a\nb" }, "invalid id"},
		{"rule id too long", func(p *Policy) { p.Rules[0].ID = strings.Repeat("a", 65) }, "invalid id"},
		{"detect with slash", func(p *Policy) { p.Rules[0].Detect = "a/b" }, "invalid detect"},
		{"invalid name", func(p *Policy) { p.Name = "Has Space" }, "invalid name"},
		{"invalid source trust", func(p *Policy) { p.Rules[0].SourceTrust = trust(Trust(7)) }, "invalid source trust"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := examplePolicy()
			tc.mutate(&p)
			err := p.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
			if e, nerr := New(p); e != nil || nerr == nil {
				t.Errorf("New accepted an invalid policy")
			}
		})
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	p := examplePolicy()
	p.Version = 9
	p.Rules[0].Detect = ""
	err := p.Validate()
	if err == nil || !strings.Contains(err.Error(), "version") || !strings.Contains(err.Error(), "empty detect") {
		t.Errorf("want both problems reported, got %v", err)
	}
}

func TestDecisionNames(t *testing.T) {
	for _, d := range []Decision{Allow, Redact, RequireApproval, Block} {
		got, err := ParseDecision(d.String())
		if err != nil || got != d {
			t.Errorf("round trip %v: got %v, err %v", d, got, err)
		}
	}
	for _, bad := range []string{"", "allow", "Block ", "DENY"} {
		if d, err := ParseDecision(bad); err == nil || d != Block {
			t.Errorf("ParseDecision(%q) = %v, %v; want Block and an error", bad, d, err)
		}
	}
	if s := Decision(42).String(); !strings.HasPrefix(s, "UNKNOWN") {
		t.Errorf("String of undefined decision = %q", s)
	}
	if !(Allow < Redact && Redact < RequireApproval && RequireApproval < Block) {
		t.Error("decision ordering must follow restrictiveness")
	}
}

func FuzzEvaluateReturnsValidDecision(f *testing.F) {
	f.Add("email", 0.5, 0)
	f.Add("prompt_injection", math.NaN(), 1)
	e, err := New(examplePolicy())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, typ string, score float64, trustVal int) {
		got := e.Evaluate([]Detection{{Type: typ, Score: score, SourceTrust: Trust(trustVal)}})
		if !got.Decision.Valid() {
			t.Fatalf("invalid decision %v", got.Decision)
		}
	})
}
