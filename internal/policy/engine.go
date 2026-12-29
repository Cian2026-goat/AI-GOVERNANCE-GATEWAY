package policy

import "math"

// Result is the outcome of one evaluation.
type Result struct {
	Decision     Decision
	MatchedRules []string // rule IDs, in policy order
	Reason       string   // set only when the engine failed closed
}

// Engine evaluates detections against a validated, immutable policy.
// A nil *Engine blocks everything.
type Engine struct {
	policy Policy
}

// New validates p and returns an engine holding a private copy of it, so
// later changes to the caller's slices do not affect the engine.
func New(p Policy) (*Engine, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	cp := p
	cp.Rules = make([]Rule, len(p.Rules))
	for i, r := range p.Rules {
		if r.SourceTrust != nil {
			t := *r.SourceTrust
			r.SourceTrust = &t
		}
		cp.Rules[i] = r
	}
	return &Engine{policy: cp}, nil
}

// PolicyName returns the name of the loaded policy, or "" for a nil engine.
func (e *Engine) PolicyName() string {
	if e == nil {
		return ""
	}
	return e.policy.Name
}

// PolicyDigest returns the digest of the loaded policy file, or "" for a nil
// engine or a policy that was not loaded from a file.
func (e *Engine) PolicyDigest() string {
	if e == nil {
		return ""
	}
	return e.policy.Digest
}

// Evaluate returns the most restrictive decision among all matching rules,
// or the policy default when none match. It does not modify its input.
//
// Fail-closed behaviour (ADR 0001):
//   - a nil engine returns Block;
//   - a detection score that is NaN or outside [0, 1] is treated as 1.0,
//     the most severe value, so a faulty detector cannot weaken a decision.
func (e *Engine) Evaluate(dets []Detection) Result {
	if e == nil {
		return Result{Decision: Block, Reason: "no policy loaded"}
	}
	res := Result{Decision: e.policy.Default}
	matched := false
	for _, r := range e.policy.Rules {
		if !ruleMatches(r, dets) {
			continue
		}
		res.MatchedRules = append(res.MatchedRules, r.ID)
		if !matched || r.Action > res.Decision {
			res.Decision = r.Action
		}
		matched = true
	}
	return res
}

func ruleMatches(r Rule, dets []Detection) bool {
	for _, d := range dets {
		if d.Type != r.Detect {
			continue
		}
		if effectiveScore(d.Score) < r.MinScore {
			continue
		}
		if r.SourceTrust != nil && *r.SourceTrust != d.SourceTrust {
			continue
		}
		return true
	}
	return false
}

func effectiveScore(s float64) float64 {
	if math.IsNaN(s) || s < 0 || s > 1 {
		return 1.0
	}
	return s
}
