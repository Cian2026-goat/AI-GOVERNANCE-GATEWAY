package policy

import (
	"errors"
	"fmt"
	"math"
)

// SupportedVersion is the only policy schema version understood so far.
const SupportedVersion = 1

// Trust describes how far the source of a piece of content is trusted.
// The zero value is TrustUntrusted so that a detection whose source was not
// set is handled as untrusted (fail-closed).
type Trust int

const (
	TrustUntrusted Trust = iota // retrieved documents, tool output, unknown
	TrustTrusted                // for example the authenticated end user
)

// Detection is one finding reported by a detector.
type Detection struct {
	Type        string  // for example "credit_card", "prompt_injection"
	Score       float64 // confidence in [0, 1]
	SourceTrust Trust
}

// Rule maps a kind of detection to a decision.
type Rule struct {
	ID          string
	Detect      string   // detection type this rule applies to
	Action      Decision // decision when the rule matches
	MinScore    float64  // rule matches when detection score >= MinScore
	SourceTrust *Trust   // nil: any source; otherwise must equal the detection's
}

// Policy is a declarative set of rules.
type Policy struct {
	Version int
	// Name identifies this policy revision; it is recorded in audit entries.
	Name string
	// Default is the decision when no rule matches. It governs content only.
	// Internal failures are always Block, regardless of Default (ADR 0006).
	Default Decision
	Rules   []Rule
}

// Validate checks the policy for structural errors. A policy that fails
// validation must not be used to serve traffic.
func (p Policy) Validate() error {
	var errs []error
	if p.Version != SupportedVersion {
		errs = append(errs, fmt.Errorf("unsupported policy version %d (want %d)", p.Version, SupportedVersion))
	}
	if !p.Default.Valid() {
		errs = append(errs, fmt.Errorf("invalid default decision %v", p.Default))
	}
	seen := make(map[string]struct{}, len(p.Rules))
	for i, r := range p.Rules {
		if r.ID == "" {
			errs = append(errs, fmt.Errorf("rule #%d: empty id", i))
		} else if _, dup := seen[r.ID]; dup {
			errs = append(errs, fmt.Errorf("rule %q: duplicate id", r.ID))
		} else {
			seen[r.ID] = struct{}{}
		}
		if r.Detect == "" {
			errs = append(errs, fmt.Errorf("rule %q: empty detect", r.ID))
		}
		if !r.Action.Valid() {
			errs = append(errs, fmt.Errorf("rule %q: invalid action %v", r.ID, r.Action))
		}
		if math.IsNaN(r.MinScore) || r.MinScore < 0 || r.MinScore > 1 {
			errs = append(errs, fmt.Errorf("rule %q: min_score %v outside [0, 1]", r.ID, r.MinScore))
		}
		if r.SourceTrust != nil && *r.SourceTrust != TrustTrusted && *r.SourceTrust != TrustUntrusted {
			errs = append(errs, fmt.Errorf("rule %q: invalid source trust", r.ID))
		}
	}
	return errors.Join(errs...)
}
