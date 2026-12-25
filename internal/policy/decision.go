// Package policy implements the gateway's policy engine.
//
// The engine is a pure function of (policy, detections): the same inputs
// always produce the same decision and the same list of matched rules
// (ADR 0004). It performs no I/O.
package policy

import "fmt"

// Decision is the outcome of evaluating a request. Values are ordered by
// restrictiveness: a higher value is more restrictive, so the most
// restrictive decision wins by taking the maximum.
type Decision int

const (
	Allow           Decision = iota // forward unchanged
	Redact                          // forward with sensitive data masked
	RequireApproval                 // hold until a human approves
	Block                           // refuse
)

var decisionNames = map[Decision]string{
	Allow:           "ALLOW",
	Redact:          "REDACT",
	RequireApproval: "REQUIRE_APPROVAL",
	Block:           "BLOCK",
}

// Valid reports whether d is one of the four defined decisions.
func (d Decision) Valid() bool {
	_, ok := decisionNames[d]
	return ok
}

// String returns the canonical upper-case name. An undefined value renders
// as UNKNOWN(n); it is never silently mapped to a real decision.
func (d Decision) String() string {
	if name, ok := decisionNames[d]; ok {
		return name
	}
	return fmt.Sprintf("UNKNOWN(%d)", int(d))
}

// ParseDecision converts a canonical name (as written in policies.yaml) to a
// Decision. Matching is exact and case-sensitive; anything else is an error.
func ParseDecision(s string) (Decision, error) {
	for d, name := range decisionNames {
		if name == s {
			return d, nil
		}
	}
	return Block, fmt.Errorf("policy: unknown decision %q", s)
}
