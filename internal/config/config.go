// Package config loads the gateway's policy file.
//
// Loading is deliberately strict (ADR 0007): anything unknown, ambiguous or
// mistyped is an error, because a policy that silently ignores part of what
// the operator wrote is a policy that does not protect. Parse and Load never
// return a partially valid configuration.
package config

import "github.com/Cian2026-goat/ai-governance-gateway/internal/policy"

// Mode says whether decisions are enforced or only recorded.
type Mode int

const (
	ModeEnforce Mode = iota // apply decisions
	ModeShadow              // log decisions, never block
)

func (m Mode) String() string {
	switch m {
	case ModeEnforce:
		return "enforce"
	case ModeShadow:
		return "shadow"
	}
	return "unknown"
}

// Route configures one exact request path.
//
// Internal failures on a route always block (ADR 0006), so there is no
// failure-behaviour field: the file may spell out on_internal_error: BLOCK
// for clarity, but no other value is accepted.
type Route struct {
	Match string
	Mode  Mode
}

// Egress restricts where the gateway may send traffic.
type Egress struct {
	AllowedHosts []string // exact, lower-case host names
}

// Limits bounds resource use per request and per client.
type Limits struct {
	MaxRequestBytes        int64
	MaxMessages            int
	RatePerClientPerMinute int
	UpstreamTimeoutSeconds int
}

// Config is a fully validated policy file.
type Config struct {
	Policy policy.Policy
	Routes []Route
	Egress Egress
	Limits Limits
}

// Engine builds the policy engine for this configuration.
func (c *Config) Engine() (*policy.Engine, error) {
	return policy.New(c.Policy)
}
