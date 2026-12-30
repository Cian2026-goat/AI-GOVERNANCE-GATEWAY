// Package audit implements the tamper-evident audit log (ADR 0002, 0005, 0008).
//
// Each decision is one JSON line. Lines form a hash chain, and signed
// checkpoints anchor the chain outside the gateway. The log never contains
// request or response content: only fingerprints, entity counts, rule IDs
// and the decision.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

const (
	// SchemaVersion is the only entry and checkpoint format understood so far.
	SchemaVersion = 1

	// GenesisHash is the previous-hash of the first entry.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

	PhaseRequest  = "request"
	PhaseResponse = "response"

	tsLayout     = "2006-01-02T15:04:05.000Z"
	entryDomain  = "aigw-audit-entry-v1\n"
	maxLineBytes = 64 << 10
	maxRules     = 256
	maxEntities  = 64
)

// Entry is one line of the log. Field order is the canonical order.
type Entry struct {
	V            int            `json:"v"`
	Seq          uint64         `json:"seq"`
	TS           string         `json:"ts"`
	CorrID       string         `json:"corr_id"`
	Client       string         `json:"client"`
	Route        string         `json:"route"`
	Phase        string         `json:"phase"`
	PolicyName   string         `json:"policy_name,omitempty"`
	PolicyDigest string         `json:"policy_digest"`
	Decision     string         `json:"decision"`
	Rules        []string       `json:"rules"`
	Entities     map[string]int `json:"entities"`
	InputMAC     string         `json:"input_mac,omitempty"`
	Reason       string         `json:"reason,omitempty"`
	PrevHash     string         `json:"prev_hash"`
	Hash         string         `json:"hash,omitempty"`
}

// Record is what the caller supplies; sequence, time and hashes are added by
// the log.
type Record struct {
	CorrID       string
	Client       string
	Route        string
	Phase        string
	PolicyName   string
	PolicyDigest string // hex SHA-256 of the policy file, or empty
	Decision     policy.Decision
	Rules        []string       // matched rule IDs
	Entities     map[string]int // detected entity type -> count
	InputMAC     string         // keyed fingerprint of the input (see Fingerprint), or empty
	Reason       string         // why the gateway failed closed, or empty
}

func (r Record) entry() (Entry, error) {
	if !r.Decision.Valid() {
		return Entry{}, fmt.Errorf("audit: invalid decision %v", r.Decision)
	}
	e := Entry{
		V:            SchemaVersion,
		CorrID:       r.CorrID,
		Client:       r.Client,
		Route:        r.Route,
		Phase:        r.Phase,
		PolicyName:   r.PolicyName,
		PolicyDigest: r.PolicyDigest,
		Decision:     r.Decision.String(),
		Rules:        append([]string{}, r.Rules...),
		Entities:     make(map[string]int, len(r.Entities)),
		InputMAC:     r.InputMAC,
		Reason:       r.Reason,
	}
	for k, v := range r.Entities {
		e.Entities[k] = v
	}
	return e, nil
}

// Every string that reaches the log is restricted to printable ASCII without
// quotes or backslashes, so the JSON encoding has a single obvious form that
// any implementation reproduces byte for byte, and untrusted text cannot
// inject structure into the log.
func safeString(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == '"' || c == '\\' {
			return false
		}
	}
	return true
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// validateFields checks the caller-controlled fields of an entry.
func validateFields(e Entry) error {
	switch {
	case !safeString(e.CorrID, 128):
		return errors.New("audit: corr_id must be 1-128 printable ASCII characters without quotes or backslashes")
	case !safeString(e.Client, 128):
		return errors.New("audit: client must be 1-128 printable ASCII characters without quotes or backslashes")
	case !safeString(e.Route, 256):
		return errors.New("audit: route must be 1-256 printable ASCII characters without quotes or backslashes")
	case e.Phase != PhaseRequest && e.Phase != PhaseResponse:
		return fmt.Errorf("audit: phase must be %q or %q", PhaseRequest, PhaseResponse)
	case e.PolicyName != "" && !policy.ValidToken(e.PolicyName):
		return errors.New("audit: invalid policy name")
	case e.PolicyDigest != "" && !isHex(e.PolicyDigest, 64):
		return errors.New("audit: policy_digest must be empty or 64 lower-case hex characters")
	case e.InputMAC != "" && !isHex(e.InputMAC, 64):
		return errors.New("audit: input_mac must be empty or 64 lower-case hex characters")
	case e.Reason != "" && !safeString(e.Reason, 128):
		return errors.New("audit: reason must be at most 128 printable ASCII characters without quotes or backslashes")
	case e.Rules == nil || e.Entities == nil:
		return errors.New("audit: rules and entities must be present")
	case len(e.Rules) > maxRules:
		return fmt.Errorf("audit: more than %d rules", maxRules)
	case len(e.Entities) > maxEntities:
		return fmt.Errorf("audit: more than %d entity types", maxEntities)
	}
	if d, err := policy.ParseDecision(e.Decision); err != nil || !d.Valid() {
		return fmt.Errorf("audit: invalid decision %q", e.Decision)
	}
	for _, r := range e.Rules {
		if !policy.ValidToken(r) {
			return fmt.Errorf("audit: invalid rule id %q", r)
		}
	}
	for k, n := range e.Entities {
		if !policy.ValidToken(k) {
			return fmt.Errorf("audit: invalid entity type %q", k)
		}
		if n < 1 || n > 1<<30 {
			return fmt.Errorf("audit: entity count for %q out of range", k)
		}
	}
	return nil
}

// validateEntry checks a complete entry as read back from a log.
func validateEntry(e Entry) error {
	if e.V != SchemaVersion {
		return fmt.Errorf("audit: unsupported entry version %d", e.V)
	}
	if e.Seq < 1 {
		return errors.New("audit: seq must be at least 1")
	}
	if !validTS(e.TS) {
		return fmt.Errorf("audit: ts must have the form %s", tsLayout)
	}
	if !isHex(e.PrevHash, 64) {
		return errors.New("audit: prev_hash must be 64 lower-case hex characters")
	}
	if !isHex(e.Hash, 64) {
		return errors.New("audit: hash must be 64 lower-case hex characters")
	}
	return validateFields(e)
}

func validTS(s string) bool {
	t, err := time.Parse(tsLayout, s)
	return err == nil && t.UTC().Format(tsLayout) == s
}

// encode returns the canonical encoding: compact JSON in struct field order,
// map keys sorted, no HTML escaping, no trailing newline.
func encode(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// entryHash is SHA-256 over the domain prefix and the canonical encoding of
// the entry with its hash field empty (and therefore omitted).
func entryHash(e Entry) (string, error) {
	e.Hash = ""
	body, err := encode(e)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(entryDomain))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil)), nil
}
