package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"unicode/utf8"

	"github.com/goccy/go-yaml"
	"github.com/goccy/go-yaml/ast"
	"github.com/goccy/go-yaml/parser"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

// MaxFileBytes is the largest policy file accepted. It bounds the memory the
// parser can be made to use.
const MaxFileBytes = 1 << 20

// Load reads and parses the policy file at path.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: reading %s: %w", path, err)
	}
	return Parse(data)
}

// Parse validates data as a policy file. On any error the returned Config is
// nil: callers must not start with a partially valid policy.
func Parse(data []byte) (*Config, error) {
	root, err := parseTree(data)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg, err := build(root)
	if err != nil {
		return nil, fmt.Errorf("config: invalid policy file:\n%w", err)
	}
	sum := sha256.Sum256(data)
	cfg.Policy.Digest = hex.EncodeToString(sum[:])
	if err := cfg.Policy.Validate(); err != nil {
		return nil, fmt.Errorf("config: invalid policy:\n%w", err)
	}
	return cfg, nil
}

// parseTree turns the bytes into a generic tree after rejecting everything
// that makes a YAML file ambiguous or expensive to read.
func parseTree(data []byte) (any, error) {
	if len(data) > MaxFileBytes {
		return nil, fmt.Errorf("policy file larger than %d bytes", MaxFileBytes)
	}
	if !utf8.Valid(data) {
		return nil, errors.New("policy file is not valid UTF-8")
	}
	for _, b := range data {
		if b < 0x20 && b != '\n' && b != '\r' && b != '\t' {
			return nil, errors.New("policy file contains control characters")
		}
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("policy file is empty")
	}

	file, err := parser.ParseBytes(data, 0)
	if err != nil {
		return nil, fmt.Errorf("syntax error: %w", err)
	}
	if len(file.Docs) != 1 {
		return nil, fmt.Errorf("exactly one YAML document is required, found %d", len(file.Docs))
	}
	var bad badNodes
	ast.Walk(&bad, file.Docs[0])
	if bad.what != "" {
		return nil, fmt.Errorf("YAML %s are not allowed in policy files (write every value out in full)", bad.what)
	}

	var root any
	if err := yaml.UnmarshalWithOptions(data, &root, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("syntax error: %w", err)
	}
	if root == nil {
		return nil, errors.New("policy file is empty")
	}
	return root, nil
}

// badNodes finds YAML features that policy files do not use: anchors,
// aliases, merge keys and explicit tags hide what a value really is.
type badNodes struct{ what string }

func (b *badNodes) Visit(n ast.Node) ast.Visitor {
	if b.what != "" {
		return nil
	}
	switch n.(type) {
	case *ast.AnchorNode, *ast.AliasNode:
		b.what = "anchors and aliases"
	case *ast.MergeKeyNode:
		b.what = "merge keys"
	case *ast.TagNode:
		b.what = "tags"
	}
	return b
}

func build(root any) (*Config, error) {
	d := &decoder{}
	cfg := &Config{}

	top := d.mapping(root, "", "version", "name", "default_decision", "routes", "egress", "limits", "rules")
	if top == nil {
		return nil, d.err()
	}

	if v, ok := d.integer(top, "version", "", true); ok {
		if v < 0 || v > math.MaxInt32 {
			d.addf("version: out of range")
		} else {
			cfg.Policy.Version = int(v)
		}
	}
	if s, ok := d.str(top, "name", "", false); ok {
		cfg.Policy.Name = s
	}
	if s, ok := d.str(top, "default_decision", "", true); ok {
		dec, err := policy.ParseDecision(s)
		if err != nil {
			d.addf("default_decision: %v", err)
		} else {
			cfg.Policy.Default = dec
		}
	}

	cfg.Routes = d.routes(top)
	cfg.Egress = d.egress(top)
	cfg.Limits = d.limits(top)
	cfg.Policy.Rules = d.rules(top)

	if err := d.err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func (d *decoder) routes(top map[string]any) []Route {
	items, ok := d.list(top, "routes", "", true)
	if !ok {
		return nil
	}
	if len(items) == 0 {
		d.addf("routes: at least one route is required")
	}
	var out []Route
	seen := map[string]struct{}{}
	for i, it := range items {
		path := fmt.Sprintf("routes[%d]", i)
		m := d.mapping(it, path, "match", "mode", "on_internal_error")
		if m == nil {
			continue
		}
		var r Route
		if s, ok := d.str(m, "match", path, true); ok {
			if !validPath(s) {
				d.addf("%s.match: %q is not a valid path (start with '/', printable ASCII without spaces, at most 256 characters)", path, s)
			} else if _, dup := seen[s]; dup {
				d.addf("%s.match: duplicate route %q", path, s)
			} else {
				seen[s] = struct{}{}
				r.Match = s
			}
		}
		if s, ok := d.str(m, "mode", path, true); ok {
			switch s {
			case "enforce":
				r.Mode = ModeEnforce
			case "shadow":
				r.Mode = ModeShadow
			default:
				d.addf("%s.mode: %q is not valid (use enforce or shadow)", path, s)
			}
		}
		if s, ok := d.str(m, "on_internal_error", path, false); ok && s != "BLOCK" {
			d.addf("%s.on_internal_error: only BLOCK is supported (ADR 0006), got %q", path, s)
		}
		out = append(out, r)
	}
	return out
}

func validPath(s string) bool {
	if len(s) == 0 || len(s) > 256 || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] <= 0x20 || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

func (d *decoder) egress(top map[string]any) Egress {
	v, ok := d.get(top, "egress", "", true)
	if !ok {
		return Egress{}
	}
	m := d.mapping(v, "egress", "allowed_hosts")
	if m == nil {
		return Egress{}
	}
	items, ok := d.list(m, "allowed_hosts", "egress", true)
	if !ok {
		return Egress{}
	}
	if len(items) == 0 {
		d.addf("egress.allowed_hosts: at least one host is required")
	}
	var out Egress
	seen := map[string]struct{}{}
	for i, it := range items {
		path := fmt.Sprintf("egress.allowed_hosts[%d]", i)
		s, isStr := it.(string)
		if !isStr {
			d.addf("%s: must be a string", path)
			continue
		}
		if msg := checkHost(s); msg != "" {
			d.addf("%s: %q %s", path, s, msg)
			continue
		}
		if _, dup := seen[s]; dup {
			d.addf("%s: duplicate host %q", path, s)
			continue
		}
		seen[s] = struct{}{}
		out.AllowedHosts = append(out.AllowedHosts, s)
	}
	return out
}

// checkHost returns "" for a valid exact host name, or a reason.
func checkHost(h string) string {
	if h == "" || len(h) > 253 {
		return "must be 1 to 253 characters"
	}
	labelLen := 0
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			labelLen++
		case c == '-':
			if labelLen == 0 || i == len(h)-1 || h[i+1] == '.' {
				return "has a label starting or ending with '-'"
			}
			labelLen++
		case c == '.':
			if labelLen == 0 {
				return "has an empty label"
			}
			labelLen = 0
		case c >= 'A' && c <= 'Z':
			return "must be lower case"
		default:
			return "must be a plain host name (no scheme, port, path or wildcard)"
		}
		if labelLen > 63 {
			return "has a label longer than 63 characters"
		}
	}
	if labelLen == 0 {
		return "must not end with '.'"
	}
	return ""
}

func (d *decoder) limits(top map[string]any) Limits {
	v, ok := d.get(top, "limits", "", true)
	if !ok {
		return Limits{}
	}
	m := d.mapping(v, "limits", "max_request_bytes", "max_messages", "rate_per_client_per_minute", "upstream_timeout_seconds")
	if m == nil {
		return Limits{}
	}
	var l Limits
	pos := func(key string, max int64) (int64, bool) {
		n, ok := d.integer(m, key, "limits", true)
		if !ok {
			return 0, false
		}
		if n <= 0 || n > max {
			d.addf("limits.%s: must be between 1 and %d", key, max)
			return 0, false
		}
		return n, true
	}
	if n, ok := pos("max_request_bytes", MaxFileBytes*1024); ok {
		l.MaxRequestBytes = n
	}
	if n, ok := pos("max_messages", math.MaxInt32); ok {
		l.MaxMessages = int(n)
	}
	if n, ok := pos("rate_per_client_per_minute", math.MaxInt32); ok {
		l.RatePerClientPerMinute = int(n)
	}
	if n, ok := pos("upstream_timeout_seconds", 3600); ok {
		l.UpstreamTimeoutSeconds = int(n)
	}
	return l
}

func (d *decoder) rules(top map[string]any) []policy.Rule {
	items, ok := d.list(top, "rules", "", true)
	if !ok {
		return nil
	}
	var out []policy.Rule
	for i, it := range items {
		path := fmt.Sprintf("rules[%d]", i)
		m := d.mapping(it, path, "id", "detect", "action", "min_score", "source_trust")
		if m == nil {
			continue
		}
		var r policy.Rule
		if s, ok := d.str(m, "id", path, true); ok {
			r.ID = s
		}
		if s, ok := d.str(m, "detect", path, true); ok {
			r.Detect = s
		}
		if s, ok := d.str(m, "action", path, true); ok {
			dec, err := policy.ParseDecision(s)
			if err != nil {
				d.addf("%s.action: %v", path, err)
			} else {
				r.Action = dec
			}
		}
		if n, ok := d.number(m, "min_score", path, false); ok {
			r.MinScore = n
		}
		if s, ok := d.str(m, "source_trust", path, false); ok {
			var t policy.Trust
			switch s {
			case "trusted":
				t = policy.TrustTrusted
			case "untrusted":
				t = policy.TrustUntrusted
			default:
				d.addf("%s.source_trust: %q is not valid (use trusted or untrusted)", path, s)
				out = append(out, r)
				continue
			}
			r.SourceTrust = &t
		}
		out = append(out, r)
	}
	return out
}
