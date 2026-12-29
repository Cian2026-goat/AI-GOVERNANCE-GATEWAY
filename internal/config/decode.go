package config

import (
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
)

// decoder extracts typed values from a generic YAML tree. It never coerces:
// a string is not an integer, 1.5 is not 1, and unknown keys are errors. All
// problems are collected so the operator sees them in one run.
type decoder struct {
	errs []error
}

func (d *decoder) addf(format string, args ...any) {
	d.errs = append(d.errs, fmt.Errorf(format, args...))
}

func (d *decoder) err() error { return errors.Join(d.errs...) }

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

// mapping checks v is a mapping whose keys are all in allowed.
func (d *decoder) mapping(v any, path string, allowed ...string) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		d.addf("%s: must be a mapping", label(path))
		return nil
	}
	ok2 := make(map[string]struct{}, len(allowed))
	for _, k := range allowed {
		ok2[k] = struct{}{}
	}
	var unknown []string
	for k := range m {
		if _, found := ok2[k]; !found {
			unknown = append(unknown, k)
		}
	}
	sort.Strings(unknown)
	for _, k := range unknown {
		d.addf("%s: unknown key %q (allowed: %s)", label(path), k, strings.Join(allowed, ", "))
	}
	return m
}

func label(path string) string {
	if path == "" {
		return "top level"
	}
	return path
}

func (d *decoder) get(m map[string]any, key, path string, required bool) (any, bool) {
	v, present := m[key]
	if !present {
		if required {
			d.addf("%s: required", join(path, key))
		}
		return nil, false
	}
	return v, true
}

func (d *decoder) str(m map[string]any, key, path string, required bool) (string, bool) {
	v, ok := d.get(m, key, path, required)
	if !ok {
		return "", false
	}
	s, isStr := v.(string)
	if !isStr {
		d.addf("%s: must be a string", join(path, key))
		return "", false
	}
	return s, true
}

func (d *decoder) integer(m map[string]any, key, path string, required bool) (int64, bool) {
	v, ok := d.get(m, key, path, required)
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case int:
		return int64(n), true
	case int64:
		return n, true
	case uint64:
		if n <= math.MaxInt64 {
			return int64(n), true
		}
	}
	d.addf("%s: must be an integer", join(path, key))
	return 0, false
}

func (d *decoder) number(m map[string]any, key, path string, required bool) (float64, bool) {
	v, ok := d.get(m, key, path, required)
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case float64:
		return n, true
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint64:
		return float64(n), true
	}
	d.addf("%s: must be a number", join(path, key))
	return 0, false
}

func (d *decoder) list(m map[string]any, key, path string, required bool) ([]any, bool) {
	v, ok := d.get(m, key, path, required)
	if !ok {
		return nil, false
	}
	l, isList := v.([]any)
	if !isList {
		d.addf("%s: must be a list", join(path, key))
		return nil, false
	}
	return l, true
}
