// Package detect finds sensitive data in text and redacts it (ADR 0009).
//
// Detection runs on a normalised copy of the text so that obfuscation
// (invisible characters, fullwidth or look-alike characters, base64 or
// percent-encoding) does not hide a value. Redaction is applied to the
// original text: only the sensitive spans change.
package detect

import (
	"encoding/base64"
	"errors"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

const (
	// DefaultMaxBytes is the largest input a Scanner accepts.
	DefaultMaxBytes = 1 << 20

	defaultDecodeBudget    = 2 << 20 // total bytes decoded per Scan
	defaultMaxEncodedToken = 256 << 10
	defaultMaxFindings     = 10000
	maxDecodeDepth         = 2
	minEncodedToken        = 16
)

// ErrTooLarge is returned when an input, or the work needed to check it, is
// over the configured bounds. The caller must block the request: bounded
// effort means some inputs cannot be checked, and unchecked is not allowed.
var ErrTooLarge = errors.New("detect: input too large or too complex to scan")

// Scanner runs a set of detectors. It is safe for concurrent use.
type Scanner struct {
	dets []Detector
	// MaxBytes is the largest input accepted.
	MaxBytes int
	// DecodeBudget bounds the total bytes decoded from base64 and
	// percent-encoding in one Scan.
	DecodeBudget int
	// MaxEncodedToken is the longest base64 token that is decoded in full. A
	// longer token that starts like text is refused; one that starts like
	// binary data (an embedded image) is let through.
	MaxEncodedToken int
	// MaxFindings bounds the findings of one Scan.
	MaxFindings int
}

// NewScanner returns a Scanner with the built-in detectors: email,
// credit_card, iban, nir, api_key and phone.
func NewScanner() *Scanner {
	return &Scanner{
		dets:            defaultDetectors(),
		MaxBytes:        DefaultMaxBytes,
		DecodeBudget:    defaultDecodeBudget,
		MaxEncodedToken: defaultMaxEncodedToken,
		MaxFindings:     defaultMaxFindings,
	}
}

// Result is the outcome of scanning one text.
type Result struct {
	Original string    // the input, unchanged
	Text     string    // normalised text that Findings refer to
	Findings []Finding // sorted by position
	orig     []int
}

// Scan normalises input, runs every detector, and also looks inside base64
// and percent-encoded tokens. It does not modify input.
func (s *Scanner) Scan(input string) (*Result, error) {
	if len(input) > s.MaxBytes {
		return nil, ErrTooLarge
	}
	n, err := normalize(input)
	if err != nil {
		return nil, err
	}
	budget := s.DecodeBudget
	found, err := s.scanText(n.text, 0, &budget)
	if err != nil {
		return nil, err
	}
	return &Result{Original: input, Text: n.text, Findings: resolve(found), orig: n.orig}, nil
}

func (s *Scanner) scanText(text string, depth int, budget *int) ([]Finding, error) {
	var out []Finding
	for _, d := range s.dets {
		out = append(out, d.Find(text)...)
		if len(out) > s.MaxFindings {
			return nil, ErrTooLarge
		}
	}
	if depth >= maxDecodeDepth {
		return out, nil
	}

	add := func(start, end int, sub []Finding) {
		best := map[string]float64{}
		for _, f := range sub {
			if f.Score > best[f.Type] {
				best[f.Type] = f.Score
			}
		}
		for typ, score := range best {
			out = append(out, Finding{Type: typ, Score: score, Start: start, End: end, Encoded: true})
		}
	}

	// Base64 (standard or URL-safe): maximal runs of the alphabet, plus up to
	// two trailing '=' of padding. An '=' inside a run ends it, so that
	// key=value pairs and query strings are handled.
	for i := 0; i < len(text); {
		if !isB64(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isB64(text[j]) {
			j++
		}
		for pad := 0; pad < 2 && j < len(text) && text[j] == '='; pad++ {
			j++
		}
		if j-i >= minEncodedToken {
			decoded, err := decodeB64Token(text[i:j], s.MaxEncodedToken, budget)
			if err != nil {
				return nil, err
			}
			if decoded != "" {
				sub, err := s.scanDecoded(decoded, depth+1, budget)
				if err != nil {
					return nil, err
				}
				add(i, j, sub)
			}
		}
		i = j
	}

	// Percent-encoding: whitespace-delimited tokens with several %XX escapes.
	for i := 0; i < len(text); {
		if isSpaceByte(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && !isSpaceByte(text[j]) {
			j++
		}
		if tok := text[i:j]; countPercent(tok) >= 3 {
			if dec, err := url.PathUnescape(tok); err == nil && utf8.ValidString(dec) {
				*budget -= len(dec)
				if *budget < 0 {
					return nil, ErrTooLarge
				}
				sub, err := s.scanDecoded(dec, depth+1, budget)
				if err != nil {
					return nil, err
				}
				add(i, j, sub)
			}
		}
		i = j
	}
	if len(out) > s.MaxFindings {
		return nil, ErrTooLarge
	}
	return out, nil
}

func (s *Scanner) scanDecoded(text string, depth int, budget *int) ([]Finding, error) {
	n, err := normalize(text)
	if err != nil {
		return nil, nil // not text after decoding: nothing to find
	}
	return s.scanText(n.text, depth, budget)
}

func isB64(b byte) bool {
	return isAlnum(b) || b == '+' || b == '/' || b == '-' || b == '_'
}

func isSpaceByte(b byte) bool { return b == ' ' || b == '\n' || b == '\t' || b == '\r' }

func countPercent(tok string) int {
	n := 0
	for i := 0; i+2 < len(tok); i++ {
		if tok[i] == '%' && isHexByte(tok[i+1]) && isHexByte(tok[i+2]) {
			n++
			i += 2
		}
	}
	return n
}

func isHexByte(b byte) bool {
	return isDigit(b) || b >= 'a' && b <= 'f' || b >= 'A' && b <= 'F'
}

func rawDecode(tok string) ([]byte, bool) {
	tok = strings.TrimRight(tok, "=")
	if len(tok)%4 == 1 {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(tok); err == nil {
			return b, true
		}
	}
	return nil, false
}

// textual reports whether b looks like human text rather than binary data.
func textual(b []byte, allowCutEnd bool) bool {
	if len(b) < 8 {
		return false
	}
	if allowCutEnd { // a prefix may end in the middle of a character
		for k := 0; k < utf8.UTFMax && len(b) > 0 && !utf8.Valid(b); k++ {
			b = b[:len(b)-1]
		}
	}
	if !utf8.Valid(b) {
		return false
	}
	printable, total := 0, 0
	for _, r := range string(b) {
		total++
		if unicode.IsPrint(r) || r == '\n' || r == '\t' || r == '\r' {
			printable++
		}
	}
	return total > 0 && printable*10 >= total*9
}

// decodeB64Token returns the decoded text of tok, or "" if tok is not base64
// of text. A very long token that starts like base64 text cannot be fully
// checked within bounds, which is an error: it could be hiding text.
func decodeB64Token(tok string, maxToken int, budget *int) (string, error) {
	if len(tok) > maxToken {
		n := len(tok)
		if n > 1024 {
			n = 1024
		}
		prefix := tok[:n&^3] // a whole number of base64 quanta
		if b, ok := rawDecode(prefix); ok && textual(b, true) {
			return "", ErrTooLarge
		}
		return "", nil // binary data such as an embedded image
	}
	b, ok := rawDecode(tok)
	if !ok || !textual(b, false) {
		return "", nil
	}
	*budget -= len(b)
	if *budget < 0 {
		return "", ErrTooLarge
	}
	return string(b), nil
}

// resolve removes duplicate and shadowed findings and sorts the rest.
func resolve(in []Finding) []Finding {
	sort.SliceStable(in, func(a, b int) bool {
		x, y := in[a], in[b]
		if x.Start != y.Start {
			return x.Start < y.Start
		}
		if x.End != y.End {
			return x.End > y.End
		}
		if x.Score != y.Score {
			return x.Score > y.Score
		}
		return x.Type < y.Type
	})
	var kept []Finding
	var active []int // indexes into kept whose span may still contain later findings
	for _, f := range in {
		live := active[:0]
		for _, k := range active {
			if kept[k].End > f.Start {
				live = append(live, k)
			}
		}
		active = live
		dominated := false
		for _, k := range active {
			g := kept[k]
			if g.End < f.End {
				continue
			}
			sameSpan := g.Start == f.Start && g.End == f.End
			switch {
			case sameSpan && g.Type == f.Type:
				dominated = true // duplicate; the earlier one has the higher score
			case g.Score > f.Score && !(sameSpan && g.Type == f.Type):
				dominated = true
			case !sameSpan && g.Score >= f.Score && g.Type != f.Type:
				dominated = true
			}
			if dominated {
				break
			}
		}
		if dominated {
			continue
		}
		kept = append(kept, f)
		active = append(active, len(kept)-1)
	}
	return kept
}

// Entities counts findings by type, for the audit log.
func (r *Result) Entities() map[string]int {
	m := make(map[string]int, len(r.Findings))
	for _, f := range r.Findings {
		m[f.Type]++
	}
	return m
}

// Detections converts the findings for the policy engine. All content in the
// result is assigned the given source trust.
func (r *Result) Detections(trust policy.Trust) []policy.Detection {
	out := make([]policy.Detection, 0, len(r.Findings))
	for _, f := range r.Findings {
		out = append(out, policy.Detection{Type: f.Type, Score: f.Score, SourceTrust: trust})
	}
	return out
}

// Redacted returns the original text with every finding replaced by a typed
// placeholder such as [EMAIL_1]. Text outside the findings is unchanged.
func (r *Result) Redacted() string {
	return r.RedactedWhere(func(int) bool { return true })
}

// RedactedWhere is like Redacted but replaces only the findings for which
// keep returns true; the argument is the finding's index in r.Findings.
func (r *Result) RedactedWhere(keep func(i int) bool) string {
	type span struct {
		start, end int
		typ        string
		score      float64
	}
	spans := make([]span, 0, len(r.Findings))
	for i, f := range r.Findings {
		if !keep(i) {
			continue
		}
		s, e := r.orig[f.Start], r.orig[f.End]
		if e < s {
			e = s
		}
		spans = append(spans, span{s, e, f.Type, f.Score})
	}
	if len(spans) == 0 {
		return r.Original
	}
	sort.SliceStable(spans, func(a, b int) bool {
		if spans[a].start != spans[b].start {
			return spans[a].start < spans[b].start
		}
		return spans[a].end > spans[b].end
	})
	// Merge overlapping spans; the most confident finding names the group.
	merged := spans[:1]
	for _, sp := range spans[1:] {
		last := &merged[len(merged)-1]
		if sp.start < last.end {
			if sp.end > last.end {
				last.end = sp.end
			}
			if sp.score > last.score {
				last.typ, last.score = sp.typ, sp.score
			}
			continue
		}
		merged = append(merged, sp)
	}
	var sb strings.Builder
	counts := map[string]int{}
	pos := 0
	for _, sp := range merged {
		sb.WriteString(r.Original[pos:sp.start])
		counts[sp.typ]++
		sb.WriteString("[" + strings.ToUpper(sp.typ) + "_" + strconv.Itoa(counts[sp.typ]) + "]")
		pos = sp.end
	}
	sb.WriteString(r.Original[pos:])
	return sb.String()
}
