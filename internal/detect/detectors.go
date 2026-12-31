package detect

import (
	"regexp"
	"strconv"
	"strings"
)

// Finding is one sensitive item found in the normalised text.
type Finding struct {
	Type    string  // e.g. "email", "credit_card"; matches `detect:` in policies
	Score   float64 // confidence in [0, 1]
	Start   int     // byte offset in Result.Text
	End     int     // exclusive
	Encoded bool    // found inside a base64 or percent-encoded token
}

// Detector finds one kind of sensitive item. Detectors use only linear-time
// matching (hand-written scanners and Go's RE2 regular expressions).
type Detector interface {
	Find(text string) []Finding
}

type detectorFunc func(text string) []Finding

func (f detectorFunc) Find(text string) []Finding { return f(text) }

func defaultDetectors() []Detector {
	return []Detector{
		detectorFunc(findEmail),
		detectorFunc(findCreditCard),
		detectorFunc(findIBAN),
		detectorFunc(findNIR),
		detectorFunc(findSecrets),
		detectorFunc(findPhone),
	}
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

func isAlnum(b byte) bool {
	return isDigit(b) || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// ---- email -----------------------------------------------------------------

var emailRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]{1,64}@(?:[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}`)

func findEmail(text string) []Finding {
	var out []Finding
	for _, m := range emailRE.FindAllStringIndex(text, -1) {
		out = append(out, Finding{Type: "email", Score: 0.95, Start: m[0], End: m[1]})
	}
	return out
}

// ---- payment cards ---------------------------------------------------------

func luhn(digits string) bool {
	sum, double := 0, false
	for i := len(digits) - 1; i >= 0; i-- {
		d := int(digits[i] - '0')
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return len(digits) > 0 && sum%10 == 0
}

func cardBrand(d string) bool {
	has := func(p ...string) bool {
		for _, x := range p {
			if strings.HasPrefix(d, x) {
				return true
			}
		}
		return false
	}
	switch len(d) {
	case 13:
		return has("4")
	case 15:
		return has("34", "37")
	case 16:
		if has("4", "51", "52", "53", "54", "55", "6011", "65", "35") {
			return true
		}
		if n, err := strconv.Atoi(d[:4]); err == nil && n >= 2221 && n <= 2720 {
			return true
		}
	case 17, 18:
		return false
	case 19:
		return has("4", "6")
	}
	return false
}

type group struct{ start, end int }

func findCreditCard(text string) []Finding {
	var out []Finding
	for i := 0; i < len(text); {
		if !isDigit(text[i]) || (i > 0 && isDigit(text[i-1])) {
			i++
			continue
		}
		// Collect a run of digit groups separated by single spaces or dashes.
		var groups []group
		j := i
		for {
			s := j
			for j < len(text) && isDigit(text[j]) {
				j++
			}
			groups = append(groups, group{s, j})
			if j+1 < len(text) && (text[j] == ' ' || text[j] == '-') && isDigit(text[j+1]) {
				j++
				continue
			}
			break
		}
		out = append(out, cardsInRun(text, groups)...)
		i = j
	}
	return out
}

func cardsInRun(text string, groups []group) []Finding {
	const maxDigits = 200
	total := 0
	for _, g := range groups {
		total += g.end - g.start
	}
	if total < 13 || total > maxDigits {
		return nil
	}
	var out []Finding
	// Whole groups first: every stretch of consecutive groups with 13-19 digits.
	for a := range groups {
		digits := 0
		for b := a; b < len(groups); b++ {
			digits += groups[b].end - groups[b].start
			if digits > 19 {
				break
			}
			if digits < 13 {
				continue
			}
			var sb strings.Builder
			for k := a; k <= b; k++ {
				sb.WriteString(text[groups[k].start:groups[k].end])
			}
			d := sb.String()
			if d[0] < '2' || d[0] > '6' || !luhn(d) {
				continue
			}
			score := 0.6
			if cardBrand(d) {
				score = 0.98
			}
			out = append(out, Finding{Type: "credit_card", Score: score, Start: groups[a].start, End: groups[b].end})
		}
	}
	// Digits glued to other digits (a date or id in front of a card number):
	// windows inside a single long group, only for 15 and 16 digits and a
	// known brand. Wider windows would flag too many ordinary long numbers.
	for _, g := range groups {
		n := g.end - g.start
		if n <= 19 {
			continue
		}
		for size := 15; size <= 16; size++ {
			for p := g.start; p+size <= g.end; p++ {
				d := text[p : p+size]
				if d[0] >= '2' && d[0] <= '6' && cardBrand(d) && luhn(d) {
					out = append(out, Finding{Type: "credit_card", Score: 0.9, Start: p, End: p + size})
				}
			}
		}
	}
	return out
}

// ---- IBAN ------------------------------------------------------------------

// ibanLen lists total IBAN lengths by country. The African entries (BF, BJ,
// CI, ML, SN, TG, MA, TN) come from memory of the SWIFT registry and must be
// checked against it; a wrong length means a miss, not a false alarm.
var ibanLen = map[string]int{
	"AD": 24, "AT": 20, "BE": 16, "BG": 22, "CH": 21, "CY": 28, "CZ": 24, "DE": 22,
	"DK": 18, "EE": 20, "ES": 24, "FI": 18, "FR": 27, "GB": 22, "GI": 23, "GR": 27,
	"HR": 21, "HU": 28, "IE": 22, "IS": 26, "IT": 27, "LI": 21, "LT": 20, "LU": 20,
	"LV": 21, "MC": 27, "MT": 31, "NL": 18, "NO": 15, "PL": 28, "PT": 25, "RO": 24,
	"SE": 24, "SI": 19, "SK": 24, "SM": 27, "VA": 22,
	"BF": 28, "BJ": 28, "CI": 28, "ML": 28, "SN": 28, "TG": 28, "MA": 28, "TN": 24,
}

func mod97(iban string) bool {
	s := iban[4:] + iban[:4]
	rem := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isDigit(c):
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A') + 10) % 97
		default:
			return false
		}
	}
	return rem == 1
}

func findIBAN(text string) []Finding {
	var out []Finding
	for i := 0; i+4 <= len(text); i++ {
		a, b := text[i]|0x20, text[i+1]|0x20
		if !(a >= 'a' && a <= 'z' && b >= 'a' && b <= 'z' && isDigit(text[i+2]) && isDigit(text[i+3])) {
			continue
		}
		if i > 0 && isAlnum(text[i-1]) {
			continue
		}
		want, ok := ibanLen[strings.ToUpper(text[i:i+2])]
		if !ok {
			continue
		}
		var sb strings.Builder
		j := i
		for j < len(text) && sb.Len() < want {
			c := text[j]
			if isAlnum(c) {
				sb.WriteByte(c)
				j++
			} else if c == ' ' && j+1 < len(text) && isAlnum(text[j+1]) {
				j++
			} else {
				break
			}
		}
		if sb.Len() != want || (j < len(text) && isAlnum(text[j])) {
			continue
		}
		if mod97(strings.ToUpper(sb.String())) {
			out = append(out, Finding{Type: "iban", Score: 0.99, Start: i, End: j})
			i = j - 1
		}
	}
	return out
}

// ---- French social security number (NIR) -----------------------------------

var nirRE = regexp.MustCompile(`(?i)\b[12] ?[0-9]{2} ?(?:0[1-9]|1[0-2]|[2-9][0-9]) ?(?:[0-9]{2}|2[AB]) ?[0-9]{3} ?[0-9]{3} ?[0-9]{2}\b`)

func nirValid(s string) bool {
	s = strings.ToUpper(strings.ReplaceAll(s, " ", ""))
	if len(s) != 15 {
		return false
	}
	body := s[:13]
	switch body[5:7] { // department: Corsica uses 2A and 2B
	case "2A":
		body = body[:5] + "19" + body[7:]
	case "2B":
		body = body[:5] + "18" + body[7:]
	}
	n, err := strconv.ParseInt(body, 10, 64)
	if err != nil {
		return false
	}
	key, err := strconv.Atoi(s[13:])
	return err == nil && 97-int(n%97) == key
}

func findNIR(text string) []Finding {
	var out []Finding
	for _, m := range nirRE.FindAllStringIndex(text, -1) {
		if nirValid(text[m[0]:m[1]]) {
			out = append(out, Finding{Type: "nir", Score: 0.95, Start: m[0], End: m[1]})
		}
	}
	return out
}

// ---- secrets and API keys --------------------------------------------------

type secretPattern struct {
	re    *regexp.Regexp
	score float64
	group int // submatch to report; 0 for the whole match
}

var secretPatterns = []secretPattern{
	{regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), 0.99, 0},
	{regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,}\b`), 0.99, 0},
	{regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`), 0.99, 0},
	{regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}`), 0.95, 0},
	{regexp.MustCompile(`\b[sr]k_(?:live|test)_[A-Za-z0-9]{16,}\b`), 0.99, 0},
	{regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{35}\b`), 0.95, 0},
	{regexp.MustCompile(`\bsk-[A-Za-z0-9_\-]{20,}`), 0.9, 0},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}`), 0.9, 0},
	{regexp.MustCompile(`(?i)\b(?:api[_\-]?key|secret|token|jeton|passwd|password|mot de passe|motdepasse|mdp)\b["']?\s*[:=]\s*["']?([A-Za-z0-9_\-+/=.]{12,})`), 0.8, 1},
}

var (
	privKeyBegin = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	privKeyEnd   = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY-----`)
)

func findSecrets(text string) []Finding {
	var out []Finding
	for _, p := range secretPatterns {
		for _, m := range p.re.FindAllStringSubmatchIndex(text, -1) {
			s, e := m[2*p.group], m[2*p.group+1]
			if s >= 0 {
				out = append(out, Finding{Type: "api_key", Score: p.score, Start: s, End: e})
			}
		}
	}
	for _, m := range privKeyBegin.FindAllStringIndex(text, -1) {
		end := len(text) // no footer: assume the key runs to the end
		if f := privKeyEnd.FindStringIndex(text[m[1]:]); f != nil {
			end = m[1] + f[1]
		}
		out = append(out, Finding{Type: "api_key", Score: 1, Start: m[0], End: end})
	}
	return out
}

// ---- phone numbers ---------------------------------------------------------

// Only international (+country code) numbers and French national numbers are
// recognised. Other national formats are not covered yet.
var frPhoneRE = regexp.MustCompile(`\b0[1-9](?:[ .\-]?[0-9]{2}){4}\b`)

func findPhone(text string) []Finding {
	var out []Finding
	for i := 0; i < len(text); i++ {
		if text[i] != '+' || i+1 >= len(text) || text[i+1] < '1' || text[i+1] > '9' {
			continue
		}
		digits, j := 0, i+1
		for j < len(text) {
			c := text[j]
			if isDigit(c) {
				digits++
				j++
			} else if (c == ' ' || c == '.' || c == '-') && j+1 < len(text) && isDigit(text[j+1]) {
				j++
			} else {
				break
			}
		}
		if digits >= 8 && digits <= 15 {
			out = append(out, Finding{Type: "phone", Score: 0.85, Start: i, End: j})
			i = j - 1
		}
	}
	for _, m := range frPhoneRE.FindAllStringIndex(text, -1) {
		if digitBefore(text, m[0]) || digitAfter(text, m[1]) {
			continue // part of a longer number (an IBAN, a card, an id)
		}
		out = append(out, Finding{Type: "phone", Score: 0.8, Start: m[0], End: m[1]})
	}
	return out
}

func isSep(b byte) bool { return b == ' ' || b == '.' || b == '-' }

// digitBefore reports whether a digit, possibly after one separator, ends
// right before position i.
func digitBefore(text string, i int) bool {
	if i >= 1 && isDigit(text[i-1]) {
		return true
	}
	return i >= 2 && isSep(text[i-1]) && isDigit(text[i-2])
}

func digitAfter(text string, i int) bool {
	if i < len(text) && isDigit(text[i]) {
		return true
	}
	return i+1 < len(text) && isSep(text[i]) && isDigit(text[i+1])
}
