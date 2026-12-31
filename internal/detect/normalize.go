package detect

import (
	"errors"
	"unicode"
	"unicode/utf8"
)

// ErrInvalidUTF8 is returned for input that is not valid UTF-8. The caller
// must block the request: text that cannot be read reliably cannot be
// checked (ADR 0001).
var ErrInvalidUTF8 = errors.New("detect: input is not valid UTF-8")

// normalized is the text detectors run on, plus a map back to the original so
// that redaction can replace the exact original bytes (ADR 0009).
type normalized struct {
	text string
	// orig[i] is the byte offset in the original text of the rune that
	// produced byte i of text. It has len(text)+1 entries; the last is
	// len(original).
	orig []int
}

// confusables maps look-alike Cyrillic and Greek letters to Latin ones. It is
// a small, partial list, applied only inside words that already mix Latin
// with these letters, so ordinary Russian or Greek text is left alone.
var confusables = map[rune]rune{
	// Cyrillic lower case
	0x0430: 'a', 0x0435: 'e', 0x043E: 'o', 0x0440: 'p', 0x0441: 'c', 0x0445: 'x',
	0x0443: 'y', 0x0456: 'i', 0x0458: 'j', 0x0455: 's', 0x0501: 'd', 0x04BB: 'h',
	0x051B: 'q', 0x051D: 'w',
	// Cyrillic upper case
	0x0410: 'A', 0x0412: 'B', 0x0415: 'E', 0x041A: 'K', 0x041C: 'M', 0x041D: 'H',
	0x041E: 'O', 0x0420: 'P', 0x0421: 'C', 0x0422: 'T', 0x0425: 'X', 0x0406: 'I',
	0x0408: 'J', 0x0405: 'S',
	// Greek
	0x03BF: 'o', 0x03BD: 'v', 0x039F: 'O', 0x0391: 'A', 0x0392: 'B', 0x0395: 'E',
	0x0396: 'Z', 0x0397: 'H', 0x0399: 'I', 0x039A: 'K', 0x039C: 'M', 0x039D: 'N',
	0x03A1: 'P', 0x03A4: 'T', 0x03A7: 'X', 0x03A5: 'Y',
}

func isIgnorable(r rune) bool {
	switch {
	case r == 0x00AD, r == 0x034F, r == 0x061C, r == 0x115F, r == 0x1160,
		r == 0x17B4, r == 0x17B5, r == 0x3164, r == 0xFEFF, r == 0xFFA0:
		return true
	case r >= 0x180B && r <= 0x180E, r >= 0x200B && r <= 0x200F,
		r >= 0x202A && r <= 0x202E, r >= 0x2060 && r <= 0x206F,
		r >= 0xFE00 && r <= 0xFE0F, r >= 0xE0000 && r <= 0xE007F:
		return true
	}
	return false
}

func isSpaceLike(r rune) bool {
	return r == 0x00A0 || r == 0x1680 || r >= 0x2000 && r <= 0x200A ||
		r == 0x202F || r == 0x205F || r == 0x3000
}

// digitValue returns the value of a non-ASCII decimal digit (for example an
// Arabic-Indic or fullwidth digit).
func digitValue(r rune) (int, bool) {
	for _, rg := range unicode.Nd.R16 {
		if r >= rune(rg.Lo) && r <= rune(rg.Hi) {
			return int(r-rune(rg.Lo)) % 10, true
		}
	}
	for _, rg := range unicode.Nd.R32 {
		if r >= rune(rg.Lo) && r <= rune(rg.Hi) {
			return int(r-rune(rg.Lo)) % 10, true
		}
	}
	return 0, false
}

func isASCIIAlnum(r rune) bool {
	return r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
}

func isLatin(r rune) bool { return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' }

// connects reports whether r is a character that appears inside the values
// detectors look for (addresses, numbers, keys).
func connects(r rune) bool {
	return isASCIIAlnum(r) || r == '@' || r == '.' || r == '-' || r == '_' || r == '+' || r == '%' || r == ':' || r == '/'
}

// normalize rewrites obfuscated look-alikes into plain ASCII for detection:
// zero-width and other invisible characters inside values are dropped,
// fullwidth forms and other Unicode digits and spaces become ASCII, and
// look-alike letters inside mixed-script words become Latin.
//
// Not yet done (ADR 0009): full Unicode NFKC normalisation, which needs the
// golang.org/x/text module, and a complete confusables table.
func normalize(s string) (normalized, error) {
	if !utf8.ValidString(s) {
		return normalized{}, ErrInvalidUTF8
	}
	type item struct {
		r    rune
		from int
	}
	items := make([]item, 0, len(s))
	for i, r := range s {
		items = append(items, item{r, i})
	}

	// Mixed-script words: a token containing a Latin letter and a confusable.
	mixed := make([]bool, len(items))
	for start := 0; start < len(items); {
		end := start
		hasLatin, hasConf := false, false
		for end < len(items) && !unicode.IsSpace(items[end].r) {
			if isLatin(items[end].r) {
				hasLatin = true
			}
			if _, ok := confusables[items[end].r]; ok {
				hasConf = true
			}
			end++
		}
		if hasLatin && hasConf {
			for k := start; k < end; k++ {
				mixed[k] = true
			}
		}
		if end == start {
			end++
		}
		start = end
	}

	var out []byte
	var orig []int
	emit := func(r rune, from int) {
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], r)
		for k := 0; k < n; k++ {
			out = append(out, buf[k])
			orig = append(orig, from)
		}
	}
	// plainNeighbour looks for the nearest non-invisible rune on one side.
	plainNeighbour := func(i, step int) bool {
		for j := i + step; j >= 0 && j < len(items); j += step {
			if isIgnorable(items[j].r) {
				continue
			}
			return connects(items[j].r)
		}
		return false
	}
	for i, it := range items {
		r := it.r
		switch {
		case isIgnorable(r):
			// Invisible characters are removed only inside values, so that
			// legitimate uses (emoji sequences, Persian text) are untouched.
			if plainNeighbour(i, -1) || plainNeighbour(i, +1) {
				continue
			}
			emit(r, it.from)
		case r >= 0xFF01 && r <= 0xFF5E: // fullwidth ASCII
			emit(r-0xFEE0, it.from)
		case isSpaceLike(r):
			emit(' ', it.from)
		case r > 127 && unicode.Is(unicode.Nd, r):
			if v, ok := digitValue(r); ok {
				emit(rune('0'+v), it.from)
			} else {
				emit(r, it.from)
			}
		case mixed[i]:
			if m, ok := confusables[r]; ok {
				emit(m, it.from)
			} else {
				emit(r, it.from)
			}
		default:
			emit(r, it.from)
		}
	}
	orig = append(orig, len(s))
	return normalized{text: string(out), orig: orig}, nil
}
