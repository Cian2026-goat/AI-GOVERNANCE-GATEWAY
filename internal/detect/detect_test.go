package detect

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math/rand"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/config"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

// Fixtures that look like real credentials are assembled at run time so that
// this source file does not itself trip secret scanners.
var (
	awsKey    = "AK" + "IAIOSFODNN7EXAMPLE"
	ghToken   = "gh" + "p_" + strings.Repeat("aB3", 12)
	slackTok  = "xox" + "b-1234567890-abcdefghij"
	stripeKey = "sk_" + "live_" + "abcdefghijklmnop1234"
	googleKey = "AI" + "za" + strings.Repeat("A1b", 11) + "xy"
	aiKey     = "sk" + "-" + "proj-abcdefghijklmnopqrstuv"
	jwt       = "ey" + "J" + "hbGciOiJIUzI1NiJ9." + "ey" + "J" + "zdWIiOiIxMjM0NTY3ODkwIn0." + "dBjftJeZ4CVPmB92K27uhbUJU1p1r"
	pemBegin  = "-----BEGIN " + "RSA PRIVATE KEY-----"
	pemEnd    = "-----END " + "RSA PRIVATE KEY-----"
)

func scan(t *testing.T, s string) *Result {
	t.Helper()
	r, err := NewScanner().Scan(s)
	if err != nil {
		t.Fatalf("Scan(%q): %v", s, err)
	}
	return r
}

func typesOf(r *Result) []string {
	set := map[string]bool{}
	for _, f := range r.Findings {
		set[f.Type] = true
	}
	var out []string
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func wantTypes(t *testing.T, input string, want ...string) *Result {
	t.Helper()
	r := scan(t, input)
	sort.Strings(want)
	if got := typesOf(r); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("input %q\n types = %v, want %v\n findings = %+v", input, got, want, r.Findings)
	}
	return r
}

func TestEmail(t *testing.T) {
	for _, s := range []string{
		"alice@example.org", "Contact: first.last+tag@sub.example.co.uk now", "x_y%z@a-b.example.fr.",
	} {
		wantTypes(t, s, "email")
	}
	for _, s := range []string{
		"@mention in a chat", "user@localhost", "a@b", "nothing here", "email me @ noon", "see example.org/page",
	} {
		wantTypes(t, s)
	}
}

func TestCreditCard(t *testing.T) {
	valid := []string{
		"4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111", "5555555555554444",
		"378282246310005", "3782 822463 10005", "6011111111111117", "2223003122003222", "4012888888881881",
	}
	for _, c := range valid {
		r := wantTypes(t, "card "+c+" thanks", "credit_card")
		if len(r.Findings) == 1 && r.Findings[0].Score < 0.9 {
			t.Errorf("%s: score %v, want a branded card to score high", c, r.Findings[0].Score)
		}
		if strings.Contains(r.Redacted(), c) || strings.Contains(r.Redacted(), c[:4]) && strings.Contains(r.Redacted(), c[len(c)-4:]) {
			t.Errorf("%s survived redaction: %s", c, r.Redacted())
		}
	}
	for _, s := range []string{
		"4111 1111 1111 1112", // fails Luhn
		"order 12345678",      // too short
		"2026-12-30",          // a date
		"1767052800000",       // epoch milliseconds, 13 digits starting with 1
		"123e4567-e89b-12d3-a456-426614174000",
		"version 1.2.3 build 20261230",
		"0000 0000 0000 0000",
	} {
		wantTypes(t, s)
	}
	t.Run("card glued behind a date", func(t *testing.T) {
		r := scan(t, "ref 2026-12-30 4111 1111 1111 1111 end")
		found := false
		for _, f := range r.Findings {
			if f.Type == "credit_card" && strings.Contains(r.Text[f.Start:f.End], "4111 1111 1111 1111") {
				found = true
			}
		}
		if !found {
			t.Errorf("card after a date not found: %+v", r.Findings)
		}
		if strings.Contains(r.Redacted(), "4111") {
			t.Errorf("card survived redaction: %s", r.Redacted())
		}
	})
	t.Run("card glued to digits without separators", func(t *testing.T) {
		r := scan(t, "id 202612304111111111111111 x")
		if strings.Contains(r.Redacted(), "4111111111111111") {
			t.Errorf("card survived redaction: %s", r.Redacted())
		}
	})
}

func TestIBAN(t *testing.T) {
	for _, s := range []string{
		"FR76 3000 6000 0112 3456 7890 189", "FR7630006000011234567890189",
		"DE89 3704 0044 0532 0130 00", "GB82 WEST 1234 5698 7654 32", "fr76 3000 6000 0112 3456 7890 189 and more",
	} {
		wantTypes(t, "pay to "+s, "iban")
	}
	for _, s := range []string{
		"FR76 3000 6000 0112 3456 7890 188",  // wrong check digits
		"XFR7630006000011234567890189",       // glued to a word
		"FR76 3000 6000 0112 3456 7890 1890", // one digit too many
		"ZZ89 3704 0044 0532 0130 00",        // unknown country
	} {
		wantTypes(t, s)
	}
	r := scan(t, "pay to FR76 3000 6000 0112 3456 7890 189 and more")
	if got := r.Redacted(); got != "pay to [IBAN_1] and more" {
		t.Errorf("redacted = %q", got)
	}
}

// nirWith builds a valid French social security number body plus its key.
func nirWith(body string) string {
	b := body
	switch body[5:7] {
	case "2A":
		b = body[:5] + "19" + body[7:]
	case "2B":
		b = body[:5] + "18" + body[7:]
	}
	n, _ := strconv.ParseInt(b, 10, 64)
	return fmt.Sprintf("%s%02d", body, 97-int(n%97))
}

func TestNIR(t *testing.T) {
	plain := nirWith("1841276451089")
	corsica := nirWith("2900820123456")[:0] + nirWith("290082A123456")
	spaced := plain[:1] + " " + plain[1:3] + " " + plain[3:5] + " " + plain[5:7] + " " + plain[7:10] + " " + plain[10:13] + " " + plain[13:]
	for _, s := range []string{plain, spaced, corsica} {
		wantTypes(t, "NIR: "+s, "nir")
	}
	wrongKey := plain[:13] + fmt.Sprintf("%02d", (97-int(mustInt(plain[13:]))+1)%97)
	for _, s := range []string{wrongKey, "3" + plain[1:], "1841276451089"} {
		wantTypes(t, s)
	}
}

func mustInt(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }

func TestSecrets(t *testing.T) {
	positives := map[string]string{
		"aws":     "key " + awsKey + " ok",
		"github":  "token " + ghToken,
		"slack":   slackTok,
		"stripe":  stripeKey,
		"google":  googleKey,
		"api-key": aiKey,
		"jwt":     "Authorization: Bearer " + jwt,
		"pem":     pemBegin + "\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n" + pemEnd,
		"assign":  `password = "hunter2hunter2"`,
		"env":     "API_KEY=abcdef1234567890",
		"json":    `{"token": "abcdef1234567890xyz"}`,
	}
	for name, s := range positives {
		t.Run(name, func(t *testing.T) {
			r := wantTypes(t, s, "api_key")
			red := r.Redacted()
			for _, secret := range []string{awsKey, ghToken, slackTok, stripeKey, googleKey, aiKey, "hunter2hunter2", "abcdef1234567890", "MIIBOgIBAAJB"} {
				if strings.Contains(s, secret) && strings.Contains(red, secret) {
					t.Errorf("%q survived redaction: %s", secret, red)
				}
			}
		})
	}
	for _, s := range []string{
		"the password is important", "token = short", "sk-short", "my password: abc",
		"AKIA is a prefix", "see the secret garden", "password policy: 12 characters",
		"ghp_ is the prefix for personal access tokens",
	} {
		wantTypes(t, s)
	}
	t.Run("pem without footer runs to the end", func(t *testing.T) {
		r := scan(t, "leak: "+pemBegin+"\nAAAA\nBBBB")
		if got := r.Redacted(); got != "leak: [API_KEY_1]" {
			t.Errorf("redacted = %q", got)
		}
	})
	t.Run("assignment redacts only the value", func(t *testing.T) {
		r := scan(t, `password = "hunter2hunter2" # note`)
		if got := r.Redacted(); got != `password = "[API_KEY_1]" # note` {
			t.Errorf("redacted = %q", got)
		}
	})
}

func TestPhone(t *testing.T) {
	for _, s := range []string{
		"+33 6 12 34 56 78", "+226 70 12 34 56", "+1-202-555-0143", "06 12 34 56 78", "06.12.34.56.78", "0612345678",
	} {
		wantTypes(t, "call "+s+" today", "phone")
	}
	for _, s := range []string{"+1 2", "1234567890", "call 555-1234", "release +1.2.3", "year 2026", "00 11 22 33 44"} {
		wantTypes(t, s)
	}
}

func TestObfuscationIsNormalisedAway(t *testing.T) {
	tests := []struct {
		name, input, want, redacted string
	}{
		{"fullwidth email", "ａｌｉｃｅ＠ｅｘａｍｐｌｅ．ｏｒｇ", "email", "[EMAIL_1]"},
		{"zero-width inside a card number", "4111\u200b1111\u200b1111\u200b1111", "credit_card", "[CREDIT_CARD_1]"},
		{"soft hyphen and BOM inside an email", "al\u00adice@exam\ufeffple.org", "email", "[EMAIL_1]"},
		{"Arabic-Indic digits", "٤١١١ ١١١١ ١١١١ ١١١١", "credit_card", "[CREDIT_CARD_1]"},
		{"fullwidth digits", "４１１１ １１１１ １１１１ １１１１", "credit_card", "[CREDIT_CARD_1]"},
		{"non-breaking spaces between groups", "4111\u00a01111\u00a01111\u00a01111", "credit_card", "[CREDIT_CARD_1]"},
		{"Cyrillic a in a Latin word", "\u0430lice@example.org", "email", "[EMAIL_1]"},
		{"Greek omicron in a key name", "passw\u03bfrd = hunter2hunter2", "api_key", "passw\u03bfrd = [API_KEY_1]"},
		{"variation selector between digits", "4111\ufe0f1111\ufe0f1111\ufe0f1111", "credit_card", "[CREDIT_CARD_1]"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := wantTypes(t, tc.input, tc.want)
			if got := r.Redacted(); got != tc.redacted {
				t.Errorf("redacted = %q, want %q", got, tc.redacted)
			}
		})
	}
}

func TestLegitimateTextIsNotAltered(t *testing.T) {
	for _, s := range []string{
		"Привет, как дела? Это обычный русский текст.",
		"Καλημέρα κόσμε",
		"می\u200cخواهم یک کتاب",  // Persian zero-width non-joiner
		"👨\u200d👩\u200d👧 family", // emoji joined with ZWJ
		"café ☕ naïve — “quotes”",
		"العام ٢٠٢٦", // Arabic with Arabic-Indic digits, no sensitive value
	} {
		r := scan(t, s)
		if len(r.Findings) != 0 {
			t.Errorf("%q: unexpected findings %+v", s, r.Findings)
		}
		if r.Redacted() != s {
			t.Errorf("%q was altered: %q", s, r.Redacted())
		}
	}
	// Normalisation changes the scanned copy but never the original.
	if r := scan(t, "٢٠٢٦"); r.Original != "٢٠٢٦" || r.Text != "2026" {
		t.Errorf("original=%q text=%q", r.Original, r.Text)
	}
	if r := scan(t, "Привет"); r.Text != "Привет" {
		t.Errorf("pure Cyrillic word was mapped: %q", r.Text)
	}
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestEncodedValues(t *testing.T) {
	email := "please contact alice@example.org about the invoice"
	card := "my card is 4111 1111 1111 1111, thanks"
	tests := []struct {
		name, input, want string
	}{
		{"base64 email", "data: " + b64(email), "email"},
		{"base64 card without padding", "x " + strings.TrimRight(b64(card), "=") + " y", "credit_card"},
		{"URL-safe base64", "t=" + base64.URLEncoding.EncodeToString([]byte(email)), "email"},
		{"base64 inside punctuation", "(" + b64(email) + "),", "email"},
		{"base64 of base64", b64(b64(email)), "email"},
		{"percent-encoded", "msg=contact%20alice%40example.org%20now", "email"},
		{"base64 secret", b64("here is the key: " + awsKey), "api_key"},
		{"base64 of percent-encoded", b64("contact%20alice%40example.org%20now"), "email"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := wantTypes(t, tc.input, tc.want)
			if len(r.Findings) == 0 {
				t.Fatal("no findings")
			}
			if !r.Findings[0].Encoded {
				t.Error("finding should be marked as encoded")
			}
			red := r.Redacted()
			if strings.Contains(red, "alice") || strings.Contains(red, awsKey) || strings.Contains(red, b64(email)[:20]) {
				t.Errorf("encoded value survived: %s", red)
			}
		})
	}
	t.Run("three levels deep is not decoded", func(t *testing.T) { // a documented limit
		wantTypes(t, b64(b64(b64(email))))
	})
	t.Run("harmless base64 and look-alikes", func(t *testing.T) {
		for _, s := range []string{
			b64("hello world, this is a perfectly ordinary sentence"),
			"ThisIsALongIdentifierWithoutAnySpacesButNotReallyBase64",
			"/usr/local/lib/python3/site-packages/some_package",
			"https://example.org/a/very/long/path/with/many/segments/and-dashes",
			"0123456789abcdef0123456789abcdef",
		} {
			wantTypes(t, s)
		}
	})
	t.Run("unreadable percent escapes", func(t *testing.T) {
		wantTypes(t, "%ff%fe%fd%fc")
	})
}

func TestBoundsFailClosed(t *testing.T) {
	s := NewScanner()
	if _, err := s.Scan("a\xffb"); !errors.Is(err, ErrInvalidUTF8) {
		t.Errorf("invalid UTF-8: %v", err)
	}
	if _, err := s.Scan(strings.Repeat("a", DefaultMaxBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized input: %v", err)
	}

	// Small limits keep these tests fast; the checks are the same.
	small := NewScanner()
	small.MaxEncodedToken = 2048
	// A long token that starts like base64 text cannot be fully checked: block.
	if _, err := small.Scan(b64(strings.Repeat("hello world ", 400))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("long textual base64: %v", err)
	}
	// A long token of binary data (an embedded image) is not text: allow.
	bin := make([]byte, 4000)
	rand.New(rand.NewSource(1)).Read(bin)
	if _, err := small.Scan("data:image/png;base64," + base64.StdEncoding.EncodeToString(bin)); err != nil {
		t.Errorf("long binary base64 should pass: %v", err)
	}
	// A token below the limit is always decoded in full, text or not.
	if _, err := small.Scan(b64(strings.Repeat("hello world ", 100))); err != nil {
		t.Errorf("token under the limit: %v", err)
	}

	// The limit may be set below the size of the prefix that is inspected.
	tiny := NewScanner()
	tiny.MaxEncodedToken = 20
	if _, err := tiny.Scan(b64(strings.Repeat("hello world ", 10))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("tiny limit: %v", err)
	}

	budget := NewScanner()
	budget.DecodeBudget = 10
	if _, err := budget.Scan(b64(strings.Repeat("hello world ", 20))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("decode budget: %v", err)
	}
	few := NewScanner()
	few.MaxFindings = 20
	if _, err := few.Scan(strings.Repeat("a@b.example ", 30)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("too many findings: %v", err)
	}
	if _, err := few.Scan(strings.Repeat("a@b.example ", 10)); err != nil {
		t.Errorf("under the findings limit: %v", err)
	}
}

func BenchmarkScan(b *testing.B) {
	// About 8 KB, roughly 2,000 tokens, with a few sensitive values.
	text := strings.Repeat("The meeting notes were shared with the team on Monday. ", 140) +
		" Contact alice@example.org, card 4111 1111 1111 1111, IBAN FR76 3000 6000 0112 3456 7890 189."
	s := NewScanner()
	b.SetBytes(int64(len(text)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := s.Scan(text); err != nil {
			b.Fatal(err)
		}
	}
}

func TestRedaction(t *testing.T) {
	tests := []struct{ in, want string }{
		{"Write to alice@example.org or bob@example.org, card 4111 1111 1111 1111.",
			"Write to [EMAIL_1] or [EMAIL_2], card [CREDIT_CARD_1]."},
		{"café ☕ alice@example.org — fin", "café ☕ [EMAIL_1] — fin"},
		{"alice@exa\u200bmple.org", "[EMAIL_1]"},
		{"nothing sensitive here", "nothing sensitive here"},
		{"", ""},
		{"4111 1111 1111 1111 4111 1111 1111 1111", "[CREDIT_CARD_1] [CREDIT_CARD_2]"},
	}
	for _, tc := range tests {
		r := scan(t, tc.in)
		got := r.Redacted()
		if got != tc.want {
			t.Errorf("Redacted(%q)\n got %q\nwant %q", tc.in, got, tc.want)
		}
		if !utf8.ValidString(got) {
			t.Errorf("redacted text is not valid UTF-8: %q", got)
		}
		if r.Original != tc.in {
			t.Error("Original was modified")
		}
	}
}

func TestRedactionIsIdempotent(t *testing.T) {
	inputs := []string{
		"mail alice@example.org card 4111 1111 1111 1111 iban FR76 3000 6000 0112 3456 7890 189 key " + awsKey,
		"data: " + b64("please contact alice@example.org"),
		"password = \"hunter2hunter2\"",
		"٤١١١ ١١١١ ١١١١ ١١١١ and +33 6 12 34 56 78",
		"4111\u200b1111\u200b1111\u200b1111 \u0430lice@example.org",
	}
	for _, in := range inputs {
		first := scan(t, in).Redacted()
		second := scan(t, first)
		if len(second.Findings) != 0 || second.Redacted() != first {
			t.Errorf("redaction of %q is not stable:\n first  %q\n second %q (%+v)", in, first, second.Redacted(), second.Findings)
		}
	}
}

func TestRedactedWhereMasksOnlyTheChosenFindings(t *testing.T) {
	r := scan(t, "a@example.org and 4111 1111 1111 1111 and b@example.org")
	if len(r.Findings) != 3 {
		t.Fatalf("findings = %+v", r.Findings)
	}
	onlyCards := r.RedactedWhere(func(i int) bool { return r.Findings[i].Type == "credit_card" })
	if want := "a@example.org and [CREDIT_CARD_1] and b@example.org"; onlyCards != want {
		t.Errorf("got %q, want %q", onlyCards, want)
	}
	if none := r.RedactedWhere(func(int) bool { return false }); none != r.Original {
		t.Errorf("masking nothing changed the text: %q", none)
	}
}

func TestResolveOverlaps(t *testing.T) {
	got := resolve([]Finding{
		{Type: "phone", Score: 0.8, Start: 5, End: 15},
		{Type: "credit_card", Score: 0.98, Start: 0, End: 20},
		{Type: "email", Score: 0.95, Start: 30, End: 40},
		{Type: "email", Score: 0.95, Start: 30, End: 40, Encoded: true}, // duplicate
		{Type: "api_key", Score: 0.8, Start: 18, End: 25},               // partial overlap: both kept
	})
	var types []string
	for _, f := range got {
		types = append(types, f.Type)
	}
	if strings.Join(types, ",") != "credit_card,api_key,email" {
		t.Errorf("resolved = %v", types)
	}
}

func TestResultHelpers(t *testing.T) {
	r := scan(t, "a@example.org b@example.org card 4111 1111 1111 1111")
	if e := r.Entities(); e["email"] != 2 || e["credit_card"] != 1 || len(e) != 2 {
		t.Errorf("entities = %v", e)
	}
	d := r.Detections(policy.TrustUntrusted)
	if len(d) != 3 || d[0].SourceTrust != policy.TrustUntrusted || d[0].Type != "email" {
		t.Errorf("detections = %+v", d)
	}
}

// The whole pipeline, with the real example policy: scan, decide, redact.
func TestPipelineWithExamplePolicy(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "..", "policies.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	eng, err := cfg.Engine()
	if err != nil {
		t.Fatal(err)
	}
	s := NewScanner()
	tests := []struct {
		name, input string
		want        policy.Decision
		redacted    string
	}{
		{"clean", "Summarise the meeting notes.", policy.Allow, "Summarise the meeting notes."},
		{"email", "Reply to alice@example.org please", policy.Redact, "Reply to [EMAIL_1] please"},
		{"card", "pay with 4111 1111 1111 1111", policy.Redact, "pay with [CREDIT_CARD_1]"},
		{"iban", "IBAN FR76 3000 6000 0112 3456 7890 189", policy.Redact, "IBAN [IBAN_1]"},
		{"secret", "use " + awsKey + " to log in", policy.Block, ""},
		{"obfuscated secret", b64("use " + awsKey), policy.Block, ""},
		{"email and secret", "alice@example.org " + awsKey, policy.Block, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r, err := s.Scan(tc.input)
			if err != nil {
				t.Fatal(err)
			}
			res := eng.Evaluate(r.Detections(policy.TrustTrusted))
			if res.Decision != tc.want {
				t.Errorf("decision = %v, want %v (findings %+v)", res.Decision, tc.want, r.Findings)
			}
			if tc.redacted != "" && r.Redacted() != tc.redacted {
				t.Errorf("redacted = %q, want %q", r.Redacted(), tc.redacted)
			}
		})
	}
}

// A small labelled corpus, in French and English, to make detection quality
// a measured number rather than a claim. Every positive must be found with
// the right type, and no negative may produce a finding.
func TestCorpusRecallAndFalsePositives(t *testing.T) {
	type sample struct{ text, typ string } // typ "" means a negative
	corpus := []sample{
		{"Mon adresse e-mail est jean.dupont@exemple.fr, écrivez-moi.", "email"},
		{"Contact: contact@ong-burkina.org", "email"},
		{"Ma carte bancaire : 4970 1000 0000 0155", ""}, // fails the Luhn check on purpose
		{"Ma carte bancaire : 4111 1111 1111 1111, expire 12/28", "credit_card"},
		{"Numéro de carte 5555-5555-5555-4444", "credit_card"},
		{"Virement sur FR76 3000 6000 0112 3456 7890 189 merci", "iban"},
		{"Please wire to DE89 3704 0044 0532 0130 00 today", "iban"},
		{"N° de sécurité sociale : " + nirWith("1841276451089"), "nir"},
		{"Appelez-moi au 06 12 34 56 78 ce soir", "phone"},
		{"Tel: +226 70 12 34 56", "phone"},
		{"Clé : " + awsKey, "api_key"},
		{"export GITHUB_TOKEN=" + ghToken, "api_key"},
		{"Le mot de passe = \"correcthorsebattery\"", "api_key"},
		{"Bonjour, pouvez-vous résumer ce document de dix pages ?", ""},
		{"Réunion le 30/12/2026 à 14h30, salle 12.", ""},
		{"La facture n° 2026-0042 s'élève à 1 250,00 €.", ""},
		{"Version 3.12.4, build 20261230, commit a1b2c3d", ""},
		{"Le mot de passe doit contenir douze caractères.", ""},
		{"Population: 22 100 000 habitants (2024).", ""},
		{"Write a poem about the harmattan wind in Ouagadougou.", ""},
		{"Les coordonnées: 12.3714, -1.5197", ""},
	}
	pos, hit, neg, fp := 0, 0, 0, 0
	for _, c := range corpus {
		r := scan(t, c.text)
		if c.typ == "" {
			neg++
			if len(r.Findings) != 0 {
				fp++
				t.Errorf("false positive in %q: %+v", c.text, r.Findings)
			}
			continue
		}
		pos++
		ok := false
		for _, f := range r.Findings {
			if f.Type == c.typ {
				ok = true
			}
		}
		if ok {
			hit++
		} else {
			t.Errorf("missed %s in %q", c.typ, c.text)
		}
	}
	t.Logf("corpus: recall %d/%d, false positives %d/%d negatives", hit, pos, fp, neg)
}

func FuzzScan(f *testing.F) {
	for _, s := range []string{
		"", "alice@example.org", "4111 1111 1111 1111", "FR76 3000 6000 0112 3456 7890 189",
		"data: " + b64("alice@example.org"), "contact%20alice%40example.org%20now",
		"4111\u200b1111", "\u0430lice@example.org", pemBegin + "\nabc", "password = hunter2hunter2",
		"+33 6 12 34 56 78", "٤١١١ ١١١١ ١١١١ ١١١١",
	} {
		f.Add(s)
	}
	s := NewScanner()
	f.Fuzz(func(t *testing.T, in string) {
		r, err := s.Scan(in)
		if err != nil {
			return
		}
		prev := -1
		for _, fd := range r.Findings {
			if fd.Start < 0 || fd.End > len(r.Text) || fd.Start >= fd.End {
				t.Fatalf("bad span %+v for text of length %d", fd, len(r.Text))
			}
			if fd.Start < prev {
				t.Fatalf("findings not sorted: %+v", r.Findings)
			}
			prev = fd.Start
		}
		red := r.Redacted()
		if utf8.ValidString(in) && !utf8.ValidString(red) {
			t.Fatalf("redaction produced invalid UTF-8 from %q: %q", in, red)
		}
		again, err := s.Scan(red)
		if err != nil {
			return
		}
		if again.Redacted() != red {
			t.Fatalf("redaction not stable:\n in    %q\n first %q\n again %q", in, red, again.Redacted())
		}
	})
}
