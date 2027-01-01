package gateway

import (
	"encoding/json"
	"reflect"
	"testing"
	"unicode/utf8"
)

// Whatever bytes arrive, parsing must not panic; and what it accepts must
// survive a round trip through the canonical encoding unchanged, because that
// encoding is what the provider receives.
func FuzzParseChatRequest(f *testing.F) {
	for _, s := range []string{
		`{"model":"m","messages":[{"role":"user","content":"hi"}]}`,
		`{"model":"m","messages":[{"role":"user","content":"hi","name":"bob"}],"temperature":0.5,"n":2,"seed":7,"user":"u1"}`,
		`{"model":"m","messages":[{"role":"user","content":null}]}`,
		`{"model":"m","messages":[],"messages":[{"role":"user","content":"x"}]}`,
		`[]`, ``, `null`, `{"model":"m"}{"x":1}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		req, err := parseChatRequest(data, 8)
		if err != nil {
			return
		}
		if len(req.Messages) == 0 || len(req.Messages) > 8 {
			t.Fatalf("accepted %d messages", len(req.Messages))
		}
		for _, m := range req.Messages {
			if m.Role != "system" && m.Role != "user" && m.Role != "assistant" {
				t.Fatalf("accepted role %q", m.Role)
			}
			if !utf8.ValidString(m.Content) {
				t.Fatalf("accepted invalid UTF-8 content %q", m.Content)
			}
		}
		out, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		again, err := parseChatRequest(out, 8)
		if err != nil {
			t.Fatalf("the canonical encoding is not accepted: %v\n%s", err, out)
		}
		if !reflect.DeepEqual(req, again) {
			t.Fatalf("round trip changed the request:\n%+v\n%+v", req, again)
		}
	})
}
