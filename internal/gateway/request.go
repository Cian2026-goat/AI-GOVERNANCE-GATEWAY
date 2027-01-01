package gateway

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// message is one chat message. Only plain-text content is accepted: arrays of
// content parts (images, audio), tool calls and the tool role are not
// supported yet, because the scanner reads text.
type message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
	Name    string `json:"name,omitempty"`
}

// UnmarshalJSON decodes a message strictly. Go's default decoding would turn
// "content": null, or a missing content, into an empty string, and would
// ignore unknown fields inside a message (tool_calls, audio, ...) because the
// strictness of the outer decoder does not reach into nested decoders.
func (m *message) UnmarshalJSON(b []byte) error {
	var aux struct {
		Role    *string `json:"role"`
		Content *string `json:"content"`
		Name    *string `json:"name"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&aux); err != nil {
		return err
	}
	if aux.Role == nil || aux.Content == nil {
		return errors.New("role and content are required")
	}
	m.Role, m.Content = *aux.Role, *aux.Content
	if aux.Name != nil {
		m.Name = *aux.Name
	}
	return nil
}

// chatRequest holds the fields of /v1/chat/completions that the gateway
// supports. Any other field is refused rather than forwarded unread: an
// unknown field could carry text that was never scanned. The upstream
// receives a request re-encoded from this struct, never the client's bytes,
// so the gateway and the provider cannot disagree about what the request
// says (duplicate keys, odd encodings).
type chatRequest struct {
	Model            string    `json:"model"`
	Messages         []message `json:"messages"`
	Temperature      *float64  `json:"temperature,omitempty"`
	TopP             *float64  `json:"top_p,omitempty"`
	MaxTokens        *int      `json:"max_tokens,omitempty"`
	N                *int      `json:"n,omitempty"`
	PresencePenalty  *float64  `json:"presence_penalty,omitempty"`
	FrequencyPenalty *float64  `json:"frequency_penalty,omitempty"`
	Seed             *int64    `json:"seed,omitempty"`
	User             string    `json:"user,omitempty"`
}

// requestError is a problem with the request that is safe to show the
// client: its text is fixed by the gateway and never echoes client input.
type requestError struct{ msg string }

func (e *requestError) Error() string { return e.msg }

func bad(format string, args ...any) error {
	return &requestError{fmt.Sprintf(format, args...)}
}

const unsupportedFields = "the request is not valid JSON for this endpoint, or uses a field that is not supported " +
	"(supported: model, messages, temperature, top_p, max_tokens, n, presence_penalty, frequency_penalty, seed, user; " +
	"streaming, tools and non-text content are not supported)"

func parseChatRequest(body []byte, maxMessages int) (*chatRequest, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var req chatRequest
	if err := dec.Decode(&req); err != nil {
		return nil, bad("%s", unsupportedFields)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, bad("the request body must contain a single JSON object")
	}
	if err := req.validate(maxMessages); err != nil {
		return nil, err
	}
	return &req, nil
}

func inRange(v *float64, lo, hi float64) bool { return v == nil || (*v >= lo && *v <= hi) }

func (r *chatRequest) validate(maxMessages int) error {
	switch {
	case !simpleID(r.Model, 64, true):
		return bad("model must be 1 to 64 characters from A-Z, a-z, 0-9 and . _ : / -")
	case len(r.Messages) == 0:
		return bad("messages must not be empty")
	case len(r.Messages) > maxMessages:
		return bad("too many messages (at most %d)", maxMessages)
	case r.User != "" && !simpleID(r.User, 128, false):
		return bad("user must be 1 to 128 characters from A-Z, a-z, 0-9 and . _ : -")
	case !inRange(r.Temperature, 0, 2):
		return bad("temperature must be between 0 and 2")
	case !inRange(r.TopP, 0, 1):
		return bad("top_p must be between 0 and 1")
	case !inRange(r.PresencePenalty, -2, 2), !inRange(r.FrequencyPenalty, -2, 2):
		return bad("presence_penalty and frequency_penalty must be between -2 and 2")
	case r.MaxTokens != nil && (*r.MaxTokens < 1 || *r.MaxTokens > 1_000_000):
		return bad("max_tokens must be between 1 and 1000000")
	case r.N != nil && (*r.N < 1 || *r.N > 4):
		return bad("n must be between 1 and 4")
	}
	for _, m := range r.Messages {
		switch m.Role {
		case "system", "user", "assistant":
		default:
			return bad("message role must be system, user or assistant")
		}
		if m.Name != "" && !nameOK(m.Name) {
			return bad("message name must be 1 to 64 characters from A-Z, a-z, 0-9, _ and -")
		}
	}
	return nil
}

// simpleID accepts letters, digits and . _ : -, and optionally '/' (model
// names such as "org/model"). '@' is deliberately not allowed, so that an
// email address cannot travel in a field the scanner does not read.
func simpleID(s string, max int, slash bool) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9',
			c == '.', c == '_', c == ':', c == '-':
		case c == '/' && slash:
		default:
			return false
		}
	}
	return true
}

func nameOK(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}
