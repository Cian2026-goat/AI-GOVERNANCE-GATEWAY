// Package gateway is the HTTP proxy that ties the pieces together
// (ADR 0010): it authenticates the client, validates and scans the request,
// asks the policy engine for a decision, records it in the audit log, and
// only then forwards (possibly redacted) text to the provider.
//
// Every failure on that path blocks the request (ADR 0001, 0006).
package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/audit"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/config"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/detect"
	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

const (
	maxUpstreamResponse = 8 << 20
	rateWindow          = time.Minute

	// Reasons recorded in the audit log when the gateway acts for a reason
	// other than a rule.
	reasonShadow      = "shadow-mode"
	reasonApproval    = "approval-not-implemented"
	reasonInvalid     = "invalid-request"
	reasonMediaType   = "unsupported-media-type"
	reasonTooBig      = "body-too-large"
	reasonEncoding    = "invalid-encoding"
	reasonScanTooBig  = "scan-too-large"
	reasonScanFailed  = "scan-failed"
	reasonUpstreamErr = "upstream-error"
)

// Scanner finds sensitive data in text. *detect.Scanner implements it.
type Scanner interface {
	Scan(input string) (*detect.Result, error)
}

// AuditLog records decisions. *audit.Log implements it.
type AuditLog interface {
	Append(r audit.Record) (audit.Entry, error)
}

// Authenticator maps an Authorization header to a client.
type Authenticator interface {
	Authenticate(authorization string) (client string, ok bool)
}

// Options holds everything a Gateway needs. All fields except HTTPClient,
// Now, Logf and AllowInsecureUpstream are required.
type Options struct {
	Config  *config.Config
	Engine  *policy.Engine
	Scanner Scanner
	Audit   AuditLog
	Auth    Authenticator

	// Upstream is the provider's chat completions URL. Its host must be in the
	// configuration's egress allowlist, and it must use https.
	Upstream    string
	UpstreamKey string // the gateway's own credential at the provider
	// MACKey keys the input fingerprints in the audit log (ADR 0005).
	MACKey []byte

	// AllowInsecureUpstream permits an http:// upstream. For local
	// development and tests only.
	AllowInsecureUpstream bool

	HTTPClient *http.Client
	Now        func() time.Time
	Logf       func(format string, args ...any)
}

// Gateway serves the proxy. It is safe for concurrent use.
type Gateway struct {
	cfg      *config.Config
	engine   *policy.Engine
	scanner  Scanner
	audit    AuditLog
	auth     Authenticator
	upstream string
	key      string
	macKey   []byte
	client   *http.Client
	limiter  *limiter
	routes   map[string]config.Mode
	timeout  time.Duration
	logf     func(format string, args ...any)
}

// New checks the options and returns a Gateway. It fails, rather than
// starting in a weaker state, on anything it cannot vouch for.
func New(o Options) (*Gateway, error) {
	switch {
	case o.Config == nil || o.Engine == nil:
		return nil, errors.New("gateway: configuration and policy engine are required")
	case o.Scanner == nil || o.Audit == nil || o.Auth == nil:
		return nil, errors.New("gateway: scanner, audit log and authenticator are required")
	case o.UpstreamKey == "":
		return nil, errors.New("gateway: the upstream API key is required")
	case len(o.MACKey) < audit.MinFingerprintKeyBytes:
		return nil, fmt.Errorf("gateway: the audit fingerprint key must be at least %d bytes", audit.MinFingerprintKeyBytes)
	case strings.ContainsAny(o.UpstreamKey, "\r\n"):
		return nil, errors.New("gateway: the upstream API key contains a line break")
	}
	u, err := url.Parse(o.Upstream)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("gateway: invalid upstream URL")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && o.AllowInsecureUpstream) {
		return nil, errors.New("gateway: the upstream URL must use https")
	}
	allowed := false
	for _, h := range o.Config.Egress.AllowedHosts {
		if h == strings.ToLower(u.Hostname()) {
			allowed = true
		}
	}
	if !allowed {
		return nil, fmt.Errorf("gateway: upstream host %q is not in the egress allowlist of the policy file", u.Hostname())
	}

	g := &Gateway{
		cfg: o.Config, engine: o.Engine, scanner: o.Scanner, audit: o.Audit, auth: o.Auth,
		upstream: u.String(), key: o.UpstreamKey, macKey: append([]byte(nil), o.MACKey...),
		routes:  map[string]config.Mode{},
		timeout: time.Duration(o.Config.Limits.UpstreamTimeoutSeconds) * time.Second,
		logf:    o.Logf,
	}
	if g.logf == nil {
		g.logf = log.Printf
	}
	for _, r := range o.Config.Routes {
		g.routes[r.Match] = r.Mode
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	g.limiter = newLimiter(o.Config.Limits.RatePerClientPerMinute, rateWindow, now)

	if o.HTTPClient != nil {
		c := *o.HTTPClient
		g.client = &c
	} else {
		g.client = &http.Client{Transport: &http.Transport{
			Proxy:                 nil,
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: g.timeout,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       60 * time.Second,
		}}
	}
	// Never follow a redirect: it would send the request to a host that is
	// not in the egress allowlist.
	g.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return g, nil
}

// Handler returns the HTTP handler.
func (g *Gateway) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				g.logf("panic while handling %s %s: %v", r.Method, r.URL.Path, rec)
				writeError(w, "", http.StatusInternalServerError, "internal_error", "internal error")
			}
		}()
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		switch {
		case r.URL.Path == "/healthz":
			if r.Method != http.MethodGet {
				writeError(w, "", http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "ok\n")
		default:
			mode, ok := g.routes[r.URL.Path]
			if !ok {
				writeError(w, "", http.StatusNotFound, "not_found", "not found")
				return
			}
			if r.Method != http.MethodPost {
				w.Header().Set("Allow", http.MethodPost)
				writeError(w, "", http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed")
				return
			}
			g.chat(w, r, r.URL.Path, mode)
		}
	})
}

func newRequestID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "req-" + hex.EncodeToString(b[:]), nil
}

func writeError(w http.ResponseWriter, reqID string, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	if reqID != "" {
		w.Header().Set("X-Request-ID", reqID)
	}
	w.WriteHeader(status)
	body := map[string]any{"error": map[string]string{
		"message": msg, "type": "gateway_error", "code": code, "request_id": reqID,
	}}
	_ = json.NewEncoder(w).Encode(body)
}

// fingerprint returns the keyed fingerprint of the request's messages, with
// each field length-prefixed so that different requests cannot collide by
// shifting text between fields.
func (g *Gateway) fingerprint(msgs []message) (string, error) {
	var buf bytes.Buffer
	var n [8]byte
	for _, m := range msgs {
		for _, s := range []string{m.Role, m.Name, m.Content} {
			binary.BigEndian.PutUint64(n[:], uint64(len(s)))
			buf.Write(n[:])
			buf.WriteString(s)
		}
	}
	return audit.Fingerprint(g.macKey, buf.Bytes())
}

func (g *Gateway) chat(w http.ResponseWriter, r *http.Request, route string, mode config.Mode) {
	reqID, err := newRequestID()
	if err != nil {
		g.logf("cannot create a request id: %v", err)
		writeError(w, "", http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	w.Header().Set("X-Request-ID", reqID)

	client, ok := g.auth.Authenticate(r.Header.Get("Authorization"))
	if !ok || client == "" {
		// Not written to the audit log: anonymous traffic must not be able
		// to fill it. The operational log keeps a count.
		g.logf("%s authentication failed", reqID)
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, reqID, http.StatusUnauthorized, "unauthorized", "missing or invalid API key")
		return
	}
	if ok, wait := g.limiter.allow(client); !ok {
		g.logf("%s client=%s rate limited", reqID, client)
		secs := int(wait/time.Second) + 1
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeError(w, reqID, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded")
		return
	}

	// From here on every outcome is recorded before the client is answered.
	base := audit.Record{
		CorrID: reqID, Client: client, Route: route, Phase: audit.PhaseRequest,
		PolicyName: g.engine.PolicyName(), PolicyDigest: g.engine.PolicyDigest(),
		Rules: []string{}, Entities: map[string]int{},
	}
	record := func(rec audit.Record) bool {
		if _, err := g.audit.Append(rec); err != nil {
			g.logf("%s client=%s audit log write failed, request blocked: %v", reqID, client, err)
			writeError(w, reqID, http.StatusServiceUnavailable, "audit_unavailable",
				"the request was blocked because it could not be recorded")
			return false
		}
		return true
	}
	reject := func(status int, code, msg, reason string) {
		rec := base
		rec.Decision, rec.Reason = policy.Block, reason
		if record(rec) {
			writeError(w, reqID, status, code, msg)
		}
	}

	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		reject(http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json", reasonMediaType)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, g.cfg.Limits.MaxRequestBytes))
	if err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			reject(http.StatusRequestEntityTooLarge, "body_too_large", "request body too large", reasonTooBig)
		} else {
			reject(http.StatusBadRequest, "invalid_request", "the request body could not be read", reasonInvalid)
		}
		return
	}
	if !utf8.Valid(body) {
		// Go's JSON decoder would replace invalid bytes with U+FFFD, so the
		// provider would receive text the client never sent.
		reject(http.StatusBadRequest, "invalid_encoding", "the request body is not valid UTF-8", reasonEncoding)
		return
	}
	req, err := parseChatRequest(body, g.cfg.Limits.MaxMessages)
	if err != nil {
		var re *requestError
		msg := "invalid request"
		if errors.As(err, &re) {
			msg = re.msg
		}
		reject(http.StatusBadRequest, "invalid_request", msg, reasonInvalid)
		return
	}

	// Scan every message. Assistant messages repeat earlier model output,
	// which may carry content from documents or tools, so they are untrusted.
	var dets []policy.Detection
	results := make([]*detect.Result, len(req.Messages))
	offsets := make([]int, len(req.Messages))
	entities := map[string]int{}
	for i, m := range req.Messages {
		res, err := g.scan(m.Content)
		if err != nil {
			switch {
			case errors.Is(err, detect.ErrInvalidUTF8):
				reject(http.StatusBadRequest, "invalid_encoding", "message content is not valid UTF-8", reasonEncoding)
			case errors.Is(err, detect.ErrTooLarge):
				reject(http.StatusUnprocessableEntity, "unscannable",
					"the content is too large or too complex to be checked, so it was blocked", reasonScanTooBig)
			default:
				g.logf("%s client=%s scanner failed: %v", reqID, client, err)
				reject(http.StatusInternalServerError, "scan_failed", "the content could not be checked, so it was blocked", reasonScanFailed)
			}
			return
		}
		trust := policy.TrustTrusted
		if m.Role == "assistant" {
			trust = policy.TrustUntrusted
		}
		results[i], offsets[i] = res, len(dets)
		dets = append(dets, res.Detections(trust)...)
		for typ, n := range res.Entities() {
			entities[typ] += n
		}
	}

	decision := g.engine.Evaluate(dets)
	mac, err := g.fingerprint(req.Messages)
	if err != nil {
		g.logf("%s client=%s fingerprint failed: %v", reqID, client, err)
		reject(http.StatusInternalServerError, "internal_error", "internal error", reasonScanFailed)
		return
	}
	rec := base
	rec.Decision, rec.Entities, rec.InputMAC = decision.Decision, entities, mac
	if decision.MatchedRules != nil {
		rec.Rules = decision.MatchedRules
	}
	enforce := mode == config.ModeEnforce
	switch {
	case !enforce && decision.Decision != policy.Allow:
		rec.Reason = reasonShadow
	case enforce && decision.Decision == policy.RequireApproval:
		rec.Reason = reasonApproval
	}
	if !record(rec) {
		return
	}

	if enforce {
		switch decision.Decision {
		case policy.Block:
			writeError(w, reqID, http.StatusForbidden, "blocked", "the request was blocked by policy")
			return
		case policy.RequireApproval:
			writeError(w, reqID, http.StatusForbidden, "approval_unavailable",
				"the request needs human approval, which is not available yet, so it was blocked")
			return
		case policy.Redact:
			masked := map[int]bool{}
			for _, i := range decision.Redact {
				masked[i] = true
			}
			for i := range req.Messages {
				off := offsets[i]
				req.Messages[i].Content = results[i].RedactedWhere(func(j int) bool { return masked[off+j] })
			}
		}
	}
	g.forward(w, r, reqID, client, req)
}

// scan runs the scanner and turns a panic into an error: a scanner that
// crashes must block the request, not take the process down.
func (g *Gateway) scan(text string) (res *detect.Result, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			res, err = nil, fmt.Errorf("scanner panic: %v", rec)
		}
	}()
	return g.scanner.Scan(text)
}

func (g *Gateway) forward(w http.ResponseWriter, r *http.Request, reqID, client string, req *chatRequest) {
	payload, err := json.Marshal(req)
	if err != nil {
		g.logf("%s client=%s cannot encode the request: %v", reqID, client, err)
		writeError(w, reqID, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), g.timeout)
	defer cancel()
	up, err := http.NewRequestWithContext(ctx, http.MethodPost, g.upstream, bytes.NewReader(payload))
	if err != nil {
		writeError(w, reqID, http.StatusInternalServerError, "internal_error", "internal error")
		return
	}
	// Nothing from the client's request is copied except the body we built.
	up.Header.Set("Content-Type", "application/json")
	up.Header.Set("Accept", "application/json")
	up.Header.Set("Authorization", "Bearer "+g.key)
	up.Header.Set("User-Agent", "ai-governance-gateway")

	resp, err := g.client.Do(up)
	if err != nil {
		g.logf("%s client=%s upstream error: %v", reqID, client, redactErr(err, g.key))
		if isTimeout(ctx, err) {
			writeError(w, reqID, http.StatusGatewayTimeout, "upstream_timeout", "the provider did not answer in time")
		} else {
			writeError(w, reqID, http.StatusBadGateway, "upstream_error", "the provider could not be reached")
		}
		return
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpstreamResponse+1))
	switch {
	case err != nil:
		g.logf("%s client=%s reading the provider's answer failed: %v", reqID, client, redactErr(err, g.key))
		if isTimeout(ctx, err) {
			writeError(w, reqID, http.StatusGatewayTimeout, "upstream_timeout", "the provider did not answer in time")
		} else {
			writeError(w, reqID, http.StatusBadGateway, "upstream_error", "the provider's answer could not be read")
		}
		return
	case len(data) > maxUpstreamResponse:
		writeError(w, reqID, http.StatusBadGateway, "upstream_error", "the provider's answer was too large")
		return
	case resp.StatusCode >= 300 && resp.StatusCode < 400, resp.StatusCode >= 500:
		g.logf("%s client=%s provider answered %d", reqID, client, resp.StatusCode)
		writeError(w, reqID, http.StatusBadGateway, "upstream_error", "the provider returned an error")
		return
	}
	// The provider's answer is passed through unchanged: filtering responses
	// is planned (ADR 0010).
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(data)
}

// redactErr removes the upstream key from an error text, in case a library
// ever includes request headers in one.
func redactErr(err error, secret string) string {
	return strings.ReplaceAll(err.Error(), secret, "[REDACTED]")
}

// isTimeout reports whether err, or the request's own deadline, is a timeout.
// Two timers can expire together (the request context and the transport's
// wait for response headers), so both must be recognised.
func isTimeout(ctx context.Context, err error) bool {
	var ne net.Error
	return errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(ctx.Err(), context.DeadlineExceeded) ||
		(errors.As(err, &ne) && ne.Timeout())
}
