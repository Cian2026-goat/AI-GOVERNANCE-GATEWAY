// Package auth authenticates API clients by bearer key. The server stores
// only SHA-256 fingerprints of keys, never the keys themselves, so a leaked
// key file does not let anyone call the gateway.
package auth

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/Cian2026-goat/ai-governance-gateway/internal/policy"
)

const (
	// MaxKeyFileBytes bounds the key file.
	MaxKeyFileBytes = 256 << 10
	maxTokenBytes   = 256
	keyPrefix       = "aigw_"
)

type entry struct {
	client string
	sum    [sha256.Size]byte
}

// Authenticator checks bearer keys against a fixed set of clients.
type Authenticator struct {
	entries []entry
}

// ParseKeys reads a key file: one client per line, "CLIENT_ID SHA256_HEX".
// Blank lines and lines starting with '#' are ignored. Anything else that is
// malformed, and any duplicate client or key, is an error, and so is a file
// with no client: a gateway nobody can call is a configuration mistake.
func ParseKeys(data []byte) (*Authenticator, error) {
	if len(data) > MaxKeyFileBytes {
		return nil, fmt.Errorf("auth: key file larger than %d bytes", MaxKeyFileBytes)
	}
	a := &Authenticator{}
	seenClient := map[string]bool{}
	seenSum := map[[sha256.Size]byte]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 1024), 4096)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, fmt.Errorf("auth: line %d: expected \"CLIENT_ID SHA256_HEX\"", n)
		}
		client, hexSum := fields[0], fields[1]
		if !policy.ValidToken(client) {
			return nil, fmt.Errorf("auth: line %d: invalid client id: use 1 to 64 characters from a-z, 0-9, '-', '_' or '.'", n)
		}
		raw, err := hex.DecodeString(hexSum)
		if err != nil || len(raw) != sha256.Size || hexSum != strings.ToLower(hexSum) {
			return nil, fmt.Errorf("auth: line %d: key fingerprint must be 64 lower-case hex characters", n)
		}
		var e entry
		e.client = client
		copy(e.sum[:], raw)
		if seenClient[client] {
			return nil, fmt.Errorf("auth: line %d: duplicate client %q", n, client)
		}
		if seenSum[e.sum] {
			return nil, fmt.Errorf("auth: line %d: this key fingerprint is already used by another client", n)
		}
		seenClient[client], seenSum[e.sum] = true, true
		a.entries = append(a.entries, e)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("auth: %w", err)
	}
	if len(a.entries) == 0 {
		return nil, errors.New("auth: the key file lists no client")
	}
	return a, nil
}

// Clients returns the number of configured clients.
func (a *Authenticator) Clients() int { return len(a.entries) }

// Authenticate takes the value of an Authorization header and returns the
// client it identifies. Every configured fingerprint is compared in constant
// time, so the time taken does not reveal which client, if any, matched.
func (a *Authenticator) Authenticate(authorization string) (string, bool) {
	scheme, token, found := strings.Cut(authorization, " ")
	if !found || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	if token == "" || len(token) > maxTokenBytes {
		return "", false
	}
	sum := sha256.Sum256([]byte(token))
	client := ""
	matched := 0
	for _, e := range a.entries {
		if subtle.ConstantTimeCompare(sum[:], e.sum[:]) == 1 {
			client = e.client
			matched = 1
		}
	}
	return client, matched == 1
}

// NewKey creates a random API key for client and the key-file line that
// authorises it. The key is shown once and cannot be recovered from the line.
func NewKey(client string) (key, line string, err error) {
	if !policy.ValidToken(client) {
		return "", "", errors.New("auth: invalid client id: use 1 to 64 characters from a-z, 0-9, '-', '_' or '.'")
	}
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("auth: %w", err)
	}
	key = keyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	sum := sha256.Sum256([]byte(key))
	return key, client + " " + hex.EncodeToString(sum[:]), nil
}
