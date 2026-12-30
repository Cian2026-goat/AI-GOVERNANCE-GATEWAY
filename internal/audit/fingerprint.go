package audit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// MinFingerprintKeyBytes is the shortest accepted fingerprint key.
const MinFingerprintKeyBytes = 16

// Fingerprint returns a keyed fingerprint (HMAC-SHA256, hex) of content, for
// the input_mac field. The key keeps short or guessable inputs from being
// recovered by hashing candidates (ADR 0005). Content itself is never logged.
func Fingerprint(key, content []byte) (string, error) {
	if len(key) < MinFingerprintKeyBytes {
		return "", errors.New("audit: fingerprint key must be at least 16 bytes")
	}
	m := hmac.New(sha256.New, key)
	m.Write(content)
	return hex.EncodeToString(m.Sum(nil)), nil
}
