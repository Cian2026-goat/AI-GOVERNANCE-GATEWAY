package audit

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
)

const checkpointDomain = "aigw-audit-checkpoint-v1\n"

// Checkpoint is a signed statement "the log had this head at this time". It
// is meant to be published outside the gateway host: it is what makes
// truncation or a full rewrite of the log detectable.
type Checkpoint struct {
	V     int    `json:"v"`
	KeyID string `json:"key_id"`
	Seq   uint64 `json:"seq"`
	Hash  string `json:"hash"`
	TS    string `json:"ts"`
	Sig   string `json:"sig,omitempty"`
}

// KeyID identifies a public key: the first 16 hex characters of its SHA-256.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:])[:16]
}

// message is what gets signed: a domain prefix, so that a signature made for
// another purpose with the same key cannot be replayed as a checkpoint, then
// the canonical encoding without the signature.
func (c Checkpoint) message() ([]byte, error) {
	c.Sig = ""
	body, err := encode(c)
	if err != nil {
		return nil, err
	}
	return append([]byte(checkpointDomain), body...), nil
}

func signCheckpoint(priv ed25519.PrivateKey, seq uint64, hash, ts string) (Checkpoint, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return Checkpoint{}, errors.New("audit: invalid signing key")
	}
	c := Checkpoint{
		V:     SchemaVersion,
		KeyID: KeyID(priv.Public().(ed25519.PublicKey)),
		Seq:   seq,
		Hash:  hash,
		TS:    ts,
	}
	msg, err := c.message()
	if err != nil {
		return Checkpoint{}, err
	}
	c.Sig = hex.EncodeToString(ed25519.Sign(priv, msg))
	return c, nil
}

// EncodeCheckpoint returns the canonical line for c, without a newline.
func EncodeCheckpoint(c Checkpoint) ([]byte, error) { return encode(c) }

// verifyCheckpointLine parses one checkpoint line strictly and checks its
// signature against pub.
func verifyCheckpointLine(line []byte, pub ed25519.PublicKey) (Checkpoint, error) {
	var c Checkpoint
	if err := decodeStrict(line, &c); err != nil {
		return c, err
	}
	canon, err := encode(c)
	if err != nil || !bytes.Equal(canon, line) {
		return c, errors.New("not in canonical form (do not edit or reformat checkpoints)")
	}
	switch {
	case c.V != SchemaVersion:
		return c, fmt.Errorf("unsupported checkpoint version %d", c.V)
	case c.Seq < 1:
		return c, errors.New("seq must be at least 1")
	case !isHex(c.Hash, 64):
		return c, errors.New("hash must be 64 lower-case hex characters")
	case !validTS(c.TS):
		return c, fmt.Errorf("ts must have the form %s", tsLayout)
	case !isHex(c.Sig, 2*ed25519.SignatureSize):
		return c, errors.New("sig must be lower-case hex of an Ed25519 signature")
	case c.KeyID != KeyID(pub):
		return c, fmt.Errorf("signed by key %s, not by the key being verified against (%s)", c.KeyID, KeyID(pub))
	}
	sig, _ := hex.DecodeString(c.Sig)
	msg, err := c.message()
	if err != nil {
		return c, err
	}
	if !ed25519.Verify(pub, msg, sig) {
		return c, errors.New("signature is invalid")
	}
	return c, nil
}

func decodeStrict(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("malformed JSON: %w", err)
	}
	if dec.More() {
		return errors.New("trailing data after the JSON object")
	}
	return nil
}

// GenerateKey creates an Ed25519 signing key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePrivateKeyPEM encodes priv as PKCS #8, readable by OpenSSL.
func EncodePrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParsePrivateKeyPEM is the inverse of EncodePrivateKeyPEM.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("audit: not a PEM PRIVATE KEY")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	priv, ok := k.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("audit: not an Ed25519 private key")
	}
	return priv, nil
}

// EncodePublicKeyPEM encodes pub as PKIX, readable by OpenSSL.
func EncodePublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// ParsePublicKeyPEM is the inverse of EncodePublicKeyPEM.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("audit: not a PEM PUBLIC KEY")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("audit: %w", err)
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("audit: not an Ed25519 public key")
	}
	return pub, nil
}
