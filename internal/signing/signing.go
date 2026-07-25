// Package signing provides the Ed25519 primitives shared by the management
// server (which signs configuration pushed to clients) and the control client
// (which verifies it). Keys are base64-encoded, matching the format emitted by
// `agentguard update-keygen`, and signatures are computed over the SHA-256
// digest of the payload — the same scheme the auto-updater uses for artifacts.
package signing

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

// ParsePrivateKey decodes a base64 Ed25519 private key.
func ParsePrivateKey(b64 string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("private key must be %d bytes, got %d", ed25519.PrivateKeySize, len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}

// ParsePublicKey decodes a base64 Ed25519 public key.
func ParsePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes, got %d", ed25519.PublicKeySize, len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// Sign returns the base64 Ed25519 signature over SHA-256(data).
func Sign(priv ed25519.PrivateKey, data []byte) string {
	sum := sha256.Sum256(data)
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, sum[:]))
}

// Verify reports whether sigB64 is a valid signature over SHA-256(data) under
// pub.
func Verify(pub ed25519.PublicKey, data []byte, sigB64 string) bool {
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigB64))
	if err != nil {
		return false
	}
	sum := sha256.Sum256(data)
	return ed25519.Verify(pub, sum[:], sig)
}
