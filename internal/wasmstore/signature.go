package wasmstore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrSignature is returned when RAMPART_WASM_PUBKEY is configured and a module's detached .sig fails verification (A18).
var ErrSignature = errors.New("wasm module signature verification failed")

// ReadPublicKeyPEM loads an ECDSA (Cosign standard) or Ed25519 public key from a PEM file.
func ReadPublicKeyPEM(path string) (crypto.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("wasmstore: reading public key %s: %w", path, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, fmt.Errorf("wasmstore: %s does not contain a valid PEM block", path)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("wasmstore: parsing public key %s: %w", path, err)
	}
	switch pub.(type) {
	case *ecdsa.PublicKey, ed25519.PublicKey:
		return pub, nil
	default:
		return nil, fmt.Errorf("wasmstore: unsupported public key type %T (expected ECDSA or Ed25519)", pub)
	}
}

// VerifySignature checks a detached signature (raw bytes or base64-encoded, as produced by cosign sign-blob)
// against payload using an ECDSA or Ed25519 public key.
func VerifySignature(pub crypto.PublicKey, payload, sigBytes []byte) error {
	if pub == nil {
		return nil
	}
	sig := decodeSignatureBytes(sigBytes)
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(payload)
		if !ecdsa.VerifyASN1(k, digest[:], sig) {
			return fmt.Errorf("%w: ECDSA signature mismatch", ErrSignature)
		}
		return nil
	case ed25519.PublicKey:
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(k, payload, sig) {
			return fmt.Errorf("%w: Ed25519 signature mismatch", ErrSignature)
		}
		return nil
	default:
		return fmt.Errorf("%w: unsupported key type %T", ErrSignature, pub)
	}
}

func decodeSignatureBytes(raw []byte) []byte {
	trimmed := strings.TrimSpace(string(raw))
	if decoded, err := base64.StdEncoding.DecodeString(trimmed); err == nil && len(decoded) > 0 {
		return decoded
	}
	return raw
}
