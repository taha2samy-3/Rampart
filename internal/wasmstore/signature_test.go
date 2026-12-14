package wasmstore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestStoreSignatureVerification_ECDSA_CosignStyle(t *testing.T) {
	dir := t.TempDir()
	wasmBytes := []byte("\x00asm\x01\x00\x00\x00test-module")
	modPath := filepath.Join(dir, "trivy", "parser.wasm")
	if err := os.MkdirAll(filepath.Dir(modPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modPath, wasmBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPath := filepath.Join(dir, "cosign.pub")
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	pub, err := ReadPublicKeyPEM(pubPath)
	if err != nil {
		t.Fatalf("ReadPublicKeyPEM: %v", err)
	}

	digest := sha256.Sum256(wasmBytes)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(modPath+".sig", []byte(base64.StdEncoding.EncodeToString(sig)), 0o644); err != nil {
		t.Fatal(err)
	}

	st := &Store{Dir: dir, Digests: map[string]string{"trivy": Digest(wasmBytes)}, PublicKey: pub}
	got, _, err := st.Load("trivy")
	if err != nil {
		t.Fatalf("expected valid signed module to load, got: %v", err)
	}
	if len(got) != len(wasmBytes) {
		t.Fatalf("unexpected module length: %d", len(got))
	}

	// Tampering with signature must fail with ErrSignature.
	if err := os.WriteFile(modPath+".sig", []byte("AAAA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.Load("trivy"); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected ErrSignature for bad sig, got: %v", err)
	}

	// Missing signature file must fail with ErrSignature.
	_ = os.Remove(modPath + ".sig")
	if _, _, err := st.Load("trivy"); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected ErrSignature for missing sig, got: %v", err)
	}
}

func TestVerifySignature_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("\x00asm\x01\x00\x00\x00ed25519")
	sig := ed25519.Sign(priv, payload)
	if err := VerifySignature(pub, payload, sig); err != nil {
		t.Fatalf("expected valid Ed25519 sig, got: %v", err)
	}
	if err := VerifySignature(pub, append(payload, 'x'), sig); !errors.Is(err, ErrSignature) {
		t.Fatalf("expected ErrSignature on tampered payload, got: %v", err)
	}
}
