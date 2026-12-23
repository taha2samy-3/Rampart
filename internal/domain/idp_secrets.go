package domain

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// IdPSecrets is what an identity provider's Kubernetes Secrets hold (D198). The operator reads them, seals them with
// the server's key, and stores the result with the provider; the server opens it when someone signs in. Nothing in it
// is written to PostgreSQL readable, or returned by the API.
type IdPSecrets struct {
	// ClientSecret is the OIDC client secret (spec.oidc.clientSecretRef).
	ClientSecret string `json:"client_secret,omitempty"`
	// SPCertPEM and SPKeyPEM are the SAML service provider's key pair (spec.saml.spKeyPairRef, a kubernetes.io/tls
	// Secret): the key signs AuthnRequests and LogoutRequests and decrypts encrypted assertions.
	SPCertPEM string `json:"sp_cert,omitempty"`
	SPKeyPEM  string `json:"sp_key,omitempty"`
	// SCIMToken is what the provider sends to change people and groups (spec.provisioning.scim.tokenSecretRef, D235).
	SCIMToken string `json:"scim_token,omitempty"`
}

// Empty is true when the provider has no secret at all.
func (s IdPSecrets) Empty() bool {
	return s.ClientSecret == "" && s.SPCertPEM == "" && s.SPKeyPEM == "" && s.SCIMToken == ""
}

// IdPSecretsName is the name the sealed secrets are bound to: the ciphertext of one provider cannot be moved to
// another, or from a tenant's provider to a cluster-wide one, and still open.
func IdPSecretsName(name string) string { return "identity-provider/" + name }

// IdPSecretsScope is the key the secrets are sealed with: the tenant's, or uuid.Nil (the platform's) for a
// ClusterIdentityProvider.
func IdPSecretsScope(tenantID *uuid.UUID) uuid.UUID {
	if tenantID == nil {
		return uuid.Nil
	}
	return *tenantID
}

// ParseSPKeyPair checks a SAML service provider's key pair: PEM, a certificate valid now, an RSA key of at least 2048
// bits (what SAML XML signatures and XML encryption with RSA-OAEP need), and a key that belongs to the certificate.
func ParseSPKeyPair(certPEM, keyPEM string, now time.Time) (*x509.Certificate, crypto.Signer, error) {
	if strings.TrimSpace(certPEM) == "" || strings.TrimSpace(keyPEM) == "" {
		return nil, nil, errors.New("the key pair needs both tls.crt and tls.key")
	}
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, nil, fmt.Errorf("the key pair cannot be read: %w", err)
	}
	cert, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return nil, nil, fmt.Errorf("the certificate cannot be read: %w", err)
	}
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, nil, fmt.Errorf("the certificate is valid from %s to %s, not now", cert.NotBefore.UTC().Format(time.RFC3339), cert.NotAfter.UTC().Format(time.RFC3339))
	}
	switch k := pair.PrivateKey.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, nil, fmt.Errorf("the RSA key has %d bits; at least 2048 are needed", k.N.BitLen())
		}
		return cert, k, nil
	case *ecdsa.PrivateKey:
		return nil, nil, errors.New("the key is ECDSA: SAML assertions are encrypted to RSA keys (RSA-OAEP), so the key pair must be RSA")
	default:
		return nil, nil, fmt.Errorf("the key is a %T; an RSA key is needed", pair.PrivateKey)
	}
}
