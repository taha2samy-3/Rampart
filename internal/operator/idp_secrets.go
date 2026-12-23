package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// SecretSealer seals a value with the server's key for a scope (a tenant, or uuid.Nil for the platform) and a name
// the ciphertext is bound to. EncryptingSecretStore is one.
type SecretSealer interface {
	Seal(scope uuid.UUID, name string, value []byte) ([]byte, error)
}

// Seal encrypts value as SaveSecretMaterial does, and returns it instead of storing it.
func (s *EncryptingSecretStore) Seal(scope uuid.UUID, name string, value []byte) ([]byte, error) {
	if s == nil || s.Cipher == nil {
		return nil, fmt.Errorf("no key to seal with")
	}
	return s.Cipher.Encrypt(scope, name, value)
}

// idpSecretFailure is why an identity provider's Secrets could not be read: the Ready condition's reason and message.
type idpSecretFailure struct{ reason, message string }

func (f *idpSecretFailure) Error() string { return f.message }

// sealIdPSecrets reads the Secrets an identity provider names, in namespace, checks them, and seals them for scope
// (D198). It returns nil when the provider names no Secret. A provider that names one and cannot have it fails: it is
// not stored with the secret missing, so no sign-in is attempted with an empty client secret or without its key.
func sealIdPSecrets(ctx context.Context, secrets SecretProvider, sealer SecretSealer, namespace string, scope uuid.UUID,
	name string, spec domain.IdentityProviderSpec, now time.Time) ([]byte, *idpSecretFailure) {
	var out domain.IdPSecrets
	needs := (spec.OIDC != nil && spec.OIDC.ClientSecretRef != nil) || (spec.SAML != nil && spec.SAML.SPKeyPairRef != nil) || spec.Provisioning.SCIM != nil
	if !needs {
		return nil, nil
	}
	if secrets == nil || sealer == nil {
		return nil, &idpSecretFailure{"SecretsUnavailable", "the provider names a Secret, but the operator runs without secret storage: set auth.session.keyFile"}
	}
	if namespace == "" {
		return nil, &idpSecretFailure{"SecretsUnavailable", "the provider names a Secret, but the operator does not know its own namespace (operator.namespace or POD_NAMESPACE)"}
	}
	read := func(secret, key string) (string, *idpSecretFailure) {
		raw, err := secrets.GetSecret(ctx, namespace, secret, key)
		if err != nil {
			return "", &idpSecretFailure{"SecretNotFound", fmt.Sprintf("Secret %s/%s, key %q: %v", namespace, secret, key, err)}
		}
		return string(raw), nil
	}
	if spec.OIDC != nil && spec.OIDC.ClientSecretRef != nil {
		ref := spec.OIDC.ClientSecretRef
		if strings.TrimSpace(ref.Name) == "" || strings.TrimSpace(ref.Key) == "" {
			return nil, &idpSecretFailure{"InvalidSpec", "oidc.clientSecretRef needs name and key"}
		}
		v, f := read(ref.Name, ref.Key)
		if f != nil {
			return nil, f
		}
		// A Secret made with kubectl create secret --from-file keeps the file's last newline: no client secret ends in one.
		v = strings.TrimRight(v, "\r\n")
		if v == "" {
			return nil, &idpSecretFailure{"SecretEmpty", fmt.Sprintf("Secret %s/%s, key %q, is empty", namespace, ref.Name, ref.Key)}
		}
		out.ClientSecret = v
	}
	if spec.SAML != nil && spec.SAML.SPKeyPairRef != nil {
		ref := spec.SAML.SPKeyPairRef
		if strings.TrimSpace(ref.Name) == "" {
			return nil, &idpSecretFailure{"InvalidSpec", "saml.spKeyPairRef needs a name"}
		}
		cert, f := read(ref.Name, "tls.crt")
		if f != nil {
			return nil, f
		}
		key, f := read(ref.Name, "tls.key")
		if f != nil {
			return nil, f
		}
		if _, _, err := domain.ParseSPKeyPair(cert, key, now); err != nil {
			return nil, &idpSecretFailure{"InvalidKeyPair", fmt.Sprintf("Secret %s/%s: %v", namespace, ref.Name, err)}
		}
		out.SPCertPEM, out.SPKeyPEM = cert, key
	}
	if spec.Provisioning.SCIM != nil {
		ref := spec.Provisioning.SCIM.TokenSecretRef
		v, f := read(ref.Name, ref.Key)
		if f != nil {
			return nil, f
		}
		v = strings.TrimSpace(v)
		if len(v) < domain.MinSCIMTokenLength {
			return nil, &idpSecretFailure{"SCIMTokenTooShort", fmt.Sprintf("Secret %s/%s, key %q: a SCIM token has at least %d characters, for example from: openssl rand -hex 32", namespace, ref.Name, ref.Key, domain.MinSCIMTokenLength)}
		}
		out.SCIMToken = v
	}
	plain, err := json.Marshal(out)
	if err != nil {
		return nil, &idpSecretFailure{"SecretSyncFailed", err.Error()}
	}
	sealed, err := sealer.Seal(scope, domain.IdPSecretsName(name), plain)
	if err != nil {
		return nil, &idpSecretFailure{"SecretSyncFailed", "sealing: " + err.Error()}
	}
	return sealed, nil
}
