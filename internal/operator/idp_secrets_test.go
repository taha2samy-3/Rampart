package operator_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
	"rampart/internal/secrets"
)

// selfSigned makes a PEM key pair: kind "rsa2048", "rsa1024" or "ecdsa", valid from nb to na.
func selfSigned(t *testing.T, kind string, nb, na time.Time) (certPEM, keyPEM string) {
	t.Helper()
	var pub, priv any
	switch kind {
	case "rsa2048", "rsa1024":
		bits := 2048
		if kind == "rsa1024" {
			bits = 1024
		}
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	case "ecdsa":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "rampart-sp"}, NotBefore: nb, NotAfter: na}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}))
}

type idpEnv struct {
	ctx     context.Context
	store   *apply.MemoryConfigStore
	secrets *operator.MockSecretProvider
	cipher  *secrets.Cipher
	op      *operator.Operator
	tenant  uuid.UUID
}

// memSecrets keeps secret material in memory; it is the store the encrypting store wraps.
type memSecrets struct{}

func (memSecrets) SaveSecretMaterial(context.Context, uuid.UUID, string, []byte) error { return nil }
func (memSecrets) DeleteSecretMaterialPrefix(context.Context, uuid.UUID, string) error { return nil }

func newIdPEnv(t *testing.T, withStorage bool) *idpEnv {
	t.Helper()
	e := &idpEnv{ctx: context.Background(), store: apply.NewMemoryConfigStore(), secrets: operator.NewMockSecretProvider()}
	c, err := secrets.NewCipher(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.cipher = c
	if withStorage {
		e.op = operator.NewOperator(e.store, e.secrets, &operator.EncryptingSecretStore{Inner: memSecrets{}, Cipher: c}, nil)
	} else {
		e.op = operator.NewOperator(e.store, nil, nil, nil)
	}
	e.op.SetOwnNamespace("rampart-system")
	if _, err := e.op.ReconcileTenant(e.ctx, &operator.TenantCR{Metadata: operator.Metadata{Name: "fintech"}, Spec: operator.TenantSpec{Namespaces: []string{"payments"}}}); err != nil {
		t.Fatal(err)
	}
	tn, _ := e.store.GetTenantBySlug(e.ctx, "fintech")
	e.tenant = tn.ID
	return e
}

func oidcCR(name, ns string, ref *domain.SecretKeyRef) *operator.IdentityProviderCR {
	return &operator.IdentityProviderCR{
		Metadata: operator.Metadata{Name: name, Namespace: ns, Generation: 1},
		Spec: domain.IdentityProviderSpec{Type: "oidc", OIDC: &domain.IdPOIDCConfig{
			Issuer: "https://idp.example.com", ClientID: "rampart", ClientSecretRef: ref,
		}},
	}
}

func samlSpec(ref string) domain.IdentityProviderSpec {
	return domain.IdentityProviderSpec{Type: "saml", SAML: &domain.IdPSAMLConfig{
		MetadataURL: "https://idp.example.com/metadata", SPKeyPairRef: &domain.SecretNameRef{Name: ref},
	}}
}

// open opens a stored provider's secrets as the server does.
func (e *idpEnv) open(t *testing.T, scope uuid.UUID, idp *domain.IdentityProvider) domain.IdPSecrets {
	t.Helper()
	plain, err := e.cipher.Decrypt(scope, domain.IdPSecretsName(idp.Name), idp.SealedSecrets)
	if err != nil {
		t.Fatalf("the sealed secrets do not open: %v", err)
	}
	var s domain.IdPSecrets
	if err := json.Unmarshal(plain, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// idpReady returns the Ready condition of a reconcile: idpReady(t)(op.ReconcileIdentityProvider(...)).
func idpReady(t *testing.T) func(*operator.IdentityProviderStatus, error) *operator.Condition {
	return func(st *operator.IdentityProviderStatus, err error) *operator.Condition { return readyOf(t, st, err) }
}

func readyOf(t *testing.T, st *operator.IdentityProviderStatus, err error) *operator.Condition {
	t.Helper()
	if err != nil {
		t.Fatalf("reconcile error: %v", err)
	}
	c := st.GetCondition("Ready")
	if c == nil {
		t.Fatal("no Ready condition")
	}
	return c
}

func TestIdentityProviderSecretsAreSealed(t *testing.T) {
	e := newIdPEnv(t, true)
	e.secrets.Secrets["payments/okta-oidc:client-secret"] = []byte("s3cr3t-value\n") // kubectl --from-file keeps the newline

	cr := oidcCR("okta", "payments", &domain.SecretKeyRef{Name: "okta-oidc", Key: "client-secret"})
	cr.Spec.OIDC.ClientSecret = "inline-must-not-be-kept"
	if c := idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, cr)); c.Status != "True" {
		t.Fatalf("want Ready, got %+v", c)
	}
	idp, _ := e.store.GetIdentityProvider(e.ctx, &e.tenant, "okta")
	if idp == nil || len(idp.SealedSecrets) == 0 {
		t.Fatal("the provider was stored without its sealed secrets")
	}
	if idp.Spec.OIDC.ClientSecret != "" {
		t.Errorf("a readable client secret was stored in the spec: %q", idp.Spec.OIDC.ClientSecret)
	}
	if bytes.Contains(idp.SealedSecrets, []byte("s3cr3t")) {
		t.Error("the sealed secrets hold the plaintext")
	}
	if got := e.open(t, e.tenant, idp).ClientSecret; got != "s3cr3t-value" {
		t.Errorf("opened client secret %q, want the value without its newline", got)
	}
	// Bound to the tenant and the provider's name: another scope or name does not open it.
	if _, err := e.cipher.Decrypt(uuid.New(), domain.IdPSecretsName("okta"), idp.SealedSecrets); err == nil {
		t.Error("the secrets opened for another tenant")
	}
	if _, err := e.cipher.Decrypt(e.tenant, domain.IdPSecretsName("other"), idp.SealedSecrets); err == nil {
		t.Error("the secrets opened under another provider's name")
	}
	if _, err := e.cipher.Decrypt(uuid.Nil, domain.IdPSecretsName("okta"), idp.SealedSecrets); err == nil {
		t.Error("a tenant's secrets opened with the platform's key")
	}

	// Rotation: a new value in the Secret is sealed on the next reconcile.
	e.secrets.Secrets["payments/okta-oidc:client-secret"] = []byte("rotated")
	idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, cr))
	idp, _ = e.store.GetIdentityProvider(e.ctx, &e.tenant, "okta")
	if got := e.open(t, e.tenant, idp).ClientSecret; got != "rotated" {
		t.Errorf("after rotation got %q", got)
	}

	// A provider without any Secret stores none.
	plain := oidcCR("public-client", "payments", nil)
	if c := idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, plain)); c.Status != "True" {
		t.Fatalf("want Ready, got %+v", c)
	}
	if p, _ := e.store.GetIdentityProvider(e.ctx, &e.tenant, "public-client"); len(p.SealedSecrets) != 0 {
		t.Error("sealed secrets for a provider that names none")
	}
}

func TestIdentityProviderSecretRefusals(t *testing.T) {
	now := time.Now()
	goodCert, goodKey := selfSigned(t, "rsa2048", now.Add(-time.Hour), now.Add(time.Hour))
	smallCert, smallKey := selfSigned(t, "rsa1024", now.Add(-time.Hour), now.Add(time.Hour))
	ecCert, ecKey := selfSigned(t, "ecdsa", now.Add(-time.Hour), now.Add(time.Hour))
	oldCert, oldKey := selfSigned(t, "rsa2048", now.Add(-48*time.Hour), now.Add(-time.Hour))
	otherCert, _ := selfSigned(t, "rsa2048", now.Add(-time.Hour), now.Add(time.Hour))

	scim := func(ref *domain.SecretKeyRef) func() *operator.IdentityProviderCR {
		return func() *operator.IdentityProviderCR {
			cr := oidcCR("a", "payments", nil)
			cr.Spec.Provisioning.SCIM = &domain.SCIMConfig{TokenSecretRef: ref}
			return cr
		}
	}
	cases := []struct {
		name    string
		storage bool
		secrets map[string]string
		cr      func() *operator.IdentityProviderCR
		reason  string
	}{
		{"no secret storage", false, nil, func() *operator.IdentityProviderCR {
			return oidcCR("a", "payments", &domain.SecretKeyRef{Name: "s", Key: "k"})
		}, "SecretsUnavailable"},
		{"missing Secret", true, nil, func() *operator.IdentityProviderCR {
			return oidcCR("a", "payments", &domain.SecretKeyRef{Name: "s", Key: "k"})
		}, "SecretNotFound"},
		{"Secret in another namespace only", true, map[string]string{"other/s:k": "v"}, func() *operator.IdentityProviderCR {
			return oidcCR("a", "payments", &domain.SecretKeyRef{Name: "s", Key: "k"})
		}, "SecretNotFound"},
		{"empty value", true, map[string]string{"payments/s:k": "\n"}, func() *operator.IdentityProviderCR {
			return oidcCR("a", "payments", &domain.SecretKeyRef{Name: "s", Key: "k"})
		}, "SecretEmpty"},
		{"ref without key", true, map[string]string{"payments/s:k": "v"}, func() *operator.IdentityProviderCR {
			return oidcCR("a", "payments", &domain.SecretKeyRef{Name: "s"})
		}, "InvalidSpec"},
		{"SCIM without a token", true, nil, scim(nil), "InvalidSpec"},
		{"SCIM without the key of the token", true, nil, scim(&domain.SecretKeyRef{Name: "s"}), "InvalidSpec"},
		{"SCIM, no secret storage", false, nil, scim(&domain.SecretKeyRef{Name: "s", Key: "k"}), "SecretsUnavailable"},
		{"SCIM, missing Secret", true, nil, scim(&domain.SecretKeyRef{Name: "s", Key: "k"}), "SecretNotFound"},
		{"SCIM, a token that can be guessed", true, map[string]string{"payments/s:k": " " + strings.Repeat("x", 31) + "\n"}, scim(&domain.SecretKeyRef{Name: "s", Key: "k"}), "SCIMTokenTooShort"},
		{"key pair without tls.key", true, map[string]string{"payments/kp:tls.crt": goodCert}, func() *operator.IdentityProviderCR {
			return &operator.IdentityProviderCR{Metadata: operator.Metadata{Name: "a", Namespace: "payments"}, Spec: samlSpec("kp")}
		}, "SecretNotFound"},
		{"RSA 1024", true, map[string]string{"payments/kp:tls.crt": smallCert, "payments/kp:tls.key": smallKey}, func() *operator.IdentityProviderCR {
			return &operator.IdentityProviderCR{Metadata: operator.Metadata{Name: "a", Namespace: "payments"}, Spec: samlSpec("kp")}
		}, "InvalidKeyPair"},
		{"ECDSA", true, map[string]string{"payments/kp:tls.crt": ecCert, "payments/kp:tls.key": ecKey}, func() *operator.IdentityProviderCR {
			return &operator.IdentityProviderCR{Metadata: operator.Metadata{Name: "a", Namespace: "payments"}, Spec: samlSpec("kp")}
		}, "InvalidKeyPair"},
		{"expired certificate", true, map[string]string{"payments/kp:tls.crt": oldCert, "payments/kp:tls.key": oldKey}, func() *operator.IdentityProviderCR {
			return &operator.IdentityProviderCR{Metadata: operator.Metadata{Name: "a", Namespace: "payments"}, Spec: samlSpec("kp")}
		}, "InvalidKeyPair"},
		{"key of another certificate", true, map[string]string{"payments/kp:tls.crt": otherCert, "payments/kp:tls.key": goodKey}, func() *operator.IdentityProviderCR {
			return &operator.IdentityProviderCR{Metadata: operator.Metadata{Name: "a", Namespace: "payments"}, Spec: samlSpec("kp")}
		}, "InvalidKeyPair"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newIdPEnv(t, c.storage)
			for k, v := range c.secrets {
				e.secrets.Secrets[k] = []byte(v)
			}
			cond := idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, c.cr()))
			if cond.Status != "False" || cond.Reason != c.reason {
				t.Fatalf("want Ready=False %s, got %s %s: %s", c.reason, cond.Status, cond.Reason, cond.Message)
			}
			if idp, _ := e.store.GetIdentityProvider(e.ctx, &e.tenant, "a"); idp != nil {
				t.Error("a provider whose secrets could not be read was stored")
			}
		})
	}

	// The good pair is accepted and sealed.
	e := newIdPEnv(t, true)
	e.secrets.Secrets["payments/kp:tls.crt"] = []byte(goodCert)
	e.secrets.Secrets["payments/kp:tls.key"] = []byte(goodKey)
	if c := idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, &operator.IdentityProviderCR{Metadata: operator.Metadata{Name: "a", Namespace: "payments"}, Spec: samlSpec("kp")})); c.Status != "True" {
		t.Fatalf("a valid key pair was refused: %+v", c)
	}
	idp, _ := e.store.GetIdentityProvider(e.ctx, &e.tenant, "a")
	if s := e.open(t, e.tenant, idp); s.SPCertPEM != goodCert || s.SPKeyPEM != goodKey {
		t.Error("the key pair did not survive sealing")
	}
}

// The token of SCIM is sealed next to the client secret (D235), without the newline of the file it came from.
func TestSCIMTokenIsSealed(t *testing.T) {
	e := newIdPEnv(t, true)
	token := strings.Repeat("t", 32)
	e.secrets.Secrets["payments/okta:client"], e.secrets.Secrets["payments/okta:scim"] = []byte("c"), []byte(token+"\n")
	cr := oidcCR("okta", "payments", &domain.SecretKeyRef{Name: "okta", Key: "client"})
	cr.Spec.Provisioning.SCIM = &domain.SCIMConfig{TokenSecretRef: &domain.SecretKeyRef{Name: "okta", Key: "scim"}}
	if c := idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, cr)); c.Status != "True" {
		t.Fatalf("%+v", c)
	}
	idp, _ := e.store.GetIdentityProvider(e.ctx, &e.tenant, "okta")
	if s := e.open(t, e.tenant, idp); s.SCIMToken != token || s.ClientSecret != "c" {
		t.Errorf("sealed %+v", s)
	}
	if b, _ := json.Marshal(idp); bytes.Contains(b, []byte(token)) {
		t.Error("the token can be read in the provider")
	}
	// A provider that has only SCIM's Secret, and then none.
	cr.Spec.OIDC.ClientSecretRef = nil
	idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, cr))
	idp, _ = e.store.GetIdentityProvider(e.ctx, &e.tenant, "okta")
	if s := e.open(t, e.tenant, idp); s.SCIMToken != token || s.ClientSecret != "" {
		t.Errorf("sealed %+v", s)
	}
	cr.Spec.Provisioning.SCIM = nil
	idpReady(t)(e.op.ReconcileIdentityProvider(e.ctx, cr))
	if idp, _ = e.store.GetIdentityProvider(e.ctx, &e.tenant, "okta"); len(idp.SealedSecrets) != 0 {
		t.Error("the token stays after scim was taken out")
	}
}

func TestClusterIdentityProviderSecrets(t *testing.T) {
	e := newIdPEnv(t, true)
	e.secrets.Secrets["rampart-system/corp-oidc:secret"] = []byte("platform-secret")
	e.secrets.Secrets["payments/corp-oidc:secret"] = []byte("a tenant's copy, never read")
	cr := &operator.ClusterIdentityProviderCR{
		Metadata: operator.Metadata{Name: "corp", Generation: 1},
		Spec: domain.IdentityProviderSpec{Type: "oidc", OIDC: &domain.IdPOIDCConfig{
			Issuer: "https://idp.example.com", ClientID: "rampart", ClientSecretRef: &domain.SecretKeyRef{Name: "corp-oidc", Key: "secret"},
		}},
	}
	st, err := e.op.ReconcileClusterIdentityProvider(e.ctx, cr)
	if c := readyOf(t, st, err); c.Status != "True" {
		t.Fatalf("want Ready, got %+v", c)
	}
	idp, _ := e.store.GetIdentityProvider(e.ctx, nil, "corp")
	if got := e.open(t, uuid.Nil, idp).ClientSecret; got != "platform-secret" {
		t.Errorf("got %q: the Secret must come from Rampart's own namespace", got)
	}
	if _, err := e.cipher.Decrypt(e.tenant, domain.IdPSecretsName("corp"), idp.SealedSecrets); err == nil {
		t.Error("the platform's secrets opened with a tenant's key")
	}

	// Without its own namespace the operator cannot know where the Secret is.
	e2 := newIdPEnv(t, true)
	e2.op.SetOwnNamespace("")
	e2.secrets.Secrets["rampart-system/corp-oidc:secret"] = []byte("x")
	st, err = e2.op.ReconcileClusterIdentityProvider(e2.ctx, cr)
	if c := readyOf(t, st, err); c.Status != "False" || c.Reason != "SecretsUnavailable" || !strings.Contains(c.Message, "namespace") {
		t.Fatalf("want SecretsUnavailable naming the namespace, got %+v", c)
	}
}
