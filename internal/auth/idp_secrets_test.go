package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/secrets"
)

type fakeIdPs struct{ idps []domain.IdentityProvider }

func (f fakeIdPs) GetIdentityProvider(_ context.Context, tenantID *uuid.UUID, name string) (*domain.IdentityProvider, error) {
	for _, p := range f.idps {
		if p.Name == name {
			c := p // a copy, as a store returns
			if p.Spec.OIDC != nil {
				o := *p.Spec.OIDC
				c.Spec.OIDC = &o
			}
			return &c, nil
		}
	}
	return nil, nil
}

func (f fakeIdPs) ListIdentityProviders(context.Context, *uuid.UUID) ([]domain.IdentityProvider, error) {
	return f.idps, nil
}

func sealFor(t *testing.T, c *secrets.Cipher, scope uuid.UUID, name string, s domain.IdPSecrets) []byte {
	t.Helper()
	plain, _ := json.Marshal(s)
	ct, err := c.Encrypt(scope, domain.IdPSecretsName(name), plain)
	if err != nil {
		t.Fatal(err)
	}
	return ct
}

func TestOpeningIdPStore(t *testing.T) {
	c, err := secrets.NewCipher(bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatal(err)
	}
	other, _ := secrets.NewCipher(bytes.Repeat([]byte{4}, 32))
	tenant := uuid.New()
	oidc := func() *domain.IdPOIDCConfig { return &domain.IdPOIDCConfig{Issuer: "https://idp", ClientID: "rampart"} }
	idps := fakeIdPs{idps: []domain.IdentityProvider{
		{Name: "tenant-idp", TenantID: &tenant, Spec: domain.IdentityProviderSpec{OIDC: oidc()},
			SealedSecrets: sealFor(t, c, tenant, "tenant-idp", domain.IdPSecrets{ClientSecret: "t-secret"})},
		{Name: "cluster-idp", Spec: domain.IdentityProviderSpec{OIDC: oidc()},
			SealedSecrets: sealFor(t, c, uuid.Nil, "cluster-idp", domain.IdPSecrets{ClientSecret: "c-secret", SPCertPEM: "CERT", SPKeyPEM: "KEY"})},
		{Name: "moved", TenantID: &tenant, Spec: domain.IdentityProviderSpec{OIDC: oidc()},
			SealedSecrets: sealFor(t, c, tenant, "tenant-idp", domain.IdPSecrets{ClientSecret: "x"})}, // sealed for another name
		{Name: "public", Spec: domain.IdentityProviderSpec{OIDC: oidc()}},
	}}
	st := openingIdPStore{inner: idps, open: c.Decrypt}
	ctx := context.Background()

	p, err := st.GetIdentityProvider(ctx, &tenant, "tenant-idp")
	if err != nil || p.Spec.OIDC.ClientSecret != "t-secret" {
		t.Fatalf("tenant provider: %v, secret %q", err, p.Spec.OIDC.ClientSecret)
	}
	p, err = st.GetIdentityProvider(ctx, nil, "cluster-idp")
	if err != nil || p.Spec.OIDC.ClientSecret != "c-secret" || p.Secrets == nil || p.Secrets.SPKeyPEM != "KEY" || p.Secrets.SPCertPEM != "CERT" {
		t.Fatalf("cluster provider: %v %+v", err, p)
	}
	if p, err = st.GetIdentityProvider(ctx, nil, "public"); err != nil || p.Spec.OIDC.ClientSecret != "" || p.Secrets != nil {
		t.Fatalf("a provider without secrets: %v %+v", err, p)
	}
	if p, err = st.GetIdentityProvider(ctx, nil, "none"); err != nil || p != nil {
		t.Fatalf("an unknown provider: %v %+v", err, p)
	}

	// Refusals: never a provider with its secret missing.
	if _, err := st.GetIdentityProvider(ctx, &tenant, "moved"); err == nil {
		t.Error("secrets sealed for another provider opened")
	}
	if _, err := (openingIdPStore{inner: idps, open: other.Decrypt}).GetIdentityProvider(ctx, &tenant, "tenant-idp"); err == nil {
		t.Error("secrets opened with another server key")
	}
	_, err = (openingIdPStore{inner: idps}).GetIdentityProvider(ctx, &tenant, "tenant-idp")
	if err == nil || !strings.Contains(err.Error(), "keyFile") {
		t.Errorf("without a key the error must say what to set, got %v", err)
	}
	junk := fakeIdPs{idps: []domain.IdentityProvider{{Name: "j", Spec: domain.IdentityProviderSpec{OIDC: oidc()}, SealedSecrets: []byte("junk")}}}
	if _, err := (openingIdPStore{inner: junk, open: c.Decrypt}).GetIdentityProvider(ctx, nil, "j"); err == nil {
		t.Error("junk opened")
	}
	notJSON, _ := c.Encrypt(uuid.Nil, domain.IdPSecretsName("n"), []byte("not json"))
	nj := fakeIdPs{idps: []domain.IdentityProvider{{Name: "n", SealedSecrets: notJSON}}}
	if _, err := (openingIdPStore{inner: nj, open: c.Decrypt}).GetIdentityProvider(ctx, nil, "n"); err == nil {
		t.Error("a sealed value that is not the secrets' JSON was accepted")
	}

	// The list for the sign-in page opens nothing.
	list, err := st.ListIdentityProviders(ctx, &tenant)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.Secrets != nil || (p.Spec.OIDC != nil && p.Spec.OIDC.ClientSecret != "") {
			t.Errorf("the list opened %s's secrets", p.Name)
		}
	}

	// NewHandlers wraps the store it is given.
	h := NewHandlers(HandlerDeps{IdPs: idps, OpenIdPSecrets: c.Decrypt})
	if p, err := h.IdPs.GetIdentityProvider(ctx, &tenant, "tenant-idp"); err != nil || p.Spec.OIDC.ClientSecret != "t-secret" {
		t.Fatalf("NewHandlers does not open secrets: %v", err)
	}
}

func TestParseSPKeyPairJunk(t *testing.T) {
	for _, c := range [][2]string{{"", ""}, {"x", ""}, {"", "y"}, {"not pem", "not pem"}} {
		if _, _, err := domain.ParseSPKeyPair(c[0], c[1], time.Now()); err == nil {
			t.Errorf("accepted %q / %q", c[0], c[1])
		}
	}
}
