package store_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// TestIdentityProviderSealedSecrets_OnPostgreSQL: the sealed secrets of an identity provider are kept with it, come
// back from every read, survive the domain-claim approval (which reads and writes the provider back), and a provider
// saved without them has none (D198).
func TestIdentityProviderSealedSecrets_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sysStore := setupStores(t, ctx)

	now := time.Now().UTC()
	tn := &domain.Tenant{ID: uuid.New(), Slug: "idps-" + uuid.NewString()[:8], DisplayName: "idps", CreatedAt: now}
	if err := sysStore.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	sealed := []byte{0x01, 0x02, 0x00, 0xff, 0x10}
	tenantName := "okta-" + uuid.NewString()[:6]
	clusterName := "corp-" + uuid.NewString()[:6]
	mk := func(name string, tid *uuid.UUID, s []byte) domain.IdentityProvider {
		return domain.IdentityProvider{Name: name, TenantID: tid, DisplayName: name, Type: domain.IdPOIDC,
			Spec: domain.IdentityProviderSpec{Type: domain.IdPOIDC, Login: domain.IdPLoginConfig{EmailDomains: []string{"acme.test"}},
				OIDC: &domain.IdPOIDCConfig{Issuer: "https://idp.test", ClientID: "rampart"}},
			SealedSecrets: s}
	}
	if err := sysStore.SaveIdentityProvider(ctx, &tn.ID, mk(tenantName, &tn.ID, sealed)); err != nil {
		t.Fatal(err)
	}
	if err := sysStore.SaveIdentityProvider(ctx, nil, mk(clusterName, nil, []byte("cluster-sealed"))); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sysStore.DeleteIdentityProvider(context.Background(), nil, clusterName) })

	got, err := sysStore.GetIdentityProvider(ctx, &tn.ID, tenantName)
	if err != nil || got == nil || !bytes.Equal(got.SealedSecrets, sealed) {
		t.Fatalf("Get: %v, sealed %x", err, got.SealedSecrets)
	}
	got, err = sysStore.GetIdentityProvider(ctx, nil, clusterName)
	if err != nil || got == nil || string(got.SealedSecrets) != "cluster-sealed" {
		t.Fatalf("Get cluster: %v %+v", err, got)
	}
	list, err := sysStore.ListIdentityProviders(ctx, &tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, p := range list {
		switch p.Name {
		case tenantName:
			seen++
			if !bytes.Equal(p.SealedSecrets, sealed) {
				t.Errorf("List lost the tenant provider's sealed secrets")
			}
		case clusterName:
			seen++
			if string(p.SealedSecrets) != "cluster-sealed" {
				t.Errorf("List lost the cluster provider's sealed secrets")
			}
		}
	}
	if seen != 2 {
		t.Errorf("List returned %d of the 2 providers", seen)
	}

	// Only a domain the tenant's own provider lists can be approved (D227). A cluster-wide provider of that name is not
	// the tenant's: approving through it would have stored a copy of it as the tenant's.
	if err := sysStore.ApproveDomainClaim(ctx, &tn.ID, tenantName, "evil.test"); err == nil {
		t.Error("a domain the provider does not list was approved")
	}
	if err := sysStore.ApproveDomainClaim(ctx, &tn.ID, clusterName, "acme.test"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("approving through the cluster-wide provider: %v", err)
	}

	// Approving a domain reads the provider and writes it back: the secrets stay.
	if err := sysStore.ApproveDomainClaim(ctx, &tn.ID, tenantName, "acme.test"); err != nil {
		t.Fatal(err)
	}
	if got, _ = sysStore.GetIdentityProvider(ctx, &tn.ID, tenantName); !bytes.Equal(got.SealedSecrets, sealed) {
		t.Errorf("approving a domain dropped the sealed secrets: %x", got.SealedSecrets)
	}
	if !got.IsDomainApproved("bob@acme.test") {
		t.Error("the approval was not stored")
	}

	// A Secret removed from the resource: saved without, read back without.
	if err := sysStore.SaveIdentityProvider(ctx, &tn.ID, mk(tenantName, &tn.ID, nil)); err != nil {
		t.Fatal(err)
	}
	if got, _ = sysStore.GetIdentityProvider(ctx, &tn.ID, tenantName); len(got.SealedSecrets) != 0 {
		t.Errorf("old sealed secrets kept after the provider dropped its Secret: %x", got.SealedSecrets)
	}
}
