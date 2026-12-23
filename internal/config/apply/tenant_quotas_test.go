package apply_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
)

// D233: `rampart apply` stores Tenant.spec.quotas, replaces them, and refuses a number that is not positive without a change.
func TestApplyStoresATenantsQuotas(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	a := apply.NewApplier(store)
	put := func(quotas string) error {
		_, err := a.ApplyDocument(ctx, []byte("apiVersion: rampart.aspm.dev/v1alpha1\nkind: Tenant\nmetadata: {name: acme}\nspec:\n  displayName: Acme\n"+quotas))
		return err
	}
	if err := put("  quotas: {maxIngestsPerHour: 500, maxReportBytes: 1048576}\n"); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")
	if q := tn.Quotas; q.MaxIngestsPerHour == nil || *q.MaxIngestsPerHour != 500 || q.MaxReportBytes == nil || *q.MaxReportBytes != 1<<20 {
		t.Fatalf("stored: %+v", q)
	}
	if err := put("  quotas: {maxIngestsPerHour: 0}\n"); err == nil || !strings.Contains(err.Error(), "maxIngestsPerHour must be positive") {
		t.Fatalf("a zero: %v", err)
	}
	if tn, _ = store.GetTenantBySlug(ctx, "acme"); *tn.Quotas.MaxIngestsPerHour != 500 {
		t.Fatalf("a refused document changed the quotas: %+v", tn.Quotas)
	}
	if err := store.SaveTenant(ctx, domain.Tenant{ID: tn.ID, Slug: "acme", DisplayName: "Acme"}); err != nil {
		t.Fatal(err)
	}
	if tn, _ = store.GetTenantBySlug(ctx, "acme"); tn.Quotas.MaxIngestsPerHour == nil {
		t.Fatal("a save of the tenant alone cleared its quotas")
	}
	if err := put(""); err != nil {
		t.Fatal(err)
	}
	if tn, _ = store.GetTenantBySlug(ctx, "acme"); tn.Quotas.MaxIngestsPerHour != nil || tn.Quotas.MaxReportBytes != nil {
		t.Fatalf("quotas taken out of the document stay: %+v", tn.Quotas)
	}
}
