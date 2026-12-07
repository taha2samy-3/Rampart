package apply_test

import (
	"context"
	"reflect"
	"testing"

	"rampart/internal/config/apply"
)

// docs/54 W7, D160: `rampart apply` stores Tenant.spec.internalPackages as the operator does, and refuses a list that
// does not validate.
func TestApplyStoresATenantsInternalPackages(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	a := apply.NewApplier(store)
	doc := `apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata:
  name: acme
spec:
  displayName: Acme
  internalPackages: ["pkg:maven/com.acme/*", "pkg:npm/@acme/*"]
`
	if _, err := a.ApplyDocument(ctx, []byte(doc)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")
	if tn == nil || !reflect.DeepEqual(tn.InternalPackages, []string{"pkg:maven/com.acme/*", "pkg:npm/@acme/*"}) {
		t.Fatalf("stored: %+v", tn)
	}

	// saving the tenant again without touching the list (a display name change) keeps it
	if _, err := a.ApplyDocument(ctx, []byte(`apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata:
  name: acme
spec:
  displayName: Acme Corp
  internalPackages: ["pkg:maven/com.acme/*", "pkg:npm/@acme/*"]
`)); err != nil {
		t.Fatal(err)
	}
	if tn, _ := store.GetTenantBySlug(ctx, "acme"); tn.DisplayName != "Acme Corp" || len(tn.InternalPackages) != 2 {
		t.Fatalf("after a second apply: %+v", tn)
	}

	bad := `apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata:
  name: acme
spec:
  displayName: Acme
  internalPackages: ["pkg:npm/acme@1.0.0"]
`
	if _, err := a.ApplyDocument(ctx, []byte(bad)); err == nil {
		t.Fatal("a pattern with a version was accepted")
	}
	if tn, _ := store.GetTenantBySlug(ctx, "acme"); len(tn.InternalPackages) != 2 {
		t.Fatalf("a refused document changed the list: %v", tn.InternalPackages)
	}
}
