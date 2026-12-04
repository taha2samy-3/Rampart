package apply_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
)

// `rampart apply` stores licence groups as the operator does (kind license_group), and refuses an id that is not SPDX
// with its reason while keeping the object, so its status can say why (D41, D158).
func TestApplyLicenseGroups(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	a := apply.NewApplier(store)
	if _, err := a.ApplyDocument(ctx, []byte("apiVersion: rampart.aspm.dev/v1alpha1\nkind: Tenant\nmetadata:\n  name: acme\nspec:\n  namespaces: [acme-ns]\n")); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")
	if tn == nil {
		t.Fatal("tenant not stored")
	}

	out, err := a.ApplyDocument(ctx, []byte(`apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterLicenseGroup
metadata:
  name: strong-copyleft
spec:
  description: Whole-work copyleft.
  licenses: [GPL-3.0-only, GPL-2.0-only]
  basis: Ours
`))
	if err != nil || !strings.Contains(out, "clusterlicensegroup.rampart.aspm.dev/strong-copyleft configured") {
		t.Fatalf("cluster group: %q %v", out, err)
	}
	out, err = a.ApplyDocument(ctx, []byte(`apiVersion: rampart.aspm.dev/v1alpha1
kind: LicenseGroup
metadata:
  name: permissive
  namespace: acme-ns
spec:
  licenses: [MIT]
`))
	if err != nil || !strings.Contains(out, "licensegroup.rampart.aspm.dev/permissive configured") {
		t.Fatalf("tenant group: %q %v", out, err)
	}
	_, err = a.ApplyDocument(ctx, []byte(`apiVersion: rampart.aspm.dev/v1alpha1
kind: LicenseGroup
metadata:
  name: typo
  namespace: acme-ns
spec:
  licenses: [GPLv3]
`))
	if err == nil || !strings.Contains(err.Error(), "GPLv3") {
		t.Fatalf("want a refusal naming GPLv3, got %v", err)
	}

	list, _ := store.ListLicenseGroups(ctx, tn.ID)
	if len(list) != 3 {
		t.Fatalf("stored groups: %+v", list)
	}
	if got := domain.LicenseGroupsInForce(list); len(got) != 2 || got[0].Key != "strong-copyleft" || got[1].Key != "acme-ns/permissive" {
		t.Fatalf("groups in force: %+v", got)
	}
}
