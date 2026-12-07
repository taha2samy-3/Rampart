package operator_test

import (
	"context"
	"reflect"
	"strings"
	"testing"

	apierrors "k8s.io/apimachinery/pkg/api/errors"

	"rampart/internal/config/apply"
	"rampart/internal/operator"
)

// docs/54 W7, D160: Tenant.spec.internalPackages is stored with the tenant, replaced on each reconcile, and a list that
// does not validate leaves the previous one in force with Ready=False and its reason.
func TestTenantInternalPackagesAreStoredAndAMistakeKeepsThePreviousList(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	op := operator.NewOperator(store, nil, nil, nil)
	tenant := func(patterns ...string) *operator.TenantCR {
		return &operator.TenantCR{Metadata: operator.Metadata{Name: "acme", Generation: 1}, Spec: operator.TenantSpec{DisplayName: "Acme", InternalPackages: patterns}}
	}
	stored := func() []string {
		t.Helper()
		tn, err := store.GetTenantBySlug(ctx, "acme")
		if err != nil || tn == nil {
			t.Fatalf("tenant: %v", err)
		}
		return tn.InternalPackages
	}

	want := []string{"pkg:maven/com.acme/*", "pkg:npm/@acme/*"}
	st, err := op.ReconcileTenant(ctx, tenant(want...))
	if err != nil || st.GetCondition("Ready").Reason != "Reconciled" {
		t.Fatalf("reconcile: %v %+v", err, st.GetCondition("Ready"))
	}
	if got := stored(); !reflect.DeepEqual(got, want) {
		t.Fatalf("stored %v, want %v", got, want)
	}

	st, err = op.ReconcileTenant(ctx, tenant("pkg:npm/@acme/*", "pkg:npm/*"))
	if err != nil {
		t.Fatal(err)
	}
	if c := st.GetCondition("Ready"); c.Status != "False" || c.Reason != "InvalidInternalPackages" || !strings.Contains(c.Message, "internalPackages[1]") {
		t.Fatalf("a pattern for a whole ecosystem must be refused with its index: %+v", c)
	}
	if got := stored(); !reflect.DeepEqual(got, want) {
		t.Fatalf("a refused list replaced the one in force: %v", got)
	}

	if _, err := op.ReconcileTenant(ctx, tenant()); err != nil {
		t.Fatal(err)
	}
	if got := stored(); len(got) != 0 {
		t.Fatalf("removing the list from the resource clears it, got %v", got)
	}
}

// The same field through the real API server: the CRD accepts the list, the operator stores it, and the CRD's own
// pattern refuses a value that is not a package url before it reaches the operator.
func TestTenantInternalPackagesThroughTheAPIServer(t *testing.T) {
	c, store, _ := startEnv(t)
	ctx := context.Background()
	tn := cr("Tenant", "", "internal", map[string]any{"displayName": "I", "internalPackages": []any{"pkg:maven/com.acme/*", "pkg:npm/@acme/*"}})
	if err := c.Create(ctx, tn); err != nil {
		t.Fatal(err)
	}
	ready(t, c, tn, "Reconciled")
	saved, _ := store.GetTenantBySlug(ctx, "internal")
	if saved == nil || !reflect.DeepEqual(saved.InternalPackages, []string{"pkg:maven/com.acme/*", "pkg:npm/@acme/*"}) {
		t.Fatalf("stored: %+v", saved)
	}

	bad := cr("Tenant", "", "internal-bad", map[string]any{"displayName": "B", "internalPackages": []any{"com.acme:*"}})
	if err := c.Create(ctx, bad); err == nil || !apierrors.IsInvalid(err) {
		t.Fatalf("the CRD must refuse a pattern that is not a package url: %v", err)
	}

	// what the CRD's pattern lets through and the operator refuses (a whole ecosystem) says so in Ready
	broad := cr("Tenant", "", "internal-broad", map[string]any{"displayName": "W", "internalPackages": []any{"pkg:npm/*"}})
	if err := c.Create(ctx, broad); err != nil {
		t.Fatal(err)
	}
	ready(t, c, broad, "InvalidInternalPackages")
}
