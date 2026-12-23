package operator_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
)

// D233: the operator stores Tenant.spec.quotas; a mistake leaves the previous limits in force and says so.
func TestTenantQuotasAreStoredAndAMistakeKeepsThePreviousOnes(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	op := operator.NewOperator(store, nil, nil, nil)
	n := func(v int64) *int64 { return &v }
	reconcile := func(q domain.TenantQuotas) *operator.Condition {
		t.Helper()
		st, err := op.ReconcileTenant(ctx, &operator.TenantCR{Metadata: operator.Metadata{Name: "acme"}, Spec: operator.TenantSpec{DisplayName: "Acme", Quotas: q}})
		if err != nil {
			t.Fatal(err)
		}
		return st.GetCondition("Ready")
	}
	stored := func() domain.TenantQuotas {
		tn, _ := store.GetTenantBySlug(ctx, "acme")
		return tn.Quotas
	}
	if c := reconcile(domain.TenantQuotas{MaxIngestsPerHour: n(20)}); c.Status != "True" || *stored().MaxIngestsPerHour != 20 {
		t.Fatalf("%+v %+v", c, stored())
	}
	if c := reconcile(domain.TenantQuotas{MaxIngestsPerHour: n(-1)}); c.Reason != "InvalidQuotas" || !strings.Contains(c.Message, "previous quotas stay") || *stored().MaxIngestsPerHour != 20 {
		t.Fatalf("a mistake: %+v %+v", c, stored())
	}
	if c := reconcile(domain.TenantQuotas{}); c.Status != "True" || stored().MaxIngestsPerHour != nil {
		t.Fatalf("taken away: %+v %+v", c, stored())
	}
}
