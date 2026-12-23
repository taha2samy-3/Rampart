package operator_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/operator"
	"rampart/internal/report"
)

// D241: what is wrong is said on the resource, and a deleted one is gone.
func TestScheduledReport_ReconciledRefusedAndRemoved(t *testing.T) {
	ctx := context.Background()
	op, store, tn := analyzerFixture(t)
	cr := func(name, namespace, schedule string) *operator.PolicyCR {
		return &operator.PolicyCR{Metadata: operator.Metadata{Name: name, Namespace: namespace, Generation: 1},
			Spec: map[string]any{"schedule": schedule, "connectors": []any{"mail"}}}
	}
	for name, c := range map[string]struct {
		cr           *operator.PolicyCR
		reason, says string
	}{
		"good":      {cr("monthly", "acme-ns", "0 7 1 * *"), "", "Reports page"},
		"too often": {cr("often", "acme-ns", "@hourly"), "InvalidSpec", "more than once a day"},
		"no tenant": {cr("lost", "nobody-ns", "@daily"), "TenantNotFound", ""},
	} {
		st, err := op.ReconcileScheduledReport(ctx, c.cr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r := st.GetCondition("Ready")
		if r == nil || (r.Status == "True") != (c.reason == "") || c.reason != "" && r.Reason != c.reason || !strings.Contains(r.Message, c.says) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	inForce := func() (n int) {
		list, err := store.ListPoliciesByKind(ctx, tn.ID, report.Kind)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range list {
			if p.InForce {
				n++
			}
		}
		return n
	}
	if n := inForce(); n != 1 {
		t.Fatalf("%d in force", n)
	}
	if _, done, err := op.FinalizeScheduledReport(ctx, cr("monthly", "acme-ns", "")); err != nil || !done {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if n := inForce(); n != 0 {
		t.Errorf("%d in force after it was deleted", n)
	}
}
