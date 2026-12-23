package operator_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/automation"
	"rampart/internal/crosstool"
	"rampart/internal/operator"
)

// A policy with a field that does nothing is refused with its name, and a deleted one is gone (D237).
func TestDedupPolicies_ReconciledRefusedAndRemoved(t *testing.T) {
	ctx := context.Background()
	op, store, tn := analyzerFixture(t)
	own := func(name, namespace string, cross map[string]any) *operator.PolicyCR {
		return &operator.PolicyCR{Metadata: operator.Metadata{Name: name, Namespace: namespace, Generation: 1}, Spec: map[string]any{"crossTool": cross}}
	}
	for name, c := range map[string]struct {
		cr           *operator.PolicyCR
		reason, says string
	}{
		"good":             {own("good", "acme-ns", map[string]any{"enabled": true, "categories": []any{"sca", "sast"}}), "", "follow it within a minute"},
		"unknown category": {own("secrets", "acme-ns", map[string]any{"enabled": true, "categories": []any{"secret"}}), "InvalidSpec", "secret"},
		"unknown field":    {own("scope", "acme-ns", map[string]any{"enabled": true, "scope": "asset"}), "InvalidSpec", "scope"},
		"no tenant":        {own("lost", "nobody-ns", map[string]any{"enabled": true}), "TenantNotFound", ""},
	} {
		st, err := op.ReconcileDedupPolicy(ctx, c.cr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r := st.GetCondition("Ready")
		if r == nil || (r.Status == "True") != (c.reason == "") || c.reason != "" && r.Reason != c.reason || !strings.Contains(r.Message, c.says) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	st, err := op.ReconcileClusterDedupPolicy(ctx, own("everyone", "", map[string]any{"enabled": true}))
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r == nil || r.Status != "True" {
		t.Errorf("cluster policy: %+v", r)
	}
	stored := func() map[string]bool {
		list, err := store.ListPoliciesByKind(ctx, tn.ID, crosstool.Kind)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, p := range list {
			out[automation.Ref(p.Origin, p.Namespace, p.Name)] = p.InForce
		}
		return out
	}
	if got := stored(); !got["acme-ns/good"] || !got["cluster:everyone"] || got["acme-ns/secrets"] || got["acme-ns/scope"] {
		t.Fatalf("in force: %v", got)
	}
	if _, done, err := op.FinalizeDedupPolicy(ctx, own("good", "acme-ns", nil)); err != nil || !done {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if _, done, err := op.FinalizeClusterDedupPolicy(ctx, own("everyone", "", nil)); err != nil || !done {
		t.Fatalf("finalize cluster: %v %v", done, err)
	}
	if got := stored(); got["acme-ns/good"] || got["cluster:everyone"] {
		t.Errorf("deleted policies are still there: %v", got)
	}
}
