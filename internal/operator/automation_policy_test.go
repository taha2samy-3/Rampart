package operator_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/automation"
	"rampart/internal/operator"
)

// A policy is compiled when it is applied: a good one is Ready, one that could never run says why, and a deleted one is gone (D228).
func TestAutomationPolicies_ReconciledRefusedAndRemoved(t *testing.T) {
	ctx := context.Background()
	op, store, tn := analyzerFixture(t)
	tag := map[string]any{"addTags": []any{"t"}}
	own := func(name, namespace string, spec map[string]any) *operator.PolicyCR {
		return &operator.PolicyCR{Metadata: operator.Metadata{Name: name, Namespace: namespace, Generation: 1}, Spec: spec}
	}
	for name, c := range map[string]struct {
		cr           *operator.PolicyCR
		reason, says string
	}{
		"good":           {own("good", "acme-ns", map[string]any{"condition": "finding.kev", "actions": tag}), "", ""},
		"misspelt field": {own("misspelt", "acme-ns", map[string]any{"condition": "finding.severty == 'high'", "actions": tag}), "InvalidSpec", "severty"},
		"no action":      {own("idle", "acme-ns", map[string]any{"condition": "true", "actions": map[string]any{}}), "InvalidSpec", "at least one action"},
		"accepts a risk": {own("accept", "acme-ns", map[string]any{"condition": "true", "actions": map[string]any{"setState": map[string]any{"state": "risk_accepted", "note": "n"}}}), "InvalidSpec", "risk_accepted"},
		"no tenant":      {own("lost", "nobody-ns", map[string]any{"condition": "true", "actions": tag}), "TenantNotFound", ""},
	} {
		st, err := op.ReconcileAutomationPolicy(ctx, c.cr)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		r := st.GetCondition("Ready")
		if r == nil || (r.Status == "True") != (c.reason == "") || c.reason != "" && r.Reason != c.reason || !strings.Contains(r.Message, c.says) {
			t.Errorf("%s: %+v", name, r)
		}
	}
	st, err := op.ReconcileClusterAutomationPolicy(ctx, own("everyone", "", map[string]any{"condition": "finding.kev", "mode": "enforce", "actions": tag}))
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r == nil || r.Status != "True" {
		t.Errorf("cluster policy: %+v", r)
	}

	stored := func() map[string]bool {
		list, err := store.ListPoliciesByKind(ctx, tn.ID, automation.Kind)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, p := range list {
			out[automation.Ref(p.Origin, p.Namespace, p.Name)] = p.InForce
		}
		return out
	}
	if got := stored(); !got["acme-ns/good"] || !got["cluster:everyone"] || got["acme-ns/misspelt"] {
		t.Fatalf("in force: %v", got)
	}
	if _, done, err := op.FinalizeAutomationPolicy(ctx, own("good", "acme-ns", nil)); err != nil || !done {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if _, done, err := op.FinalizeClusterAutomationPolicy(ctx, own("everyone", "", nil)); err != nil || !done {
		t.Fatalf("finalize cluster: %v %v", done, err)
	}
	got := stored()
	if _, ok := got["acme-ns/good"]; ok {
		t.Error("a deleted policy is still stored")
	}
	if _, ok := got["cluster:everyone"]; ok {
		t.Error("a deleted cluster policy is still stored")
	}
}
