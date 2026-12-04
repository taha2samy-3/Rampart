package operator_test

import (
	"context"
	"strings"
	"testing"

	"rampart/internal/domain"
	"rampart/internal/operator"
)

func TestLicenseGroups_ReconciledRefusedListedAndRemoved(t *testing.T) {
	ctx := context.Background()
	op, store, tn := analyzerFixture(t)

	st, err := op.ReconcileClusterLicenseGroup(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "strong-copyleft", Generation: 1},
		Spec:     map[string]any{"description": "d", "basis": "Ours", "licenses": []any{"GPL-3.0-only", "gpl-2.0-only"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r == nil || r.Status != "True" || !strings.Contains(r.Message, "Licenses tab") {
		t.Fatalf("cluster group: want Ready=True naming the Licenses tab, got %+v", r)
	}

	st, err = op.ReconcileLicenseGroup(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "permissive", Namespace: "acme-ns", Generation: 1},
		Spec:     map[string]any{"licenses": []any{"MIT"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r == nil || r.Status != "True" {
		t.Fatalf("tenant group: %+v", r)
	}

	// An id that is not SPDX is refused with its reason.
	st, err = op.ReconcileLicenseGroup(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "typo", Namespace: "acme-ns", Generation: 1},
		Spec:     map[string]any{"licenses": []any{"MIT", "GPLv3"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r == nil || r.Status != "False" || r.Reason != "InvalidSpec" || !strings.Contains(r.Message, "GPLv3") {
		t.Fatalf("want InvalidSpec naming GPLv3, got %+v", r)
	}

	// A namespace no tenant owns waits.
	st, err = op.ReconcileLicenseGroup(ctx, &operator.PolicyCR{
		Metadata: operator.Metadata{Name: "x", Namespace: "nobody-ns", Generation: 1},
		Spec:     map[string]any{"licenses": []any{"MIT"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r := st.GetCondition("Ready"); r == nil || r.Reason != "TenantNotFound" {
		t.Fatalf("want TenantNotFound, got %+v", r)
	}

	list, err := store.ListLicenseGroups(ctx, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]domain.StoredLicenseGroup{}
	for _, g := range list {
		keys[g.Key()] = g
	}
	if len(keys) != 3 || !keys["strong-copyleft"].InForce || !keys["acme-ns/permissive"].InForce || keys["acme-ns/typo"].InForce {
		t.Fatalf("stored groups: %+v", list)
	}
	if got := domain.LicenseGroupsInForce(list); len(got) != 2 {
		t.Fatalf("only valid groups are in force, got %+v", got)
	}

	if _, done, err := op.FinalizeClusterLicenseGroup(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "strong-copyleft"}}); err != nil || !done {
		t.Fatalf("finalize cluster: %v %v", done, err)
	}
	if _, done, err := op.FinalizeLicenseGroup(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "permissive", Namespace: "acme-ns"}}); err != nil || !done {
		t.Fatalf("finalize tenant: %v %v", done, err)
	}
	list, _ = store.ListLicenseGroups(ctx, tn.ID)
	if len(list) != 1 || list[0].Name != "typo" {
		t.Fatalf("after removal only the refused one is left: %+v", list)
	}
}
