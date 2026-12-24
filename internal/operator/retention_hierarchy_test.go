package operator_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
)

// D244: a policy that decides nothing must not say Ready.
func TestRetentionPolicy_SaysWhetherItIsInForce(t *testing.T) {
	ctx := context.Background()
	op, _, _ := analyzerFixture(t)
	cr := func(name, ns string, spec map[string]any) *operator.PolicyCR {
		return &operator.PolicyCR{Metadata: operator.Metadata{Name: name, Namespace: ns, Generation: 1}, Spec: spec}
	}
	ready := func(st *operator.PolicyStatus, err error) string {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		c := st.GetCondition("Ready")
		return c.Status + " " + c.Reason + " " + c.Message
	}
	want := func(what, got, prefix, says string) {
		t.Helper()
		if !strings.HasPrefix(got, prefix) || !strings.Contains(got, says) {
			t.Errorf("%s: %s", what, got)
		}
	}
	b := cr("b", "acme-ns", map[string]any{"rawReportsDays": 30})
	want("alone", ready(op.ReconcileRetentionPolicy(ctx, b)), "True Reconciled", "sweep")
	want("the audit log of a tenant", ready(op.ReconcileRetentionPolicy(ctx, cr("logs", "acme-ns", map[string]any{"auditDays": 400}))), "False InvalidSpec", "ClusterRetentionPolicy")
	want("no tenant", ready(op.ReconcileRetentionPolicy(ctx, cr("x", "nobody", map[string]any{"rawReportsDays": 30}))), "False TenantNotFound", "")
	a := cr("a", "acme-ns", map[string]any{"rawReportsDays": 90})
	want("first by name", ready(op.ReconcileRetentionPolicy(ctx, a)), "True", "")
	want("no longer first", ready(op.ReconcileRetentionPolicy(ctx, b)), "False NotInForce", "acme-ns/a")
	if _, done, err := op.FinalizeRetentionPolicy(ctx, a); err != nil || !done {
		t.Fatal(done, err)
	}
	want("the other is gone", ready(op.ReconcileRetentionPolicy(ctx, b)), "True", "")

	c := cr("platform", "", map[string]any{"auditDays": 400})
	want("cluster", ready(op.ReconcileClusterRetentionPolicy(ctx, c)), "True", "")
	want("cluster default", ready(op.ReconcileClusterRetentionPolicy(ctx, cr("default", "", map[string]any{"auditDays": 0}))), "True", "")
	want("cluster, not default", ready(op.ReconcileClusterRetentionPolicy(ctx, c)), "False NotInForce", "cluster/default")
	want("below the minimum", ready(op.ReconcileClusterRetentionPolicy(ctx, cr("short", "", map[string]any{"auditDays": 30}))), "False InvalidSpec", "minimum is 365")
	if _, done, err := op.FinalizeClusterRetentionPolicy(ctx, c); err != nil || !done {
		t.Fatal(done, err)
	}
}

// hierarchyStore answers as the test says.
type hierarchyStore struct {
	*apply.MemoryConfigStore
	err      error
	saved    []domain.HierarchyResource
	orphaned []string
}

func (s *hierarchyStore) SaveHierarchyNode(_ context.Context, _ uuid.UUID, r domain.HierarchyResource) (domain.HierarchyState, error) {
	s.saved = append(s.saved, r)
	return domain.HierarchyState{Path: "fintech.payments", Applications: 7, RiskScore: 610}, s.err
}

func (s *hierarchyStore) OrphanHierarchyNode(_ context.Context, _ uuid.UUID, ns, name string) error {
	s.orphaned = append(s.orphaned, ns+"/"+name)
	return s.err
}

func TestHierarchyNode_StatusAndFinalizer(t *testing.T) {
	ctx := context.Background()
	store := &hierarchyStore{MemoryConfigStore: apply.NewMemoryConfigStore()}
	op := operator.NewOperator(store, nil, nil, nil)
	if _, err := op.ReconcileTenant(ctx, &operator.TenantCR{Metadata: operator.Metadata{Name: "acme"}, Spec: operator.TenantSpec{Namespaces: []string{"acme-ns"}}}); err != nil {
		t.Fatal(err)
	}
	cr := func(ns string, spec map[string]any) *operator.HierarchyNodeCR {
		return &operator.HierarchyNodeCR{Metadata: operator.Metadata{Name: "payments", Namespace: ns, Generation: 3}, Spec: spec}
	}
	st, err := op.ReconcileHierarchyNode(ctx, cr("acme-ns", map[string]any{"parent": "fintech"}))
	if err != nil || st.GetCondition("Ready").Status != "True" || st.Path != "fintech.payments" || st.Applications != 7 || st.RiskScore != 610 || st.ObservedGeneration != 3 {
		t.Fatalf("%+v %v", st, err)
	}
	if len(store.saved) != 1 || store.saved[0].Spec.Parent != "fintech" || store.saved[0].Namespace != "acme-ns" {
		t.Errorf("saved %+v", store.saved)
	}
	for reason, c := range map[string]struct {
		cr   *operator.HierarchyNodeCR
		err  error
		fail bool
	}{
		"ParentNotFound": {cr("acme-ns", nil), fmt.Errorf("%w: x", domain.ErrHierarchyParent), false},
		"PathTaken":      {cr("acme-ns", nil), fmt.Errorf("%w: x", domain.ErrHierarchyTaken), false},
		"Moved":          {cr("acme-ns", nil), fmt.Errorf("%w: x", domain.ErrHierarchyMoved), false},
		"StorageError":   {cr("acme-ns", nil), errors.New("down"), true},
		"InvalidSpec":    {cr("acme-ns", map[string]any{"parent": "payments"}), nil, false},
		"TenantNotFound": {cr("nobody", nil), nil, false},
	} {
		store.err = c.err
		st, err := op.ReconcileHierarchyNode(ctx, c.cr)
		if (err != nil) != c.fail || st.GetCondition("Ready").Status != "False" || st.GetCondition("Ready").Reason != reason {
			t.Errorf("%s: %+v %v", reason, st, err)
		}
	}
	store.err = errors.New("down")
	if _, done, err := op.FinalizeHierarchyNode(ctx, cr("acme-ns", nil)); err == nil || done && err == nil {
		t.Errorf("the finalizer must be tried again: %v %v", done, err)
	}
	store.err, store.orphaned = nil, nil
	if _, done, err := op.FinalizeHierarchyNode(ctx, cr("acme-ns", nil)); err != nil || !done || len(store.orphaned) != 1 {
		t.Errorf("finalize: %v %v %v", done, err, store.orphaned)
	}
	if _, done, err := op.FinalizeHierarchyNode(ctx, cr("nobody", nil)); err != nil || !done || len(store.orphaned) != 1 {
		t.Errorf("finalize without a tenant: %v %v", done, err)
	}
}
