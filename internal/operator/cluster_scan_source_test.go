package operator_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"rampart/internal/collector"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
)

// statusStore is a store that also has what the collector wrote.
type statusStore struct {
	*apply.MemoryConfigStore
	st []domain.ClusterScanSourceStatus
}

func (s *statusStore) SaveClusterScanSourceStatus(context.Context, domain.ClusterScanSourceStatus) error {
	return nil
}

func (s *statusStore) ListClusterScanSourceStatus(context.Context) ([]domain.ClusterScanSourceStatus, error) {
	return s.st, nil
}
func (s *statusStore) DeleteClusterScanSourceStatus(context.Context, string) error { return nil }

// D236: the status of a ClusterScanSource is what the collector found, for this spec.
func TestClusterScanSource_Status(t *testing.T) {
	store := &statusStore{MemoryConfigStore: apply.NewMemoryConfigStore()}
	op := operator.NewOperator(store, nil, nil, nil)
	spec := map[string]any{"cluster": "prod", "reports": []any{map[string]any{"group": "reports.example.com", "version": "v1", "resources": []any{"vulnerabilityreports", "auditreports"}, "parser": "tool"}}}
	cr := &operator.PolicyCR{Metadata: operator.Metadata{Name: "tools", Generation: 1}, Spec: spec}
	ready := func() (status, reason, message string) {
		t.Helper()
		st, err := op.ReconcileClusterScanSource(t.Context(), cr)
		if err != nil {
			t.Fatal(err)
		}
		r := st.GetCondition("Ready")
		return r.Status, r.Reason, r.Message
	}
	parsed, err := domain.ParseClusterScanSourceSpec([]byte(`{"cluster":"prod","reports":[{"group":"reports.example.com","version":"v1","resources":["vulnerabilityreports","auditreports"],"parser":"tool"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	look := func(reason string, resources ...string) domain.ClusterScanSourceStatus {
		st := domain.ClusterScanSourceStatus{Name: "tools", SpecHash: collector.SpecHash(parsed), Reason: reason, Message: "a note", CheckedAt: time.Now()}
		for i, r := range resources {
			st.Resources = append(st.Resources, domain.ClusterResourceStatus{Resource: []string{"v", "a"}[i], Reason: r, Reports: 5, Workloads: 3, NoTenant: 2, Started: 9, Message: "why"})
		}
		return st
	}
	pods := func(reason string, st domain.ClusterScanSourceStatus) domain.ClusterScanSourceStatus {
		st.Running = &domain.ClusterRunningStatus{Pods: 99, Images: 7, Workloads: 4, NoTenant: 31, Reason: reason, Message: "why"}
		return st
	}
	other := look("", "", "")
	other.SpecHash = "another"
	for name, tc := range map[string]struct {
		st                    []domain.ClusterScanSourceStatus
		status, reason, wants string
	}{
		"not looked at yet":    {nil, "Unknown", "Pending", "waiting"},
		"the spec has changed": {[]domain.ClusterScanSourceStatus{other}, "Unknown", "Pending", "waiting"},
		"all are read":         {[]domain.ClusterScanSourceStatus{look("", "", "")}, "True", "Reading", "v: 5 reports of 3 workloads, 2 reports of namespaces that belong to no tenant; a: 5 reports of 3 workloads, 2 reports of namespaces that belong to no tenant; a note"},
		"one is not":           {[]domain.ClusterScanSourceStatus{look("", "", "NotInCluster")}, "True", "PartlyRead", "a: NotInCluster, why"},
		"none is":              {[]domain.ClusterScanSourceStatus{look("", "Forbidden", "NotInCluster")}, "False", "Forbidden", "a: NotInCluster, why"},
		"the pods too":         {[]domain.ClusterScanSourceStatus{pods("", look(""))}, "True", "Reading", "pods: 7 images of 4 workloads, and pods of namespaces that belong to no tenant; a note"},
		"not the pods":         {[]domain.ClusterScanSourceStatus{pods("Forbidden", look("", ""))}, "True", "PartlyRead", "pods: Forbidden, why"},
		"only the pods":        {[]domain.ClusterScanSourceStatus{pods("Forbidden", look(""))}, "False", "Forbidden", "pods: Forbidden, why"},
		"it is suspended":      {[]domain.ClusterScanSourceStatus{look("Suspended")}, "False", "Suspended", "a note"},
	} {
		store.st = tc.st
		if s, r, m := ready(); s != tc.status || r != tc.reason || !strings.Contains(m, tc.wants) {
			t.Errorf("%s: %s %s %q", name, s, r, m)
		}
	}
	cr.Spec = map[string]any{"cluster": "prod"}
	if s, r, m := ready(); s != "False" || r != "InvalidSpec" || !strings.Contains(m, "reports") {
		t.Errorf("a wrong spec: %s %s %q", s, r, m)
	}
	if _, done, err := op.FinalizeClusterScanSource(t.Context(), cr); err != nil || !done {
		t.Fatalf("deleted: %v %v", done, err)
	}
	if left, err := store.ListPoliciesByKind(t.Context(), domain.NewID(), domain.ClusterScanSourceKind); err != nil || len(left) != 0 {
		t.Fatalf("it is still read: %v %v", left, err)
	}
}
