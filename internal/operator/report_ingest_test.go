package operator_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/operator"
)

// riStore is the operator's store with the ReportIngest state and the runs the server wrote.
type riStore struct {
	*apply.MemoryConfigStore
	state map[string]domain.ReportIngestState
	runs  map[uuid.UUID]*domain.IngestRun
}

func (s *riStore) SaveReportIngestState(_ context.Context, _ uuid.UUID, st domain.ReportIngestState) error {
	s.state[st.Namespace+"/"+st.Name] = st
	return nil
}

func (s *riStore) GetReportIngestState(_ context.Context, _ uuid.UUID, ns, name string) (*domain.ReportIngestState, error) {
	if st, ok := s.state[ns+"/"+name]; ok {
		return &st, nil
	}
	return nil, nil
}

func (s *riStore) DeleteReportIngestState(_ context.Context, _ uuid.UUID, ns, name string) error {
	delete(s.state, ns+"/"+name)
	return nil
}

func (s *riStore) GetIngestRun(_ context.Context, _ uuid.UUID, id uuid.UUID) (*domain.IngestRun, error) {
	return s.runs[id], nil
}

// D177: the status of a ReportIngest follows what the server did: pending, refused with the reason, running,
// completed with the counts, failed. An object outside the tenant's prefix is refused by the operator itself (D20).
func TestReportIngest_StatusFollowsTheRun(t *testing.T) {
	ctx := context.Background()
	st := &riStore{MemoryConfigStore: apply.NewMemoryConfigStore(), state: map[string]domain.ReportIngestState{}, runs: map[uuid.UUID]*domain.IngestRun{}}
	op := operator.NewOperator(st, nil, nil, nil)
	if _, err := op.ReconcileTenant(ctx, &operator.TenantCR{Metadata: operator.Metadata{Name: "acme"},
		Spec: operator.TenantSpec{DisplayName: "Acme", Namespaces: []string{"team-a"}}}); err != nil {
		t.Fatal(err)
	}
	tn, _ := st.GetTenantByNamespace(ctx, "team-a")
	spec := map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": domain.ReportIngestObjectPrefix(tn.ID) + "r.sarif"}
	reconcile := func(spec map[string]any) *operator.Condition {
		t.Helper()
		s, err := op.ReconcileReportIngest(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "nightly", Namespace: "team-a", Generation: 1}, Spec: spec})
		if err != nil {
			t.Fatal(err)
		}
		return s.GetCondition("Ready")
	}
	sp, _ := domain.ParseReportIngestSpec([]byte(`{"applicationSlug":"shop","parser":"sarif","objectKey":"` + spec["objectKey"].(string) + `"}`))
	key := domain.ReportIngestUploadKey("team-a", "nightly", sp)

	if c := reconcile(spec); c.Status != "Unknown" || c.Reason != "Pending" {
		t.Fatalf("before the server looked: %+v", c)
	}
	st.state["team-a/nightly"] = domain.ReportIngestState{Namespace: "team-a", Name: "nightly", UploadKey: key, Reason: "ObjectNotFound", Message: "there is no object yet"}
	if c := reconcile(spec); c.Status != "False" || c.Reason != "ObjectNotFound" {
		t.Fatalf("refused: %+v", c)
	}
	runID := uuid.New()
	st.state["team-a/nightly"] = domain.ReportIngestState{Namespace: "team-a", Name: "nightly", UploadKey: key, IngestRunID: &runID}
	st.runs[runID] = &domain.IngestRun{ID: runID, Status: domain.RunParsing}
	if c := reconcile(spec); c.Status != "Unknown" || c.Reason != "Running" {
		t.Fatalf("running: %+v", c)
	}
	st.runs[runID] = &domain.IngestRun{ID: runID, Status: domain.RunCompleted, Stats: domain.IngestStats{Parsed: 9, Created: 4, Closed: 1}}
	if c := reconcile(spec); c.Status != "True" || c.Reason != "Completed" || !strings.Contains(c.Message, "created 4") {
		t.Fatalf("completed: %+v", c)
	}
	st.runs[runID] = &domain.IngestRun{ID: runID, Status: domain.RunFailed, Error: "sha256_mismatch"}
	if c := reconcile(spec); c.Status != "False" || c.Reason != "Failed" || !strings.Contains(c.Message, "sha256_mismatch") {
		t.Fatalf("failed: %+v", c)
	}
	// A state for an older spec does not speak for the new one.
	changed := map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": spec["objectKey"], "branch": "main"}
	if c := reconcile(changed); c.Status != "Unknown" || c.Reason != "Pending" {
		t.Fatalf("after a spec change: %+v", c)
	}
	if c := reconcile(map[string]any{"applicationSlug": "shop", "parser": "sarif", "objectKey": "tenants/" + uuid.NewString() + "/x.sarif"}); c.Status != "False" || c.Reason != "ObjectOutsideTenant" {
		t.Fatalf("another tenant's prefix: %+v", c)
	}
	if _, done, err := op.FinalizeReportIngest(ctx, &operator.PolicyCR{Metadata: operator.Metadata{Name: "nightly", Namespace: "team-a"}}); err != nil || !done {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if _, ok := st.state["team-a/nightly"]; ok {
		t.Fatal("the state of a deleted resource is kept")
	}
}
