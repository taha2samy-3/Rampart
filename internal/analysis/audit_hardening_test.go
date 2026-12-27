package analysis_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analysis"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
)

type failingGetAnalysisStore struct {
	*ingest.MemoryStore
	getErr error
	fail   bool
}

func (f *failingGetAnalysisStore) GetSBOMAnalysis(ctx context.Context, tenantID, sbomID uuid.UUID, ref domain.AnalyzerRef) (*domain.SBOMAnalysis, error) {
	if f.fail {
		return nil, f.getErr
	}
	return f.MemoryStore.GetSBOMAnalysis(ctx, tenantID, sbomID, ref)
}

func TestAnalysis_PreMergeCheckFailsClosedOnStoreError(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	ws := &failingGetAnalysisStore{MemoryStore: e.st, getErr: errors.New("db blip")}
	proc := ingest.NewProcessor(ws, nil, objectstore.NewMemory(), nil)
	e.svc = analysis.New(ws, proc, e.q, ws, analysis.Config{}, nil)
	e.svc.SetClock(func() time.Time { return e.now })
	e.svc.SetDialer(func(target string, _ bool) (analysis.ExternalAnalyzer, error) {
		f := e.svcs["sonatype"]
		ws.fail = true // fail right before pre-merge ownership check
		return f, nil
	})
	ref := e.analyzer("sonatype", spec("sonatype"))
	e.svcs["sonatype"].findings = finds("CVE-999")
	if err := e.run(ref, 1); err == nil {
		t.Fatal("expected Run to fail closed when pre-merge GetSBOMAnalysis errors")
	}
	if fs, _ := e.st.ListFindings(e.ctx, e.tenant); len(fs) != 0 {
		t.Fatalf("expected 0 findings merged on fail-closed error, got %d", len(fs))
	}
}

func TestAnalysis_InitialSaveSkipsWhenAlreadyRunning(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	ref := e.analyzer("sonatype", spec("sonatype"))
	t2 := e.now.Add(5 * time.Minute).Truncate(time.Microsecond)
	if _, err := e.st.ClaimSBOMAnalysis(e.ctx, domain.SBOMAnalysis{TenantID: e.tenant, SBOMID: e.sbom.ID, Analyzer: ref, Trigger: domain.TriggerManual}, time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveSBOMAnalysis(e.ctx, domain.SBOMAnalysis{TenantID: e.tenant, SBOMID: e.sbom.ID, Analyzer: ref, State: domain.AnalysisRunning, StartedAt: &t2}); err != nil {
		t.Fatal(err)
	}
	args := jobs.AnalyzeSBOMArgs{TenantID: e.tenant, SBOMID: e.sbom.ID, AnalyzerKind: ref.Kind, AnalyzerScope: ref.Scope, AnalyzerName: ref.Name, Trigger: "manual"}
	if err := e.svc.Run(e.ctx, args, 1, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if e.svcs["sonatype"].calls != 0 {
		t.Fatalf("expected stale worker not to call analyzer when already running, got %d calls", e.svcs["sonatype"].calls)
	}
	got := e.state(ref)
	if got.StartedAt == nil || !got.StartedAt.Equal(t2) {
		t.Fatalf("expected started_at %v preserved, got %v", t2, got.StartedAt)
	}
}

func TestPolicy_StaleWorkerCannotOverwriteNewerClaim(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", "component.direct")
	if _, err := e.st.ClaimSBOMAnalysis(e.ctx, domain.SBOMAnalysis{TenantID: e.tenant, SBOMID: e.sbom.ID, Analyzer: ref, Trigger: domain.TriggerManual}, time.Hour); err != nil {
		t.Fatal(err)
	}
	newer := e.now.Add(10 * time.Minute).Truncate(time.Microsecond)
	e.ps.during = func() {
		// Simulate another worker re-claiming and starting mid-evaluation.
		_ = e.st.SaveSBOMAnalysis(e.ctx, domain.SBOMAnalysis{TenantID: e.tenant, SBOMID: e.sbom.ID, Analyzer: ref, State: domain.AnalysisRunning, StartedAt: &newer})
	}
	args := jobs.AnalyzeSBOMArgs{TenantID: e.tenant, SBOMID: e.sbom.ID, AnalyzerKind: ref.Kind, AnalyzerScope: ref.Scope, AnalyzerName: ref.Name, Trigger: "manual"}
	if err := e.svc.Run(e.ctx, args, 1, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := e.state(ref); got.State != domain.AnalysisRunning || got.StartedAt == nil || !got.StartedAt.Equal(newer) {
		t.Fatalf("expected newer running claim preserved, got %+v", got)
	}
}
