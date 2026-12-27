package ingest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/integrations"
)

type failingEventsStore struct {
	*MemoryStore
	err error
}

func (f *failingEventsStore) GetFindingEvents(context.Context, uuid.UUID, uuid.UUID) ([]*domain.FindingEvent, error) {
	return nil, f.err
}

func TestTenantIntegrationPackageCannotRunLuaOrWasm(t *testing.T) {
	st := NewMemoryStore()
	tenantID := domain.NewID()
	luaSpec := []byte(`{"kind":"parser","runtime":"lua","version":"1.0.0","script":"function parse(b) return {} end"}`)
	if err := st.SaveIntegrationPackage(context.Background(), domain.IntegrationPackageRecord{
		TenantID: tenantID, Name: "evil-lua", Kind: "parser", Runtime: "lua", Version: "1.0.0", Spec: luaSpec,
	}); err != nil {
		t.Fatal(err)
	}
	ps := newParserSet(integrations.NewRegistry(), st)
	tenantParsers, _ := ps.tenantAndCluster(context.Background(), tenantID)
	if len(tenantParsers) != 0 {
		t.Fatalf("expected tenant lua IntegrationPackage to be skipped, got %d parsers", len(tenantParsers))
	}
	if _, err := ps.compileParser("evil-lua", luaSpec, false); err == nil {
		t.Fatal("expected compileParser to reject lua for tenant-scoped parser")
	}
	if _, err := ps.compileParser("evil-wasm", []byte(`{"kind":"parser","runtime":"wasm","source":{"file":"/tmp/x.wasm"}}`), false); err == nil {
		t.Fatal("expected compileParser to reject wasm for tenant-scoped parser")
	}
}

func TestHumanDecisionAfterFailsClosedAndClampsFuture(t *testing.T) {
	tenantID, findingID := domain.NewID(), domain.NewID()
	p := NewProcessor(&failingEventsStore{MemoryStore: NewMemoryStore(), err: errors.New("db timeout")}, nil, nil, nil)
	if !p.humanDecisionAfter(context.Background(), tenantID, findingID, time.Now().UTC().Add(-time.Hour)) {
		t.Fatal("expected humanDecisionAfter to fail closed when GetFindingEvents errors")
	}

	mem := NewMemoryStore()
	mem.findingEvents[tenantID.String()+":"+findingID.String()] = []*domain.FindingEvent{{
		FindingID: findingID,
		Type:      "state_changed",
		Actor:     "user:triager@example.com",
		At:        time.Now().UTC().Add(-time.Minute),
	}}
	p2 := NewProcessor(mem, nil, nil, nil)
	if !p2.humanDecisionAfter(context.Background(), tenantID, findingID, time.Now().UTC().Add(365*24*time.Hour)) {
		t.Fatal("expected future-dated VEX timestamp to be clamped and blocked by prior human decision")
	}
}

func TestSaveSBOMAnalysisIfStartedAtFencesStaleWorker(t *testing.T) {
	ctx := context.Background()
	st := NewMemoryStore()
	tenantID, sbomID := domain.NewID(), domain.NewID()
	ref := domain.AnalyzerRef{Kind: domain.AnalyzerKindExternal, Scope: "cluster", Name: "ossindex"}
	_, err := st.ClaimSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: tenantID, SBOMID: sbomID, Analyzer: ref, Trigger: domain.TriggerManual}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Microsecond)
	t2 := time.Now().UTC().Truncate(time.Microsecond)
	if err := st.SaveSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: tenantID, SBOMID: sbomID, Analyzer: ref, State: domain.AnalysisRunning, StartedAt: &t2}); err != nil {
		t.Fatal(err)
	}
	// Stale worker t1 must not overwrite running worker t2.
	ok, err := st.SaveSBOMAnalysisIfStartedAt(ctx, domain.SBOMAnalysis{TenantID: tenantID, SBOMID: sbomID, Analyzer: ref, State: domain.AnalysisFailed, Error: "stale"}, t1)
	if err != nil || ok {
		t.Fatalf("expected stale write to be rejected (ok=false), got ok=%v err=%v", ok, err)
	}
	// Current worker t2 succeeds.
	ok, err = st.SaveSBOMAnalysisIfStartedAt(ctx, domain.SBOMAnalysis{TenantID: tenantID, SBOMID: sbomID, Analyzer: ref, State: domain.AnalysisCompleted}, t2)
	if err != nil || !ok {
		t.Fatalf("expected current worker write to succeed, got ok=%v err=%v", ok, err)
	}
}
