package query_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

type mockGateStore struct {
	*ingest.MemoryStore
	runs    []*domain.IngestRun
	results map[uuid.UUID][]*domain.IngestRunResult
}

func newMockGateStore() *mockGateStore {
	return &mockGateStore{
		MemoryStore: ingest.NewMemoryStore(),
		results:     make(map[uuid.UUID][]*domain.IngestRunResult),
	}
}

func (m *mockGateStore) ListRunsForGate(ctx context.Context, tenantID, sourceID uuid.UUID, commit, digest string) ([]*domain.IngestRun, error) {
	var out []*domain.IngestRun
	for _, r := range m.runs {
		if r.TenantID == tenantID {
			out = append(out, r)
		}
	}
	return out, nil
}

func (m *mockGateStore) ListRunResults(ctx context.Context, tenantID, runID uuid.UUID) ([]*domain.IngestRunResult, error) {
	return m.results[runID], nil
}

func (m *mockGateStore) ListRunScopes(ctx context.Context, tenantID, runID uuid.UUID) ([]string, error) {
	return nil, nil
}

func TestGate_NativeSBOMRun(t *testing.T) {
	st := newMockGateStore()
	tenantID := uuid.New()
	sourceID := uuid.New()

	authn := auth.NewAuthenticatorWithStore(st)
	token := authn.DefaultAdminToken(tenantID)
	api := query.NewAPIWithAuth(st, nil, authn)

	if _, err := st.SaveScanSourceRecord(context.Background(), &domain.ScanSource{ID: sourceID, TenantID: tenantID, Name: "ci", Categories: []string{"all"}}); err != nil {
		t.Fatal(err)
	}

	// 1. In-progress SBOM run
	sbomRunID := uuid.New()
	sbomRun := &domain.IngestRun{
		ID:           sbomRunID,
		TenantID:     tenantID,
		ScanSourceID: sourceID,
		Format:       "sbom-cyclonedx",
		Status:       domain.RunParsing, // in progress
		Context:      domain.UploadContext{Commit: "c123456"},
		CreatedAt:    time.Now().Add(-1 * time.Minute),
	}

	st.runs = []*domain.IngestRun{sbomRun}

	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	gateReq := query.GateRequest{
		Source: sourceID.String(),
		Context: struct {
			Commit      string `json:"commit,omitempty"`
			ImageDigest string `json:"imageDigest,omitempty"`
		}{
			Commit: "c123456",
		},
		Expect: []string{"sbom"},
		Wait:   false,
	}

	bodyBytes, _ := json.Marshal(gateReq)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/gate", bytes.NewReader(bodyBytes))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	mux.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("gate returned status %d: %s", w.Code, w.Body.String())
	}

	var resp query.GateResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decoding gate response: %v", err)
	}

	// While parsing, gate must NOT pass and reason must say waiting
	if resp.Pass {
		t.Error("gate should not pass while sbom run is parsing")
	}

	var foundWaiting bool
	for _, r := range resp.Reasons {
		if r == "waiting for sbom: the run is parsing" {
			foundWaiting = true
			break
		}
	}
	if !foundWaiting {
		t.Errorf("expected reason waiting for sbom, got reasons: %v", resp.Reasons)
	}

	// 2. Complete SBOM run with a new Critical finding
	sbomRun.Status = domain.RunCompleted
	st.results[sbomRunID] = []*domain.IngestRunResult{
		{
			TenantID:    tenantID,
			IngestRunID: sbomRunID,
			FindingKey:  "key-crit",
			Severity:    domain.SeverityCritical,
			IsNew:       true,
		},
	}

	w2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/v1/gate", bytes.NewReader(bodyBytes))
	req2.Header.Set("Authorization", "Bearer "+token)
	req2.Header.Set("Content-Type", "application/json")

	mux.ServeHTTP(w2, req2)

	var resp2 query.GateResponse
	_ = json.Unmarshal(w2.Body.Bytes(), &resp2)

	if resp2.Pass {
		t.Error("gate should fail when completed sbom run has new critical finding")
	}
	if resp2.Summary.New != 1 {
		t.Errorf("summary new = %d, want 1", resp2.Summary.New)
	}
	if len(resp2.Runs) == 0 || resp2.Runs[0] != sbomRunID.String() {
		t.Errorf("expected run %s in runs list, got %v", sbomRunID, resp2.Runs)
	}
}

// gateResultsFail is a store that knows the runs of a build and cannot read what one of them found.
type gateResultsFail struct {
	*mockGateStore
	runsErr error
}

func (g *gateResultsFail) ListRunResults(context.Context, uuid.UUID, uuid.UUID) ([]*domain.IngestRunResult, error) {
	return nil, errors.New("pq: connection reset by 10.0.0.7")
}

func (g *gateResultsFail) ListRunsForGate(ctx context.Context, tenantID, sourceID uuid.UUID, commit, digest string) ([]*domain.IngestRun, error) {
	if g.runsErr != nil {
		return nil, g.runsErr
	}
	return g.mockGateStore.ListRunsForGate(ctx, tenantID, sourceID, commit, digest)
}

// D265: the gate answered "pass" when the results of a finished run could not be read, as if nothing was new.
func TestGate_StaysClosedWhenResultsCannotBeRead(t *testing.T) {
	for name, runsErr := range map[string]error{"the results": nil, "the runs": errors.New("pq: connection reset by 10.0.0.7")} {
		t.Run(name, func(t *testing.T) {
			st := &gateResultsFail{mockGateStore: newMockGateStore(), runsErr: runsErr}
			tenantID := uuid.New()
			authn := auth.NewAuthenticatorWithStore(st)
			st.runs = []*domain.IngestRun{{ID: uuid.New(), TenantID: tenantID, Format: "semgrep", Status: domain.RunCompleted, CreatedAt: time.Now()}}
			mux := http.NewServeMux()
			query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
			req := httptest.NewRequest("POST", "/api/v1/gate", bytes.NewBufferString(`{"source":"default","context":{"commit":"c1"},"expect":["semgrep"]}`))
			req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenantID))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var resp query.GateResponse
			_ = json.Unmarshal(rec.Body.Bytes(), &resp)
			if rec.Code != http.StatusOK || resp.Pass || len(resp.Reasons) != 1 || !strings.Contains(resp.Reasons[0], "could not read") {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), "10.0.0.7") {
				t.Fatalf("the text of the database reached the caller: %s", rec.Body)
			}
		})
	}
}
