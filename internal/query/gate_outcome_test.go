package query_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/query"
	"rampart/internal/store"
)

// keepingGate is a store that remembers the verdicts it was given, and can refuse them.
type keepingGate struct {
	gateResultsFail
	broken bool // the results of a run cannot be read
	refuse error
	kept   []*domain.GateVerdict
}

func (g *keepingGate) ListRunResults(ctx context.Context, tenantID, runID uuid.UUID) ([]*domain.IngestRunResult, error) {
	if g.broken {
		return g.gateResultsFail.ListRunResults(ctx, tenantID, runID)
	}
	return g.results[runID], nil
}

func (g *keepingGate) RecordGateVerdict(ctx context.Context, v *domain.GateVerdict) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if g.refuse != nil {
		return g.refuse
	}
	g.kept = append(g.kept, v)
	return nil
}

func (g *keepingGate) ListGateVerdicts(context.Context, uuid.UUID, store.GateVerdictFilter) ([]domain.GateVerdict, error) {
	return nil, errors.New("pq: relation of 10.0.0.7")
}

// D266: each way to end has its name, "still waiting" has none, and a verdict that cannot be stored changes nothing for
// the pipeline.
func TestGate_KeepsItsVerdict(t *testing.T) {
	app := uuid.New()
	run := func(format string, status domain.IngestRunStatus) *domain.IngestRun {
		return &domain.IngestRun{ID: uuid.New(), ApplicationID: app, Format: format, Status: status, CreatedAt: time.Now(), Context: domain.UploadContext{Branch: "main"}}
	}
	fresh := func(sev domain.Severity, title string) *domain.IngestRunResult {
		return &domain.IngestRunResult{FindingKey: title, Title: title, IsNew: true, Severity: sev}
	}
	type setup struct {
		runs    []*domain.IngestRun
		results []*domain.IngestRunResult // of the first run
		broken  bool
		refuse  error
		wait    bool
	}
	for name, tc := range map[string]struct {
		setup
		pass bool
		want domain.GateOutcome // empty: nothing is kept
	}{
		"passed":                      {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunCompleted)}}, true, domain.GatePassed},
		"blocked":                     {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunCompleted)}, results: []*domain.IngestRunResult{fresh("high", "h"), fresh("critical", "c")}}, false, domain.GateBlocked},
		"blocked, and another failed": {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunCompleted), run("trivy", domain.RunFailed)}, results: []*domain.IngestRunResult{fresh("high", "h")}}, false, domain.GateBlocked},
		"failed":                      {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunFailed)}}, false, domain.GateRunFailed},
		"not read":                    {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunCompleted)}, broken: true}, false, domain.GateNotRead},
		"still waiting":               {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunParsing)}}, false, ""},
		"waited in vain":              {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunParsing)}, wait: true}, false, domain.GateTimedOut},
		"cannot be stored":            {setup{runs: []*domain.IngestRun{run("semgrep", domain.RunCompleted)}, refuse: errors.New("disk full")}, true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			tenantID := uuid.New()
			st := &keepingGate{gateResultsFail: gateResultsFail{mockGateStore: newMockGateStore()}, broken: tc.broken, refuse: tc.refuse}
			expect := []string{}
			for _, r := range tc.runs {
				r.TenantID = tenantID
				st.runs, expect = append(st.runs, r), append(expect, r.Format)
			}
			st.results[tc.runs[0].ID] = tc.results
			authn := auth.NewAuthenticatorWithStore(st)
			mux := http.NewServeMux()
			query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
			body, _ := json.Marshal(map[string]any{"source": "default", "context": map[string]string{"commit": "c1"}, "expect": expect, "failOn": "high", "wait": tc.wait, "timeoutSeconds": 1})
			req := httptest.NewRequest("POST", "/api/v1/gate", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenantID))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var resp query.GateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK || resp.Pass != tc.pass {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if tc.want == "" {
				if len(st.kept) != 0 {
					t.Fatalf("kept %+v", st.kept[0])
				}
				return
			}
			if len(st.kept) != 1 {
				t.Fatalf("%d kept", len(st.kept))
			}
			v := st.kept[0]
			if v.Outcome != tc.want || v.TenantID != tenantID || v.Commit != "c1" || v.Branch != "main" || len(v.ApplicationIDs) != 1 || v.ApplicationIDs[0] != app {
				t.Errorf("%+v", v)
			}
			if name == "blocked" && (v.BlockingCount != 2 || v.Blocking[0].Title != "c") {
				t.Errorf("the worst is first: %+v", v.Blocking)
			}
		})
	}

	// The list says that it cannot be read, without the text of the database.
	st := &keepingGate{gateResultsFail: gateResultsFail{mockGateStore: newMockGateStore()}}
	authn := auth.NewAuthenticatorWithStore(st)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
	req := httptest.NewRequest("GET", "/api/v1/gate-verdicts", nil)
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(uuid.New()))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusInternalServerError || bytes.Contains(rec.Body.Bytes(), []byte("10.0.0.7")) {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
