package query_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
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
	scopes map[uuid.UUID]error // the scanners of a run cannot be read
	kept   []*domain.GateVerdict
}

func (g *keepingGate) ListRunScopes(_ context.Context, _, runID uuid.UUID) ([]string, error) {
	return nil, g.scopes[runID]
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

// gateAnswer asks the gate about one input of a build.
func gateAnswer(t *testing.T, st *keepingGate, tenantID uuid.UUID, expect string) query.GateResponse {
	t.Helper()
	authn := auth.NewAuthenticatorWithStore(st)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
	req := httptest.NewRequest("POST", "/api/v1/gate", bytes.NewBufferString(`{"source":"default","context":{"commit":"c1"},"failOn":"high","expect":["`+expect+`"]}`))
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenantID))
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	var resp query.GateResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	return resp
}

// An older run does not answer for a newer one that could not be looked at (D294).
func TestGate_ANewerRunThatCannotBeReadIsNotSkipped(t *testing.T) {
	tenantID, now := uuid.New(), time.Now()
	older := &domain.IngestRun{ID: uuid.New(), TenantID: tenantID, Format: "trivy", Status: domain.RunCompleted, CreatedAt: now.Add(-time.Hour)}
	newer := &domain.IngestRun{ID: uuid.New(), TenantID: tenantID, Format: "sarif", Status: domain.RunCompleted, CreatedAt: now}
	st := &keepingGate{gateResultsFail: gateResultsFail{mockGateStore: newMockGateStore()}, scopes: map[uuid.UUID]error{}}
	st.runs = []*domain.IngestRun{older, newer}
	if resp := gateAnswer(t, st, tenantID, "trivy"); !resp.Pass {
		t.Fatalf("the newer run is of another scanner: %+v", resp)
	}
	st.scopes[newer.ID] = errors.New("connection reset by 10.0.0.7")
	resp := gateAnswer(t, st, tenantID, "trivy")
	if resp.Pass || len(resp.Reasons) != 1 || resp.Reasons[0] != "trivy: could not read which scanners a run is of" {
		t.Errorf("%+v", resp)
	}
	if last := st.kept[len(st.kept)-1]; last.Outcome != domain.GateNotRead {
		t.Errorf("kept as %q", last.Outcome)
	}
}

// A report of which some records could not be read does not pass, and what blocks in the rest of it is still said (D294).
func TestGate_ARunWithUnreadableRecords(t *testing.T) {
	tenantID := uuid.New()
	run := &domain.IngestRun{ID: uuid.New(), TenantID: tenantID, Format: "semgrep", Status: domain.RunCompletedWithErrors, CreatedAt: time.Now()}
	st := &keepingGate{gateResultsFail: gateResultsFail{mockGateStore: newMockGateStore()}}
	st.runs = []*domain.IngestRun{run}
	if resp := gateAnswer(t, st, tenantID, "semgrep"); !resp.Pass {
		t.Errorf("a held close is not an unreadable record: %+v", resp)
	}
	run.Stats.RecordErrors = 2
	if resp := gateAnswer(t, st, tenantID, "semgrep"); resp.Pass || len(resp.Blocking) != 0 || resp.Reasons[0] != "semgrep: 2 record(s) could not be read" {
		t.Errorf("%+v", resp)
	}
	st.results[run.ID] = []*domain.IngestRunResult{{FindingKey: "k", Title: "k", IsNew: true, Severity: "high"}}
	if resp := gateAnswer(t, st, tenantID, "semgrep"); resp.Pass || len(resp.Blocking) != 1 {
		t.Errorf("the finding that blocks is not named: %+v", resp)
	}
}

// recovering is a store that cannot read something the first times it is asked.
type recovering struct {
	*keepingGate
	runs, scopes, results int // failures that are left
	asked                 int
}

func (s *recovering) fails(left *int) error {
	s.asked++
	if *left > 0 {
		*left--
		return errors.New("connection reset by 10.0.0.7")
	}
	return nil
}

func (s *recovering) ListRunsForGate(ctx context.Context, tenantID, source uuid.UUID, commit, digest string) ([]*domain.IngestRun, error) {
	if err := s.fails(&s.runs); err != nil {
		return nil, err
	}
	return s.keepingGate.ListRunsForGate(ctx, tenantID, source, commit, digest)
}

func (s *recovering) ListRunScopes(_ context.Context, _, _ uuid.UUID) ([]string, error) {
	return []string{"trivy"}, s.fails(&s.scopes)
}

func (s *recovering) ListRunResults(ctx context.Context, tenantID, runID uuid.UUID) ([]*domain.IngestRunResult, error) {
	if err := s.fails(&s.results); err != nil {
		return nil, err
	}
	return s.keepingGate.ListRunResults(ctx, tenantID, runID)
}

// A pipeline that waits is not refused for one failed read: the gate looks again until the time is up, and answers with the newest run (D294).
func TestGate_WaitsForWhatCouldNotBeRead(t *testing.T) {
	const always = 1 << 20
	for name, tc := range map[string]struct {
		runs, scopes, results int
		wait                  bool
		timeout               int
		want                  domain.GateOutcome
		timedOut              bool
	}{
		"the runs, once":             {runs: 1, wait: true, timeout: 20, want: domain.GateBlocked},
		"the scanners, once":         {scopes: 1, wait: true, timeout: 20, want: domain.GateBlocked},
		"the results, once":          {results: 1, wait: true, timeout: 20, want: domain.GateBlocked},
		"the scanners, never":        {scopes: always, wait: true, timeout: 1, want: domain.GateNotRead, timedOut: true},
		"the scanners, not waiting":  {scopes: 1, want: domain.GateNotRead},
		"the results, never":         {results: always, wait: true, timeout: 1, want: domain.GateNotRead, timedOut: true},
		"everything, and no failure": {wait: true, timeout: 20, want: domain.GateBlocked},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tenantID, now := uuid.New(), time.Now()
			older := &domain.IngestRun{ID: uuid.New(), TenantID: tenantID, Format: "trivy", Status: domain.RunCompleted, CreatedAt: now.Add(-time.Hour)}
			newer := &domain.IngestRun{ID: uuid.New(), TenantID: tenantID, Format: "sarif", Status: domain.RunCompleted, CreatedAt: now}
			kept := &keepingGate{gateResultsFail: gateResultsFail{mockGateStore: newMockGateStore()}}
			kept.mockGateStore.runs = []*domain.IngestRun{older, newer}
			kept.results[newer.ID] = []*domain.IngestRunResult{{FindingKey: "k", Title: "k", IsNew: true, Severity: "high"}}
			st := &recovering{keepingGate: kept, runs: tc.runs, scopes: tc.scopes, results: tc.results}
			authn := auth.NewAuthenticatorWithStore(st)
			mux := http.NewServeMux()
			query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
			body, _ := json.Marshal(map[string]any{"source": "default", "context": map[string]string{"commit": "c1"}, "expect": []string{"trivy"}, "failOn": "high", "wait": tc.wait, "timeoutSeconds": tc.timeout})
			req := httptest.NewRequest("POST", "/api/v1/gate", bytes.NewReader(body))
			req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenantID))
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			var resp query.GateResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != http.StatusOK || resp.Pass {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if len(kept.kept) != 1 || kept.kept[0].Outcome != tc.want {
				t.Errorf("kept %+v", kept.kept)
			}
			if slices.Contains(resp.Reasons, "timeout") != tc.timedOut {
				t.Errorf("%v", resp.Reasons)
			}
			for _, id := range resp.Runs {
				if id == older.ID.String() {
					t.Error("the older run answered for the newer one")
				}
			}
		})
	}
}
