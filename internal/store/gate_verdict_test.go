package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/query"
	"rampart/internal/store"
)

// askGate asks the CI gate about a commit, as a pipeline does.
func (h *uploadHarness) askGate(commit string, more map[string]any) query.GateResponse {
	h.t.Helper()
	body := map[string]any{"context": map[string]any{"commit": commit}, "expect": []string{"semgrep"}, "failOn": "high"}
	for k, v := range more {
		body[k] = v
	}
	code, raw := h.callAs(h.tokenFor(auth.RoleIngest, "ci"), "POST", "/api/v1/gate", body, nil)
	if code != http.StatusOK {
		h.t.Fatalf("gate: %d %s", code, raw)
	}
	var out query.GateResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// verdicts reads the list as a viewer.
func (h *uploadHarness) verdicts(q string) query.GateVerdictsResponse {
	h.t.Helper()
	code, raw := h.callAs(h.tokenFor(auth.RoleViewer, "vic@acme.example"), "GET", "/api/v1/gate-verdicts"+q, nil, nil)
	if code != http.StatusOK {
		h.t.Fatalf("verdicts%s: %d %s", q, code, raw)
	}
	var out query.GateVerdictsResponse
	if err := json.Unmarshal(raw, &out); err != nil {
		h.t.Fatal(err)
	}
	return out
}

// outcomes is the list as "outcome*asked", newest first.
func outcomes(r query.GateVerdictsResponse) string {
	var out []string
	for _, v := range r.Items {
		out = append(out, fmt.Sprintf("%s*%d", v.Outcome, v.Asked))
	}
	return strings.Join(out, " ")
}

// D266, end to end: a pull request that is refused, asked again, repaired, and passes.
func TestGateVerdicts_TheStoryOfABuild(t *testing.T) {
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	repo := "github.com/acme/shop"
	send := func(branch, commit string, results ...string) domain.IngestRun {
		t.Helper()
		return h.waitRun(h.uploadAndComplete(semgrepReport(results...), domain.UploadContext{Repository: repo, Branch: branch, Commit: commit, PipelineURL: "https://ci.example/7"}))
	}
	send("main", "m1", semgrepResult("rule.old", "src/old.go", 3))
	if got := h.verdicts(""); len(got.Items) != 0 || got.Items == nil {
		t.Fatalf("a verdict without a question: %+v", got)
	}

	// Not there yet: an answer that is no verdict.
	if g := h.askGate("p1", nil); g.Pass {
		t.Fatalf("passed without a report: %+v", g)
	}
	if got := outcomes(h.verdicts("")); got != "" {
		t.Fatalf("waiting was stored: %s", got)
	}

	run := send("refs/pull/7/merge", "p1", semgrepResult("rule.old", "src/old.go", 3), semgrepResult("rule.new", "src/new.go", 9))
	g := h.askGate("p1", nil)
	if g.Pass || len(g.Blocking) != 1 || g.Blocking[0].Title == "" {
		t.Fatalf("the new finding of the pull request, with its title: %+v", g)
	}
	first := h.verdicts("").Items
	if len(first) != 1 {
		t.Fatalf("%d verdicts", len(first))
	}
	v := first[0]
	if v.Outcome != domain.GateBlocked || v.Commit != "p1" || v.Repository != repo || v.PipelineURL != "https://ci.example/7" || !strings.Contains(v.Branch, "7") ||
		v.FailOn != domain.SeverityHigh || v.New != 1 || v.Existing != 1 || v.BlockingCount != 1 || v.Asked != 1 || strings.Join(v.Expected, ",") != "semgrep" {
		t.Errorf("the verdict: %+v", v)
	}
	if len(v.Runs) != 1 || v.Runs[0] != run.ID || len(v.Applications) != 1 || v.Applications[0].ID != run.ApplicationID || v.Applications[0].Name == "" {
		t.Errorf("the runs and the application: %+v", v)
	}
	if b := v.Blocking[0]; b.Path != "src/new.go" || b.Severity != domain.SeverityHigh || b.Run != run.ID || b.Title != g.Blocking[0].Title || b.FindingID != nil {
		t.Errorf("a finding of a pull request is not in the inventory: %+v", b)
	}

	// The same again: one row, with a later time. Only the new verdict was told to the open pages.
	events := func() int {
		return h.count(`SELECT count(*) FROM live_event WHERE tenant_id = $1 AND topic = 'ingests' AND application_id IS NULL`, h.tenant)
	}
	told := events()
	h.askGate("p1", nil)
	if told != 1 || events() != told {
		t.Errorf("the live stream: %d, then %d", told, events())
	}
	again := h.verdicts("").Items
	if len(again) != 1 || again[0].Asked != 2 || again[0].ID != v.ID || !again[0].AskedAt.After(v.AskedAt) || !again[0].CreatedAt.Equal(v.CreatedAt) {
		t.Fatalf("asked twice: %+v", again)
	}
	// Another threshold is another question.
	if g := h.askGate("p1", map[string]any{"failOn": "critical"}); !g.Pass {
		t.Fatalf("nothing is critical: %+v", g)
	}
	// Repaired, on the same commit.
	send("refs/pull/7/merge", "p1", semgrepResult("rule.old", "src/old.go", 3))
	if g := h.askGate("p1", nil); !g.Pass {
		t.Fatalf("repaired: %+v", g)
	}
	if got := outcomes(h.verdicts("")); got != "passed*1 passed*1 blocked*2" {
		t.Fatalf("the story: %s", got)
	}

	// On the branch that is tracked, the finding has a page to go to.
	send("main", "m2", semgrepResult("rule.old", "src/old.go", 3), semgrepResult("rule.new", "src/new.go", 9))
	h.askGate("m2", nil)
	if b := h.verdicts("?limit=1").Items[0].Blocking; len(b) != 1 || b[0].FindingID == nil || *b[0].FindingID != findingByRule(t, h, "rule.new").ID {
		t.Errorf("the finding in the inventory: %+v", b)
	}

	// Filters.
	app := run.ApplicationID.String()
	for q, want := range map[string]string{
		"?outcome=blocked":                         "blocked*1 blocked*2",
		"?outcome=timed_out":                       "",
		"?application=" + app + "&outcome=blocked": "blocked*1 blocked*2",
		"?application=" + uuid.NewString():         "",
	} {
		if got := outcomes(h.verdicts(q)); got != want {
			t.Errorf("%s: %q, want %q", q, got, want)
		}
	}
	// Pages: each row once, in order.
	var seen []string
	cursor := ""
	for range 10 {
		p := h.verdicts("?limit=1" + cursor)
		seen = append(seen, outcomes(p))
		if p.NextCursor == "" {
			break
		}
		cursor = "&cursor=" + p.NextCursor
	}
	if got := strings.Join(seen, " "); got != "blocked*1 passed*1 passed*1 blocked*2" {
		t.Errorf("by pages: %s", got)
	}
}

// A report that cannot be read, and one that never comes.
func TestGateVerdicts_FailedAndLate(t *testing.T) {
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	run := h.waitRun(h.uploadAndComplete([]byte(`{"results": [`), domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main", Commit: "f1"}))
	if run.Status != domain.RunFailed {
		t.Fatalf("the run is %s", run.Status)
	}
	h.askGate("f1", nil)
	h.askGate("nobody", map[string]any{"wait": true, "timeoutSeconds": 1})
	got := h.verdicts("").Items
	if len(got) != 2 || got[0].Outcome != domain.GateTimedOut || got[1].Outcome != domain.GateRunFailed {
		t.Fatalf("%+v", got)
	}
	if late := got[0]; len(late.Runs) != 0 || len(late.Applications) != 0 || late.Commit != "nobody" || !strings.Contains(strings.Join(late.Reasons, ";"), "semgrep") {
		t.Errorf("what did not come is named: %+v", late)
	}
	if failed := got[1]; len(failed.Runs) != 1 || failed.Runs[0] != run.ID {
		t.Errorf("the failed run is named: %+v", failed)
	}
}

// Who may read, what is refused, and that one tenant never sees another's.
func TestGateVerdicts_WhoMayRead(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	source, err := h.store.EnsureScanSource(ctx, h.tenant, "default")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.RecordGateVerdict(ctx, &domain.GateVerdict{TenantID: h.tenant, ScanSourceID: source, Commit: "c", FailOn: domain.SeverityHigh, Outcome: domain.GatePassed}); err != nil {
		t.Fatal(err)
	}
	if code, b := h.callAs(h.tokenFor(auth.RoleIngest, "ci"), "GET", "/api/v1/gate-verdicts", nil, nil); code != http.StatusForbidden {
		t.Errorf("an ingest token: %d %s", code, b)
	}
	viewer := h.tokenFor(auth.RoleViewer, "vic@acme.example")
	for _, q := range []string{"?outcome=fine", "?application=shop", "?cursor=xx"} {
		if code, b := h.callAs(viewer, "GET", "/api/v1/gate-verdicts"+q, nil, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", q, code, b)
		}
	}
	other := newUploadHarness(t)
	if got := other.verdicts("").Items; len(got) != 0 {
		t.Errorf("another tenant sees %+v", got)
	}
	if list, err := h.store.ListGateVerdicts(ctx, h.tenant, store.GateVerdictFilter{Limit: 5}); err != nil || len(list) != 1 {
		t.Errorf("its own: %v %v", list, err)
	}
}

// Many at once, more findings than the list holds, and the end after 90 days.
func TestGateVerdicts_BoundsAndHousekeeping(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	source, err := h.store.EnsureScanSource(ctx, h.tenant, "default")
	if err != nil {
		t.Fatal(err)
	}
	verdict := func(n int, last string) *domain.GateVerdict {
		v := &domain.GateVerdict{TenantID: h.tenant, ScanSourceID: source, Commit: "big", FailOn: domain.SeverityHigh, Outcome: domain.GateBlocked, BlockingCount: n}
		for i := range n {
			v.Blocking = append(v.Blocking, domain.GateBlocking{Key: fmt.Sprintf("k%03d", i), Severity: domain.SeverityHigh})
		}
		v.Blocking[n-1].Key = last
		return v
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			if err := h.store.RecordGateVerdict(ctx, verdict(70, "z")); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	list := h.verdicts("").Items
	if len(list) != 1 || list[0].Asked != 8 || list[0].BlockingCount != 70 || len(list[0].Blocking) != domain.MaxGateBlocking {
		t.Fatalf("eight at once: %s, %d of %d listed", outcomes(query.GateVerdictsResponse{Items: list}), len(list[0].Blocking), list[0].BlockingCount)
	}
	// A difference past the end of the list is a difference.
	if err := h.store.RecordGateVerdict(ctx, verdict(70, "other")); err != nil {
		t.Fatal(err)
	}
	if got := outcomes(h.verdicts("")); got != "blocked*1 blocked*8" {
		t.Fatalf("another last finding: %s", got)
	}
	// 91 days: the older of the two was asked again yesterday and stays.
	if _, err := h.sys.Pool().Exec(ctx, `UPDATE gate_verdict SET created_at = now() - interval '91 days', asked_at = CASE WHEN asked = 8 THEN now() - interval '1 day' ELSE now() - interval '91 days' END WHERE tenant_id = $1`, h.tenant); err != nil {
		t.Fatal(err)
	}
	if res, err := store.Housekeeping(ctx, h.sys.Pool(), time.Now()); err != nil || res["gate_verdict"] < 1 {
		t.Fatalf("%v %v", res, err)
	}
	if got := outcomes(h.verdicts("")); got != "blocked*8" {
		t.Fatalf("after housekeeping: %s", got)
	}
}
