package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/automation"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/query"
)

// automationPolicy puts a policy of the tenant in force, as the operator does.
func (h *uploadHarness) automationPolicy(name, spec string) {
	h.t.Helper()
	if _, err := automation.Parse([]byte(spec)); err != nil {
		h.t.Fatal(err)
	}
	if err := h.sys.SaveTenantPolicy(context.Background(), h.tenant, automation.Kind, apply.PolicyObject{Namespace: "team", Name: name, Spec: []byte(spec)}); err != nil {
		h.t.Fatal(err)
	}
}

// match is the recorded result of a policy on a finding; empty when there is none.
func (h *uploadHarness) match(ref string, finding uuid.UUID) (mode, outcome, detail string) {
	h.t.Helper()
	_ = h.pool.QueryRow(context.Background(), `SELECT mode, outcome, detail FROM automation_match WHERE tenant_id = $1 AND policy_ref = $2 AND finding_id = $3`,
		h.tenant, ref, finding).Scan(&mode, &outcome, &detail)
	return mode, outcome, detail
}

func (h *uploadHarness) scan(report []byte, branch, commit string) domain.IngestRun {
	h.t.Helper()
	run := h.waitRun(h.uploadAndComplete(report, domain.UploadContext{Repository: "github.com/acme/automation", Branch: branch, Commit: commit}))
	if run.Status != domain.RunCompleted {
		h.t.Fatalf("run: %s %s", run.Status, run.Error)
	}
	return run
}

// reworded is the same report with another message for a rule: the scanner changed the finding.
func reworded(report []byte, rule string) []byte {
	return bytes.ReplaceAll(report, []byte("problem "+rule), []byte("reworded "+rule))
}

// D228, end to end: an enforced policy decides a new finding, the timeline says which policy did, the CI gate does not
// count it, and no ticket is asked for it. The finding it does not match is untouched.
func TestAutomation_AnEnforcedPolicyDecidesNewFindings(t *testing.T) {
	h := newUploadHarness(t)
	h.automationPolicy("tests", `{"mode":"enforce","condition":"finding.rule_id == 'rule.test'",
		"actions":{"setState":{"state":"out_of_scope","note":"test code"},"addTags":["test-code"]}}`)
	h.scan(miniSARIF(map[string]string{"rule.test": "9.5", "rule.real": "9.5"}), "main", "c1")

	got := findingOnTrack(t, h, "rule.test", "main")
	if got.State != domain.StateOutOfScope || got.PreviousState != domain.StateOpen || got.StateReason != "test code" || got.ResolvedAt == nil || !slices.Equal(got.Tags, []string{"test-code"}) {
		t.Errorf("the policy was not carried out: %+v", got)
	}
	events, err := h.store.GetFindingEvents(context.Background(), h.tenant, got.ID)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range events {
		types = append(types, e.Type)
		if (e.Type == "state_changed" || e.Type == "tags_changed") && e.Actor != "policy:team/tests" {
			t.Errorf("%s was made by %q", e.Type, e.Actor)
		}
	}
	for _, want := range []string{"created", "state_changed", "tags_changed"} {
		if !slices.Contains(types, want) {
			t.Errorf("the timeline has no %s: %v", want, types)
		}
	}
	if slices.Contains(types, "ticket_requested") {
		t.Error("a ticket was asked for a finding that the policy decided")
	}
	if mode, outcome, _ := h.match("team/tests", got.ID); mode != "enforce" || outcome != "applied" {
		t.Errorf("recorded: %q %q", mode, outcome)
	}

	other := findingOnTrack(t, h, "rule.real", "main")
	if _, outcome, _ := h.match("team/tests", other.ID); other.State != domain.StateOpen || len(other.Tags) != 0 || outcome != "" {
		t.Errorf("a finding that does not match was touched: %+v, %q", other, outcome)
	}
	if _, g := h.gate("c1", []string{"semgrep"}, "high"); g.Pass || len(g.Blocking) != 1 || g.Blocking[0].Path != "src/rule.real.go" {
		t.Errorf("gate: %+v", g)
	}
}

// A policy acts once on a finding: what a person undoes stays undone, even when the scanner reports a change.
func TestAutomation_APersonHasTheLastWord(t *testing.T) {
	h := newUploadHarness(t)
	triager := h.tokenFor(auth.RoleTriager, "sara@acme.example")
	h.automationPolicy("p", `{"mode":"enforce","triggers":["finding.created","finding.updated"],"condition":"true","actions":{"setState":{"state":"out_of_scope","note":"n"}}}`)
	report := miniSARIF(map[string]string{"rule.a": "7.5"})
	h.scan(report, "main", "c1")
	f := findingOnTrack(t, h, "rule.a", "main")
	if f.State != domain.StateOutOfScope {
		t.Fatalf("state %s", f.State)
	}
	if code, body := h.callAs(triager, "PATCH", "/api/v1/findings/"+f.ID.String(), map[string]any{"state": "open", "note": "it is real"}, nil); code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", code, body)
	}
	if run := h.scan(reworded(report, "rule.a"), "main", "c2"); run.Stats.Updated != 1 {
		t.Fatalf("the second report changes the finding: %+v", run.Stats)
	}
	if f = findingOnTrack(t, h, "rule.a", "main"); f.State != domain.StateOpen {
		t.Errorf("the policy overruled the person: %s", f.State)
	}
}

// An override of the severity that a person made survives a policy that changes something else on the same finding, and
// a policy that sets another severity is refused.
func TestAutomation_ASeverityOverrideStands(t *testing.T) {
	h := newUploadHarness(t)
	triager := h.tokenFor(auth.RoleTriager, "sara@acme.example")
	report := miniSARIF(map[string]string{"rule.a": "9.5"})
	h.scan(report, "main", "c1")
	f := findingOnTrack(t, h, "rule.a", "main")
	if code, body := h.callAs(triager, "PATCH", "/api/v1/findings/"+f.ID.String(), map[string]any{"severity": "low", "severityReason": "not reachable"}, nil); code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", code, body)
	}
	overridden := h.finding(f.ID)

	h.automationPolicy("tag", `{"mode":"enforce","triggers":["finding.updated"],"condition":"finding.severity == 'low'","actions":{"addTags":["seen"]}}`)
	h.automationPolicy("up", `{"mode":"enforce","triggers":["finding.updated"],"condition":"true","actions":{"setSeverity":{"severity":"critical","reason":"r"}}}`)
	h.scan(reworded(report, "rule.a"), "main", "c2")
	got := h.finding(f.ID)
	if got.Severity != domain.SeverityLow || got.SeverityOverrideReason == nil || *got.SeverityOverrideReason != "not reachable" {
		t.Errorf("the override was lost: %s %v", got.Severity, got.SeverityOverrideReason)
	}
	if !slices.Equal(got.Tags, []string{"seen"}) {
		t.Errorf("the condition did not see the overridden severity: tags %v", got.Tags)
	}
	if got.RiskScore != overridden.RiskScore || got.RiskBand != overridden.RiskBand {
		t.Errorf("the score went back to the scanner's severity: %d %s, was %d %s", got.RiskScore, got.RiskBand, overridden.RiskScore, overridden.RiskBand)
	}
	if _, outcome, detail := h.match("team/up", f.ID); outcome != "refused" || detail == "" {
		t.Errorf("recorded: %q %q", outcome, detail)
	}
}

// A simulation records what it would do and changes nothing. Once enforced, it acts on a finding it only simulated on.
func TestAutomation_SimulateThenEnforce(t *testing.T) {
	h := newUploadHarness(t)
	const rest = `"triggers":["finding.created","finding.updated"],"condition":"true","actions":{"setSeverity":{"severity":"info","reason":"noise"}}}`
	h.automationPolicy("p", `{`+rest)
	report := miniSARIF(map[string]string{"rule.a": "7.5"})
	h.scan(report, "main", "c1")
	f := findingOnTrack(t, h, "rule.a", "main")
	if mode, outcome, _ := h.match("team/p", f.ID); mode != "simulate" || outcome != "simulated" || f.Severity != domain.SeverityHigh || f.SeverityOverrideReason != nil || f.Version != 1 {
		t.Fatalf("simulation: %q %q, finding %+v", mode, outcome, f)
	}
	h.automationPolicy("p", `{"mode":"enforce",`+rest)
	h.scan(reworded(report, "rule.a"), "main", "c2")
	got := findingOnTrack(t, h, "rule.a", "main")
	if mode, outcome, _ := h.match("team/p", f.ID); mode != "enforce" || outcome != "applied" || got.Severity != domain.SeverityInfo {
		t.Errorf("enforced: %q %q, severity %s", mode, outcome, got.Severity)
	}
	if got.RiskScore >= f.RiskScore {
		t.Errorf("the score does not follow the new severity: %d, was %d", got.RiskScore, f.RiskScore)
	}
	if n := h.count(`SELECT count(*) FROM automation_match WHERE tenant_id = $1`, h.tenant); n != 1 {
		t.Errorf("%d rows for one policy and one finding", n)
	}
}

// The findings of a pull request are not stored, but its gate answers as it will after the merge.
func TestAutomation_ThePullRequestGateFollowsEnforcedPolicies(t *testing.T) {
	h := newUploadHarness(t)
	h.scan(miniSARIF(map[string]string{"rule.base": "7.5"}), "main", "c-main")
	report := miniSARIF(map[string]string{"rule.base": "7.5", "rule.test": "9.5", "rule.noisy": "9.5", "rule.sim": "9.5"})
	h.automationPolicy("sim", `{"condition":"finding.rule_id == 'rule.sim'","actions":{"setState":{"state":"out_of_scope","note":"n"}}}`)
	h.scan(report, "pr/1", "c-pr1")
	if _, g := h.gate("c-pr1", []string{"semgrep"}, "high"); g.Pass || len(g.Blocking) != 3 {
		t.Fatalf("a simulation changed the gate: %+v", g)
	}

	h.automationPolicy("tests", `{"mode":"enforce","condition":"finding.rule_id == 'rule.test'","actions":{"setState":{"state":"out_of_scope","note":"test code"}}}`)
	h.automationPolicy("noisy", `{"mode":"enforce","condition":"finding.rule_id == 'rule.noisy'","actions":{"setSeverity":{"severity":"low","reason":"noisy rule"}}}`)
	h.scan(report, "pr/2", "c-pr2")
	_, g := h.gate("c-pr2", []string{"semgrep"}, "high")
	if g.Pass || len(g.Blocking) != 1 || g.Blocking[0].Path != "src/rule.sim.go" || g.Summary.New != 2 || g.Summary.Existing != 1 {
		t.Errorf("gate: %+v", g)
	}
	if n := h.count(`SELECT (SELECT count(*) FROM automation_match WHERE tenant_id = $1) + (SELECT count(*) FROM finding WHERE tenant_id = $1 AND rule_id <> 'rule.base')`, h.tenant); n != 0 {
		t.Errorf("a pull request left %d rows", n)
	}
}

// What cannot be carried out is recorded with its reason, and one bad policy stops neither the scan nor the others.
func TestAutomation_WhatCannotBeDoneIsSaid(t *testing.T) {
	h := newUploadHarness(t)
	h.automationPolicy("stranger", `{"mode":"enforce","condition":"true","actions":{"setOwner":"stranger@example.com"}}`)
	h.automationPolicy("tag", `{"mode":"enforce","condition":"true","actions":{"addTags":["ok"]}}`)
	h.automationPolicy("off", `{"enabled":false,"mode":"enforce","condition":"true","actions":{"addTags":["off"]}}`)
	for name, p := range map[string]apply.PolicyObject{
		"unreadable": {Spec: []byte(`{"condition":"finding.gone == 1","mode":"enforce","actions":{"addTags":["x"]}}`)}, // accepted by another version
		"refused":    {Spec: []byte(`{"condition":"true","mode":"enforce","actions":{"addTags":["y"]}}`), Error: "refused"},
	} {
		p.Namespace, p.Name = "team", name
		if err := h.sys.SaveTenantPolicy(context.Background(), h.tenant, automation.Kind, p); err != nil {
			t.Fatal(err)
		}
	}
	h.scan(miniSARIF(map[string]string{"rule.a": "7.5"}), "main", "c1")
	f := findingOnTrack(t, h, "rule.a", "main")
	if f.Owner != "" || !slices.Equal(f.Tags, []string{"ok"}) {
		t.Errorf("owner %q, tags %v", f.Owner, f.Tags)
	}
	if _, outcome, detail := h.match("team/stranger", f.ID); outcome != "refused" || !bytes.Contains([]byte(detail), []byte("stranger@example.com")) {
		t.Errorf("recorded: %q %q", outcome, detail)
	}
}

// A policy of one tenant runs for that tenant only, a cluster policy for every tenant, and the results are the tenant's.
func TestAutomation_TenantsAreApart(t *testing.T) {
	ctx := context.Background()
	app, sys := setupStores(t, ctx)
	rule := "rule." + uuid.NewString()[:8] // the cluster policy is seen by every test on this database
	name := "all-" + rule
	if err := sys.SaveClusterPolicy(ctx, automation.Kind, apply.PolicyObject{Name: name,
		Spec: []byte(`{"mode":"enforce","condition":"finding.rule_id == '` + rule + `'","actions":{"addTags":["cluster"]}}`)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sys.DeleteClusterPolicy(ctx, automation.Kind, name) })

	// One harness after the other: two at a time would take each other's jobs from the queue of the shared database.
	scan := func(own bool) (tenant, finding uuid.UUID, tags []string) {
		t.Run("tenant", func(t *testing.T) {
			h := newUploadHarness(t)
			if own {
				h.automationPolicy("own", `{"mode":"enforce","condition":"true","actions":{"addTags":["own"]}}`)
			}
			h.scan(miniSARIF(map[string]string{rule: "7.5"}), "main", "c1")
			f := findingOnTrack(t, h, rule, "main")
			if _, outcome, _ := h.match("cluster:"+name, f.ID); outcome != "applied" {
				t.Errorf("recorded: %q", outcome)
			}
			tenant, finding, tags = h.tenant, f.ID, f.Tags
		})
		return tenant, finding, tags
	}
	tenant, a, tagsA := scan(true)
	_, b, tagsB := scan(false)
	if !slices.Equal(tagsA, []string{"cluster", "own"}) || !slices.Equal(tagsB, []string{"cluster"}) {
		t.Errorf("tags: %v and %v", tagsA, tagsB)
	}
	done, err := app.EnforcedAutomation(ctx, tenant, []uuid.UUID{a, b})
	if err != nil || len(done) != 2 {
		t.Errorf("a tenant reads %d results, want its own 2: %v %v", len(done), done, err)
	}
}

// The API says what each policy did, page by page, and only to the tenant it is about. Deleting a policy forgets it.
func TestAutomation_TheResultsAreReadAndForgotten(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.automationPolicy("p", `{"condition":"finding.rule_id != 'rule.d'","actions":{"addTags":["x"]}}`)
	h.automationPolicy("idle", `{"condition":"false","actions":{"addTags":["x"]}}`)
	if err := h.sys.SaveTenantPolicy(ctx, h.tenant, automation.Kind, apply.PolicyObject{Namespace: "team", Name: "bad", Spec: []byte(`{"condition":"finding.no"}`), Error: "no such field"}); err != nil {
		t.Fatal(err)
	}
	h.scan(miniSARIF(map[string]string{"rule.a": "7.5", "rule.b": "7.5", "rule.c": "7.5", "rule.d": "7.5"}), "main", "c1")

	viewer := h.tokenFor(auth.RoleViewer, "vera@acme.example")
	code, body := h.callAs(viewer, "GET", "/api/v1/automation-policies", nil, nil)
	var list struct {
		Items      []query.AutomationPolicyItem
		Configured bool
	}
	if err := json.Unmarshal(body, &list); err != nil || code != http.StatusOK || !list.Configured {
		t.Fatalf("list: %d %s", code, body)
	}
	got := map[string]query.AutomationPolicyItem{}
	for _, it := range list.Items {
		got[it.Ref] = it
	}
	if p := got["team/p"]; p.Results.Simulated != 3 || p.Results.Applied != 0 || p.Results.LastMatchAt == nil || p.Spec.Mode != "simulate" || !slices.Equal(p.Spec.Triggers, []string{"finding.created"}) || !p.InForce {
		t.Errorf("policy: %+v", p)
	}
	if p := got["team/idle"]; p.Results != (automation.Results{}) || !p.InForce {
		t.Errorf("a policy that matched nothing: %+v", p)
	}
	if p := got["team/bad"]; p.InForce || p.Error == "" {
		t.Errorf("a refused policy: %+v", p)
	}

	matches := func(token, q string) (int, query.AutomationMatchesResponse) {
		t.Helper()
		code, body := h.callAs(token, "GET", "/api/v1/automation-policies/matches?"+q, nil, nil)
		var r query.AutomationMatchesResponse
		_ = json.Unmarshal(body, &r)
		return code, r
	}
	seen := map[uuid.UUID]bool{}
	cursor := ""
	for page := 1; ; page++ {
		code, r := matches(viewer, "policy=team/p&limit=2&cursor="+cursor)
		if code != http.StatusOK || page > 2 {
			t.Fatalf("page %d: %d %+v", page, code, r)
		}
		for _, m := range r.Items {
			if seen[m.FindingID] || m.Outcome != "simulated" || m.Title == "" || m.Severity != "high" || m.State != "open" {
				t.Errorf("page %d: %+v", page, m)
			}
			seen[m.FindingID] = true
		}
		if cursor = r.NextCursor; cursor == "" {
			break
		}
	}
	if len(seen) != 3 {
		t.Errorf("the pages hold %d findings, want 3", len(seen))
	}
	if _, r := matches(viewer, "policy=team/p&outcome=applied"); len(r.Items) != 0 {
		t.Errorf("the outcome does not narrow the list: %+v", r)
	}
	for _, q := range []string{"", "policy=team/p&outcome=done", "policy=team/p&limit=0", "policy=team/p&limit=201", "policy=team/p&cursor=x", "policy=team/p&cursor=bnVsbA"} {
		if code, _ := matches(viewer, q); code != http.StatusBadRequest {
			t.Errorf("%q: %d, want 400", q, code)
		}
	}
	if code, _ := matches("not-a-token", "policy=team/p"); code != http.StatusUnauthorized {
		t.Errorf("without a session: %d", code)
	}

	// Another tenant that names the policy sees nothing of it.
	other := uuid.New()
	if err := h.sys.CreateTenant(ctx, &domain.Tenant{ID: other, Slug: "o-" + other.String()[:8], DisplayName: "Other"}); err != nil {
		t.Fatal(err)
	}
	if rows, err := h.store.ListAutomationMatches(ctx, other, "team/p", "", nil, 10); err != nil || len(rows) != 0 {
		t.Errorf("another tenant reads %d matches: %v", len(rows), err)
	}

	if err := h.sys.DeleteTenantPolicy(ctx, h.tenant, automation.Kind, "team", "p"); err != nil {
		t.Fatal(err)
	}
	if n := h.count(`SELECT (SELECT count(*) FROM automation_match WHERE tenant_id = $1) + (SELECT count(*) FROM policy_object WHERE tenant_id = $1 AND name = 'p')`, h.tenant); n != 0 {
		t.Errorf("a deleted policy left %d rows", n)
	}
}
