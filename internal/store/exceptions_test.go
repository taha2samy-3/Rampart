package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/exception"
	"rampart/internal/query"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

func (h *uploadHarness) member(email string) {
	h.t.Helper()
	ctx := context.Background()
	id, err := h.sys.UpsertUser(ctx, auth.User{Issuer: "https://idp.example", Subject: email, Email: email})
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.sys.UpsertMember(ctx, h.tenant, id, auth.RoleTriager); err != nil {
		h.t.Fatal(err)
	}
}

func (h *uploadHarness) workflow() *workflow.Service {
	svc := workflow.New(h.store)
	svc.SetScorer(h.scorer)
	return svc
}

// exception applies an exception for the low findings of sara, changed by over, as the operator does.
func (h *uploadHarness) exception(name string, over map[string]any) {
	h.t.Helper()
	m := map[string]any{"condition": "finding.severity == 'low'", "justification": "behind the VPN", "owner": "sara@acme.example", "expiresAt": days(30)}
	for k, v := range over {
		m[k] = v
	}
	spec, _ := json.Marshal(m)
	obj := apply.PolicyObject{Namespace: "team", Name: name, Spec: spec}
	if _, err := exception.Parse(spec); err != nil {
		obj.Error = err.Error()
	}
	if err := h.sys.SaveTenantPolicy(context.Background(), h.tenant, exception.Kind, obj); err != nil {
		h.t.Fatal(err)
	}
}

func (h *uploadHarness) sync() {
	h.t.Helper()
	if err := h.workflow().SyncExceptions(context.Background(), h.tenant); err != nil {
		h.t.Fatal(err)
	}
}

// later makes the next sync compare all the findings, as it does after a while.
func (h *uploadHarness) later() {
	h.t.Helper()
	if _, err := h.pool.Exec(context.Background(), `UPDATE exception_state SET checked_at = checked_at - interval '16 minutes' WHERE tenant_id = $1`, h.tenant); err != nil {
		h.t.Fatal(err)
	}
	h.sync()
}

func (h *uploadHarness) exceptionState(name string) exception.State {
	h.t.Helper()
	list, err := h.store.ExceptionStates(context.Background(), h.tenant)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, s := range list {
		if s.Name == name {
			return s
		}
	}
	return exception.State{}
}

// states are the states of the findings of the default branch, as "rule state".
func (h *uploadHarness) states() string {
	h.t.Helper()
	list, err := h.app.ListFindings(context.Background(), h.tenant)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []string
	for _, f := range list {
		out = append(out, strings.TrimPrefix(f.RuleID, "rule.")+" "+string(f.State))
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func (h *uploadHarness) want(what, states string) {
	h.t.Helper()
	if got := h.states(); got != states {
		h.t.Errorf("%s: %s, want %s", what, got, states)
	}
}

func (h *uploadHarness) requireApproval() {
	h.t.Helper()
	if code, b := h.callAs(h.tokenFor(auth.RoleAdmin, "root@acme.example"), "PATCH", "/api/v1/settings", map[string]any{"riskAcceptanceApproval": true}, nil); code != http.StatusOK {
		h.t.Fatalf("settings: %d %s", code, b)
	}
}

// D231, end to end: what is there is accepted when the exception is applied, what comes later in the scan that reports it,
// and the CI gate of a pull request says the same before.
func TestException_TakesWhatIsThereAndWhatComes(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	rules := map[string]string{"rule.a": "3.0", "rule.high": "7.5"}
	h.scan(miniSARIF(rules), "main", "c1")
	h.exception("low", nil)
	h.want("before the sync", "a open, high open")
	h.sync()
	h.want("after the sync", "a risk_accepted, high open")

	f := findingOnTrack(t, h, "rule.a", "main")
	st := h.exceptionState("low")
	if f.RiskAcceptanceID == nil || st.AcceptanceID == nil || *f.RiskAcceptanceID != *st.AcceptanceID || f.SLAPausedAt == nil {
		t.Errorf("acceptance %v, state %+v, paused %v", f.RiskAcceptanceID, st, f.SLAPausedAt)
	}
	if st.Status != domain.AcceptanceApproved || st.Approver != workflow.AutoApprover || st.Findings != 1 || st.Held != 1 || st.Problem != "" {
		t.Errorf("state: %+v", st)
	}
	if n := h.count(`SELECT count(*) FROM finding_event WHERE finding_id = $1 AND actor = 'exception:team/low' AND type = 'risk_acceptance_approved'`, f.ID); n != 1 {
		t.Errorf("%d timeline entries say which exception accepted it", n)
	}

	rules["rule.b"] = "3.0"
	for _, build := range []struct{ branch, commit string }{{"pr/1", "c-pr"}, {"main", "c2"}} {
		h.scan(miniSARIF(rules), build.branch, build.commit)
		if _, g := h.gate(build.commit, []string{"semgrep"}, "low"); !g.Pass {
			t.Errorf("%s: an accepted risk fails the gate: %+v", build.branch, g.Blocking)
		}
	}
	h.want("after the next scan", "a risk_accepted, b risk_accepted, high open")
	rules["rule.new"] = "5.0"
	h.scan(miniSARIF(rules), "pr/2", "c-pr2")
	if _, g := h.gate("c-pr2", []string{"semgrep"}, "low"); g.Pass || len(g.Blocking) != 1 {
		t.Errorf("one the exception does not cover: %+v", g)
	}
	if st := h.exceptionState("low"); st.Findings != 2 || st.Held != 2 {
		t.Errorf("state: %+v", st)
	}
	if got := h.page("acceptance:"+st.AcceptanceID.String(), "-score"); len(got) != 2 {
		t.Errorf("the search finds %d findings of the acceptance", len(got))
	}
	for q, want := range map[string]int{"acceptance:" + uuid.NewString(): 0, "acceptance:nonsense": 0, "-acceptance:" + st.AcceptanceID.String(): 1} {
		if got := h.page(q, "-score"); len(got) != want {
			t.Errorf("%s finds %d, want %d", q, len(got), want)
		}
	}
	before := h.count(`SELECT count(*) FROM finding_event WHERE tenant_id = $1`, h.tenant)
	h.later()
	h.sync()
	if n := h.count(`SELECT count(*) FROM finding_event WHERE tenant_id = $1`, h.tenant); n != before {
		t.Errorf("a sync with nothing to do wrote %d events", n-before)
	}
}

// With approval, nothing is accepted until someone other than the owner says so, for the whole tenant.
func TestException_WaitsForApproval(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.requireApproval()
	rules := map[string]string{"rule.a": "3.0", "rule.gone": "3.0"}
	h.scan(miniSARIF(rules), "main", "c1")
	h.exception("low", nil)
	h.sync()
	st := h.exceptionState("low")
	if st.Status != domain.AcceptancePending || st.Findings != 2 || st.Held != 0 {
		t.Fatalf("state: %+v", st)
	}
	rules["rule.b"] = "3.0"
	h.scan(miniSARIF(rules), "main", "c2")
	h.want("while it waits", "a open, b open, gone open")
	if code, b := h.callAs(h.tokenFor(auth.RoleTriager, "omar@acme.example"), "PATCH", "/api/v1/findings/"+findingOnTrack(t, h, "rule.gone", "main").ID.String(), map[string]any{"state": "out_of_scope", "note": "n"}, nil); code != http.StatusOK {
		t.Fatalf("triage: %d %s", code, b)
	}
	h.later()
	path := "/api/v1/risk-acceptances/" + st.AcceptanceID.String()
	var ra domain.RiskAcceptance
	_, body := h.callAs(h.tokenFor(auth.RoleViewer, "v@acme.example"), "GET", path, nil, nil)
	if err := json.Unmarshal(body, &ra); err != nil || ra.ExceptionRef != "team/low" || ra.Requester != "user:sara@acme.example" || len(ra.FindingIDs) != 2 ||
		!slices.Contains(ra.FindingIDs, findingOnTrack(t, h, "rule.b", "main").ID) || slices.Contains(ra.FindingIDs, findingOnTrack(t, h, "rule.gone", "main").ID) {
		t.Fatalf("what the approver is shown: %s", body)
	}

	// A maintainer of one application is not one of the tenant, even when all of its findings are theirs.
	appMaintainer := h.tokenFor(auth.RoleViewer, "ann@acme.example")
	app := findingOnTrack(t, h, "rule.a", "main").ApplicationID
	if code, b := h.callAs(h.tokenFor(auth.RoleAdmin, "root@acme.example"), "POST", "/api/v1/access-bindings", map[string]any{"subject": "ann@acme.example", "role": "maintainer", "applicationId": app}, nil); code != http.StatusCreated {
		t.Fatalf("binding: %d %s", code, b)
	}
	if code, b := h.uploadProof(appMaintainer, st.AcceptanceID.String(), "a.txt", []byte("text")); code != http.StatusForbidden {
		t.Fatalf("a maintainer of the application attaches a proof: %d %s", code, b)
	}
	if code, b := h.uploadProof(h.tokenFor(auth.RoleTriager, "Sara@acme.example"), st.AcceptanceID.String(), "a.txt", []byte("text")); code != http.StatusCreated {
		t.Fatalf("the owner attaches a proof: %d %s", code, b)
	}
	for _, c := range []struct {
		who, token, action string
		code               int
	}{
		{"a maintainer of the application approves", appMaintainer, "approve", http.StatusForbidden},
		{"a maintainer of the application rejects", appMaintainer, "reject", http.StatusForbidden},
		{"a maintainer of the application revokes", appMaintainer, "revoke", http.StatusForbidden},
		{"a triager revokes", h.tokenFor(auth.RoleTriager, "omar@acme.example"), "revoke", http.StatusForbidden},
		{"the owner approves", h.tokenFor(auth.RoleAdmin, "Sara@Acme.example"), "approve", http.StatusBadRequest},
		{"a maintainer of the tenant approves", h.tokenFor(auth.RoleMaintainer, "boss@acme.example"), "approve", http.StatusOK},
	} {
		if code, b := h.callAs(c.token, "POST", path+"/"+c.action, map[string]any{"note": "n"}, nil); code != c.code {
			t.Fatalf("%s: %d %s", c.who, code, b)
		}
	}
	h.want("approved", "a risk_accepted, b risk_accepted, gone out_of_scope")
	rules["rule.c"] = "3.0"
	h.scan(miniSARIF(rules), "main", "c3")
	h.want("a new one after the approval", "a risk_accepted, b risk_accepted, c risk_accepted, gone out_of_scope")
}

// A finding that matched after the approver's list was made is taken by the round after the approval, and one that could not be
// accepted then is taken when it is active again.
func TestException_ApprovalCatchesUp(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.requireApproval()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.decided": "3.0"}), "main", "c1")
	h.exception("low", nil)
	h.sync()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.decided": "3.0", "rule.late": "3.0"}), "main", "c2")
	omar := h.tokenFor(auth.RoleTriager, "omar@acme.example")
	decided := "/api/v1/findings/" + findingOnTrack(t, h, "rule.decided", "main").ID.String()
	h.callAs(omar, "PATCH", decided, map[string]any{"state": "out_of_scope", "note": "n"}, nil)
	code, body := h.callAs(h.tokenFor(auth.RoleMaintainer, "boss@acme.example"), "POST", "/api/v1/risk-acceptances/"+h.exceptionState("low").AcceptanceID.String()+"/approve", nil, nil)
	if o := decodeOutcome(t, body); code != http.StatusOK || o.Applied != 1 || len(o.Skipped) != 1 {
		t.Fatalf("approve: %d %s", code, body)
	}
	h.callAs(omar, "PATCH", decided, map[string]any{"state": "open"}, nil)
	h.sync() // at once, not after a while
	h.want("the round after the approval", "a risk_accepted, decided risk_accepted, late risk_accepted")
}

func TestException_Rejected(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.requireApproval()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0"}), "main", "c1")
	h.exception("low", nil)
	h.sync()
	first := *h.exceptionState("low").AcceptanceID
	if code, b := h.callAs(h.tokenFor(auth.RoleMaintainer, "boss@acme.example"), "POST", "/api/v1/risk-acceptances/"+first.String()+"/reject", map[string]any{"note": "too broad"}, nil); code != http.StatusOK {
		t.Fatalf("reject: %d %s", code, b)
	}
	h.later()
	if st := h.exceptionState("low"); st.Status != domain.AcceptanceRejected || *st.AcceptanceID != first || st.DecisionNote != "too broad" {
		t.Errorf("the same request was made again: %+v", st)
	}
	h.exception("low", map[string]any{"justification": "only the test cluster"})
	h.sync()
	if st := h.exceptionState("low"); st.Status != domain.AcceptancePending || *st.AcceptanceID == first {
		t.Errorf("a changed exception is a new request: %+v", st)
	}
	h.want("nothing was approved", "a open")
}

// What cannot be accepted accepts nothing, says why, and is tried again.
func TestException_WhatStandsInTheWay(t *testing.T) {
	h := newUploadHarness(t)
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0", "rule.c": "3.0"}), "main", "c1")
	h.exception("stranger", nil)
	h.member("omar@acme.example")
	h.exception("many", map[string]any{"owner": "omar@acme.example", "maxFindings": 2})
	h.exception("far", map[string]any{"owner": "omar@acme.example", "expiresAt": days(400)})
	h.exception("over", map[string]any{"owner": "omar@acme.example", "expiresAt": days(-1)})
	h.sync()
	for name, says := range map[string]string{"stranger": "sara@acme.example is not", "many": "3 findings match the condition, and maxFindings is 2", "far": "at most 180 days", "over": "has to end"} {
		if st := h.exceptionState(name); st.AcceptanceID != nil || !strings.Contains(st.Problem, says) {
			t.Errorf("%s: %+v", name, st)
		}
	}
	h.want("nothing accepted", "a open, b open, c open")
	if n := h.count(`SELECT count(*) FROM risk_acceptance WHERE tenant_id = $1`, h.tenant); n != 0 {
		t.Errorf("%d risk acceptances were made", n)
	}
	h.member("sara@acme.example")
	h.sync()
	h.want("not tried again at once", "a open, b open, c open")
	h.later()
	h.want("tried again", "a risk_accepted, b risk_accepted, c risk_accepted")
}

func TestException_TheLimitHolds(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0"}), "main", "c1")
	h.exception("low", map[string]any{"maxFindings": 2})
	h.sync()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0", "rule.c": "3.0", "rule.d": "3.0"}), "main", "c2")
	if n := h.count(`SELECT count(*) FROM finding WHERE tenant_id = $1 AND state = 'risk_accepted'`, h.tenant); n != 2 {
		t.Fatalf("%d are accepted, the limit is 2", n)
	}
	h.later()
	if st := h.exceptionState("low"); st.Held != 2 || !strings.Contains(st.Problem, "as many findings as it may, 2") {
		t.Errorf("state: %+v", st)
	}
}

// Changing it is a new decision, a refused change leaves the old one, and deleting it puts the findings back.
// What an exception says after a change was approved by nobody: a scan that comes before the server has asked about it puts
// nothing under the approval of what it said before.
func TestException_AChangeTakesNothingOnTheOldApproval(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.requireApproval()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0"}), "main", "c1")
	h.exception("low", nil)
	h.sync()
	first := *h.exceptionState("low").AcceptanceID
	if code, b := h.callAs(h.tokenFor(auth.RoleMaintainer, "boss@acme.example"), "POST", "/api/v1/risk-acceptances/"+first.String()+"/approve", map[string]any{}, nil); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, b)
	}
	h.want("approved", "a risk_accepted")

	h.exception("low", map[string]any{"condition": "finding.severity in ['low', 'medium']"}) // wider, and not looked at yet
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.m": "5.0"}), "main", "c2")
	if f := findingOnTrack(t, h, "rule.m", "main"); f.RiskAcceptanceID != nil || f.State == domain.StateRiskAccepted {
		t.Errorf("the wider condition took a finding on the old approval: %s under %v", f.State, f.RiskAcceptanceID)
	}
	h.sync()
	if st := h.exceptionState("low"); st.Status != domain.AcceptancePending || *st.AcceptanceID == first {
		t.Errorf("the change is a new request: %+v", st)
	}
	if f := findingOnTrack(t, h, "rule.m", "main"); f.State == domain.StateRiskAccepted {
		t.Errorf("accepted before the decision")
	}
}

func TestException_ChangedAndDeleted(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	h.member("sara@acme.example")
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0", "rule.m": "5.0"}), "main", "c1")
	h.exception("low", nil)
	h.sync()
	first := *h.exceptionState("low").AcceptanceID

	h.exception("low", map[string]any{"condition": "finding.severty == 'low'"})
	h.sync()
	if st := h.exceptionState("low"); *st.AcceptanceID != first || st.Status != domain.AcceptanceApproved {
		t.Fatalf("a refused change ended what was in force: %+v", st)
	}
	h.want("after a refused change", "a risk_accepted, b risk_accepted, m open")

	h.exception("low", map[string]any{"condition": "finding.rule_id in ['rule.a', 'rule.m']"})
	h.sync()
	h.want("after a change", "a risk_accepted, b open, m risk_accepted")
	second := *h.exceptionState("low").AcceptanceID
	old, err := h.store.GetRiskAcceptance(ctx, h.tenant, first)
	if err != nil || second == first || old.Status != domain.AcceptanceRevoked || !strings.Contains(old.DecisionNote, "was changed") {
		t.Fatalf("the old acceptance: %+v %v", old, err)
	}
	if f := findingOnTrack(t, h, "rule.a", "main"); *f.RiskAcceptanceID != second {
		t.Errorf("rule.a is under %s", f.RiskAcceptanceID)
	}

	if err := h.sys.DeleteTenantPolicy(ctx, h.tenant, exception.Kind, "team", "low"); err != nil {
		t.Fatal(err)
	}
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0", "rule.m": "5.0"}), "main", "c2") // before the sync: nothing breaks
	h.sync()
	h.want("deleted", "a open, b open, m open")
	if st := h.exceptionState("low"); st.Name != "" {
		t.Errorf("its state is kept: %+v", st)
	}
	if f := findingOnTrack(t, h, "rule.a", "main"); f.SLAPausedAt != nil || f.SLADue == nil {
		t.Errorf("its deadline did not start again: %v %v", f.SLAPausedAt, f.SLADue)
	}
	tenants, err := h.sys.TenantsWithExceptions(ctx)
	if err != nil || slices.Contains(tenants, h.tenant) {
		t.Errorf("tenants with exceptions: %v %v", tenants, err)
	}
	h.exception("low", nil)
	if tenants, err := h.sys.TenantsWithExceptions(ctx); err != nil || !slices.Contains(tenants, h.tenant) {
		t.Errorf("tenants with exceptions: %v %v", tenants, err)
	}
	h.sync()
	h.want("made again", "a risk_accepted, b risk_accepted, m open")
}

// What a person decides about a finding, or about the exception, is not undone by the next round or the next scan.
func TestException_APersonHasTheLastWord(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	report := miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0"})
	h.scan(report, "main", "c1")
	h.exception("low", nil)
	h.sync()
	omar := h.tokenFor(auth.RoleTriager, "omar@acme.example")
	if code, b := h.callAs(omar, "PATCH", "/api/v1/findings/"+findingOnTrack(t, h, "rule.a", "main").ID.String(), map[string]any{"state": "affected"}, nil); code != http.StatusOK {
		t.Fatalf("triage: %d %s", code, b)
	}
	h.later()
	h.scan(reworded(report, "rule.a"), "main", "c2")
	h.want("reopened by a person", "a affected, b risk_accepted")

	if code, b := h.callAs(h.tokenFor(auth.RoleTriager, "Sara@acme.example"), "POST", "/api/v1/risk-acceptances/"+h.exceptionState("low").AcceptanceID.String()+"/revoke", map[string]any{"note": "no longer true"}, nil); code != http.StatusOK {
		t.Fatalf("the owner revokes: %d %s", code, b)
	}
	h.later()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0", "rule.c": "3.0"}), "main", "c3")
	h.want("revoked by a person", "a affected, b open, c open")
	if st := h.exceptionState("low"); st.Status != domain.AcceptanceRevoked || st.Approver != "user:Sara@acme.example" {
		t.Errorf("state: %+v", st)
	}
}

// A finding that got worse is no longer what was accepted: the scan that says so puts it back, and the gate of the policies sees it.
func TestException_ReleasesWhatNoLongerMatches(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0"}), "main", "c1")
	h.exception("low", nil)
	h.sync()
	h.scan(miniSARIF(map[string]string{"rule.a": "9.5", "rule.b": "3.0"}), "main", "c2")
	h.want("after the scan", "a open, b risk_accepted")
	a := findingOnTrack(t, h, "rule.a", "main")
	if a.SLAPausedAt != nil || a.RiskAcceptanceID != nil {
		t.Errorf("paused %v, under %v", a.SLAPausedAt, a.RiskAcceptanceID)
	}
	if n := h.count(`SELECT count(*) FROM finding_event WHERE finding_id = $1 AND type = 'risk_acceptance_released' AND note LIKE '%team/low'`, a.ID); n != 1 {
		t.Errorf("%d timeline entries say why", n)
	}
	if st := h.exceptionState("low"); st.Findings != 1 || st.Held != 1 {
		t.Errorf("state: %+v", st)
	}

	// And without a scan.
	if _, err := h.pool.Exec(context.Background(), `UPDATE finding SET severity = 'high' WHERE tenant_id = $1 AND rule_id = 'rule.b'`, h.tenant); err != nil {
		t.Fatal(err)
	}
	h.sync()
	h.want("before the recheck", "a open, b risk_accepted")
	h.later()
	h.want("after the recheck", "a open, b open")
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0"}), "main", "c3") // it matches again
	h.later()
	h.want("matching again", "a risk_accepted, b risk_accepted")
}

func TestException_Expires(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	h.member("sara@acme.example")
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.n": "5.0"}), "main", "c1")
	h.exception("low", nil)
	h.exception("medium", map[string]any{"condition": "finding.severity == 'medium'", "onExpiry": "notify_only"})
	h.sync()
	h.want("in force", "a risk_accepted, n risk_accepted")
	if _, err := h.pool.Exec(ctx, `UPDATE risk_acceptance SET expires_at = now() - interval '1 minute' WHERE tenant_id = $1`, h.tenant); err != nil {
		t.Fatal(err)
	}
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.n": "5.0", "rule.late": "3.0"}), "main", "c2") // over, and not ended yet
	h.want("over, and not ended yet", "a risk_accepted, late open, n risk_accepted")
	h.later()
	if n, err := h.workflow().ExpireDue(ctx, h.tenant, time.Now().UTC()); err != nil || n != 2 {
		t.Fatalf("expired %d: %v", n, err)
	}
	h.later()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.n": "5.0", "rule.late": "3.0", "rule.new": "3.0"}), "main", "c3")
	h.want("over", "a open, late open, n risk_accepted, new open")
	if st := h.exceptionState("low"); st.Status != domain.AcceptanceExpired {
		t.Errorf("state: %+v", st)
	}
}

// A finding under a person's acceptance stays there, and a policy does not decide what an exception accepted.
func TestException_BesideOtherDecisions(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0"}), "main", "c1")
	a := findingOnTrack(t, h, "rule.a", "main")
	h.requireApproval()
	code, body := h.callAs(h.tokenFor(auth.RoleTriager, "omar@acme.example"), "POST", "/api/v1/risk-acceptances", map[string]any{"findingIds": []string{a.ID.String()}, "justification": "asked by a person", "expiresAt": days(5)}, nil)
	if code != http.StatusCreated {
		t.Fatalf("request: %d %s", code, body)
	}
	h.exception("low", nil)
	h.sync()
	st := h.exceptionState("low")
	if st.Findings != 1 {
		t.Fatalf("it names a finding under another acceptance: %+v", st)
	}
	if code, b := h.callAs(h.tokenFor(auth.RoleMaintainer, "boss@acme.example"), "POST", "/api/v1/risk-acceptances/"+st.AcceptanceID.String()+"/approve", nil, nil); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, b)
	}
	h.sync()
	h.want("beside a person's request", "a open, b risk_accepted")

	h.automationPolicy("scope", `{"mode":"enforce","condition":"true","actions":{"setState":{"state":"out_of_scope","note":"n"}}}`)
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0", "rule.c": "3.0", "rule.m": "5.0"}), "main", "c2")
	h.want("before the policies", "a open, b risk_accepted, c risk_accepted, m out_of_scope")
}

// Whoever ends an acceptance waits for the scan that is putting findings under it, and then releases those too.
func TestException_RevokedWhileAScanAddsToIt(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	h.member("sara@acme.example")
	h.exception("low", nil)
	h.sync()
	id := *h.exceptionState("low").AcceptanceID
	h.exception("off", map[string]any{"condition": "false"})
	h.scan(miniSARIF(map[string]string{"rule.m": "5.0"}), "main", "c1")
	f := findingOnTrack(t, h, "rule.m", "main")
	done := make(chan error, 1)
	err := h.store.InTenantTx(ctx, h.tenant, func(st store.Store) error {
		es := st.(workflow.ExceptionStore)
		in, err := es.HoldExceptions(ctx, h.tenant, time.Now().UTC())
		if err != nil || len(in) != 1 {
			return fmt.Errorf("held %d: %w", len(in), err)
		}
		go func() {
			_, err := h.workflow().Revoke(ctx, h.tenant, id, "user:boss@acme.example", "enough")
			done <- err
		}()
		select {
		case err := <-done:
			return fmt.Errorf("it was revoked while a scan held it: %v", err)
		case <-time.After(500 * time.Millisecond):
		}
		fs, err := es.LockFindings(ctx, h.tenant, []uuid.UUID{f.ID})
		if err != nil {
			return err
		}
		fs[0].Severity = domain.SeverityLow
		accepted, _, err := h.workflow().CoverFindings(ctx, es, h.tenant, in, fs, time.Now().UTC())
		if err == nil && !accepted[f.ID] {
			err = fmt.Errorf("not accepted")
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	h.want("after both", "m open")
}

func TestException_API(t *testing.T) {
	h := newUploadHarness(t)
	viewer := h.tokenFor(auth.RoleViewer, "v@acme.example")
	list := func(token string) (int, map[string]query.ExceptionItem) {
		code, body := h.callAs(token, "GET", "/api/v1/exceptions", nil, nil)
		var res struct {
			Items      []query.ExceptionItem `json:"items"`
			Configured bool                  `json:"configured"`
		}
		_ = json.Unmarshal(body, &res)
		out := map[string]query.ExceptionItem{}
		for _, it := range res.Items {
			out[it.Name] = it
		}
		return code, out
	}
	if code, got := list(viewer); code != http.StatusOK || len(got) != 0 {
		t.Fatalf("empty: %d %v", code, got)
	}
	if code, _ := list("nonsense"); code != http.StatusUnauthorized {
		t.Fatalf("without a session: %d", code)
	}
	h.member("sara@acme.example")
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0"}), "main", "c1")
	h.exception("low", nil)
	h.exception("many", map[string]any{"maxFindings": 1})
	h.exception("bad", map[string]any{"condition": "finding.severty == 'low'"})
	h.sync()
	h.exception("fresh", nil)
	_, got := list(viewer)
	for name, want := range map[string]string{"low": "approved", "many": "refused", "bad": "invalid", "fresh": "waiting"} {
		if got[name].Status != want {
			t.Errorf("%s: %+v, want %s", name, got[name], want)
		}
	}
	if it := got["low"]; it.Ref != "team/low" || it.Held != 2 || it.Findings != 2 || it.AcceptanceID == nil || it.Spec.MaxFindings != 100 || it.CheckedAt == nil || it.Error != "" {
		t.Errorf("low: %+v", it)
	}
	if got["many"].Problem == "" || !strings.Contains(got["bad"].Error, "severty") || got["bad"].Spec.Condition == "" {
		t.Errorf("many: %+v, bad: %+v", got["many"], got["bad"])
	}
	h.exception("low", map[string]any{"owner": "nobody"}) // the change is refused, and what it said stays
	if _, got := list(viewer); got["low"].Status != "approved" || !strings.Contains(got["low"].Error, "e-mail") || got["low"].Spec.Owner != "sara@acme.example" {
		t.Errorf("after a refused change: %+v", got["low"])
	}

	// Another tenant sees none of it.
	other := newUploadHarness(t)
	code, body := other.callAs(other.tokenFor(auth.RoleAdmin, "x@other.example"), "GET", "/api/v1/exceptions", nil, nil)
	if code != http.StatusOK || strings.Contains(string(body), "team/") {
		t.Errorf("another tenant: %d %s", code, body)
	}
}

// D232: a tool that changes only the score of a rule changes the finding, unless a person set the severity.
func TestRescan_ASeverityThatMovedAlone(t *testing.T) {
	h := newUploadHarness(t)
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.mine": "3.0"}), "main", "c1")
	if code, b := h.callAs(h.tokenFor(auth.RoleTriager, "omar@acme.example"), "PATCH", "/api/v1/findings/"+findingOnTrack(t, h, "rule.mine", "main").ID.String(), map[string]any{"severity": "info", "severityReason": "test code"}, nil); code != http.StatusOK {
		t.Fatalf("override: %d %s", code, b)
	}
	for _, c := range []struct {
		score   string
		a       domain.Severity
		updated int
	}{{"9.5", domain.SeverityCritical, 1}, {"9.5", domain.SeverityCritical, 0}, {"5.0", domain.SeverityMedium, 1}} {
		run := h.scan(miniSARIF(map[string]string{"rule.a": c.score, "rule.mine": c.score}), "main", "c-"+uuid.NewString()[:6])
		if a, mine := findingOnTrack(t, h, "rule.a", "main"), findingOnTrack(t, h, "rule.mine", "main"); a.Severity != c.a || mine.Severity != domain.SeverityInfo || run.Stats.Updated != c.updated {
			t.Errorf("score %s: %s and %s, updated %d", c.score, a.Severity, mine.Severity, run.Stats.Updated)
		}
	}
}
