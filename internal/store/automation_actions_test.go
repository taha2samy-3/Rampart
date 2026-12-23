package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

// policyMessages records what is given to the connectors.
type policyMessages struct {
	mu   sync.Mutex
	sent []string // connectors | severity | application | title
}

func (m *policyMessages) RouteIngestRunFindings(context.Context, uuid.UUID, string, []*domain.Finding) []error {
	return nil
}

func (m *policyMessages) RoutePolicyNotification(_ context.Context, _ uuid.UUID, n *domain.Notification, severity, app string, names []string) []error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sent = append(m.sent, fmt.Sprintf("%s|%s|%s|%s", strings.Join(names, ","), severity, app, n.Title))
	return []error{errors.New("the connector is down")} // logged; the run does not fail
}

func (m *policyMessages) all() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.sent)
}

// told are the messages of the automation policies shown in Rampart, oldest first.
func (h *uploadHarness) told() []domain.Notification {
	h.t.Helper()
	list, _, err := h.store.ListNotifications(context.Background(), h.tenant, "user:reader@example.com", 100)
	if err != nil {
		h.t.Fatal(err)
	}
	list = slices.DeleteFunc(list, func(n domain.Notification) bool { return n.Kind != domain.NotifyAutomation })
	slices.Reverse(list)
	return list
}

func (h *uploadHarness) connector(name string, spec domain.ConnectorSpec) {
	h.t.Helper()
	if err := h.sys.SaveConnector(context.Background(), h.tenant, domain.Connector{Name: name, Spec: spec, Type: spec.Type}); err != nil {
		h.t.Fatal(err)
	}
}

// D230: a policy tells people in one message for a scan, once for a finding, and never for a pull request.
func TestAutomationNotify_OneMessageForAScan(t *testing.T) {
	h := newUploadHarness(t)
	out := &policyMessages{}
	h.processor.SetNotificationRouter(out)
	h.connector("team-hook", domain.ConnectorSpec{Type: domain.ConnectorTypeWebhook, Webhook: &domain.WebhookConnectorConfig{URL: "https://hooks.example.com/x"}})
	h.automationPolicy("tell", `{"mode":"enforce","triggers":["finding.created","finding.updated"],"condition":"finding.rule_id != 'rule.quiet'",
		"actions":{"notify":{"connectors":["team-hook"],"message":"Rotate it today."}}}`)
	h.automationPolicy("trial", `{"condition":"true","actions":{"notify":{}}}`)

	rules := map[string]string{"rule.quiet": "9.5", "rule.crit": "9.5"}
	for i := range 6 {
		rules[fmt.Sprintf("rule.%d", i)] = "5.0"
	}
	report := miniSARIF(rules)
	h.scan(report, "main", "c1")
	got := h.told()
	if len(got) != 1 || got[0].Title != "7 findings match the policy team/tell" || got[0].Link != "/policies" {
		t.Fatalf("messages: %+v", got)
	}
	lines := strings.Split(got[0].Body, "\n")
	if len(lines) != 7 || lines[0] != "Rotate it today." || !strings.HasPrefix(lines[1], "critical: ") || lines[6] != "and 2 more" || strings.Contains(got[0].Body, "quiet") {
		t.Errorf("body: %q", got[0].Body)
	}
	if sent := out.all(); len(sent) != 1 || !strings.HasPrefix(sent[0], "team-hook|critical|") || strings.Contains(sent[0], "||") {
		t.Errorf("given to the connectors: %q", sent)
	}

	h.scan(reworded(report, "rule.crit"), "main", "c2") // changed, but people know about it
	h.scan(miniSARIF(map[string]string{"rule.pr": "9.5"}), "pr/1", "c-pr")
	if n := len(h.told()); n != 1 || len(out.all()) != 1 {
		t.Errorf("%d messages after a second scan and a pull request", n)
	}

	rules["rule.new"] = "9.5"
	h.scan(miniSARIF(rules), "main", "c3")
	got = h.told()
	if len(got) != 2 || got[1].Title != "A finding matches the policy team/tell" || got[1].Link != "/findings/"+findingOnTrack(t, h, "rule.new", "main").ID.String() {
		t.Errorf("the message of one finding: %+v", got)
	}
}

func TestAutomationNotify_AConnectorThatCannotSendIsRefused(t *testing.T) {
	h := newUploadHarness(t)
	h.connector("jira", domain.ConnectorSpec{Type: domain.ConnectorTypeJira})
	h.automationPolicy("gone", `{"mode":"enforce","condition":"true","actions":{"notify":{"connectors":["nobody"]}}}`)
	h.automationPolicy("tracker", `{"mode":"enforce","condition":"true","actions":{"addTags":["x"],"notify":{"connectors":["jira"]}}}`)
	h.scan(miniSARIF(map[string]string{"rule.a": "7.5"}), "main", "c1")
	f := findingOnTrack(t, h, "rule.a", "main")
	for ref, want := range map[string]string{"team/gone": "this tenant has no connector nobody", "team/tracker": "the connector jira does not send messages"} {
		if _, outcome, detail := h.match(ref, f.ID); outcome != "refused" || detail != want {
			t.Errorf("%s: %q %q", ref, outcome, detail)
		}
	}
	if len(f.Tags) != 0 || len(h.told()) != 0 {
		t.Errorf("a refused policy did half of its work: tags %v, messages %v", f.Tags, h.told())
	}
}

// The matches of a run that never finished are told about by the next one. Those of a run that still works are left to it.
func TestAutomationNotify_WhatAFailedRunLeftIsTold(t *testing.T) {
	h := newUploadHarness(t)
	h.automationPolicy("tell", `{"mode":"enforce","condition":"true","actions":{"notify":{}}}`)
	h.scan(miniSARIF(map[string]string{"rule.old": "7.5", "rule.busy": "7.5"}), "main", "c1")
	ctx := context.Background()
	for rule, age := range map[string]string{"rule.old": "2 hours", "rule.busy": "1 minute"} {
		if _, err := h.pool.Exec(ctx, `UPDATE automation_match SET notify_batch = $3, matched_at = now() - $4::interval WHERE tenant_id = $1 AND finding_id = $2`,
			h.tenant, findingOnTrack(t, h, rule, "main").ID, uuid.New(), age); err != nil {
			t.Fatal(err)
		}
	}
	h.scan(miniSARIF(map[string]string{"rule.old": "7.5", "rule.busy": "7.5"}), "main", "c2")
	if n := h.count(`SELECT count(*) FROM automation_match WHERE tenant_id = $1 AND notify_batch IS NOT NULL`, h.tenant); n != 1 {
		t.Errorf("%d matches still wait, want the one of the run that still works", n)
	}
	h.scan(miniSARIF(map[string]string{"rule.old": "7.5", "rule.busy": "7.5"}), "main", "c3") // told once
	got := h.told()
	if len(got) != 2 || !strings.Contains(got[1].Body, "rule.old") || strings.Contains(got[1].Body, "rule.busy") {
		t.Errorf("messages: %+v", got)
	}
}

func blockedPaths(g query.GateResponse) []string {
	var out []string
	for _, b := range g.Blocking {
		out = append(out, b.Path+" "+b.Policy)
	}
	slices.Sort(out)
	return out
}

// D230: a policy fails the gate for a finding below the severity the pipeline asked for, on a branch and on a pull request.
func TestAutomationFailGate_OnABranchAndAPullRequest(t *testing.T) {
	h := newUploadHarness(t)
	h.scan(miniSARIF(map[string]string{"rule.base": "3.0"}), "main", "c0")
	h.automationPolicy("gate", `{"mode":"enforce","priority":2,"condition":"finding.rule_id in ['rule.base', 'rule.low', 'rule.test', 'rule.crit']","actions":{"failGate":{"reason":"Not in this product"}}}`)
	h.automationPolicy("tests", `{"mode":"enforce","priority":1,"condition":"finding.rule_id == 'rule.test'","actions":{"setState":{"state":"out_of_scope","note":"test code"}}}`)
	h.automationPolicy("trial", `{"condition":"true","actions":{"failGate":{"reason":"only a trial"}}}`)
	report := miniSARIF(map[string]string{"rule.base": "3.0", "rule.low": "3.0", "rule.other": "3.0", "rule.test": "3.0", "rule.crit": "9.5"})

	for _, build := range []struct{ branch, commit string }{{"pr/1", "c-pr"}, {"main", "c1"}} {
		h.scan(report, build.branch, build.commit)
		_, g := h.gate(build.commit, []string{"semgrep"}, "critical")
		if want := []string{"src/rule.crit.go team/gate", "src/rule.low.go team/gate"}; g.Pass || !slices.Equal(blockedPaths(g), want) {
			t.Errorf("%s: %+v, want %v", build.branch, g.Blocking, want)
		}
		if want := []string{"1 new or reactivated finding(s) at critical or above", "2 new or reactivated finding(s) blocked by the policy team/gate: Not in this product"}; !slices.Equal(g.Reasons, want) {
			t.Errorf("%s: reasons %q", build.branch, g.Reasons)
		}
	}
	h.scan(report, "main", "c2") // nothing is new any more
	if _, g := h.gate("c2", []string{"semgrep"}, "critical"); !g.Pass {
		t.Errorf("an old finding fails the gate: %+v", g)
	}
}

// A finding that was fixed and is back is new in the build, and the policy fails the gate for it again.
func TestAutomationFailGate_AReopenedFinding(t *testing.T) {
	h := newUploadHarness(t)
	h.automationPolicy("gate", `{"mode":"enforce","triggers":["finding.created","finding.reopened"],"condition":"finding.rule_id == 'rule.back'","actions":{"failGate":{"reason":"r"}}}`)
	h.automationPolicy("again", `{"mode":"enforce","triggers":["finding.reopened"],"condition":"finding.reopened == 1","actions":{"addTags":["regression"]}}`)
	with, without := miniSARIF(map[string]string{"rule.back": "3.0", "rule.a": "3.0"}), miniSARIF(map[string]string{"rule.a": "3.0"})
	h.scan(with, "main", "c1")
	h.scan(without, "main", "c2")
	if f := findingOnTrack(t, h, "rule.back", "main"); f.State != domain.StateFixed {
		t.Fatalf("state %s", f.State)
	}
	for _, build := range []struct{ branch, commit string }{{"pr/1", "c-pr"}, {"main", "c3"}} {
		h.scan(with, build.branch, build.commit)
		if _, g := h.gate(build.commit, []string{"semgrep"}, "critical"); g.Pass || !slices.Equal(blockedPaths(g), []string{"src/rule.back.go team/gate"}) {
			t.Errorf("%s: %+v", build.branch, g)
		}
	}
	if f := findingOnTrack(t, h, "rule.back", "main"); f.State != domain.StateOpen || !slices.Equal(f.Tags, []string{"regression"}) {
		t.Errorf("state %s, tags %v", f.State, f.Tags)
	}
}

// A finding that was decided and then disappeared is not new when a pull request brings it back: after the merge the
// decision stands, so the gate must say the same before it.
func TestGate_ADecisionStandsWhenTheFindingComesBack(t *testing.T) {
	h := newUploadHarness(t)
	with, without := miniSARIF(map[string]string{"rule.back": "9.5", "rule.a": "3.0"}), miniSARIF(map[string]string{"rule.a": "3.0"})
	h.automationPolicy("tests", `{"mode":"enforce","condition":"finding.rule_id == 'rule.back'","actions":{"setState":{"state":"out_of_scope","note":"n"}}}`)
	h.scan(with, "main", "c1")
	h.scan(without, "main", "c2")
	if f := findingOnTrack(t, h, "rule.back", "main"); f.State != domain.StateOutOfScope || f.Detection != domain.DetectionAbsent {
		t.Fatalf("state %s, detection %s", f.State, f.Detection)
	}
	for _, build := range []struct{ branch, commit string }{{"pr/1", "c-pr"}, {"main", "c3"}} {
		h.scan(with, build.branch, build.commit)
		if _, g := h.gate(build.commit, []string{"semgrep"}, "high"); !g.Pass || g.Summary.New != 0 {
			t.Errorf("%s: %+v", build.branch, g)
		}
	}
}

// D230: when a deadline passes, a policy raises the finding and tells people, once.
func TestAutomationBreach_EscalatesOnce(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	h.automationPolicy("late", `{"mode":"enforce","triggers":["finding.sla_breached"],"condition":"finding.rule_id != 'rule.b'","actions":{"addTags":["late"],"notify":{"message":"Overdue."}}}`)
	h.automationPolicy("new", `{"mode":"enforce","condition":"true","actions":{"addTags":["seen"]}}`)
	h.scan(miniSARIF(map[string]string{"rule.a": "7.5", "rule.b": "7.5", "rule.c": "7.5"}), "main", "c1")
	for _, rule := range []string{"rule.a", "rule.b"} {
		if _, err := h.pool.Exec(ctx, `UPDATE finding SET sla_due_date = now() - interval '1 day' WHERE tenant_id = $1 AND rule_id = $2`, h.tenant, rule); err != nil {
			t.Fatal(err)
		}
	}
	for i, want := range []int{2, 0} {
		if n, err := h.scorer.MarkBreaches(ctx, h.tenant, time.Now().UTC()); err != nil || n != want {
			t.Fatalf("sweep %d: %d %v, want %d", i, n, err, want)
		}
	}
	for rule, want := range map[string][]string{"rule.a": {"late", "seen"}, "rule.b": {"seen"}, "rule.c": {"seen"}} {
		if f := findingOnTrack(t, h, rule, "main"); !slices.Equal(f.Tags, want) {
			t.Errorf("%s: tags %v, want %v", rule, f.Tags, want)
		}
	}
	if got := h.told(); len(got) != 1 || !strings.HasPrefix(got[0].Body, "Overdue.\n") || !strings.Contains(got[0].Body, "rule.a") {
		t.Errorf("messages: %+v", got)
	}
	if n := h.count(`SELECT count(*) FROM finding_event WHERE tenant_id = $1 AND type = 'sla_breached'`, h.tenant); n != 2 {
		t.Errorf("%d breach events", n)
	}
}

// When the policies fail, the deadline is not marked either: the next sweep does all of it.
func TestAutomationBreach_AFailedSweepIsDoneAgain(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	h.scan(miniSARIF(map[string]string{"rule.a": "7.5"}), "main", "c1")
	if _, err := h.pool.Exec(ctx, `UPDATE finding SET sla_due_date = now() - interval '1 day' WHERE tenant_id = $1`, h.tenant); err != nil {
		t.Fatal(err)
	}
	h.scorer.SetBreachHook(func(context.Context, store.Store, uuid.UUID, []uuid.UUID) (func(), error) {
		return nil, errors.New("no")
	})
	if n, err := h.scorer.MarkBreaches(ctx, h.tenant, time.Now().UTC()); err == nil || n != 0 {
		t.Fatalf("%d %v", n, err)
	}
	if n := h.count(`SELECT count(*) FROM finding_event WHERE tenant_id = $1 AND type = 'sla_breached'`, h.tenant); n != 0 {
		t.Errorf("%d events of a sweep that failed", n)
	}
	h.scorer.SetBreachHook(h.processor.OnBreach)
	if n, err := h.scorer.MarkBreaches(ctx, h.tenant, time.Now().UTC()); err != nil || n != 1 {
		t.Errorf("the next sweep: %d %v", n, err)
	}
}

var _ ingest.IngestNotificationRouter = (*policyMessages)(nil)
