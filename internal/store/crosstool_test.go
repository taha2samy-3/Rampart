package store_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/crosstool"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

// tools is an asset that several tools scan.
type tools struct {
	*uploadHarness
	engine             *ingest.Engine
	app, asset, source uuid.UUID
}

func newTools(t *testing.T, policy string) *tools {
	ctx := context.Background()
	h := &tools{uploadHarness: newUploadHarness(t)}
	h.engine = ingest.NewEngine(h.store)
	h.engine.SetScorer(h.scorer)
	h.app, h.asset = uuid.New(), uuid.New()
	if err := h.store.CreateApplication(ctx, &domain.Application{ID: h.app, TenantID: h.tenant, Slug: "shop", Name: "Shop", BusinessCriticality: "medium", Lifecycle: "production"}); err != nil {
		t.Fatal(err)
	}
	if err := h.store.CreateAsset(ctx, &domain.Asset{ID: h.asset, TenantID: h.tenant, ApplicationID: &h.app, Type: domain.AssetRepository, Key: "github.com/acme/shop", DisplayName: "shop", Active: true}); err != nil {
		t.Fatal(err)
	}
	var err error
	if h.source, err = h.store.EnsureScanSource(ctx, h.tenant, ""); err != nil {
		t.Fatal(err)
	}
	h.policy(policy)
	return h
}

// policy puts a DedupPolicy of the tenant in force, as the operator does.
func (h *tools) policy(spec string) {
	h.t.Helper()
	if spec == "" {
		return
	}
	if _, err := crosstool.Parse([]byte(spec)); err != nil {
		h.t.Fatal(err)
	}
	if err := h.sys.SaveTenantPolicy(context.Background(), h.tenant, crosstool.Kind, apply.PolicyObject{Namespace: "team", Name: "one", Spec: []byte(spec)}); err != nil {
		h.t.Fatal(err)
	}
}

func (h *tools) sync() {
	h.t.Helper()
	if err := h.workflow().SyncCrossTool(context.Background(), h.tenant); err != nil {
		h.t.Fatal(err)
	}
}

// reports is a scan of one tool that finds these vulnerabilities and no others, with the severity of all.
func (h *tools) reports(tool string, severity domain.Severity, vulns ...string) ingest.MergeOutcome {
	h.t.Helper()
	ctx := context.Background()
	run := &domain.IngestRun{ID: uuid.New(), TenantID: h.tenant, ScanSourceID: h.source, ApplicationID: h.app, AssetID: h.asset, Track: "main", ScannerFamily: tool, Status: domain.RunMerging, CreatedAt: time.Now().UTC()}
	if err := h.store.CreateIngestRun(ctx, run); err != nil {
		h.t.Fatal(err)
	}
	scope := ingest.CloseScope{TenantID: h.tenant, ScanSourceID: h.source, ScannerFamily: tool, AssetID: h.asset, Track: "main"}
	var recs []ingest.StagedRecord
	for _, v := range vulns {
		recs = append(recs, ingest.StagedRecord{ScannerFamily: tool, FindingKey: h.tenant.String() + tool + v, Category: domain.CategorySCA, RuleID: v, Title: v, Severity: severity, ToolSeverity: string(severity),
			VulnID: v, ContentHash: "h" + string(severity), SeenAt: time.Now().UTC(), Location: domain.Location{Package: &domain.PackageLocation{PurlBase: "pkg:npm/lodash"}}})
	}
	out, err := h.engine.MergeBatch(ctx, scope, run.ID, h.app, recs)
	if err != nil {
		h.t.Fatal(err)
	}
	if _, err := h.engine.CloseScopeStep(ctx, scope, run.ID); err != nil {
		h.t.Fatal(err)
	}
	return out
}

func (h *tools) of(tool, vuln string) *domain.Finding {
	h.t.Helper()
	all, err := h.store.ListFindings(context.Background(), h.tenant)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, f := range all {
		if f.RuleScannerFamily == tool && f.RuleID == vuln {
			return f
		}
	}
	h.t.Fatalf("%s has no finding %s", tool, vuln)
	return nil
}

func (h *tools) want(tool, vuln string, state domain.FindingState, of *domain.Finding) *domain.Finding {
	h.t.Helper()
	f := h.of(tool, vuln)
	aside := of != nil
	if f.State != state || f.PutAside() != aside || aside && (f.DuplicateOfID == nil || *f.DuplicateOfID != of.ID) || !aside && f.DuplicateOfID != nil {
		h.t.Fatalf("%s %s is %s (%q, duplicate of %v), want %s", tool, vuln, f.State, f.CrossTool, f.DuplicateOfID, state)
	}
	return f
}

const (
	oneIssue = `{"crossTool":{"enabled":true}}`
	flaw     = "CVE-2077-1001"
	flaw2    = "CVE-2077-1002"
)

// D237: what the second tool reports is a duplicate of the first's: no new issue for the gate, no ticket, and its own tool closes it.
func TestCrossTool_TheSecondToolIsPutAside(t *testing.T) {
	h := newTools(t, oneIssue)
	if out := h.reports("trivy", domain.SeverityCritical, flaw); len(out.Fresh) != 1 {
		t.Fatalf("the first tool: %d new", len(out.Fresh))
	}
	out := h.reports("grype", domain.SeverityCritical, flaw, flaw2)
	first := h.want("trivy", flaw, domain.StateOpen, nil)
	second := h.want("grype", flaw, domain.StateDuplicate, first)
	h.want("grype", flaw2, domain.StateOpen, nil)
	if len(out.Fresh) != 1 || out.Fresh[0].FindingKey != h.of("grype", flaw2).FindingKey {
		t.Errorf("new for the gate: %+v", out.Fresh)
	}
	events, err := h.store.GetFindingEvents(context.Background(), h.tenant, second.ID)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, e := range events {
		types = append(types, e.Type)
		if e.Type == "state_changed" && (e.Actor != "system:dedup-policy" || string(e.To) != `"duplicate"`) {
			t.Errorf("the timeline: %+v", e)
		}
	}
	if !slices.Contains(types, "state_changed") || slices.Contains(types, "ticket_requested") {
		t.Errorf("the timeline has %v", types)
	}
	h.reports("grype", domain.SeverityCritical, flaw, flaw2) // a scan that finds the same changes nothing
	h.want("grype", flaw, domain.StateDuplicate, first)
	h.reports("grype", domain.SeverityCritical, flaw2) // its own tool does not report it any more
	gone := h.want("grype", flaw, domain.StateFixed, nil)
	if gone.PreviousState != domain.StateOpen || gone.CrossTool != "" || gone.StateReason != "" || gone.Resolution == nil || *gone.Resolution != domain.ResolutionFixed {
		t.Errorf("closed by its tool: %+v", gone)
	}
	h.want("trivy", flaw, domain.StateOpen, nil)
	h.reports("grype", domain.SeverityCritical, flaw, flaw2)
	h.want("grype", flaw, domain.StateDuplicate, first)
}

// One tool stops reporting and the other does not: the issue is still there.
func TestCrossTool_TheOtherToolStillReportsIt(t *testing.T) {
	h := newTools(t, oneIssue)
	h.reports("trivy", domain.SeverityHigh, flaw)
	h.reports("grype", domain.SeverityHigh, flaw)
	h.reports("snyk", domain.SeverityHigh, flaw)
	if _, err := h.pool.Exec(context.Background(), `UPDATE finding SET risk_score = 1, sla_due_date = NULL WHERE tenant_id = $1 AND state = 'duplicate'`, h.tenant); err != nil {
		t.Fatal(err) // nobody keeps the score of a duplicate up to date
	}
	h.reports("trivy", domain.SeverityHigh)
	h.want("trivy", flaw, domain.StateFixed, nil)
	second := h.want("grype", flaw, domain.StateOpen, nil)
	h.want("snyk", flaw, domain.StateDuplicate, second)
	if second.RiskScore <= 1 || second.SLADue == nil {
		t.Errorf("it is not scored: %+v", second)
	}
	h.reports("grype", domain.SeverityHigh)
	h.want("snyk", flaw, domain.StateOpen, nil)
	h.reports("snyk", domain.SeverityHigh)
	h.want("snyk", flaw, domain.StateFixed, nil)
}

// What a tool says is worse stands, and what was put aside comes back when it gets worse than what stands for it.
func TestCrossTool_TheMoreSevereStands(t *testing.T) {
	h := newTools(t, oneIssue)
	h.reports("trivy", domain.SeverityMedium, flaw)
	h.reports("grype", domain.SeverityHigh, flaw)
	worse := h.want("grype", flaw, domain.StateOpen, nil)
	h.want("trivy", flaw, domain.StateDuplicate, worse)
	h.reports("trivy", domain.SeverityCritical, flaw)
	h.want("grype", flaw, domain.StateDuplicate, h.want("trivy", flaw, domain.StateOpen, nil))
}

// A person decides about the one that stands, takes one out of the group, and closes one by hand.
func TestCrossTool_WhatPeopleDecide(t *testing.T) {
	h := newTools(t, oneIssue)
	h.reports("trivy", domain.SeverityHigh, flaw, flaw2)
	h.reports("grype", domain.SeverityHigh, flaw, flaw2)
	sara := h.tokenFor(auth.RoleTriager, "sara@acme.example")
	triage := func(f *domain.Finding, body map[string]any) {
		t.Helper()
		body["version"] = f.Version
		if code, b := h.callAs(sara, "PATCH", "/api/v1/findings/"+f.ID.String(), body, map[string]string{"If-Match": `"` + strconv.Itoa(f.Version) + `"`}); code != http.StatusOK {
			t.Fatalf("triage: %d %s", code, b)
		}
	}
	triage(h.of("trivy", flaw), map[string]any{"state": "not_affected", "justification": "component_not_present"})
	h.sync()
	decided := h.want("trivy", flaw, domain.StateNotAffected, nil)
	h.want("grype", flaw, domain.StateDuplicate, decided)
	h.reports("snyk", domain.SeverityHigh, flaw) // the decision is about the issue, whoever reports it next
	h.want("snyk", flaw, domain.StateDuplicate, decided)

	triage(h.of("grype", flaw2), map[string]any{"state": "open", "note": "another code path"})
	h.reports("grype", domain.SeverityHigh, flaw, flaw2)
	h.policy(`{"crossTool":{"enabled":true,"categories":["sca","sast"]}}`)
	h.sync()
	if f := h.want("grype", flaw2, domain.StateOpen, nil); f.CrossTool != domain.CrossToolApart {
		t.Errorf("the policy forgot that a person took it out: %q", f.CrossTool)
	}

	triage(h.of("trivy", flaw), map[string]any{"state": "affected"})
	triage(h.of("trivy", flaw), map[string]any{"state": "fixed"})
	h.sync()
	next := h.of("grype", flaw)
	if next.State == domain.StateDuplicate {
		next = h.of("snyk", flaw)
	}
	if next.State != domain.StateOpen {
		t.Errorf("two tools report it, and nothing is open")
	}
}

// Without a policy nothing is put aside; one that comes later is for what is there too, and one that goes gives everything back.
func TestCrossTool_ThePolicyComesAndGoes(t *testing.T) {
	h := newTools(t, "")
	h.reports("trivy", domain.SeverityHigh, flaw)
	h.reports("grype", domain.SeverityHigh, flaw)
	h.want("grype", flaw, domain.StateOpen, nil)
	h.policy(oneIssue)
	h.sync()
	h.want("grype", flaw, domain.StateDuplicate, h.want("trivy", flaw, domain.StateOpen, nil))
	if tenants, err := h.sys.TenantsWithDedup(context.Background()); err != nil || !slices.Contains(tenants, h.tenant) {
		t.Errorf("the sweep does not look at the tenant: %v", err)
	}
	if err := h.sys.DeleteTenantPolicy(context.Background(), h.tenant, crosstool.Kind, "team", "one"); err != nil {
		t.Fatal(err)
	}
	if tenants, err := h.sys.TenantsWithDedup(context.Background()); err != nil || !slices.Contains(tenants, h.tenant) {
		t.Errorf("the sweep forgets a tenant whose policy is gone: %v", err)
	}
	h.sync()
	h.want("trivy", flaw, domain.StateOpen, nil)
	if f := h.want("grype", flaw, domain.StateOpen, nil); f.CrossTool != "" || f.Resolution != nil || f.ResolvedAt != nil {
		t.Errorf("given back: %+v", f)
	}
}

// Two tools that report at the same moment see each other's findings.
func TestCrossTool_AtTheSameMoment(t *testing.T) {
	h := newTools(t, oneIssue)
	for range 5 {
		var wg sync.WaitGroup
		for _, tool := range []string{"trivy", "grype", "snyk"} {
			wg.Go(func() { h.reports(tool, domain.SeverityHigh, flaw, flaw2) })
		}
		wg.Wait()
		for _, v := range []string{flaw, flaw2} {
			open := 0
			for _, tool := range []string{"trivy", "grype", "snyk"} {
				if h.of(tool, v).State == domain.StateOpen {
					open++
				}
			}
			if open != 1 {
				t.Fatalf("%d of three are open for %s", open, v)
			}
		}
	}
}

// A critical finding that comes back asks for the ticket it did not need as a duplicate.
func TestCrossTool_WhatComesBackAsksForItsTicket(t *testing.T) {
	h := newTools(t, oneIssue)
	asked := func(f *domain.Finding) int {
		return h.count(`SELECT count(*) FROM action_ledger WHERE tenant_id = $1 AND finding_id = $2 AND action = $3`, h.tenant, f.ID, domain.ActionCreateTicket)
	}
	h.reports("trivy", domain.SeverityCritical, flaw)
	h.reports("grype", domain.SeverityCritical, flaw)
	if n := asked(h.of("trivy", flaw)); n != 1 {
		t.Fatalf("the first asked for %d tickets", n)
	}
	if n := asked(h.of("grype", flaw)); n != 0 {
		t.Fatalf("the duplicate asked for %d tickets", n)
	}
	h.reports("trivy", domain.SeverityCritical)
	h.want("grype", flaw, domain.StateOpen, nil)
	if n := asked(h.of("grype", flaw)); n != 1 {
		t.Errorf("what came back asked for %d tickets", n)
	}
	events, err := h.store.GetFindingEvents(context.Background(), h.tenant, h.of("grype", flaw).ID)
	if err != nil || !slices.ContainsFunc(events, func(e *domain.FindingEvent) bool { return e.Type == "ticket_requested" }) {
		t.Errorf("the timeline does not say so: %v", err)
	}
}

// Of code the policy needs to be asked, and the function to be known.
func TestCrossTool_CodeOnlyWhenAsked(t *testing.T) {
	h := newTools(t, oneIssue)
	code := func(tool, function string, lines ...string) {
		t.Helper()
		ctx := context.Background()
		run := &domain.IngestRun{ID: uuid.New(), TenantID: h.tenant, ScanSourceID: h.source, ApplicationID: h.app, AssetID: h.asset, Track: "main", ScannerFamily: tool, Status: domain.RunMerging, CreatedAt: time.Now().UTC()}
		if err := h.store.CreateIngestRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		var recs []ingest.StagedRecord
		for _, l := range lines {
			recs = append(recs, ingest.StagedRecord{ScannerFamily: tool, FindingKey: h.tenant.String() + tool + function + l, Category: domain.CategorySAST, RuleID: "sqli" + function + l, Title: "SQL injection", Severity: domain.SeverityHigh, ToolSeverity: "high",
				CWEs: []int{89}, ContentHash: "h", SeenAt: time.Now().UTC(), Location: domain.Location{Code: &domain.CodeLocation{FilePath: "db.go", LogicalLocation: function}}})
		}
		if _, err := h.engine.MergeBatch(ctx, ingest.CloseScope{TenantID: h.tenant, ScanSourceID: h.source, ScannerFamily: tool, AssetID: h.asset, Track: "main"}, run.ID, h.app, recs); err != nil {
			t.Fatal(err)
		}
	}
	code("semgrep", "Load", "1")
	code("codeql", "Load", "1")
	code("semgrep", "", "1")
	code("codeql", "", "1")
	code("semgrep", "Save", "1")
	code("codeql", "Save", "1", "2")
	h.want("codeql", "sqliLoad1", domain.StateOpen, nil)
	h.policy(`{"crossTool":{"enabled":true,"categories":["sast"]}}`)
	h.sync()
	h.want("codeql", "sqliLoad1", domain.StateDuplicate, h.want("semgrep", "sqliLoad1", domain.StateOpen, nil))
	h.want("codeql", "sqli1", domain.StateOpen, nil) // no function
	h.want("codeql", "sqliSave1", domain.StateOpen, nil)
	h.want("codeql", "sqliSave2", domain.StateOpen, nil)
}

// Two findings of one tool become one when an identifier turns out to be an alias. A policy put one of them aside; that is no decision, so the
// older one is kept, as without a policy.
func TestCrossTool_AliasesOfOneTool(t *testing.T) {
	h := newTools(t, oneIssue)
	ctx := context.Background()
	h.reports("grype", domain.SeverityHigh, flaw2)
	h.reports("trivy", domain.SeverityHigh, flaw)
	h.reports("grype", domain.SeverityHigh, flaw2, flaw)
	older, aside := h.of("grype", flaw2), h.want("grype", flaw, domain.StateDuplicate, h.of("trivy", flaw))
	if out, err := h.store.RekeyFinding(ctx, h.tenant, older.ID, older.FindingKey, aside.FindingKey, flaw); err != nil || out != "merged" {
		t.Fatalf("%s %v", out, err)
	}
	if f := h.of("grype", flaw2); f.ID != older.ID || f.State != domain.StateOpen {
		t.Errorf("the one that is left is %s (%s), want the older, open", f.ID, f.State)
	}
}

// The cluster's policy is for the tenants without one of their own, and the API says which decides.
func TestCrossTool_WhichPolicyDecides(t *testing.T) {
	h := newTools(t, "")
	ctx := context.Background()
	name := "all-" + uuid.NewString()[:8]
	if err := h.sys.SaveClusterPolicy(ctx, crosstool.Kind, apply.PolicyObject{Name: name, Spec: []byte(oneIssue)}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.sys.DeleteClusterPolicy(context.Background(), crosstool.Kind, name) })
	h.reports("trivy", domain.SeverityHigh, flaw)
	h.reports("grype", domain.SeverityHigh, flaw)
	h.want("grype", flaw, domain.StateDuplicate, h.of("trivy", flaw))
	list := func(token string) (out query.DedupPoliciesResponse, decides string) {
		t.Helper()
		code, b := h.callAs(token, "GET", "/api/v1/dedup-policies", nil, nil)
		if code != http.StatusOK || json.Unmarshal(b, &out) != nil {
			t.Fatalf("%d %s", code, b)
		}
		for _, p := range out.Items {
			if p.Decides {
				decides += p.Ref
			}
		}
		return out, decides
	}
	reader := h.tokenFor(auth.RoleViewer, "reader@acme.example")
	if out, decides := list(reader); decides != "cluster:"+name || out.SetAside != 1 || !out.Configured {
		t.Errorf("the cluster's policy: %+v", out)
	}
	h.policy(`{"crossTool":{"enabled":false}}`) // the tenant wants none of it
	if err := h.sys.SaveTenantPolicy(ctx, h.tenant, crosstool.Kind, apply.PolicyObject{Namespace: "team", Name: "a-broken", Spec: []byte(`{"scope":"x"}`), Error: "unknown field scope"}); err != nil {
		t.Fatal(err)
	}
	h.sync()
	out, decides := list(reader)
	if decides != "team/one" || out.SetAside != 0 || len(out.Items) < 3 {
		t.Errorf("the tenant's own policy: %+v", out)
	}
	h.want("grype", flaw, domain.StateOpen, nil)
	if code, _ := h.do("", "GET", "/api/v1/dedup-policies", nil, nil); code != http.StatusUnauthorized {
		t.Errorf("without signing in: %d", code)
	}
}
