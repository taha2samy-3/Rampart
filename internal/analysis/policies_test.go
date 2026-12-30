package analysis_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analysis"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
	"rampart/internal/registry"
	"rampart/internal/store"
)

// policyStore adds to the memory store what component policies need.
type policyStore struct {
	*ingest.MemoryStore
	tenant    uuid.UUID
	objs      []domain.StoredPolicyObject
	groups    []domain.StoredLicenseGroup
	internal  []string
	apps      map[uuid.UUID]*domain.Application
	latest    map[string]registry.Known
	listErr   error
	latestErr error
	dates     map[store.PackageVersion]time.Time
	datesErr  error
	during    func() // called while an evaluation runs
	forgotten []domain.AnalyzerRef
}

func (p *policyStore) ListTenantIDs(context.Context) ([]uuid.UUID, error) {
	return []uuid.UUID{p.tenant}, nil
}
func (p *policyStore) ListPoliciesByKind(context.Context, uuid.UUID, string) ([]domain.StoredPolicyObject, error) {
	return p.objs, p.listErr
}
func (p *policyStore) ListLicenseGroups(context.Context, uuid.UUID) ([]domain.StoredLicenseGroup, error) {
	return p.groups, nil
}
func (p *policyStore) TenantInternalPackages(context.Context, uuid.UUID) ([]string, error) {
	return p.internal, nil
}
func (p *policyStore) GetApplication(_ context.Context, _, id uuid.UUID) (*domain.Application, error) {
	if a, ok := p.apps[id]; ok {
		return a, nil
	}
	return nil, store.ErrNotFound
}
func (p *policyStore) VersionDates(context.Context, uuid.UUID, uuid.UUID) (map[store.PackageVersion]time.Time, error) {
	return p.dates, p.datesErr
}
func (p *policyStore) LatestPackages(context.Context, uuid.UUID, uuid.UUID) (map[string]registry.Known, error) {
	if p.during != nil {
		p.during()
	}
	return p.latest, p.latestErr
}
func (p *policyStore) newest(ctx context.Context, t uuid.UUID, ref domain.AnalyzerRef, f func(id uuid.UUID, a *domain.SBOMAnalysis)) {
	boms, _ := p.LatestSBOMs(ctx, t, nil)
	for _, b := range boms {
		a, err := p.GetSBOMAnalysis(ctx, t, b.ID, ref)
		if err != nil {
			a = nil
		}
		f(b.ID, a)
	}
}
func (p *policyStore) ListDuePolicySBOMs(ctx context.Context, t uuid.UUID, ref domain.AnalyzerRef, digest string, completedBefore, failedBefore time.Time, staleAfter time.Duration, limit int) ([]uuid.UUID, error) {
	due, err := p.ListDueSBOMs(ctx, t, ref, completedBefore, failedBefore, staleAfter, 0)
	if err != nil {
		return nil, err
	}
	have := map[uuid.UUID]bool{}
	for _, id := range due {
		have[id] = true
	}
	p.newest(ctx, t, ref, func(id uuid.UUID, a *domain.SBOMAnalysis) {
		if a != nil && a.State.Settled() && a.InputDigest != digest && !have[id] {
			due = append(due, id)
		}
	})
	return due[:min(len(due), limit)], nil
}
func (p *policyStore) EvaluatedPolicies(ctx context.Context, t uuid.UUID) ([]domain.AnalyzerRef, error) {
	seen, out := map[domain.AnalyzerRef]bool{}, []domain.AnalyzerRef(nil)
	boms, _ := p.LatestSBOMs(ctx, t, nil)
	for _, b := range boms {
		as, _ := p.ListSBOMAnalyses(ctx, t, b.ID)
		for _, a := range as {
			if a.Analyzer.Kind == domain.AnalyzerKindPolicy && !seen[a.Analyzer] && !p.isForgotten(a.Analyzer) {
				seen[a.Analyzer] = true
				out = append(out, a.Analyzer)
			}
		}
	}
	return out, nil
}
func (p *policyStore) isForgotten(ref domain.AnalyzerRef) bool {
	for _, r := range p.forgotten {
		if r == ref {
			return true
		}
	}
	return false
}
func (p *policyStore) ForgetPolicy(ctx context.Context, t uuid.UUID, ref domain.AnalyzerRef, digest string) (bool, error) {
	ok := true
	p.newest(ctx, t, ref, func(_ uuid.UUID, a *domain.SBOMAnalysis) {
		ok = ok && a != nil && a.State == domain.AnalysisCompleted && a.InputDigest == digest
	})
	if ok {
		p.forgotten = append(p.forgotten, ref)
	}
	return ok, nil
}

type policyEnv struct {
	*env
	ps *policyStore
}

func newPolicyEnv(t *testing.T) *policyEnv {
	e := newEnv(t, analysis.Config{})
	ps := &policyStore{MemoryStore: e.st, tenant: e.tenant, apps: map[uuid.UUID]*domain.Application{}}
	e.svc = analysis.New(ps, ingest.NewProcessor(e.st, nil, objectstore.NewMemory(), nil), e.q, e.st, analysis.Config{}, nil)
	e.svc.SetClock(func() time.Time { return e.now })
	return &policyEnv{env: e, ps: ps}
}

// set stores a cluster policy, replacing one of the same name.
func (e *policyEnv) set(name string, kv ...any) domain.AnalyzerRef {
	m := map[string]any{"mode": "enforce", "severity": "high"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	raw, err := json.Marshal(m)
	if err != nil {
		e.t.Fatal(err)
	}
	e.remove(name)
	e.ps.objs = append(e.ps.objs, domain.StoredPolicyObject{Origin: "cluster", Name: name, Spec: raw, InForce: true})
	return domain.AnalyzerRef{Kind: domain.AnalyzerKindPolicy, Scope: "cluster", Name: name}
}

func (e *policyEnv) remove(name string) {
	var kept []domain.StoredPolicyObject
	for _, o := range e.ps.objs {
		if o.Name != name {
			kept = append(kept, o)
		}
	}
	e.ps.objs = kept
}

// sweep runs one sweep and every job it queued, and returns how many jobs that was.
func (e *policyEnv) sweep() int {
	e.t.Helper()
	e.q.jobs = nil
	if _, err := e.svc.Sweep(e.ctx); err != nil {
		e.t.Fatal(err)
	}
	return e.work()
}

func (e *policyEnv) work() int {
	e.t.Helper()
	jobsNow := e.q.jobs
	e.q.jobs = nil
	for _, j := range jobsNow {
		if err := e.svc.Run(e.ctx, j, 1, jobs.AnalysisMaxAttempts); err != nil {
			e.t.Fatalf("%s: %v", j.AnalyzerName, err)
		}
	}
	return len(jobsNow)
}

func (e *policyEnv) findings(ref domain.AnalyzerRef) (open, fixed []*domain.Finding) {
	e.t.Helper()
	fs, err := e.st.ListFindings(e.ctx, e.tenant)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, f := range fs {
		if f.RuleScannerFamily != ref.Family() {
			continue
		}
		if f.State == domain.StateFixed {
			fixed = append(fixed, f)
		} else {
			open = append(open, f)
		}
	}
	return open, fixed
}

func (e *policyEnv) want(ref domain.AnalyzerRef, open, fixed int) {
	e.t.Helper()
	o, f := e.findings(ref)
	if len(o) != open || len(f) != fixed {
		e.t.Fatalf("%s: %d open and %d fixed, want %d and %d", ref.Key(), len(o), len(f), open, fixed)
	}
}

func TestPolicy_AMatchIsAFinding(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("banned", "condition", `component.purlBase == "pkg:npm/lib1"`, "title", "Banned package", "description", "Use lib9.")
	e.svc.SBOMStored(e.ctx, e.tenant, e.sbom.ID)
	if n := e.work(); n != 1 {
		t.Fatalf("an upload queued %d evaluations", n)
	}
	open, _ := e.findings(ref)
	if len(open) != 1 {
		t.Fatalf("%d findings", len(open))
	}
	f := open[0]
	if f.RuleScannerFamily != "policy:banned" || f.RuleID != "banned" || f.Category != domain.CategorySupplyChain || f.Severity != domain.SeverityHigh ||
		f.Title != "Banned package: lib1 1.0.0" || !strings.Contains(f.Description, "Use lib9.") || !strings.Contains(f.Description, "pkg:npm/lib1") ||
		f.ApplicationID != e.app || f.Location.Package == nil || f.Location.Package.PurlBase != "pkg:npm/lib1" {
		t.Errorf("finding %+v", f)
	}
	if rec := e.state(ref); rec.State != domain.AnalysisCompleted || rec.Components != 3 || rec.Findings != 1 || rec.Created != 1 || rec.InputDigest == "" {
		t.Errorf("record %+v", rec)
	}
	if ev := e.lastEvent(ref); ev.Outcome != "succeeded" || !strings.HasPrefix(ev.Message, "Evaluated 3 components: 1 match, 1 new") {
		t.Errorf("event %+v", ev)
	}
}

func TestPolicy_AuditMakesInfoFindings_AndEnforcingRaisesThem(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "mode", "audit", "severity", "critical", "category", "license", "condition", "component.direct")
	e.sweep()
	if open, _ := e.findings(ref); len(open) != 1 || open[0].Severity != domain.SeverityInfo || open[0].Category != domain.CategoryLicense {
		t.Fatalf("audit: %+v", open)
	}
	e.set("p", "mode", "enforce", "severity", "critical", "category", "license", "condition", "component.direct")
	e.sweep()
	if open, _ := e.findings(ref); len(open) != 1 || open[0].Severity != domain.SeverityCritical {
		t.Fatalf("enforce: %+v", open)
	}
}

// The facts the SBOM does not hold: licence groups, internal packages, latest versions and the application.
func TestPolicy_ReadsTheTenantsFacts(t *testing.T) {
	e := newPolicyEnv(t)
	e.ps.apps[e.app] = &domain.Application{ID: e.app, Environment: "Production", Attributes: map[string]any{"tier": "1"}}
	e.ps.latest = map[string]registry.Known{"pkg:npm/lib1": {Ecosystem: "npm", Latest: "3.0.0"}, "pkg:npm/lib2": {Ecosystem: "npm", Latest: "1.0.0"}}
	e.ps.internal = []string{"pkg:npm/lib0"}
	day := 24 * time.Hour
	e.ps.dates = map[store.PackageVersion]time.Time{{PurlBase: "pkg:npm/lib1", Version: "1.0.0"}: e.now.Add(-800*day - time.Hour), {PurlBase: "pkg:npm/lib2", Version: "9.9.9"}: e.now.Add(-900 * day)}
	e.ps.groups = []domain.StoredLicenseGroup{{Origin: "cluster", Name: "copyleft", InForce: true, Spec: []byte(`{"licenses":["GPL-3.0-only"]}`)}}
	run := &domain.IngestRun{ID: domain.NewID(), TenantID: e.tenant, ScanSourceID: e.source, ApplicationID: e.app, AssetID: e.asset, Track: "main", Status: domain.RunCompleted, CreatedAt: e.now}
	if err := e.st.CreateIngestRun(e.ctx, run); err != nil {
		t.Fatal(err)
	}
	b := &domain.SBOM{ID: domain.NewID(), TenantID: e.tenant, AssetID: e.asset, IngestRunID: run.ID, Track: "main", CreatedAt: e.now.Add(time.Second)}
	comps := []domain.SBOMComponent{component(b.ID, 0), component(b.ID, 1), component(b.ID, 2)}
	comps[2].Licenses = []string{"GPL-3.0-only"}
	if err := e.st.SaveSBOM(e.ctx, b, comps); err != nil {
		t.Fatal(err)
	}
	e.sbom = b
	want := map[string]string{
		"major":    `component.outdated == "major" && component.latestVersion == "3.0.0"`,
		"internal": `component.internal`,
		"old":      `component.ageDays == 800`,
		"undated":  `component.ageDays == -1 && component.direct`, // the date of another version is not its date
		"copyleft": `"copyleft" in component.licenseGroups && "GPL-3.0-only" in component.licenses`,
	}
	hit := map[string]string{"major": "lib1", "internal": "lib0", "old": "lib1", "undated": "lib0", "copyleft": "lib2"}
	refs := map[string]domain.AnalyzerRef{}
	for name, cond := range want {
		refs[name] = e.set(name, "condition", cond+` && app.environment == "production" && attr(app.attributes, "tier", "") == "1"`)
	}
	e.sweep()
	for name, ref := range refs {
		if open, _ := e.findings(ref); len(open) != 1 || open[0].Location.Package.ComponentName != hit[name] {
			t.Errorf("%s: %d findings, want %s", name, len(open), hit[name])
		}
	}
	// Taking the licence out of the group is a change of rules: no upload is needed.
	e.ps.groups[0].Spec = []byte(`{"licenses":["AGPL-3.0-only"]}`)
	e.sweep()
	e.want(refs["copyleft"], 0, 1)
	e.want(refs["major"], 1, 0)
	e.ps.internal = nil
	e.sweep()
	e.want(refs["internal"], 0, 1)
}

func TestPolicy_TheSweepAsksOnlyWhenSomethingChangedOrADayPassed(t *testing.T) {
	e := newPolicyEnv(t)
	e.set("p", "condition", "component.direct")
	for i, want := range []int{1, 0, 0} {
		if n := e.sweep(); n != want {
			t.Fatalf("sweep %d ran %d evaluations, want %d", i, n, want)
		}
	}
	e.now = e.now.Add(23 * time.Hour)
	if n := e.sweep(); n != 0 {
		t.Fatalf("%d evaluations before a day passed", n)
	}
	e.now = e.now.Add(2 * time.Hour)
	if n := e.sweep(); n != 1 {
		t.Fatalf("%d evaluations after a day, want 1: a latest version may have moved", n)
	}
}

func TestPolicy_RemovingOrSwitchingOffClosesItsFindings(t *testing.T) {
	for name, end := range map[string]func(e *policyEnv){
		"removed":      func(e *policyEnv) { e.remove("p") },
		"switched off": func(e *policyEnv) { e.set("p", "enabled", false, "condition", "component.direct") },
	} {
		t.Run(name, func(t *testing.T) {
			e := newPolicyEnv(t)
			ref, other := e.set("p", "condition", "component.direct"), e.set("other", "condition", "component.direct")
			e.sweep()
			end(e)
			if n := e.sweep(); n != 1 {
				t.Fatalf("%d evaluations to close it, want 1", n)
			}
			e.want(ref, 0, 1)
			e.want(other, 1, 0)
			if n := e.sweep(); n != 0 || len(e.ps.forgotten) != 1 || e.ps.forgotten[0] != ref {
				t.Fatalf("after closing: %d evaluations, forgotten %v", n, e.ps.forgotten)
			}
		})
	}
}

// A change of rules closes any number of findings at once. The guard against a broken report still holds for a new SBOM.
func TestPolicy_TheMassCloseGuard(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", `component.name.startsWith("lib")`)
	e.sbom = e.storeSBOM(e.asset, "main", 30)
	e.sweep()
	e.want(ref, 30, 0)

	e.now = e.now.Add(time.Minute)
	e.sbom = e.storeSBOM(e.asset, "main", 1)
	e.sweep()
	e.want(ref, 30, 0)
	if ev := e.lastEvent(ref); ev.Detail["close_held"] != "true" {
		t.Fatalf("the close was not held: %+v", ev)
	}

	e.set("p", "condition", `component.name == "nothing"`)
	e.sweep()
	e.want(ref, 0, 30)
}

func TestPolicy_AConditionThatCannotBeDecidedClosesNothing(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", "component.direct")
	e.sweep()
	e.set("p", "condition", `component.hashes["SHA-256"] == "x"`)
	e.q.jobs = nil
	if _, err := e.svc.Sweep(e.ctx); err != nil || len(e.q.jobs) != 1 {
		t.Fatalf("%v %v", e.q.jobs, err)
	}
	err := e.svc.Run(e.ctx, e.q.jobs[0], 1, jobs.AnalysisMaxAttempts)
	if !jobs.IsPermanent(err) || !strings.Contains(err.Error(), "lib0 1.0.0") {
		t.Fatalf("error %v, want a permanent one that names the component", err)
	}
	e.want(ref, 1, 0)
	if rec := e.state(ref); rec.State != domain.AnalysisFailed || rec.FinishedAt == nil {
		t.Errorf("record %+v", rec)
	}
	if n := e.st.NotificationCount(e.tenant, domain.NotifyAnalyzerError); n != 1 {
		t.Errorf("%d notifications", n)
	}
	if n := e.sweep(); n != 0 {
		t.Errorf("a failure was tried again at once (%d)", n)
	}
	e.set("p", "condition", "!component.direct") // corrected: due at once, not in an hour
	e.sweep()
	e.want(ref, 2, 1)
}

// A store that is down for a moment is retried, and the retry still knows that the rules changed.
func TestPolicy_ARetryRemembersThatTheRulesChanged(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", `component.name.startsWith("lib")`)
	e.sbom = e.storeSBOM(e.asset, "main", 30)
	e.sweep()
	e.set("p", "condition", "false")
	e.ps.latestErr = errors.New("connection refused")
	e.q.jobs = nil
	if _, err := e.svc.Sweep(e.ctx); err != nil {
		t.Fatal(err)
	}
	job := e.q.jobs[0]
	if err := e.svc.Run(e.ctx, job, 1, jobs.AnalysisMaxAttempts); err == nil || jobs.IsPermanent(err) {
		t.Fatalf("error %v, want one that is retried", err)
	}
	if rec := e.state(ref); rec.State != domain.AnalysisPending {
		t.Fatalf("record %+v", rec)
	}
	e.ps.latestErr = nil
	if err := e.svc.Run(e.ctx, job, 2, jobs.AnalysisMaxAttempts); err != nil {
		t.Fatal(err)
	}
	e.want(ref, 0, 30)
}

// A worker that dies in the middle leaves a record that still names the rules its findings came from.
func TestPolicy_ARunningEvaluationKeepsTheDigestOfTheLastOne(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", "component.direct")
	e.sweep()
	was := e.state(ref).InputDigest
	e.set("p", "condition", "true")
	seen := domain.SBOMAnalysis{}
	e.ps.during = func() { seen = e.state(ref) }
	e.sweep()
	if seen.State != domain.AnalysisRunning || seen.InputDigest != was {
		t.Errorf("while running: %+v, want the digest %s", seen, was)
	}
	if now := e.state(ref).InputDigest; now == was || now == "" {
		t.Errorf("after: %q", now)
	}
}

func TestPolicy_ASpecThatIsNotInForceKeepsItsFindings(t *testing.T) {
	e := newPolicyEnv(t)
	ref := e.set("p", "condition", "component.direct")
	e.sweep()
	for name, o := range map[string]domain.StoredPolicyObject{
		"never valid":              {Origin: "cluster", Name: "p", Spec: []byte(`{"condition":"component.direct"}`), InForce: false, Error: "refused"},
		"an older binary's syntax": {Origin: "cluster", Name: "p", Spec: []byte(`{"condition":"component.licenseGroup == 'x'"}`), InForce: true},
	} {
		e.ps.objs = []domain.StoredPolicyObject{o}
		if n := e.sweep(); n != 0 {
			t.Errorf("%s: %d evaluations", name, n)
		}
		e.want(ref, 1, 0)
		if err := e.run(ref, 1); err != nil || e.state(ref).State != domain.AnalysisNotApplicable {
			t.Errorf("%s: asked for anyway: %v %+v", name, err, e.state(ref))
		}
		e.want(ref, 1, 0)
	}
}

func TestPolicy_ATenantsAndTheClustersOfOneNameStayApart(t *testing.T) {
	e := newPolicyEnv(t)
	cluster := e.set("p", "condition", `component.name == "lib0"`)
	e.ps.objs = append(e.ps.objs, domain.StoredPolicyObject{Origin: "tenant", Namespace: "acme", Name: "p", InForce: true, Spec: []byte(`{"condition":"component.name == 'lib0'"}`)})
	tenant := domain.AnalyzerRef{Kind: domain.AnalyzerKindPolicy, Scope: "tenant", Namespace: "acme", Name: "p"}
	e.sweep()
	e.want(cluster, 1, 0)
	e.want(tenant, 1, 0)
	if cluster.Family() != "policy:p" || tenant.Family() != "policy:acme/p" {
		t.Errorf("families %s %s", cluster.Family(), tenant.Family())
	}
	e.ps.objs = e.ps.objs[1:]
	e.sweep()
	e.want(cluster, 0, 1)
	e.want(tenant, 1, 0)
}

// The licence key has no version: two versions are one finding. Components without a purl are told apart by name.
func TestPolicy_ComponentsWithoutAPurlAreSeparateFindings(t *testing.T) {
	e := newPolicyEnv(t)
	b := e.storeSBOM(e.asset, "main", 0)
	comps := []domain.SBOMComponent{{SBOMID: b.ID, Ref: "a", Name: "vendored-a", Version: "1"}, {SBOMID: b.ID, Ref: "b", Name: "vendored-b", Version: "1"}}
	if err := e.st.SaveSBOM(e.ctx, b, comps); err != nil {
		t.Fatal(err)
	}
	for _, category := range []string{"license", "supply_chain"} {
		ref := e.set("no-"+category, "category", category, "condition", `component.license == ""`)
		e.sweep()
		e.want(ref, 2, 0)
	}
}

func TestPolicy_AListThatCannotBeReadStopsNoAnalyzer(t *testing.T) {
	e := newPolicyEnv(t)
	e.analyzer("sonatype", spec("sonatype"))
	e.set("p", "condition", "true")
	e.ps.listErr = errors.New("connection refused")
	n, err := e.svc.DispatchSBOM(e.ctx, e.tenant, e.sbom.ID, domain.TriggerUpload)
	if n != 1 || err == nil || fmt.Sprint(e.q.names()) != "[sonatype]" {
		t.Errorf("queued %d %v: %v", n, e.q.names(), err)
	}
	if err := e.svc.Run(e.ctx, jobs.AnalyzeSBOMArgs{TenantID: e.tenant, SBOMID: e.sbom.ID, AnalyzerKind: "policy", AnalyzerScope: "cluster", AnalyzerName: "p"}, 1, 5); err == nil {
		t.Error("an unreadable list was taken for a removed policy")
	}
}
