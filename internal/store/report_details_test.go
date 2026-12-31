package store_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/query"
	"rampart/internal/workflow"
)

// details is a tenant with one application that several tools report about, for the parts of a report about it (D284).
type details struct {
	*uploadHarness
	app, asset uuid.UUID
	ids        map[string]uuid.UUID
	now, from  time.Time
}

func newDetails(t *testing.T, rules map[string]string) *details {
	t.Helper()
	d := &details{uploadHarness: newUploadHarness(t)}
	ingestRules(t, d.uploadHarness, rules, "main")
	d.ids = findingIDs(t, d.uploadHarness)
	for _, id := range d.ids {
		f := d.finding(id)
		d.app, d.asset = f.ApplicationID, f.AssetID
		break
	}
	d.now = time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	d.from = d.now.AddDate(0, 0, -30)
	return d
}

func (d *details) exec(sql string, args ...any) {
	d.t.Helper()
	if _, err := d.pool.Exec(context.Background(), sql, args...); err != nil {
		d.t.Fatalf("%s: %v", sql, err)
	}
}

func (d *details) source(name string) uuid.UUID {
	d.t.Helper()
	id, err := d.sys.SaveScanSource(context.Background(), d.tenant, name, "upload", nil)
	if err != nil {
		d.t.Fatal(err)
	}
	return id
}

// ran is a run some hours ago. scope is the tool it reported for; empty: it reported nothing that has a scope, as one that failed.
type ran struct {
	source                         uuid.UUID
	family, scope, format, version string
	status, err                    string
	ago                            time.Duration
	scanned                        time.Duration // before it arrived; 0 is the time of arrival, which is stored when the report names none
}

func (d *details) run(r ran) uuid.UUID {
	d.t.Helper()
	id, at := uuid.New(), d.now.Add(-r.ago)
	if r.status == "" {
		r.status = "completed"
	}
	d.exec(`INSERT INTO ingest_run (id, tenant_id, scan_source_id, application_id, asset_id, track, scanner_family, scanner_version, format, status, error, scan_finished, created_at, finished_at)
		VALUES ($1, $2, $3, $4, $5, 'main', $6, $7, $8, $9, nullif($10, ''), $11, $12, $12)`,
		id, d.tenant, r.source, d.app, d.asset, r.family, r.version, r.format, r.status, r.err, at.Add(-r.scanned), at)
	if r.scope != "" {
		d.exec(`INSERT INTO ingest_run_scope (ingest_run_id, tenant_id, asset_id, track, scanner_family, scan_source_id) VALUES ($1, $2, $3, 'main', $4, $5)`,
			id, d.tenant, d.asset, r.scope, r.source)
	}
	return id
}

func (d *details) facts(apps ...uuid.UUID) *domain.ReportFacts {
	d.t.Helper()
	f, err := d.store.ReportFacts(context.Background(), d.tenant, apps, d.from, d.now)
	if err != nil {
		d.t.Fatal(err)
	}
	return f
}

func (d *details) described() domain.ReportApplication {
	d.t.Helper()
	f := d.facts(d.app)
	if len(f.Applications) != 1 || !f.Applications[0].Listed {
		d.t.Fatalf("applications %+v", f.Applications)
	}
	return f.Applications[0]
}

func sourceOf(t *testing.T, a domain.ReportApplication, tool, source string) domain.ReportSource {
	t.Helper()
	i := slices.IndexFunc(a.Sources, func(s domain.ReportSource) bool { return s.Tool == tool && (source == "" || s.Source == source) })
	if i < 0 {
		t.Fatalf("no source %s through %q among %+v", tool, source, a.Sources)
	}
	return a.Sources[i]
}

// Which tool reported, what read it, which version it was, when it ran and when that came here.
func TestReportDetails_Sources(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8", "rule.b": "5.0"})
	ci, nightly := d.source("ci"), d.source("nightly")
	const hour, day = time.Hour, 24 * time.Hour
	// Two versions of one tool: the newest report says which one it is now.
	d.run(ran{source: ci, family: "trivy", scope: "trivy", format: "trivy", version: "0.60.0", ago: 40 * day})
	d.run(ran{source: ci, family: "trivy", scope: "trivy", format: "trivy", version: "0.70.0", ago: 3 * day, scanned: 2 * hour})
	d.run(ran{source: ci, family: "trivy", scope: "trivy", format: "trivy", version: "0.69.0", ago: 5 * day})
	// The same tool through another source stopped long ago, and must not hide behind the one that runs.
	d.run(ran{source: nightly, family: "trivy", scope: "trivy", format: "trivy", version: "0.50.0", ago: 90 * day})
	// It worked, and since then its reports cannot be read.
	d.run(ran{source: ci, family: "gitleaks", scope: "gitleaks", format: "gitleaks", version: "8", ago: 4 * day})
	d.run(ran{source: ci, family: "gitleaks", format: "gitleaks", status: "failed", err: "older", ago: 3 * day})
	d.run(ran{source: ci, family: "gitleaks", format: "gitleaks", status: "failed", err: "line 3 is not JSON", ago: day})
	// It failed once, and works again.
	d.run(ran{source: ci, family: "zap", format: "zap", status: "failed", err: "too early", ago: 6 * day})
	d.run(ran{source: ci, family: "zap", scope: "zap", format: "zap", status: "completed_with_errors", ago: 2 * day})
	// It never worked, and nobody wrote down why.
	d.run(ran{source: ci, family: "kics", format: "kics", status: "failed", ago: day})
	// Not finished: it says nothing yet.
	d.run(ran{source: ci, family: "nuclei", format: "nuclei", status: "queued", ago: hour})
	// A report without a result is recorded under the parser, one with results under the tool.
	d.run(ran{source: ci, family: "checkov", scope: "checkov", format: "checkov", version: "3", ago: 7 * day})
	d.run(ran{source: ci, family: "mapping:checkov", scope: "mapping:checkov", format: "checkov", ago: 2 * day})
	// The list of packages, and the analyzer that looked at it.
	sbom := d.run(ran{source: ci, family: "syft", scope: "syft", format: "cyclonedx-json", version: "1.2", ago: day})
	d.exec(`INSERT INTO sbom (id, tenant_id, asset_id, ingest_run_id, format, spec_version) VALUES ($1, $2, $3, $4, 'cyclonedx', '1.6')`, uuid.New(), d.tenant, d.asset, sbom)
	d.run(ran{source: ci, family: "sonatype", scope: "sonatype", format: "sbom-analysis", ago: 20 * hour})

	a := d.described()
	if len(a.Sources) != 9 {
		t.Errorf("%d sources: %+v", len(a.Sources), a.Sources)
	}
	at := func(ago time.Duration) time.Time { return d.now.Add(-ago) }
	s := sourceOf(t, a, "Trivy", "ci")
	if s.Version != "0.70.0" || s.Parser != "trivy" || s.Runs != 2 || s.Open != 0 || s.SBOM || s.Failed != nil || s.Error != "" {
		t.Errorf("trivy %+v", s)
	}
	if s.Received == nil || !s.Received.Equal(at(3*day)) || s.Scanned == nil || !s.Scanned.Equal(at(3*day+2*hour)) {
		t.Errorf("trivy: it ran at %v, and came at %v", s.Scanned, s.Received)
	}
	if !slices.Contains(s.Kinds, "sca") {
		t.Errorf("trivy tests %v", s.Kinds)
	}
	if s := sourceOf(t, a, "Trivy", "nightly"); s.Version != "0.50.0" || s.Runs != 0 || !s.Received.Equal(at(90*day)) || s.Scanned != nil {
		t.Errorf("the source that stopped: %+v", s)
	}
	if s := sourceOf(t, a, "Gitleaks", ""); s.Failed == nil || !s.Failed.Equal(at(day)) || s.Error != "line 3 is not JSON" || !s.Received.Equal(at(4*day)) || s.Runs != 1 || s.Version != "8" {
		t.Errorf("one that broke: %+v", s)
	}
	if s := sourceOf(t, a, "ZAP", ""); s.Failed != nil || s.Error != "" || s.Runs != 1 || !s.Received.Equal(at(2*day)) {
		t.Errorf("one that works again: %+v", s)
	}
	if s := sourceOf(t, a, "KICS", ""); s.Received != nil || s.Scanned != nil || s.Failed == nil || s.Error != "the reason was not recorded" || s.Runs != 0 {
		t.Errorf("one that never worked: %+v", s)
	}
	if s := sourceOf(t, a, "Checkov", ""); s.Version != "3" || s.Runs != 2 || !s.Received.Equal(at(2*day)) {
		t.Errorf("a clean report and one with results: %+v", s)
	}
	if s := sourceOf(t, a, "Syft", ""); !s.SBOM || s.Parser != "cyclonedx-json" {
		t.Errorf("the list of packages: %+v", s)
	}
	if s := sourceOf(t, a, "sonatype", ""); s.SBOM || s.Parser != "" {
		t.Errorf("the analyzer: %+v", s)
	}
	// The one that came through the pipeline: its findings are counted, and only those that are open.
	if s := sourceOf(t, a, "Semgrep", ""); s.Open != 2 || s.Runs != 1 || s.Version != "1" || s.Parser == "" || !slices.Contains(s.Kinds, "sast") {
		t.Errorf("semgrep %+v", s)
	}
	d.exec(`UPDATE finding SET state = 'fixed', resolution = 'fixed', resolved_at = now() WHERE id = $1`, d.ids["rule.b"])
	if s := sourceOf(t, d.described(), "Semgrep", ""); s.Open != 1 {
		t.Errorf("after a fix: %+v", s)
	}
	d.exec(`UPDATE occurrence SET present = false WHERE finding_id = $1`, d.ids["rule.a"])
	if s := sourceOf(t, d.described(), "Semgrep", ""); s.Open != 0 {
		t.Errorf("a finding that the tool does not report any more: %+v", s)
	}
}

// What was tested is told apart from what was not, and from what nobody can say.
func TestReportDetails_Kinds(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8"})
	d.run(ran{source: d.source("ci"), family: "gitleaks", scope: "gitleaks", format: "gitleaks", ago: time.Hour})
	state := map[string]domain.ReportKind{}
	for _, k := range d.described().Kinds {
		state[k.Kind] = k
	}
	if k := state["sast"]; k.State != domain.KindOpen || domain.Total(k.Open) != 1 || k.Last == nil {
		t.Errorf("sast %+v", k)
	}
	if k := state["secret"]; k.State != domain.KindClean || domain.Total(k.Open) != 0 || k.Last == nil {
		t.Errorf("secret %+v", k)
	}
	if k := state["dast"]; k.State != domain.KindNone || k.Last != nil {
		t.Errorf("dast %+v", k)
	}
}

// How long what is open has been open. A day on the edge belongs to the younger step.
func TestReportDetails_Ages(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8", "rule.b": "9.8", "rule.c": "9.8", "rule.d": "9.8", "rule.e": "9.8", "rule.f": "9.8"})
	for rule, age := range map[string]time.Duration{"rule.a": 0, "rule.b": 7 * 24 * time.Hour, "rule.c": 7*24*time.Hour + time.Second, "rule.d": 31 * 24 * time.Hour,
		"rule.e": 400 * 24 * time.Hour, "rule.f": 400 * 24 * time.Hour} {
		d.exec(`UPDATE finding SET first_seen = $2, risk_band = 'high' WHERE id = $1`, d.ids[rule], d.now.Add(-age))
	}
	d.exec(`UPDATE finding SET state = 'fixed', resolution = 'fixed', resolved_at = now() WHERE id = $1`, d.ids["rule.f"])
	d.exec(`UPDATE finding SET risk_band = '' WHERE id = $1`, d.ids["rule.e"])
	f := d.facts()
	if a := f.Ages; a[0]["high"] != 2 || a[1]["high"] != 1 || a[2]["high"] != 1 || a[3]["low"] != 1 || domain.Total(a[3]) != 1 {
		t.Errorf("ages %+v", a)
	}
	if n := domain.Total(f.Ages[0]) + domain.Total(f.Ages[1]) + domain.Total(f.Ages[2]) + domain.Total(f.Ages[3]); n != f.OpenTotal() {
		t.Errorf("%d by age, %d open", n, f.OpenTotal())
	}
}

// The findings of an application, with where each one is, what repairs it, and points that add up to its score.
func TestReportDetails_Findings(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8", "rule.b": "5.0", "rule.c": "5.0"})
	d.exec(`UPDATE application SET assigned_team = 'Payments team' WHERE id = $1`, d.app)
	base := "pkg:npm/report-" + uuid.NewString()[:8]
	loc := domain.Location{Package: &domain.PackageLocation{Purl: base + "@1.0.0", PurlBase: base, ComponentName: "left-pad", InstalledVersion: "1.0.0"}}
	d.exec(`UPDATE finding SET vulnerability_id = 'CVE-2026-90001', category = 'sca', location = $2 WHERE id = $1`, d.ids["rule.b"], loc)
	d.exec(`INSERT INTO vulnerability (id, summary) VALUES ('CVE-2026-90001', 'for a report') ON CONFLICT (id) DO NOTHING`)
	d.exec(`INSERT INTO vulnerability_affected (vulnerability_id, source_id, purl_base, ecosystem, package_name, package_name_normalised, range_type, introduced, fixed)
		VALUES ('CVE-2026-90001', $1, $2, 'npm', 'left-pad', 'left-pad', 'SEMVER', '0', '1.4.2')`,
		"GHSA-"+base[len(base)-8:], base)
	t.Cleanup(func() { d.exec(`DELETE FROM vulnerability_affected WHERE purl_base = $1`, base) })

	a := d.described()
	if a.Team != "Payments team" || len(a.Findings) != 3 || domain.Total(a.Open) != 3 {
		t.Fatalf("team %q, %d findings, open %v", a.Team, len(a.Findings), a.Open)
	}
	if !slices.IsSortedFunc(a.Findings, func(x, y domain.ReportFinding) int { return y.Score - x.Score }) {
		t.Errorf("the worst is not first: %+v", a.Findings)
	}
	of := func(rule string) domain.ReportFinding {
		return a.Findings[slices.IndexFunc(a.Findings, func(f domain.ReportFinding) bool { return f.ID == d.ids[rule] })]
	}
	if f := of("rule.a"); f.Place != "src/rule.a.go:10" || f.Tool != "Semgrep" || f.Rule != "rule.a" || f.Severity != "critical" || f.Application != a.Name || f.CVE != "" || f.Package != "" ||
		f.FirstSeen.IsZero() || f.Stored == nil {
		t.Errorf("code %+v", f)
	}
	if f := of("rule.b"); f.CVE != "CVE-2026-90001" || f.Package != "left-pad 1.0.0" || f.Fixed != "1.4.2" || f.Place == "" {
		t.Errorf("package %+v", f)
	}

	// The points of a real scorer add up; one that no longer does is not explained.
	if _, err := d.scorer.Rescore(context.Background(), d.tenant); err != nil {
		t.Fatal(err)
	}
	d.exec(`UPDATE finding SET risk_score = 1 WHERE id = $1`, d.ids["rule.c"])
	parts, err := d.scorer.Breakdowns(context.Background(), d.tenant, []*domain.Finding{d.finding(d.ids["rule.a"]), d.finding(d.ids["rule.c"]), d.finding(d.ids["rule.a"])})
	if err != nil || len(parts) != 2 {
		t.Fatalf("%d explained, %v", len(parts), err)
	}
	if p := parts[d.ids["rule.a"]]; p.TotalScore != d.finding(d.ids["rule.a"]).RiskScore || p.TotalScore == 0 {
		t.Errorf("%d points of %d", p.TotalScore, d.finding(d.ids["rule.a"]).RiskScore)
	}
	if p := parts[d.ids["rule.c"]]; p.TotalScore == 1 {
		t.Errorf("the score of rule.c is not worked out: %+v", p)
	}
}

// Which assets nobody tested, or not for all that they should be. What was tested long ago is not tested now.
func TestReportDetails_Assets(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8"})
	ctx := context.Background()
	ci := d.source("ci")
	const hour, day = time.Hour, 24 * time.Hour
	first := d.asset
	add := func(kind domain.AssetType, key string, active bool) {
		t.Helper()
		a := &domain.Asset{ID: uuid.New(), TenantID: d.tenant, ApplicationID: &d.app, Type: kind, Key: key, Active: true, FirstSeen: d.now, LastSeen: d.now}
		if err := d.store.CreateAsset(ctx, a); err != nil {
			t.Fatal(err)
		}
		d.exec(`UPDATE asset SET active = $2 WHERE id = $1`, a.ID, active)
		d.asset = a.ID
	}
	scan := func(family string, ago time.Duration) {
		d.run(ran{source: ci, family: family, scope: family, format: family, ago: ago})
	}
	add(domain.AssetRepository, "z/whole", true)
	scan("semgrep", hour)
	scan("trivy", hour)
	scan("gitleaks", 29*day)
	add(domain.AssetRepository, "z/part", true)
	scan("semgrep", hour)
	scan("trivy", 31*day) // too long ago
	add(domain.AssetURL, "https://z.example.com", true)
	add(domain.AssetImage, "z.example.com/image", true)
	scan("trivy", hour)
	add(domain.AssetURL, "https://gone.example.com", false) // not in use any more
	d.asset = first
	d.run(ran{source: ci, family: "zap", format: "zap", status: "failed", err: "no", ago: hour}) // a report that failed tested nothing

	a := d.described().Assets
	if a == nil {
		t.Fatal("no assets")
	}
	gap := func(name string) *domain.ReportAsset {
		if i := slices.IndexFunc(a.Gaps, func(g domain.ReportAsset) bool { return g.Name == name }); i >= 0 {
			return &a.Gaps[i]
		}
		return nil
	}
	if a.Total != 5 || a.Lacking != 3 || len(a.Gaps) != 3 { // with the one that the harness made, which semgrep alone looked at
		t.Fatalf("assets %+v", a)
	}
	if g := a.Gaps[0]; g.Name != "https://z.example.com" || g.Last != nil || g.Type != string(domain.AssetURL) || !slices.Equal(g.Missing, []string{"dast"}) {
		t.Errorf("what nothing ever looked at is first: %+v", g)
	}
	if g := gap("z/part"); g == nil || g.Last == nil || !g.Last.Equal(d.now.Add(-hour)) || !slices.Equal(g.Missing, []string{"sca"}) {
		t.Errorf("one that was tested for a part: %+v", g)
	}
	if gap("z/whole") != nil || gap("z.example.com/image") != nil || gap("https://gone.example.com") != nil {
		t.Errorf("one that lacks nothing is listed: %+v", a.Gaps)
	}
	// All are counted, and the first twenty listed.
	for range 25 {
		add(domain.AssetURL, "https://"+uuid.NewString()+".example.com", true)
	}
	if a := d.described().Assets; a.Total != 30 || a.Lacking != 28 || len(a.Gaps) != 20 {
		t.Errorf("%d assets, %d lack a test, %d listed", a.Total, a.Lacking, len(a.Gaps))
	}
}

// Where an application stands, from the database: what its page says, for the frameworks that it asks for.
func TestReportDetails_Compliance(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8", "rule.b": "5.0"})
	d.exec(`UPDATE finding SET cwes = '{89}', risk_band = 'high', sla_due_date = now() - interval '2 days' WHERE id = $1`, d.ids["rule.a"])
	d.exec(`UPDATE finding SET cwes = '{79}', risk_band = 'low', sla_due_date = now() + interval '9 days' WHERE id = $1`, d.ids["rule.b"])
	read := func(scope ...string) *domain.ReportCompliance {
		t.Helper()
		d.exec(`UPDATE application SET compliance_scope = $2 WHERE id = $1`, d.app, append([]string{}, scope...))
		got, err := d.api.ReportFrameworks(context.Background(), d.tenant, []uuid.UUID{d.app}, d.now)
		if err != nil || got[d.app] == nil {
			t.Fatalf("%+v, %v", got, err)
		}
		return got[d.app]
	}
	code, page := getJSON[query.AppCompliance](t, d.uploadHarness, d.token, "/api/v1/applications/"+d.app.String()+"/compliance")
	all := read()
	if code != 200 || len(page.Frameworks) < 8 || len(all.Frameworks) != len(page.Frameworks) || len(all.Unmet) != 0 {
		t.Fatalf("%d: %d frameworks on the page, %d in the report", code, len(page.Frameworks), len(all.Frameworks))
	}
	broken := 0
	for i, p := range page.Frameworks {
		f := all.Frameworks[slices.IndexFunc(all.Frameworks, func(f domain.ReportFramework) bool { return f.ID == p.ID })]
		if f.Met != p.Clear || f.AtRisk != p.AtRisk || f.NotMet != p.Open || f.Unknown != p.Unread {
			t.Errorf("%d, %s: %+v, and the page has %+v", i, p.ID, f, p)
		}
		broken += f.NotMet
	}
	if broken == 0 {
		t.Error("a finding past its deadline breaks no control")
	}
	if c := read("pci-dss", "sox"); len(c.Frameworks) != 1 || c.Frameworks[0].ID != "pci-dss-4.0.1-req6" || !slices.Equal(c.Unmet, []string{"sox"}) || !slices.Equal(c.Scope, []string{"pci-dss", "sox"}) {
		t.Errorf("what it asks for: %+v", c)
	}
}

// Only what is accepted now is an accepted risk, and only the findings of the applications that the report is about count.
func TestReportDetails_Accepted(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8", "rule.b": "5.0", "rule.c": "5.0", "rule.d": "5.0"})
	ctx := context.Background()
	other := &domain.Application{ID: uuid.New(), TenantID: d.tenant, Slug: "other", Name: "Other", CreatedAt: d.now}
	if err := d.store.CreateApplication(ctx, other); err != nil {
		t.Fatal(err)
	}
	accept := func(reason, status string, until time.Time, rules ...string) {
		t.Helper()
		id := uuid.New()
		d.exec(`INSERT INTO risk_acceptance (id, tenant_id, justification, owner, requester, approver, status, expires_at) VALUES ($1, $2, $3, 'owner@acme.example', 'asks@acme.example', nullif($4, ''), $5, $6)`,
			id, d.tenant, reason, map[bool]string{true: "boss@acme.example"}[status == "approved" && reason != "nobody"], status, until)
		for _, r := range rules {
			d.exec(`INSERT INTO risk_acceptance_finding (tenant_id, risk_acceptance_id, finding_id) VALUES ($1, $2, $3)`, d.tenant, id, d.ids[r])
			d.exec(`UPDATE finding SET state = 'risk_accepted', risk_acceptance_id = $2 WHERE id = $1`, d.ids[r], id)
		}
	}
	d.exec(`UPDATE finding SET risk_band = 'critical' WHERE id = $1`, d.ids["rule.a"])
	d.exec(`UPDATE finding SET risk_band = 'low', application_id = $2 WHERE id = $1`, d.ids["rule.b"], other.ID)
	accept("later", "approved", d.now.AddDate(0, 0, 40), "rule.a", "rule.b")
	accept("nobody", "approved", d.now.AddDate(0, 0, 5), "rule.c")
	accept("over", "approved", d.now.AddDate(0, 0, -1), "rule.d")
	accept("asked", "pending", d.now.AddDate(0, 0, 9), "rule.d")

	all := d.facts().Accepted
	if len(all) != 2 || all[0].Reason != "nobody" || all[0].Approver != "" || all[1].Reason != "later" {
		t.Fatalf("accepted %+v", all)
	}
	if a := all[1]; a.Findings != 2 || a.Worst != "critical" || a.Owner != "owner@acme.example" || a.Approver != "boss@acme.example" || !a.Until.Equal(d.now.AddDate(0, 0, 40)) {
		t.Errorf("accepted %+v", a)
	}
	if one := d.facts(other.ID).Accepted; len(one) != 1 || one[0].Findings != 1 || one[0].Worst != "low" {
		t.Errorf("of the other application: %+v", one)
	}
}

// The sources of what is known are in the report, those that are in use.
func TestReportDetails_Feeds(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8"})
	on, off, bad := "rep-on-"+uuid.NewString()[:6], "rep-off-"+uuid.NewString()[:6], "rep-bad-"+uuid.NewString()[:6]
	d.exec(`INSERT INTO feed_state (feed, last_sync, records, status, error) VALUES ($1, $4, 7, 'synced', 'an old error'), ($2, NULL, 0, 'pending', NULL), ($3, NULL, 0, 'error', 'status 403')`,
		on, off, bad, d.now.Add(-time.Hour))
	t.Cleanup(func() { d.exec(`DELETE FROM feed_state WHERE feed = ANY($1)`, []string{on, off, bad}) })
	got := map[string]domain.ReportFeed{}
	for _, f := range d.facts().Feeds {
		got[f.Name] = f
	}
	if f := got[on]; f.Records != 7 || f.Synced == nil || f.Error != "" {
		t.Errorf("one that works: %+v", f)
	}
	if _, ok := got[off]; ok {
		t.Error("one that was never read is listed")
	}
	if f, ok := got[bad]; !ok || f.Synced != nil || f.Error != "status 403" {
		t.Errorf("one that fails: %+v", f)
	}
}

// Another tenant's runs, findings and decisions are in no report but its own.
func TestReportDetails_AnotherTenant(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8"})
	other := newTenant(t, context.Background(), d.sys, "report-details")
	f, err := d.store.ReportFacts(context.Background(), other, nil, d.from, d.now)
	if err != nil || len(f.Applications) != 0 || f.OpenTotal() != 0 || len(f.Top) != 0 || len(f.Accepted) != 0 {
		t.Errorf("%+v, %v", f, err)
	}
	f, err = d.store.ReportFacts(context.Background(), other, []uuid.UUID{d.app}, d.from, d.now)
	if err != nil || len(f.Applications) != 0 || f.OpenTotal() != 0 || len(f.Top) != 0 {
		t.Errorf("by the id of the application: %+v, %v", f, err)
	}
}

// A whole report from the database, with the scorer that the server has.
func TestReportDetails_AsAFile(t *testing.T) {
	d := newDetails(t, map[string]string{"rule.a": "9.8", "rule.b": "5.0"})
	d.run(ran{source: d.source("ci"), family: "gitleaks", format: "gitleaks", status: "failed", err: "not JSON", ago: time.Hour})
	ctx := context.Background()
	for _, names := range [][]string{nil, {d.described().Name}} {
		pdf, err := workflow.MakeReport(ctx, d.store, d.scorer, d.api, d.tenant, workflow.ReportRequest{ID: uuid.New(), Title: "Security report", Names: names, Days: 30, Link: "https://rampart.example.com/"}, d.now)
		if err != nil || !bytes.HasPrefix(pdf, []byte("%PDF-")) || len(pdf) < 10_000 {
			t.Errorf("%v: %d bytes, %v", names, len(pdf), err)
		}
	}
	var _ workflow.ReportScorer = d.scorer
	if _, err := workflow.MakeReport(ctx, d.store, d.scorer, d.api, d.tenant, workflow.ReportRequest{Names: []string{"nowhere"}, Days: 30}, d.now); err == nil {
		t.Error("made without the application it is about")
	}
}
