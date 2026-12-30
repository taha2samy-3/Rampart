package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
	"rampart/internal/jobs"
	"rampart/internal/store"
)

// D143 on PostgreSQL: the record of an analysis (claim, state, due), and the SBOMs it reads, with the isolation of tenants.
func TestSBOMAnalysis_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	mk := func() *domain.Tenant {
		tn := &domain.Tenant{ID: uuid.New(), Slug: "ana-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
		if err := sys.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		return tn
	}
	tn, other := mk(), mk()
	seedFindings(t, ctx, appStore, tn.ID, 0)
	seedFindings(t, ctx, appStore, other.ID, 0)

	seedSBOM := func(tenant uuid.UUID, track string, age time.Duration, pkgs ...string) uuid.UUID {
		app, _ := appStore.LookupApplication(ctx, tenant, "shop")
		asset, _ := appStore.LookupAsset(ctx, tenant, domain.AssetRepository, "github.com/acme/shop")
		run := &domain.IngestRun{ID: uuid.New(), TenantID: tenant, ApplicationID: app.ID, AssetID: asset.ID, Track: track, ScannerFamily: "cyclonedx",
			Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: time.Now().UTC()}
		if err := appStore.CreateIngestRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		var comps []domain.SBOMComponent
		for i, p := range pkgs {
			comps = append(comps, domain.SBOMComponent{TenantID: tenant, SBOMID: id, Ref: "ref-" + p, Purl: "pkg:npm/" + p + "@1.0.0", PurlBase: "pkg:npm/" + p, Name: p, Version: "1.0.0", Direct: i == 0})
		}
		if err := appStore.SaveSBOM(ctx, &domain.SBOM{ID: id, TenantID: tenant, AssetID: asset.ID, IngestRunID: run.ID, Track: track, Format: "cyclonedx", SpecVersion: "1.5",
			ComponentCount: len(comps), CreatedAt: time.Now().UTC().Add(-age)}, comps); err != nil {
			t.Fatal(err)
		}
		return id
	}
	oldMain := seedSBOM(tn.ID, "main", 48*time.Hour, "old")
	newMain := seedSBOM(tn.ID, "main", time.Hour, "lodash", "express")
	staging := seedSBOM(tn.ID, "staging", 2*time.Hour, "left-pad")
	foreign := seedSBOM(other.ID, "main", 0, "secret-lib")

	// reading SBOMs
	b, comps, err := appStore.GetSBOMByID(ctx, tn.ID, newMain)
	if err != nil || b.ID != newMain || b.Track != "main" || b.IngestRunID == uuid.Nil || len(comps) != 2 {
		t.Fatalf("GetSBOMByID: %+v %d %v", b, len(comps), err)
	}
	direct := 0
	for _, c := range comps {
		if c.Direct {
			direct++
		}
	}
	if direct != 1 {
		t.Fatalf("direct flags lost: %d", direct)
	}
	if _, _, err := appStore.GetSBOMByID(ctx, tn.ID, uuid.New()); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no such SBOM: %v", err)
	}
	if _, _, err := appStore.GetSBOMByID(ctx, tn.ID, foreign); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another tenant's SBOM was readable: %v", err)
	}
	latest, err := appStore.LatestSBOMs(ctx, tn.ID, nil)
	if err != nil || len(latest) != 2 {
		t.Fatalf("LatestSBOMs: %d %v", len(latest), err)
	}
	got := map[uuid.UUID]string{}
	for _, l := range latest {
		got[l.ID] = l.Track
	}
	if got[newMain] != "main" || got[staging] != "staging" || got[oldMain] != "" {
		t.Fatalf("the newest of each track, not the old one: %v", got)
	}
	asset, _ := appStore.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")
	if one, _ := appStore.LatestSBOMs(ctx, tn.ID, &asset.ID); len(one) != 2 {
		t.Fatalf("for the asset: %d", len(one))
	}
	if none, _ := appStore.LatestSBOMs(ctx, tn.ID, &[]uuid.UUID{uuid.New()}[0]); len(none) != 0 {
		t.Fatalf("for another asset: %d", len(none))
	}

	ref := domain.AnalyzerRef{Kind: "external", Scope: "cluster", Name: "sonatype"}
	otherRef := domain.AnalyzerRef{Kind: "sbom", Scope: "cluster", Name: "default"}
	rec := func(sbom uuid.UUID, r domain.AnalyzerRef) domain.SBOMAnalysis {
		return domain.SBOMAnalysis{TenantID: tn.ID, SBOMID: sbom, Analyzer: r, Trigger: domain.TriggerUpload}
	}

	// claiming: one at a time, and a finished one can be claimed again
	if ok, err := appStore.ClaimSBOMAnalysis(ctx, rec(newMain, ref), time.Hour); err != nil || !ok {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	if ok, err := appStore.ClaimSBOMAnalysis(ctx, rec(newMain, ref), time.Hour); err != nil || ok {
		t.Fatalf("a second claim while pending succeeded: %v %v", ok, err)
	}
	if ok, _ := appStore.ClaimSBOMAnalysis(ctx, rec(newMain, otherRef), time.Hour); !ok {
		t.Fatal("another analyzer on the same SBOM must be claimable")
	}
	if ok, _ := appStore.ClaimSBOMAnalysis(ctx, rec(staging, ref), time.Hour); !ok {
		t.Fatal("the same analyzer on another SBOM must be claimable")
	}
	time.Sleep(20 * time.Millisecond)
	if ok, _ := appStore.ClaimSBOMAnalysis(ctx, rec(newMain, ref), 0); !ok {
		t.Fatal("a pending analysis that is stale must be claimable (a worker died)")
	}

	// state round trip
	started, finished := time.Now().UTC().Add(-time.Minute).Truncate(time.Microsecond), time.Now().UTC().Truncate(time.Microsecond)
	a := rec(newMain, ref)
	a.State, a.Attempts, a.Error, a.Components, a.Findings, a.Created, a.Closed, a.StartedAt, a.FinishedAt = domain.AnalysisTimedOut, 3, "no answer", 2, 5, 4, 1, &started, &finished
	if err := appStore.SaveSBOMAnalysis(ctx, a); err != nil {
		t.Fatal(err)
	}
	back, err := appStore.GetSBOMAnalysis(ctx, tn.ID, newMain, ref)
	if err != nil || back.State != domain.AnalysisTimedOut || back.Attempts != 3 || back.Error != "no answer" || back.Components != 2 || back.Findings != 5 ||
		back.Created != 4 || back.Closed != 1 || back.Trigger != domain.TriggerUpload || back.StartedAt == nil || !back.StartedAt.Equal(started) || back.FinishedAt == nil || !back.FinishedAt.Equal(finished) {
		t.Fatalf("round trip: %+v %v", back, err)
	}
	if _, err := appStore.GetSBOMAnalysis(ctx, tn.ID, oldMain, ref); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no record: %v", err)
	}
	if _, err := appStore.GetSBOMAnalysis(ctx, other.ID, newMain, ref); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("another tenant read the record: %v", err)
	}
	// a claim that finds the row settled starts it again from nothing
	if ok, _ := appStore.ClaimSBOMAnalysis(ctx, rec(newMain, ref), time.Hour); !ok {
		t.Fatal("a timed out analysis must be claimable")
	}
	if back, _ := appStore.GetSBOMAnalysis(ctx, tn.ID, newMain, ref); back.State != domain.AnalysisPending || back.Attempts != 0 || back.Error != "" || back.Findings != 0 || back.FinishedAt != nil {
		t.Fatalf("a new claim must start clean: %+v", back)
	}

	// Fencing on PostgreSQL: SaveSBOMAnalysisIfNotRunning and SaveSBOMAnalysisIfStartedAt.
	fenceRef := domain.AnalyzerRef{Kind: "external", Scope: "cluster", Name: "fence-check"}
	if ok, err := appStore.ClaimSBOMAnalysis(ctx, rec(newMain, fenceRef), time.Hour); err != nil || !ok {
		t.Fatalf("fence claim: %v %v", ok, err)
	}
	t1 := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
	t2 := time.Now().UTC().Truncate(time.Microsecond)
	fr := rec(newMain, fenceRef)
	fr.State, fr.StartedAt = domain.AnalysisRunning, &t2
	if ok, err := appStore.SaveSBOMAnalysisIfNotRunning(ctx, fr); err != nil || !ok {
		t.Fatalf("starting pending row must succeed: %v %v", ok, err)
	}
	if ok, err := appStore.SaveSBOMAnalysisIfNotRunning(ctx, fr); err != nil || ok {
		t.Fatalf("overwriting running row must be refused: %v %v", ok, err)
	}
	stale := fr
	stale.State, stale.Error = domain.AnalysisFailed, "stale"
	if ok, err := appStore.SaveSBOMAnalysisIfStartedAt(ctx, stale, t1); err != nil || ok {
		t.Fatalf("stale started_at write must be refused: %v %v", ok, err)
	}
	// Retry path: current worker moves running -> pending, and a subsequent fenced write on pending is refused.
	retry := fr
	retry.State, retry.Error = domain.AnalysisPending, "transient"
	if ok, err := appStore.SaveSBOMAnalysisIfStartedAt(ctx, retry, t2); err != nil || !ok {
		t.Fatalf("current worker retry transition must succeed: %v %v", ok, err)
	}
	if ok, err := appStore.SaveSBOMAnalysisIfStartedAt(ctx, fr, t2); err != nil || ok {
		t.Fatalf("fenced write while pending must be refused: %v %v", ok, err)
	}
	if ok, err := appStore.SaveSBOMAnalysisIfNotRunning(ctx, fr); err != nil || !ok {
		t.Fatalf("retry worker claiming pending row must succeed: %v %v", ok, err)
	}

	// what is due
	now := time.Now().UTC()
	settle := func(sbom uuid.UUID, r domain.AnalyzerRef, st domain.AnalysisState, ago time.Duration) {
		t.Helper()
		if _, err := appStore.ClaimSBOMAnalysis(ctx, rec(sbom, r), 0); err != nil {
			t.Fatal(err)
		}
		fin := now.Add(-ago)
		x := rec(sbom, r)
		x.State, x.FinishedAt = st, &fin
		if err := appStore.SaveSBOMAnalysis(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	due := func(r domain.AnalyzerRef) []uuid.UUID {
		t.Helper()
		ids, err := appStore.ListDueSBOMs(ctx, tn.ID, r, now.Add(-24*time.Hour), now.Add(-time.Hour), time.Hour, 10)
		if err != nil {
			t.Fatal(err)
		}
		return ids
	}
	// never analysed by "fresh": both newest SBOMs, never the old one
	if ids := due(domain.AnalyzerRef{Kind: "external", Scope: "cluster", Name: "fresh"}); len(ids) != 2 {
		t.Fatalf("never analysed: %v", ids)
	}
	time.Sleep(20 * time.Millisecond)
	settle(newMain, ref, domain.AnalysisCompleted, 30*time.Hour) // older than a day: due
	settle(staging, ref, domain.AnalysisFailed, 30*time.Minute)  // failed a moment ago: not yet
	if ids := due(ref); len(ids) != 1 || ids[0] != newMain {
		t.Fatalf("due: %v, want only the completed analysis older than a day", ids)
	}
	settle(staging, ref, domain.AnalysisFailed, 3*time.Hour) // failed long ago: due again
	ids := due(ref)
	if len(ids) != 2 || ids[0] != newMain || ids[1] != staging {
		t.Fatalf("due: %v, want the oldest analysis first", ids)
	}
	settle(newMain, ref, domain.AnalysisCompleted, time.Hour)
	if ids := due(ref); len(ids) != 1 || ids[0] != staging {
		t.Fatalf("due: %v, a fresh analysis is not due", ids)
	}
	settle(staging, ref, domain.AnalysisCancelled, 40*time.Hour)
	if ids := due(ref); len(ids) != 1 || ids[0] != staging {
		t.Fatalf("a cancelled analysis older than a day is due again: %v", ids)
	}
	if _, err := appStore.ClaimSBOMAnalysis(ctx, rec(staging, ref), time.Hour); err != nil { // pending: in flight
		t.Fatal(err)
	}
	if ids := due(ref); len(ids) != 0 {
		t.Fatalf("an analysis in flight is not due: %v", ids)
	}
	// the other analyzer's rows are its own
	if ids := due(otherRef); len(ids) != 1 || ids[0] != staging {
		// otherRef was claimed (pending) on newMain above, never on staging
		t.Fatalf("other analyzer: %v", ids)
	}

	// in flight, across tenants (the system role)
	if _, err := appStore.ClaimSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: other.ID, SBOMID: foreign, Analyzer: ref, Trigger: domain.TriggerManual}, time.Hour); err != nil {
		t.Fatal(err)
	}
	n, err := sys.CountAnalysesInFlight(ctx, time.Hour)
	if err != nil || n < 3 { // staging/ref, newMain/otherRef, foreign/ref
		t.Fatalf("in flight: %d %v", n, err)
	}
	if stale, _ := sys.CountAnalysesInFlight(ctx, time.Nanosecond); stale >= n {
		t.Fatalf("an analysis older than the stale time still counts: %d >= %d", stale, n)
	}
}

// D143 on PostgreSQL: the matcher reads the affected ranges the OSV feed loaded, with the right bounds, and leaves out the withdrawn.
func TestFindCandidatesByPurlBase_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	pool := sys.Pool()
	suffix := uuid.NewString()[:8]
	base := "pkg:npm/matcher-test-" + suffix
	vuln := func(id, summary string, score float64) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO vulnerability (id, summary, description, cvss_best_score, cvss_best_vector) VALUES ($1, $2, 'long text', $3, 'CVSS:3.1/AV:N')`, id, summary, score); err != nil {
			t.Fatal(err)
		}
	}
	affected := func(vid, source, purl, rangeType, introduced, fixed, last string, versions []string, withdrawn bool) {
		t.Helper()
		var wd *time.Time
		if withdrawn {
			n := time.Now().UTC()
			wd = &n
		}
		if versions == nil {
			versions = []string{}
		}
		if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_affected
			(vulnerability_id, source_id, ecosystem, package_name, package_name_normalised, purl_base, range_type, introduced, fixed, last_affected, versions, withdrawn)
			VALUES ($1, $2, 'npm', 'x', 'x', $3, $4, NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''), $8, $9)`,
			vid, source, purl, rangeType, introduced, fixed, last, versions, wd); err != nil {
			t.Fatal(err)
		}
	}
	idA, idB, idC, idD, idE := "CVE-9-"+suffix+"-A", "CVE-9-"+suffix+"-B", "CVE-9-"+suffix+"-C", "CVE-9-"+suffix+"-D", "CVE-9-"+suffix+"-E"
	vuln(idA, "fixed range", 9.8)
	vuln(idB, "last affected", 5.0)
	vuln(idC, "exact versions", 0)
	vuln(idD, "withdrawn", 9.0)
	vuln(idE, "another package", 9.0)
	affected(idA, "GHSA-"+suffix, base, "SEMVER", "1.0.0", "1.4.2", "", nil, false)
	affected(idB, idB, base, "ECOSYSTEM", "", "", "2.5.0", nil, false)
	affected(idC, idC, base, "VERSIONS", "", "", "", []string{"3.0.0", "3.0.1"}, false)
	affected(idD, idD, base, "SEMVER", "0", "9.9.9", "", nil, true)
	affected(idE, idE, base+"-other", "SEMVER", "0", "9.9.9", "", nil, false)

	// the app role is the one the worker runs as
	cands, err := appStore.FindCandidatesByPurlBase(ctx, []string{base})
	if err != nil {
		t.Fatalf("as the application role: %v", err)
	}
	by := map[string]matcher.Advisory{}
	for _, c := range cands {
		by[c.ID] = c
	}
	if len(by) != 3 || by[idD].ID != "" || by[idE].ID != "" {
		t.Fatalf("candidates: %v (a withdrawn advisory and another package must be left out)", by)
	}
	if a := by[idA]; a.Introduced != "1.0.0" || a.Fixed != "1.4.2" || a.Summary != "fixed range" || a.CVSSScore != 9.8 || a.CVSSVector == "" || len(a.Aliases) != 1 || a.Aliases[0] != "GHSA-"+suffix || a.PurlBase != base {
		t.Fatalf("A: %+v", a)
	}
	if a := by[idB]; a.LastAffected != "2.5.0" || a.Fixed != "" || a.Introduced != "" {
		t.Fatalf("B: %+v", a)
	}
	if a := by[idC]; a.RangeType != "VERSIONS" || len(a.Versions) != 2 {
		t.Fatalf("C: %+v", a)
	}

	// end to end: the matcher over the real table
	m := matcher.New(appStore)
	findings, err := m.MatchComponents(ctx, []domain.SBOMComponent{
		{Ref: "in", Name: "in", Version: "1.2.0", Purl: base + "@1.2.0", PurlBase: base},       // A (1.0.0 to 1.4.2); B has no start, so 1.2.0 is inside it too
		{Ref: "fixed", Name: "fixed", Version: "1.4.2", Purl: base + "@1.4.2", PurlBase: base}, // A is fixed here, B (up to 2.5.0) still holds
		{Ref: "exact", Name: "exact", Version: "3.0.1", Purl: base + "@3.0.1", PurlBase: base}, // only C
		{Ref: "past", Name: "past", Version: "4.0.0", Purl: base + "@4.0.0", PurlBase: base},   // nothing
		{Ref: "none", Name: "none", Version: "1.0.0", Purl: "pkg:npm/unknown@1.0.0", PurlBase: "pkg:npm/unknown"},
	})
	if err != nil {
		t.Fatal(err)
	}
	perVersion := map[string]map[string]bool{}
	for _, f := range findings {
		v := f.Location.Package.InstalledVersion
		if perVersion[v] == nil {
			perVersion[v] = map[string]bool{}
		}
		perVersion[v][f.RuleID] = true
	}
	if !perVersion["1.2.0"][idA] || !perVersion["1.2.0"][idB] || perVersion["1.4.2"][idA] || !perVersion["1.4.2"][idB] || !perVersion["3.0.1"][idC] || len(perVersion["3.0.1"]) != 1 || len(perVersion["4.0.0"]) != 0 {
		t.Fatalf("matches by version: %v", perVersion)
	}
	for _, f := range findings {
		if f.RuleID == idA && f.Severity != domain.SeverityCritical {
			t.Errorf("a CVSS score of 9.8 is critical: %v", f.Severity)
		}
	}
}

// The Parsers page says when each parser last worked: the last run that used it, how it ended, and the last time one completed. An analyzer's
// merge is not a parser's work, and another tenant's runs are not read.
func TestLastRunByParser_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	mk := func() *domain.Tenant {
		tn := &domain.Tenant{ID: uuid.New(), Slug: "lr-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
		if err := sys.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		return tn
	}
	tn, other := mk(), mk()
	seedFindings(t, ctx, appStore, tn.ID, 0)
	seedFindings(t, ctx, appStore, other.ID, 0)
	now := time.Now().UTC()
	run := func(tenant uuid.UUID, format string, status domain.IngestRunStatus, ago time.Duration, errText string) uuid.UUID {
		app, _ := appStore.LookupApplication(ctx, tenant, "shop")
		asset, _ := appStore.LookupAsset(ctx, tenant, domain.AssetRepository, "github.com/acme/shop")
		r := &domain.IngestRun{ID: uuid.New(), TenantID: tenant, ApplicationID: app.ID, AssetID: asset.ID, Track: "main", ScannerFamily: format, Format: format,
			Status: status, Error: errText, CreatedAt: now.Add(-ago)}
		if err := appStore.CreateIngestRun(ctx, r); err != nil {
			t.Fatal(err)
		}
		if errText != "" { // the reason is written when a run ends, as Processor.Finish does
			r.Error = errText
			if err := appStore.UpdateIngestRun(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		return r.ID
	}
	run(tn.ID, "cluster:sarif", domain.RunCompleted, 5*time.Hour, "")
	lastBad := run(tn.ID, "cluster:sarif", domain.RunFailed, time.Hour, "parse_error")
	run(tn.ID, "cluster:trivy", domain.RunFailed, 2*time.Hour, "sha256_mismatch") // never completed
	run(tn.ID, "sbom-analysis", domain.RunCompleted, time.Minute, "")             // an analyzer's merge
	run(other.ID, "cluster:semgrep", domain.RunCompleted, time.Minute, "")

	got, err := appStore.LastRunByParser(ctx, tn.ID)
	if err != nil {
		t.Fatal(err)
	}
	s := got["cluster:sarif"]
	if s.RunID != lastBad || s.Status != domain.RunFailed || s.Error != "parse_error" || s.LastSuccess == nil || s.LastSuccess.After(now.Add(-4*time.Hour)) {
		t.Fatalf("sarif: the last run failed and an earlier one completed: %+v", s)
	}
	if tr := got["cluster:trivy"]; tr.Status != domain.RunFailed || tr.LastSuccess != nil {
		t.Fatalf("trivy never completed: %+v", tr)
	}
	if _, ok := got["sbom-analysis"]; ok {
		t.Fatal("an analysis is not a parser's work")
	}
	if _, ok := got["cluster:semgrep"]; ok {
		t.Fatal("another tenant's run was read")
	}
}

// docs/54 W1 on PostgreSQL: a shadow run over the real advisory table writes the old decision and only reports the new
// one. The Debian range below is decided differently by the two comparators (the epoch in 1:2.30-1 puts it past 2.31 for
// dpkg); shadow keeps the old finding and counts the disagreement, ecosystem drops it.
func TestMatcherShadowModeKeepsTheOldDecision_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	pool := sys.Pool()
	suffix := uuid.NewString()[:8]
	base := "pkg:deb/debian/glibc-" + suffix
	id := "DSA-W1-" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability (id, summary, description, cvss_best_score, cvss_best_vector) VALUES ($1, 'glibc', 'long text', 7.5, 'CVSS:3.1/AV:N')`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_affected
		(vulnerability_id, source_id, ecosystem, package_name, package_name_normalised, purl_base, range_type, introduced, fixed, versions)
		VALUES ($1, $1, 'Debian:12', 'glibc', 'glibc', $2, 'ECOSYSTEM', '0', '2.31', '{}')`, id, base); err != nil {
		t.Fatal(err)
	}
	comps := []domain.SBOMComponent{{Ref: "glibc", Name: "glibc", Version: "1:2.30-1", Purl: base + "@1:2.30-1?distro=debian-12", PurlBase: base}}
	m := matcher.New(appStore)

	legacy, _, err := m.MatchComponentsReport(ctx, comps, matcher.Options{Comparison: matcher.CompareLegacy})
	if err != nil || len(legacy) != 1 {
		t.Fatalf("legacy: %d findings, %v", len(legacy), err)
	}
	shadow, r, err := m.MatchComponentsReport(ctx, comps, matcher.Options{Comparison: matcher.CompareShadow})
	if err != nil || len(shadow) != 1 || shadow[0].RuleID != legacy[0].RuleID {
		t.Fatalf("shadow must keep the old finding: %+v, %v", shadow, err)
	}
	if r.Compared != 1 || r.Disagreements != 1 || len(r.Samples) != 1 || r.Samples[0].Advisory != id {
		t.Fatalf("shadow report: %+v", r)
	}
	eco, r, err := m.MatchComponentsReport(ctx, comps, matcher.Options{Comparison: matcher.CompareEcosystem})
	if err != nil || len(eco) != 0 || r.Disagreements != 1 {
		t.Fatalf("ecosystem: %d findings, report %+v, %v", len(eco), r, err)
	}
}

func TestFixedVersions_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	pool := sys.Pool()
	suffix := uuid.NewString()[:8]
	base := "pkg:npm/fix-test-" + suffix
	wolfiBase := "pkg:apk/wolfi/fix-test-" + suffix
	cve := "CVE-2026-9" + suffix
	ghsa := "GHSA-" + suffix
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability (id, summary, description, cvss_best_score, cvss_best_vector) VALUES ($1, 'fix test', 'desc', 7.5, 'CVSS:3.1/AV:N')`, cve); err != nil {
		t.Fatal(err)
	}
	insert := func(source, purl, eco, rt, intro, fixed, last string, withdrawn bool) {
		t.Helper()
		var wd *time.Time
		if withdrawn {
			n := time.Now().UTC()
			wd = &n
		}
		if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_affected
			(vulnerability_id, source_id, ecosystem, package_name, package_name_normalised, purl_base, range_type, introduced, fixed, last_affected, versions, withdrawn)
			VALUES ($1, $2, $3, 'pkg', 'pkg', $4, $5, NULLIF($6, ''), NULLIF($7, ''), NULLIF($8, ''), '{}', $9)`,
			cve, source, eco, purl, rt, intro, fixed, last, wd); err != nil {
			t.Fatal(err)
		}
	}
	insert("nvd:"+cve, base, "npm", "SEMVER", "0", "5.12.10", "", false)
	insert(ghsa, base, "npm", "SEMVER", "4.0.0", "4.29.1", "", false)
	insert("withdrawn-"+suffix, base, "npm", "SEMVER", "0", "4.0.1", "", true)
	insert("lastonly-"+suffix, base, "npm", "SEMVER", "0", "", "5.12.9", false)

	// Confirm synthetic nvd:<CVE> source_id is not surfaced as an alias by FindCandidatesByPurlBase.
	cands, err := appStore.FindCandidatesByPurlBase(ctx, []string{base})
	if err != nil {
		t.Fatalf("FindCandidatesByPurlBase: %v", err)
	}
	for _, c := range cands {
		for _, a := range c.Aliases {
			if a == "nvd:"+cve {
				t.Fatalf("synthetic source_id %q leaked into Aliases: %+v", a, c.Aliases)
			}
		}
	}

	kCVE := store.NewFixedVersionKey(cve, "", base, "5.12.9")
	kGHSA := store.FixedVersionKey{VulnerabilityID: ghsa, PurlBase: base, InstalledVersion: "4.12.0"}
	kWolfi := store.FixedVersionKey{VulnerabilityID: cve, PurlBase: wolfiBase, InstalledVersion: "5.12.9"}
	kPatched := store.FixedVersionKey{VulnerabilityID: cve, PurlBase: base, InstalledVersion: "5.12.10"}

	got, err := appStore.FixedVersions(ctx, []store.FixedVersionKey{kCVE, kGHSA, kWolfi, kPatched})
	if err != nil {
		t.Fatalf("FixedVersions: %v", err)
	}
	if got[kCVE] != "5.12.10" {
		t.Errorf("kCVE = %q, want 5.12.10", got[kCVE])
	}
	if got[kGHSA] != "4.29.1" {
		t.Errorf("kGHSA = %q, want 4.29.1 (matched via source_id and lowest fix > installed)", got[kGHSA])
	}
	if got[kWolfi] != "" {
		t.Errorf("kWolfi = %q, want empty", got[kWolfi])
	}
	if got[kPatched] != "" {
		t.Errorf("kPatched = %q, want empty", got[kPatched])
	}

	// The same package in two releases of Debian, one of them without a fix; an advisory that lists its CVEs; and one of its own CVEs
	// that a row leaves out (D216).
	deb := "pkg:deb/debian/fixsrc-" + suffix
	usn, listed, left := "USN-"+suffix, "CVE-2026-8"+suffix, "CVE-2026-7"+suffix
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability (id, summary, aliases) VALUES ($1, 'notice', $2)`, usn, []string{listed, left}); err != nil {
		t.Fatal(err)
	}
	row := func(vuln, eco, purl, fixed string, cves []string) {
		t.Helper()
		if _, err := pool.Exec(ctx, `INSERT INTO vulnerability_affected
			(vulnerability_id, source_id, ecosystem, package_name, package_name_normalised, purl_base, range_type, introduced, fixed, versions, cves)
			VALUES ($1, $1, $2, 'pkg', 'pkg', $3, 'ECOSYSTEM', '0', NULLIF($4, ''), '{}', $5)`, vuln, eco, purl, fixed, cves); err != nil {
			t.Fatal(err)
		}
	}
	row(cve, "Debian:12", deb, "", nil)
	row(cve, "Debian:13", deb, "8.7.1-1", nil)
	ubuntu := "pkg:deb/ubuntu/fixsrc-" + suffix
	row(usn, "Ubuntu:22.04:LTS", ubuntu, "2.0-1ubuntu1", []string{listed})
	bin := func(ns, release string) string {
		return "pkg:deb/" + ns + "/libfix@1.0-1?distro=" + ns + "-" + release + "&upstream=fixsrc-" + suffix
	}
	binBase := "pkg:deb/debian/libfix"
	k12 := store.NewFixedVersionKey(cve, bin("debian", "12"), binBase, "1.0-1")
	k13 := store.NewFixedVersionKey(cve, bin("debian", "13"), binBase, "1.0-1")
	kListed := store.NewFixedVersionKey(listed, bin("ubuntu", "22.04"), "pkg:deb/ubuntu/libfix", "1.0-1")
	kLeft := store.NewFixedVersionKey(left, bin("ubuntu", "22.04"), "pkg:deb/ubuntu/libfix", "1.0-1")
	kNotice := store.NewFixedVersionKey(usn, bin("ubuntu", "22.04"), "pkg:deb/ubuntu/libfix", "1.0-1")
	got, err = appStore.FixedVersions(ctx, []store.FixedVersionKey{k12, k13, kListed, kLeft, kNotice})
	if err != nil {
		t.Fatal(err)
	}
	if got[k12] != "" || got[k13] != "8.7.1-1" {
		t.Errorf("Debian 12 %q, 13 %q: want no fix in 12 and 8.7.1-1 in 13", got[k12], got[k13])
	}
	if got[kListed] != "2.0-1ubuntu1" || got[kNotice] != "2.0-1ubuntu1" || got[kLeft] != "" {
		t.Errorf("listed %q, notice %q, left out %q: want the notice's fix for what it lists only", got[kListed], got[kNotice], got[kLeft])
	}
	if none, err := appStore.FixedVersions(ctx, nil); err != nil || len(none) != 0 {
		t.Errorf("no keys: %v %v", none, err)
	}
}

// What a worker that died leaves behind, on PostgreSQL: the same job takes it over, another claim's job does not, and once it is old
// it is due.
func TestAnAnalysisLeftBehind_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "left-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	seedFindings(t, ctx, appStore, tn.ID, 0)
	app, _ := appStore.LookupApplication(ctx, tn.ID, "shop")
	asset, _ := appStore.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")
	ingest := &domain.IngestRun{ID: uuid.New(), TenantID: tn.ID, ApplicationID: app.ID, AssetID: asset.ID, Track: "main", ScannerFamily: "cyclonedx",
		Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: time.Now().UTC()}
	if err := appStore.CreateIngestRun(ctx, ingest); err != nil {
		t.Fatal(err)
	}
	sbom := uuid.New()
	if err := appStore.SaveSBOM(ctx, &domain.SBOM{ID: sbom, TenantID: tn.ID, AssetID: asset.ID, IngestRunID: ingest.ID, Track: "main", Format: "cyclonedx",
		SpecVersion: "1.5", CreatedAt: time.Now().UTC()}, nil); err != nil {
		t.Fatal(err)
	}
	ref := domain.AnalyzerRef{Kind: "external", Scope: "cluster", Name: "left"}
	rec := domain.SBOMAnalysis{TenantID: tn.ID, SBOMID: sbom, Analyzer: ref, Trigger: domain.TriggerManual}
	claim := func(staleAfter time.Duration) time.Time {
		t.Helper()
		if ok, err := appStore.ClaimSBOMAnalysis(ctx, rec, staleAfter); err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		a, err := appStore.GetSBOMAnalysis(ctx, tn.ID, sbom, ref)
		if err != nil {
			t.Fatal(err)
		}
		return a.CreatedAt
	}
	run := func(at time.Time, started time.Time) bool {
		t.Helper()
		x := rec
		x.State, x.StartedAt = domain.AnalysisRunning, &started
		ok, err := appStore.SaveSBOMAnalysisOfClaim(ctx, x, at)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	first := claim(time.Hour)
	// The queue keeps the time as JSON: it must still be the same time to PostgreSQL.
	b, err := json.Marshal(jobs.AnalyzeSBOMArgs{ClaimedAt: first})
	if err != nil {
		t.Fatal(err)
	}
	var queued jobs.AnalyzeSBOMArgs
	if err := json.Unmarshal(b, &queued); err != nil {
		t.Fatal(err)
	}
	t1 := time.Now().UTC().Truncate(time.Microsecond)
	t2 := t1.Add(time.Second)
	if !run(queued.ClaimedAt, t1) || !run(queued.ClaimedAt, t2) {
		t.Fatal("the job could not take over the analysis its first attempt left running")
	}
	x := rec
	x.State = domain.AnalysisFailed
	if ok, err := appStore.SaveSBOMAnalysisIfStartedAt(ctx, x, t1); err != nil || ok {
		t.Fatalf("the first attempt wrote over the second: %v %v", ok, err)
	}
	due := func(staleAfter time.Duration, digest *string) int {
		t.Helper()
		var ids []uuid.UUID
		var err error
		past := time.Now().Add(-24 * time.Hour)
		if digest == nil {
			ids, err = appStore.ListDueSBOMs(ctx, tn.ID, ref, past, past, staleAfter, 10)
		} else {
			ids, err = appStore.ListDuePolicySBOMs(ctx, tn.ID, ref, *digest, past, past, staleAfter, 10)
		}
		if err != nil {
			t.Fatal(err)
		}
		return len(ids)
	}
	other := "another digest"
	for _, state := range []domain.AnalysisState{domain.AnalysisRunning, domain.AnalysisPending} {
		x := rec
		x.State = state
		if err := appStore.SaveSBOMAnalysis(ctx, x); err != nil {
			t.Fatal(err)
		}
		if n := due(time.Hour, nil) + due(time.Hour, &other); n != 0 {
			t.Fatalf("a fresh %s analysis is due", state)
		}
		mustExec(t, sys.Pool(), `UPDATE sbom_analysis SET updated_at = now() - interval '61 minutes' WHERE sbom_id = $1`, sbom)
		if due(time.Hour, nil) != 1 || due(time.Hour, &other) != 1 {
			t.Fatalf("a %s analysis nobody touched for 61 minutes is not due", state)
		}
	}
	second := claim(time.Hour) // the sweep takes it
	if second.Equal(first) {
		t.Fatal("two claims share a time")
	}
	if run(first, t2) {
		t.Fatal("the job of the old claim took the analysis from the new one")
	}
	if !run(second, t2) {
		t.Fatal("the job of the new claim could not start")
	}
}
