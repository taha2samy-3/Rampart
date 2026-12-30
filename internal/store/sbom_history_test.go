package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/retention"
	"rampart/internal/store"
)

// docs/54 W4, D159: the SBOMs of an application, the diff of two, the history of one package, and SBOM retention,
// on PostgreSQL as the application role under row-level security.
func TestSBOMHistory_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	mkTenant := func() uuid.UUID {
		tn := &domain.Tenant{ID: uuid.New(), Slug: "hist-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
		if err := sys.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		return tn.ID
	}
	tenant, otherTenant := mkTenant(), mkTenant()
	now := time.Now().UTC().Truncate(time.Microsecond)
	days := func(n int) time.Time { return now.Add(-time.Duration(n) * 24 * time.Hour) }

	type place struct{ app, asset, run uuid.UUID }
	mkApp := func(tn uuid.UUID, slug string) place {
		app := &domain.Application{ID: uuid.New(), TenantID: tn, Slug: slug, Name: slug, CreatedAt: now}
		if err := appStore.CreateApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
		asset := &domain.Asset{ID: uuid.New(), TenantID: tn, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/" + slug,
			DisplayName: slug, Active: true, FirstSeen: now, LastSeen: now}
		if err := appStore.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		run := &domain.IngestRun{ID: uuid.New(), TenantID: tn, ApplicationID: app.ID, AssetID: asset.ID, Track: "main", ScannerFamily: "cyclonedx",
			Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: now}
		if err := appStore.CreateIngestRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		return place{app.ID, asset.ID, run.ID}
	}
	comp := func(ref, base, version string, licenses ...string) domain.SBOMComponent {
		return domain.SBOMComponent{Ref: ref, Purl: base + "@" + version, PurlBase: base, Name: base[len("pkg:npm/"):], Version: version, Licenses: licenses}
	}
	save := func(tn uuid.UUID, p place, track string, at time.Time, comps ...domain.SBOMComponent) uuid.UUID {
		id := uuid.New()
		for i := range comps {
			comps[i].TenantID, comps[i].SBOMID = tn, id
		}
		if err := appStore.SaveSBOM(ctx, &domain.SBOM{ID: id, TenantID: tn, AssetID: p.asset, IngestRunID: p.run, Track: track, Format: "cyclonedx",
			SpecVersion: "1.5", ComponentCount: len(comps), CreatedAt: at}, comps); err != nil {
			t.Fatal(err)
		}
		return id
	}

	shop := mkApp(tenant, "shop")
	s1 := save(tenant, shop, "main", days(30),
		comp("a", "pkg:npm/lodash", "4.17.20", "MIT"), comp("b", "pkg:npm/left-pad", "1.0.0", "WTFPL"), comp("c", "pkg:npm/react", "17.0.0", "MIT"))
	s2 := save(tenant, shop, "main", days(10),
		comp("a", "pkg:npm/lodash", "4.17.21", "MIT"), comp("c", "pkg:npm/react", "17.0.0", "MIT"), comp("d", "pkg:npm/express", "4.18.0", "MIT"))
	s3 := save(tenant, shop, "main", now,
		comp("a", "pkg:npm/lodash", "4.17.21", "MIT"), comp("a2", "pkg:npm/lodash", "3.10.1", "MIT"),
		comp("c", "pkg:npm/react", "17.0.0", "Apache-2.0"), comp("d", "pkg:npm/express", "4.19.0", "MIT"))
	staging := save(tenant, shop, "staging", days(500), comp("a", "pkg:npm/lodash", "4.17.15", "MIT"))
	devOld := save(tenant, shop, "dev", days(450), comp("a", "pkg:npm/lodash", "4.0.0", "MIT"))
	devNew := save(tenant, shop, "dev", days(1), comp("a", "pkg:npm/lodash", "4.17.21", "MIT"))
	blog := mkApp(tenant, "blog")
	blogSBOM := save(tenant, blog, "main", now, comp("a", "pkg:npm/lodash", "1.0.0", "MIT"))
	far := mkApp(otherTenant, "shop")
	farSBOM := save(otherTenant, far, "main", now, comp("a", "pkg:npm/lodash", "4.17.21", "MIT"))

	var rd store.SBOMHistoryReader = appStore

	t.Run("list", func(t *testing.T) {
		l, err := rd.ListApplicationSBOMs(ctx, tenant, shop.app, "main", 0)
		if err != nil {
			t.Fatal(err)
		}
		var ids []uuid.UUID
		for _, it := range l.Items {
			ids = append(ids, it.ID)
		}
		if !slices.Equal(ids, []uuid.UUID{s3, s2, s1}) || l.Truncated {
			t.Fatalf("main, newest first: %v (truncated %v)", ids, l.Truncated)
		}
		if !l.Items[0].Newest || l.Items[1].Newest || l.Items[2].Newest {
			t.Errorf("only the newest of the track is marked: %+v", l.Items)
		}
		if it := l.Items[2]; it.ComponentCount != 3 || it.Format != "cyclonedx" || it.Asset != "shop" || it.IngestRunID == nil || *it.IngestRunID != shop.run || !it.CreatedAt.Equal(days(30)) {
			t.Errorf("the oldest row: %+v", it)
		}
		if !slices.Equal(l.Tracks, []string{"dev", "main", "staging"}) {
			t.Errorf("tracks: %v", l.Tracks)
		}
		all, err := rd.ListApplicationSBOMs(ctx, tenant, shop.app, "", 2)
		if err != nil || len(all.Items) != 2 || !all.Truncated {
			t.Fatalf("every track, cut at 2: %+v %v", all, err)
		}
		// Another application's SBOMs, and another tenant's, never show.
		if l, _ := rd.ListApplicationSBOMs(ctx, otherTenant, shop.app, "", 0); len(l.Items) != 0 {
			t.Errorf("another tenant sees this application's SBOMs: %+v", l.Items)
		}
	})

	t.Run("diff", func(t *testing.T) {
		d, err := rd.DiffApplicationSBOMs(ctx, tenant, shop.app, s1, s3)
		if err != nil {
			t.Fatal(err)
		}
		if d.From.ID != s1 || d.To.ID != s3 || !d.To.Newest {
			t.Errorf("sides: %+v %+v", d.From, d.To)
		}
		if len(d.Added) != 1 || d.Added[0].PurlBase != "pkg:npm/express" || !slices.Equal(d.Added[0].Versions, []string{"4.19.0"}) {
			t.Errorf("added: %+v", d.Added)
		}
		if len(d.Removed) != 1 || d.Removed[0].PurlBase != "pkg:npm/left-pad" || !slices.Equal(d.Removed[0].Licenses, []string{"WTFPL"}) {
			t.Errorf("removed: %+v", d.Removed)
		}
		if len(d.VersionChanged) != 1 || d.VersionChanged[0].PurlBase != "pkg:npm/lodash" ||
			!slices.Equal(d.VersionChanged[0].FromVersions, []string{"4.17.20"}) || !slices.Equal(d.VersionChanged[0].ToVersions, []string{"3.10.1", "4.17.21"}) {
			t.Errorf("version changed: %+v", d.VersionChanged)
		}
		if len(d.LicenseChanged) != 1 || d.LicenseChanged[0].PurlBase != "pkg:npm/react" ||
			!slices.Equal(d.LicenseChanged[0].FromLicenses, []string{"MIT"}) || !slices.Equal(d.LicenseChanged[0].ToLicenses, []string{"Apache-2.0"}) {
			t.Errorf("licence changed: %+v", d.LicenseChanged)
		}
		if d.Unchanged != 0 {
			t.Errorf("unchanged: %d", d.Unchanged)
		}
		d, err = rd.DiffApplicationSBOMs(ctx, tenant, shop.app, s1, s2)
		if err != nil || d.Unchanged != 1 || len(d.LicenseChanged) != 0 || len(d.VersionChanged) != 1 {
			t.Fatalf("s1 to s2: %+v %v", d, err)
		}
		// Across tracks of the same application is allowed.
		if _, err := rd.DiffApplicationSBOMs(ctx, tenant, shop.app, staging, s3); err != nil {
			t.Errorf("staging to main: %v", err)
		}
		// An SBOM of another application, or of another tenant, is never read.
		for name, pair := range map[string][2]uuid.UUID{"another application": {s1, blogSBOM}, "another tenant": {farSBOM, s3}, "unknown": {s1, uuid.New()}} {
			if _, err := rd.DiffApplicationSBOMs(ctx, tenant, shop.app, pair[0], pair[1]); !errors.Is(err, store.ErrNotFound) {
				t.Errorf("%s: %v, want not found", name, err)
			}
		}
	})

	t.Run("history", func(t *testing.T) {
		h, err := rd.ComponentHistory(ctx, tenant, shop.app, "pkg:npm/lodash", "main")
		if err != nil {
			t.Fatal(err)
		}
		if h.Name != "lodash" || !h.Present || h.FirstSeen == nil || !h.FirstSeen.Equal(days(30)) || !h.LastSeen.Equal(now) || h.SBOMsHeld != 3 || !h.OldestHeld.Equal(days(30)) {
			t.Fatalf("lodash on main: %+v", h)
		}
		var got []string
		for _, v := range h.Versions {
			got = append(got, v.Version)
		}
		if !slices.Equal(got, []string{"4.17.20", "4.17.21", "3.10.1"}) {
			t.Fatalf("versions in the order they appeared: %v", got)
		}
		if v := h.Versions[1]; v.SBOMs != 2 || !v.FirstSeen.Equal(days(10)) || !v.LastSeen.Equal(now) || !slices.Equal(v.Tracks, []string{"main"}) {
			t.Errorf("4.17.21: %+v", v)
		}
		// Every track: 4.17.21 is also on dev, and the oldest version is staging's.
		h, _ = rd.ComponentHistory(ctx, tenant, shop.app, "pkg:npm/lodash", "")
		if len(h.Versions) != 5 || h.Versions[0].Version != "4.17.15" || h.SBOMsHeld != 6 {
			t.Errorf("lodash everywhere: %+v", h)
		}
		for _, v := range h.Versions {
			if v.Version == "4.17.21" && !slices.Equal(v.Tracks, []string{"dev", "main"}) {
				t.Errorf("4.17.21 tracks: %v", v.Tracks)
			}
		}
		// Removed: last seen in s1, not present now.
		h, _ = rd.ComponentHistory(ctx, tenant, shop.app, "pkg:npm/left-pad", "")
		if h.Present || h.LastSeen == nil || !h.LastSeen.Equal(days(30)) {
			t.Errorf("left-pad: %+v", h)
		}
		// Never seen: no dates, and still how far back the answer looked.
		h, _ = rd.ComponentHistory(ctx, tenant, shop.app, "pkg:npm/nothing", "")
		if h.FirstSeen != nil || h.Present || len(h.Versions) != 0 || h.SBOMsHeld != 6 {
			t.Errorf("unknown package: %+v", h)
		}
		// Blog's lodash 1.0.0 and the other tenant's are not shop's.
		h, _ = rd.ComponentHistory(ctx, otherTenant, shop.app, "pkg:npm/lodash", "")
		if len(h.Versions) != 0 {
			t.Errorf("another tenant reads shop's history: %+v", h)
		}
	})

	t.Run("retention", func(t *testing.T) {
		ref := domain.AnalyzerRef{Kind: "sbom", Scope: "cluster", Name: "osv"}
		// s1 is past the count (third on main) but an analysis is still working on it: it waits.
		if ok, err := appStore.ClaimSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: tenant, SBOMID: s1, Analyzer: ref, Trigger: domain.AnalysisTrigger("scheduled")}, time.Hour); err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		// A worker died on devOld's analysis: a row nobody touched for over an hour keeps nothing.
		if ok, err := appStore.ClaimSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: tenant, SBOMID: devOld, Analyzer: ref, Trigger: domain.TriggerScheduled}, time.Hour); err != nil || !ok {
			t.Fatalf("claim: %v %v", ok, err)
		}
		mustExec(t, sys.Pool(), `UPDATE sbom_analysis SET state = 'running', updated_at = now() - interval '61 minutes' WHERE sbom_id = $1`, devOld)
		policy := domain.DefaultRetentionPolicy()
		policy.SBOMs = domain.SBOMRetention{KeepPerTrack: 2, MaxAgeDays: 400}
		sw := retention.New(appStore, sys.ListTenantIDs, nil, nil, policy, slog.New(slog.NewTextHandler(io.Discard, nil)))
		res, err := sw.SweepTenant(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if res.SBOMs != 1 || res.SBOMComponents != 1 {
			t.Fatalf("first pass: %+v (only dev's 450-day-old SBOM may go)", res)
		}
		exists := func(id uuid.UUID) bool {
			var n int
			if err := sys.Pool().QueryRow(ctx, `SELECT count(*) FROM sbom WHERE id = $1`, id).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n == 1
		}
		if exists(devOld) || !exists(devNew) || !exists(staging) || !exists(s1) {
			t.Fatalf("after the first pass: devOld %v devNew %v staging %v s1 %v", exists(devOld), exists(devNew), exists(staging), exists(s1))
		}

		// The analysis finishes; the next pass removes s1 with its components and its analysis record.
		done := now
		if err := appStore.SaveSBOMAnalysis(ctx, domain.SBOMAnalysis{TenantID: tenant, SBOMID: s1, Analyzer: ref, State: domain.AnalysisCompleted, FinishedAt: &done}); err != nil {
			t.Fatal(err)
		}
		res, err = sw.SweepTenant(ctx, tenant)
		if err != nil || res.SBOMs != 1 || res.SBOMComponents != 3 {
			t.Fatalf("second pass: %+v %v", res, err)
		}
		var comps, analyses int
		_ = sys.Pool().QueryRow(ctx, `SELECT count(*) FROM sbom_component WHERE sbom_id = $1`, s1).Scan(&comps)
		_ = sys.Pool().QueryRow(ctx, `SELECT count(*) FROM sbom_analysis WHERE sbom_id = $1`, s1).Scan(&analyses)
		if exists(s1) || comps != 0 || analyses != 0 {
			t.Fatalf("s1 left rows behind: sbom %v components %d analyses %d", exists(s1), comps, analyses)
		}
		// The newest of every track stays, whatever its age (staging is 500 days old), and so does the run.
		for name, id := range map[string]uuid.UUID{"s2": s2, "s3": s3, "staging": staging, "devNew": devNew, "blog": blogSBOM, "other tenant": farSBOM} {
			if !exists(id) {
				t.Errorf("%s was removed", name)
			}
		}
		if r, err := appStore.GetIngestRun(ctx, tenant, shop.run); err != nil || r == nil {
			t.Errorf("the ingest run of a removed SBOM must stay (its findings hang on it): %v", err)
		}
		// Nothing more to do; the history now starts at s2 and says so.
		if again, err := sw.SweepTenant(ctx, tenant); err != nil || again.SBOMs != 0 {
			t.Fatalf("third pass: %+v %v", again, err)
		}
		h, _ := rd.ComponentHistory(ctx, tenant, shop.app, "pkg:npm/lodash", "main")
		if h.SBOMsHeld != 2 || !h.OldestHeld.Equal(days(10)) || !h.FirstSeen.Equal(days(10)) {
			t.Errorf("history after retention: %+v", h)
		}

		// One audit entry per pass that removed something, with what went and the policy that decided it.
		recs, err := appStore.ListAudit(ctx, tenant, store.AuditFilter{Action: "retention.purge"}, 10)
		if err != nil || len(recs) != 2 {
			t.Fatalf("audit: %d %v", len(recs), err)
		}
		var detail struct {
			Removed retention.TenantResult `json:"removed"`
			Policy  domain.RetentionPolicy `json:"policy"`
		}
		if err := json.Unmarshal(recs[0].Detail, &detail); err != nil {
			t.Fatalf("detail: %v %s", err, recs[0].Detail)
		}
		if detail.Removed.SBOMs != 1 || detail.Removed.SBOMComponents != 3 || detail.Policy.SBOMs.KeepPerTrack != 2 || recs[0].Actor != "system:retention" {
			t.Errorf("the newest audit entry: %s by %s", recs[0].Detail, recs[0].Actor)
		}
		if recs, _ := appStore.ListAudit(ctx, otherTenant, store.AuditFilter{Action: "retention.purge"}, 10); len(recs) != 0 {
			t.Errorf("another tenant got an audit entry: %d", len(recs))
		}
	})
}
