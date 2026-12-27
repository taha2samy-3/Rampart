package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// D222 on PostgreSQL: the versions of the current SBOMs are asked about, a date is asked for once and is never lost, one tenant does not
// see another's, and the inventory and the policies read the date of the version that is installed.
func TestVersionsPublished_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	now := time.Now().UTC().Truncate(time.Microsecond)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tn := &domain.Tenant{ID: uuid.New(), Slug: "pub-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: now}
	other := &domain.Tenant{ID: uuid.New(), Slug: "pub-o-" + uuid.NewString()[:8], DisplayName: "O", CreatedAt: now}
	must(sys.CreateTenant(ctx, tn))
	must(sys.CreateTenant(ctx, other))
	seedFindings(t, ctx, app, tn.ID, 0)
	shop, _ := app.LookupApplication(ctx, tn.ID, "shop")
	asset, _ := app.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")
	run := &domain.IngestRun{ID: uuid.New(), TenantID: tn.ID, ApplicationID: shop.ID, AssetID: asset.ID, Track: "main", ScannerFamily: "cyclonedx",
		Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: now}
	must(app.CreateIngestRun(ctx, run))
	save := func(at time.Time, packages ...[2]string) uuid.UUID {
		id := uuid.New()
		var comps []domain.SBOMComponent
		for _, p := range packages {
			comps = append(comps, domain.SBOMComponent{TenantID: tn.ID, SBOMID: id, Ref: p[0] + "@" + p[1], Purl: p[0] + "@" + p[1], PurlBase: p[0], Name: p[0][len("pkg:npm/"):], Version: p[1]})
		}
		must(app.SaveSBOM(ctx, &domain.SBOM{ID: id, TenantID: tn.ID, AssetID: asset.ID, IngestRunID: run.ID, Track: "main", Format: "cyclonedx", SpecVersion: "1.5", ComponentCount: len(comps), CreatedAt: at}, comps))
		return id
	}
	save(now.Add(-time.Hour), [2]string{"pkg:npm/replaced", "1.0.0"})
	current := save(now, [2]string{"pkg:npm/b", "2.0.0"}, [2]string{"pkg:npm/b", "1.0.0"}, [2]string{"pkg:npm/a", "1.0.0"}, [2]string{"pkg:npm/none", ""}, [2]string{"pkg:deb/x", "1"})

	v := func(name, version string) store.PackageVersion {
		return store.PackageVersion{PurlBase: "pkg:npm/" + name, Version: version}
	}
	undated := func(what string, at time.Time, limit int, want ...store.PackageVersion) {
		t.Helper()
		got, err := sys.UndatedVersions(ctx, tn.ID, []string{"npm"}, at, limit)
		must(err)
		if len(got) != len(want) {
			t.Fatalf("%s: %v, want %v", what, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: %v, want %v", what, got, want)
			}
		}
	}
	undated("at first", now, 10, v("a", "1.0.0"), v("b", "1.0.0"), v("b", "2.0.0"))
	undated("a limit", now, 2, v("a", "1.0.0"), v("b", "1.0.0"))

	date := now.Add(-100 * 24 * time.Hour)
	must(sys.SaveVersionsPublished(ctx, tn.ID, []store.VersionPublished{
		{PackageVersion: v("a", "1.0.0"), PublishedAt: &date, FetchedAt: now, ExpiresAt: now.Add(time.Hour)},
		{PackageVersion: v("b", "1.0.0"), FetchedAt: now, ExpiresAt: now.Add(time.Hour), Error: "HTTP 502"},
	}))
	undated("the never-asked only", now, 10, v("b", "2.0.0"))
	undated("the failed one is due after an hour, the dated one never", now.Add(1000*time.Hour), 10, v("b", "1.0.0"), v("b", "2.0.0"))
	undated("the never-asked come before a new try", now.Add(1000*time.Hour), 1, v("b", "2.0.0"))

	if dates, err := app.VersionDates(ctx, tn.ID, current); err != nil || len(dates) != 1 || !dates[v("a", "1.0.0")].Equal(date) {
		t.Errorf("a version that was asked about and has no date: %v %v", dates, err)
	}

	later := now.Add(-time.Hour)
	must(sys.SaveVersionsPublished(ctx, tn.ID, []store.VersionPublished{
		{PackageVersion: v("a", "1.0.0"), FetchedAt: now, ExpiresAt: now, Error: "HTTP 500"}, // a known date is not lost
		{PackageVersion: v("b", "1.0.0"), PublishedAt: &later, FetchedAt: now, ExpiresAt: now},
	}))
	dates, err := app.VersionDates(ctx, tn.ID, current)
	must(err)
	if len(dates) != 2 || !dates[v("a", "1.0.0")].Equal(date) || !dates[v("b", "1.0.0")].Equal(later) {
		t.Errorf("dates of the SBOM: %v", dates)
	}
	if d, err := app.VersionDates(ctx, other.ID, current); err != nil || len(d) != 0 {
		t.Errorf("another tenant sees %v %v", d, err)
	}
	inv, _, err := app.ListInventoryComponents(ctx, tn.ID, store.ComponentQuery{Limit: 100})
	must(err)
	if len(inv) != 5 {
		t.Fatalf("the join must not repeat or drop a component: %d", len(inv))
	}
	for _, c := range inv {
		want := map[string]*time.Time{"a 1.0.0": &date, "b 1.0.0": &later}[c.Name+" "+c.Version]
		if (want == nil) != (c.PublishedAt == nil) || (want != nil && !c.PublishedAt.Equal(*want)) {
			t.Errorf("%s %s: published %v, want %v", c.Name, c.Version, c.PublishedAt, want)
		}
	}

	// GitHub SHA backoff & floating-tag refresh (H2): error/expires_at always persist on conflict, and
	// moving latest_commit on the same latest_version re-queues once expired.
	saveGH := func(at time.Time, sha string) {
		id := uuid.New()
		pb := "pkg:github/actions/checkout"
		must(app.SaveSBOM(ctx, &domain.SBOM{ID: id, TenantID: tn.ID, AssetID: asset.ID, IngestRunID: run.ID, Track: "gh", Format: "cyclonedx", SpecVersion: "1.5", ComponentCount: 1, CreatedAt: at},
			[]domain.SBOMComponent{{TenantID: tn.ID, SBOMID: id, Ref: pb + "@" + sha, Purl: pb + "@" + sha, PurlBase: pb, Name: "checkout", Version: sha}}))
	}
	ghVer := store.PackageVersion{PurlBase: "pkg:github/actions/checkout", Version: "a81bbbf"}
	saveGH(now, ghVer.Version)
	must(sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: ghVer.PurlBase, Ecosystem: "github", LatestVersion: "v4", LatestCommit: "1111111", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}))
	must(sys.SaveVersionsPublished(ctx, tn.ID, []store.VersionPublished{{
		PackageVersion: ghVer, PublishedAt: &date, FetchedAt: now, ExpiresAt: now.Add(time.Hour),
		ResolvedTag: "v4.1.0", CompareStatus: "behind", ComparedAgainst: "v4@1111111",
	}}))
	// Error backoff over an already-dated row must persist error and extend expires_at while preserving published_at.
	backoff := now.Add(6 * time.Hour)
	must(sys.SaveVersionsPublished(ctx, tn.ID, []store.VersionPublished{{
		PackageVersion: ghVer, FetchedAt: now.Add(time.Minute), ExpiresAt: backoff, Error: "rate limited",
	}}))
	gotGH, err := app.VersionsPublished(ctx, tn.ID, []store.PackageVersion{ghVer})
	must(err)
	if r := gotGH[ghVer]; r.Error != "rate limited" || !r.ExpiresAt.Equal(backoff) || r.PublishedAt == nil || !r.PublishedAt.Equal(date) {
		t.Fatalf("error backoff over dated row must persist: %+v", r)
	}
	// Moving floating tag commit re-queues once expired.
	must(sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: ghVer.PurlBase, Ecosystem: "github", LatestVersion: "v4", LatestCommit: "2222222", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}))
	due, err := sys.UndatedVersions(ctx, tn.ID, []string{"github"}, now.Add(2*time.Hour), 10)
	must(err)
	if len(due) != 0 {
		t.Fatalf("must respect backoff expires_at before 6h: %v", due)
	}
	due, err = sys.UndatedVersions(ctx, tn.ID, []string{"github"}, now.Add(7*time.Hour), 10)
	must(err)
	if len(due) != 1 || due[0] != ghVer {
		t.Fatalf("floating tag with new latest_commit must re-queue after backoff: %v", due)
	}
}
