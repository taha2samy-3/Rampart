package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// D175: the latest version of a package is kept per tenant (a private registry's answer is the tenant's own), only
// the packages of current SBOMs are asked about, a failed attempt keeps the last good answer, and the inventory
// shows the latest version and how far behind the installed one is.
func TestPackageLatest_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "pkgl-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	other := &domain.Tenant{ID: uuid.New(), Slug: "pkgl-o-" + uuid.NewString()[:8], DisplayName: "O", CreatedAt: time.Now().UTC()}
	for _, x := range []*domain.Tenant{tn, other} {
		if err := sys.CreateTenant(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	seedFindings(t, ctx, appStore, tn.ID, 1)
	app, _ := appStore.LookupApplication(ctx, tn.ID, "shop")
	asset, _ := appStore.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")
	save := func(created time.Time, comps ...domain.SBOMComponent) {
		t.Helper()
		run := &domain.IngestRun{ID: uuid.New(), TenantID: tn.ID, ApplicationID: app.ID, AssetID: asset.ID, Track: "default", ScannerFamily: "cyclonedx",
			Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: created}
		if err := appStore.CreateIngestRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		id := uuid.New()
		for i := range comps {
			comps[i].TenantID, comps[i].SBOMID = tn.ID, id
		}
		if err := appStore.SaveSBOM(ctx, &domain.SBOM{ID: id, TenantID: tn.ID, AssetID: asset.ID, IngestRunID: run.ID, Track: "default", Format: "cyclonedx",
			SpecVersion: "1.5", ComponentCount: len(comps), CreatedAt: created}, comps); err != nil {
			t.Fatal(err)
		}
	}
	comp := func(purlBase, name, version string) domain.SBOMComponent {
		return domain.SBOMComponent{Ref: name, Purl: purlBase + "@" + version, PurlBase: purlBase, Name: name, Version: version}
	}
	old := time.Now().UTC().Add(-2 * time.Hour)
	save(old, comp("pkg:npm/left-pad", "left-pad", "1.0.0")) // replaced below: no longer current
	save(old.Add(time.Hour), comp("pkg:npm/lodash", "lodash", "4.17.20"), comp("pkg:npm/%40acme/core", "core", "2.3.0"),
		comp("pkg:deb/debian/glibc", "glibc", "2.36"), comp("pkg:pypi/six", "six", "1.16.0"))

	now := time.Now().UTC()
	stale, err := sys.StalePackages(ctx, tn.ID, []string{"npm"}, now, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(stale) != 2 || stale[0] != "pkg:npm/%40acme/core" || stale[1] != "pkg:npm/lodash" {
		t.Fatalf("stale npm packages of the current SBOM: %v", stale)
	}

	pub := now.Add(-48 * time.Hour)
	if err := sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: "pkg:npm/lodash", Ecosystem: "npm", LatestVersion: "4.17.21",
		PublishedAt: &pub, Registry: "cluster/npmjs", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// A failed attempt later keeps the answer and records the reason.
	if err := sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: "pkg:npm/lodash", Ecosystem: "npm",
		FetchedAt: now.Add(time.Minute), ExpiresAt: now.Add(2 * time.Hour), Error: "cluster/npmjs: HTTP 502"}); err != nil {
		t.Fatal(err)
	}
	got, err := appStore.GetPackageLatest(ctx, tn.ID, "pkg:npm/lodash")
	if err != nil || got == nil || got.LatestVersion != "4.17.21" || got.Registry != "cluster/npmjs" || got.Error != "cluster/npmjs: HTTP 502" ||
		got.FetchedAt.Sub(now).Abs() > time.Millisecond || got.PublishedAt == nil {
		t.Fatalf("after a failed attempt: %+v err=%v", got, err)
	}
	if o, err := appStore.GetPackageLatest(ctx, other.ID, "pkg:npm/lodash"); err != nil || o != nil {
		t.Fatalf("another tenant must not see it (RLS): %+v %v", o, err)
	}

	stale, err = sys.StalePackages(ctx, tn.ID, []string{"npm", "pypi"}, now, 10)
	if err != nil || len(stale) != 2 || stale[0] != "pkg:npm/%40acme/core" || stale[1] != "pkg:pypi/six" {
		t.Fatalf("lodash is fresh until it expires: %v %v", stale, err)
	}
	if stale, _ = sys.StalePackages(ctx, tn.ID, []string{"npm"}, now.Add(3*time.Hour), 10); len(stale) != 2 {
		t.Fatalf("lodash is stale again once expired: %v", stale)
	}

	comps, _, err := appStore.ListInventoryComponents(ctx, tn.ID, store.ComponentQuery{Search: "lodash", Limit: 10})
	if err != nil || len(comps) != 1 {
		t.Fatalf("inventory: %+v %v", comps, err)
	}
	c := comps[0]
	if c.LatestVersion != "4.17.21" || c.Outdated != "patch" || c.LatestRegistry != "cluster/npmjs" || c.LatestError == "" || c.LatestPublishedAt == nil {
		t.Fatalf("inventory latest: %+v", c)
	}
	if comps, _, _ = appStore.ListInventoryComponents(ctx, tn.ID, store.ComponentQuery{Search: "glibc", Limit: 10}); len(comps) != 1 || comps[0].LatestVersion != "" || comps[0].Outdated != "" {
		t.Fatalf("a package never asked about has no latest version: %+v", comps)
	}

	// Migration 00115 + namespace-aware purl prefixes: github latest_commit survives a failed retry, and wolfi/chainguard exclude alpine.
	save(old.Add(90*time.Minute),
		comp("pkg:github/actions/checkout", "checkout", "a81bbbf"),
		comp("pkg:apk/wolfi/busybox", "busybox", "1.36.1-r0"),
		comp("pkg:apk/chainguard/openssl", "openssl", "3.3.0-r0"),
		comp("pkg:apk/alpine/curl", "curl", "8.5.0-r0"),
	)
	if stale, err = sys.StalePackages(ctx, tn.ID, []string{"github", "apk/wolfi", "apk/chainguard"}, now, 10); err != nil {
		t.Fatal(err)
	}
	wantStale := []string{"pkg:apk/chainguard/openssl", "pkg:apk/wolfi/busybox", "pkg:github/actions/checkout"}
	if len(stale) != len(wantStale) || stale[0] != wantStale[0] || stale[1] != wantStale[1] || stale[2] != wantStale[2] {
		t.Fatalf("wolfi/chainguard/github stale (alpine excluded): got %v, want %v", stale, wantStale)
	}
	if err := sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: "pkg:github/actions/checkout", Ecosystem: "github",
		LatestVersion: "v4.2.2", LatestCommit: "11bd71901bb5b14a51823b1670d0081c744f12a0", Registry: "cluster/gh", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: "pkg:github/actions/checkout", Ecosystem: "github",
		FetchedAt: now.Add(time.Minute), ExpiresAt: now.Add(2 * time.Hour), Error: "cluster/gh: rate limited"}); err != nil {
		t.Fatal(err)
	}
	gh, err := appStore.GetPackageLatest(ctx, tn.ID, "pkg:github/actions/checkout")
	if err != nil || gh == nil || gh.LatestVersion != "v4.2.2" || gh.LatestCommit != "11bd71901bb5b14a51823b1670d0081c744f12a0" {
		t.Fatalf("latest_commit must survive failed retry: %+v err=%v", gh, err)
	}
	// Transient empty peel on the same latest_version keeps the previous commit SHA.
	if err := sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: "pkg:github/actions/checkout", Ecosystem: "github",
		LatestVersion: "v4.2.2", LatestCommit: "", Registry: "cluster/gh", FetchedAt: now.Add(2 * time.Minute), ExpiresAt: now.Add(3 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if gh, err = appStore.GetPackageLatest(ctx, tn.ID, "pkg:github/actions/checkout"); err != nil || gh == nil || gh.LatestCommit != "11bd71901bb5b14a51823b1670d0081c744f12a0" {
		t.Fatalf("empty peel on same version must keep previous latest_commit: %+v err=%v", gh, err)
	}
	behind := 12
	if err := sys.SaveVersionsPublished(ctx, tn.ID, []store.VersionPublished{{
		PackageVersion:  store.PackageVersion{PurlBase: "pkg:github/actions/checkout", Version: "a81bbbf"},
		PublishedAt:     &pub,
		FetchedAt:       now,
		ExpiresAt:       now.Add(time.Hour),
		ResolvedTag:     "v4.1.0",
		CompareStatus:   "behind",
		BehindBy:        &behind,
		ComparedAgainst: "v4.2.2@11bd71901bb5b14a51823b1670d0081c744f12a0",
	}}); err != nil {
		t.Fatal(err)
	}
	comps, _, err = appStore.ListInventoryComponents(ctx, tn.ID, store.ComponentQuery{Search: "checkout", Limit: 10})
	if err != nil || len(comps) != 1 {
		t.Fatalf("github inventory: %+v %v", comps, err)
	}
	gc := comps[0]
	if gc.LatestVersion != "v4.2.2" || gc.LatestCommit != "11bd71901bb5b14a51823b1670d0081c744f12a0" ||
		gc.InstalledTag != "v4.1.0" || gc.CompareStatus != "behind" || gc.BehindBy == nil || *gc.BehindBy != 12 || gc.Outdated != "minor" {
		t.Fatalf("github inventory metadata: %+v", gc)
	}
	// A new latest_version with no commit SHA must clear the stale SHA from the old version.
	if err := sys.SavePackageLatest(ctx, tn.ID, store.PackageLatest{PurlBase: "pkg:github/actions/checkout", Ecosystem: "github",
		LatestVersion: "v4.3.0", LatestCommit: "", Registry: "cluster/gh", FetchedAt: now.Add(3 * time.Minute), ExpiresAt: now.Add(4 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if gh, err = appStore.GetPackageLatest(ctx, tn.ID, "pkg:github/actions/checkout"); err != nil || gh == nil || gh.LatestVersion != "v4.3.0" || gh.LatestCommit != "" {
		t.Fatalf("new version without SHA must clear stale latest_commit: %+v err=%v", gh, err)
	}
}
