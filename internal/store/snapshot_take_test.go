package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// TestTakeSnapshots_OnPostgreSQL: the day's row of a tenant and of each application holds what the screens show, a
// second reading the same day replaces the first, the next day is a new row, and another tenant sees none (D201).
func TestTakeSnapshots_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	now := time.Now().UTC().Truncate(time.Microsecond)
	mkTenant := func() uuid.UUID {
		tn := &domain.Tenant{ID: uuid.New(), Slug: "snap-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: now}
		if err := sys.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		return tn.ID
	}
	tenant, other := mkTenant(), mkTenant()

	mkAsset := func(appID *uuid.UUID, key string) uuid.UUID {
		a := &domain.Asset{ID: uuid.New(), TenantID: tenant, ApplicationID: appID, Type: domain.AssetRepository, Key: key, DisplayName: key,
			Active: true, FirstSeen: now, LastSeen: now}
		if err := app.CreateAsset(ctx, a); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	// A run always names an application, also for an asset that belongs to none (D10).
	shop := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: "shop", Name: "shop", CreatedAt: now}
	sbom := func(asset uuid.UUID, track string, at time.Time, versions map[string]string) {
		id := uuid.New()
		var comps []domain.SBOMComponent
		for base, v := range versions {
			comps = append(comps, domain.SBOMComponent{TenantID: tenant, SBOMID: id, Ref: base, Purl: base + "@" + v, PurlBase: base, Name: base, Version: v})
		}
		run := &domain.IngestRun{ID: uuid.New(), TenantID: tenant, ApplicationID: shop.ID, AssetID: asset, Track: track, ScannerFamily: "cyclonedx", Format: "cyclonedx",
			Status: domain.RunCompleted, CreatedAt: at}
		if err := app.CreateIngestRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		if err := app.SaveSBOM(ctx, &domain.SBOM{ID: id, TenantID: tenant, AssetID: asset, IngestRunID: run.ID, Track: track, Format: "cyclonedx",
			SpecVersion: "1.5", ComponentCount: len(comps), CreatedAt: at}, comps); err != nil {
			t.Fatal(err)
		}
	}
	empty := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: "empty", Name: "empty", CreatedAt: now}
	for _, a := range []*domain.Application{shop, empty} {
		if err := app.CreateApplication(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	repo, loose := mkAsset(&shop.ID, "github.com/acme/shop-"+uuid.NewString()[:6]), mkAsset(nil, "github.com/acme/loose-"+uuid.NewString()[:6])
	sbom(repo, "main", now.Add(-time.Hour), map[string]string{"pkg:npm/old": "1.0.0", "pkg:npm/older": "1.0.0", "pkg:npm/gone": "1.0.0"}) // replaced below
	sbom(repo, "main", now, map[string]string{"pkg:npm/behind": "1.9.0", "pkg:npm/current": "2.0.0", "pkg:npm/ahead": "3.0.0", "pkg:npm/unknown": "1.0.0"})
	sbom(loose, "main", now, map[string]string{"pkg:npm/behind": "1.10.0"})
	for base, latest := range map[string]string{"pkg:npm/behind": "1.10.0", "pkg:npm/current": "2.0.0", "pkg:npm/ahead": "2.9.0", "pkg:npm/gone": "9.0.0"} {
		if err := sys.SavePackageLatest(ctx, tenant, store.PackageLatest{PurlBase: base, Ecosystem: "npm", LatestVersion: latest, FetchedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	for _, band := range []string{"critical", "high", "high"} {
		key := uuid.NewString()
		if _, err := sys.Pool().Exec(ctx, `INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id,
			title, location, tool_severity, severity, content_hash, risk_score, risk_band, state) VALUES ($1,$2,$3,$4,$5,'sast','semgrep','r','t','{}','high','high',$3,50,$6,'open')`,
			uuid.New(), tenant, key, repo, shop.ID, band); err != nil {
			t.Fatal(err)
		}
	}

	if n, err := app.TakeSnapshots(ctx, tenant, now); err != nil || n != 3 {
		t.Fatalf("rows %d %v, want the tenant's and two applications'", n, err)
	}
	one := func(appID *uuid.UUID, want int) store.TenantSnapshot {
		t.Helper()
		got, err := app.ListSnapshots(ctx, tenant, appID, 0)
		if err != nil || len(got) != want {
			t.Fatalf("%d rows %v, want %d", len(got), err, want)
		}
		return got[0]
	}
	ov, err := app.Overview(ctx, tenant, now.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	// 1.9.0 is behind 1.10.0 (not by text order); the newest SBOM of the track only; the loose asset counts for the tenant.
	if s := one(nil, 1); s.Critical != 1 || s.High != 2 || s.ComponentsTotal != 5 || s.ComponentsOutdated != 1 || s.PostureScore != ov.PostureScore ||
		s.SnapshotDate != now.Format("2006-01-02") {
		t.Errorf("tenant: %+v, overview score %d", s, ov.PostureScore)
	}
	if s := one(&shop.ID, 1); s.Critical != 1 || s.High != 2 || s.ComponentsTotal != 4 || s.ComponentsOutdated != 1 {
		t.Errorf("shop: %+v", s)
	}
	if s := one(&empty.ID, 1); s.Critical+s.High+s.Medium+s.Low+s.ComponentsTotal+s.ComponentsOutdated != 0 {
		t.Errorf("an application with nothing: %+v", s)
	}

	if _, err := sys.Pool().Exec(ctx, `UPDATE finding SET state = 'resolved', resolution = 'fixed', resolved_at = $2 WHERE tenant_id = $1 AND risk_band = 'critical'`, tenant, now); err != nil {
		t.Fatal(err)
	}
	if _, err := app.TakeSnapshots(ctx, tenant, now); err != nil {
		t.Fatal(err)
	}
	if s := one(nil, 1); s.Critical != 0 || s.High != 2 {
		t.Errorf("the second reading of the day must replace the first: %+v", s)
	}
	if _, err := app.TakeSnapshots(ctx, tenant, now.Add(24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if s := one(nil, 2); s.SnapshotDate != now.Add(24*time.Hour).Format("2006-01-02") {
		t.Errorf("the newest day comes first: %+v", s)
	}
	if got, err := app.ListSnapshots(ctx, other, nil, 0); err != nil || len(got) != 0 {
		t.Errorf("another tenant: %d %v", len(got), err)
	}
}
