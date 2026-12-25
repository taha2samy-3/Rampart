package store_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

// docs/54 W7, D160: the identity of a component is stored as the SBOM states it and read back by every path that reads
// components (GetSBOM, GetSBOMByID, the inventory). A component whose reader stated none keeps none: NULL, read as empty.
// The tenant's internal packages are stored apart from the rest of the row, so saving the tenant again does not clear them.
func TestComponentIdentityAndInternalPackages_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "ident-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	seedFindings(t, ctx, appStore, tn.ID, 1)
	app, _ := appStore.LookupApplication(ctx, tn.ID, "shop")
	asset, _ := appStore.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")
	run := &domain.IngestRun{ID: uuid.New(), TenantID: tn.ID, ApplicationID: app.ID, AssetID: asset.ID, Track: "default", ScannerFamily: "cyclonedx",
		Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: time.Now().UTC()}
	if err := appStore.CreateIngestRun(ctx, run); err != nil {
		t.Fatal(err)
	}

	sbomID := uuid.New()
	full := domain.SBOMComponent{
		TenantID: tn.ID, SBOMID: sbomID, Ref: "billing", Purl: "pkg:maven/com.acme/billing@2.0.0", PurlBase: "pkg:maven/com.acme/billing",
		Name: "billing", Version: "2.0.0", Licenses: []string{"Apache-2.0"},
		CPE: "cpe:2.3:a:acme:billing:2.0.0:*:*:*:*:*:*:*", Supplier: "Acme Corp", Authors: []string{"Jane Doe", "John Roe"},
		Publisher: "Acme", Copyright: "Copyright 2024 Acme", Type: "library",
		ExternalRefs: []domain.ExternalRef{{Type: "vcs", URL: "https://github.com/acme/billing"}, {Type: "website", URL: "https://acme.example"}},
	}
	bare := domain.SBOMComponent{TenantID: tn.ID, SBOMID: sbomID, Ref: "lodash", Purl: "pkg:npm/lodash@4.17.20", PurlBase: "pkg:npm/lodash", Name: "lodash", Version: "4.17.20"}
	if err := appStore.SaveSBOM(ctx, &domain.SBOM{ID: sbomID, TenantID: tn.ID, AssetID: asset.ID, IngestRunID: run.ID, Format: "cyclonedx",
		ComponentCount: 2, CreatedAt: time.Now().UTC()}, []domain.SBOMComponent{full, bare}); err != nil {
		t.Fatal(err)
	}

	check := func(where string, comps []domain.SBOMComponent) {
		t.Helper()
		byRef := map[string]domain.SBOMComponent{}
		for _, c := range comps {
			byRef[c.Ref] = c
		}
		got := byRef["billing"]
		got.Hashes = nil
		if !reflect.DeepEqual(got, full) {
			t.Errorf("%s: identity\n got %+v\nwant %+v", where, got, full)
		}
		b := byRef["lodash"]
		if b.CPE != "" || b.Supplier != "" || b.Authors != nil || b.Publisher != "" || b.Copyright != "" || b.Type != "" || b.ExternalRefs != nil {
			t.Errorf("%s: a component without identity must read back without it: %+v", where, b)
		}
	}
	_, comps, err := appStore.GetSBOM(ctx, tn.ID, asset.ID)
	if err != nil {
		t.Fatal(err)
	}
	check("GetSBOM", comps)
	_, comps, err = appStore.GetSBOMByID(ctx, tn.ID, sbomID)
	if err != nil {
		t.Fatal(err)
	}
	check("GetSBOMByID", comps)

	// The columns hold NULL, not empty strings, for what the SBOM did not state.
	var nulls int
	tx, err := appStore.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT set_config('app.tenant_id', $1, true)", tn.ID.String()); err != nil {
		t.Fatal(err)
	}
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM sbom_component WHERE sbom_id = $1 AND cpe IS NULL AND supplier IS NULL
		AND authors IS NULL AND publisher IS NULL AND copyright IS NULL AND component_type IS NULL AND external_refs IS NULL`, sbomID).Scan(&nulls); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback(ctx)
	if nulls != 1 {
		t.Errorf("rows with every identity column NULL = %d, want 1 (lodash)", nulls)
	}

	inv, _, err := appStore.ListInventoryComponents(ctx, tn.ID, store.ComponentQuery{Search: "billing", Limit: 10})
	if err != nil || len(inv) != 1 {
		t.Fatalf("inventory: %d %v", len(inv), err)
	}
	if c := inv[0]; c.CPE != full.CPE || c.Supplier != "Acme Corp" || !reflect.DeepEqual(c.Authors, full.Authors) || c.Publisher != "Acme" ||
		c.Copyright != full.Copyright || c.ComponentType != "library" || !reflect.DeepEqual(c.ExternalRefs, full.ExternalRefs) {
		t.Errorf("inventory row: %+v", c)
	}

	// Internal packages: none by default, stored by the operator role, kept when the tenant row is saved again.
	if got, err := appStore.TenantInternalPackages(ctx, tn.ID); err != nil || len(got) != 0 {
		t.Fatalf("default internal packages: %v %v", got, err)
	}
	want := []string{"pkg:maven/com.acme/*", "pkg:npm/@acme/*"}
	if err := sys.SaveTenantInternalPackages(ctx, tn.ID, want); err != nil {
		t.Fatal(err)
	}
	if err := sys.SaveTenant(ctx, domain.Tenant{ID: tn.ID, Slug: tn.Slug, DisplayName: "Renamed"}); err != nil {
		t.Fatal(err)
	}
	if got, err := appStore.TenantInternalPackages(ctx, tn.ID); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("internal packages after the tenant was saved again: %v %v", got, err)
	}
	if err := appStore.SaveTenantInternalPackages(ctx, tn.ID, nil); err == nil {
		t.Error("the application role must not write the tenant row (D4)")
	}
	if err := sys.SaveTenantInternalPackages(ctx, tn.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got, _ := appStore.TenantInternalPackages(ctx, tn.ID); len(got) != 0 {
		t.Errorf("an empty list clears it, got %v", got)
	}
	if _, err := appStore.TenantInternalPackages(ctx, uuid.New()); err == nil {
		t.Error("an unknown tenant is not found, so an analysis cannot treat it as having no internal packages")
	}
}
