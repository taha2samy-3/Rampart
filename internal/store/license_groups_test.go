package store_test

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
)

// D158 on PostgreSQL: the database takes the new kind, a cluster group is seen by every tenant and a tenant's by that
// tenant only, and a refused edit keeps the spec in force.
func TestLicenseGroups_StoredAndListedPerTenant_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	a, b := newAnalyzerTenant(t, ctx, sys), newAnalyzerTenant(t, ctx, sys)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	name := "copyleft-" + uuid.NewString()[:8]
	must(sys.SaveClusterPolicy(ctx, domain.LicenseGroupKind, apply.PolicyObject{Name: name, Spec: []byte(`{"licenses":["GPL-3.0-only"]}`), Generation: 1}))
	must(sys.SaveTenantPolicy(ctx, a, domain.LicenseGroupKind, apply.PolicyObject{Namespace: "a-ns", Name: "mine", Spec: []byte(`{"licenses":["MIT"]}`), Generation: 1}))
	// an edit that is refused keeps the spec in force
	must(sys.SaveTenantPolicy(ctx, a, domain.LicenseGroupKind, apply.PolicyObject{Namespace: "a-ns", Name: "mine", Spec: []byte(`{"licenses":["GPLv3"]}`), Error: "not SPDX licence ids: GPLv3", Generation: 2}))

	find := func(list []domain.StoredLicenseGroup, key string) *domain.StoredLicenseGroup {
		for i := range list {
			if list[i].Key() == key {
				return &list[i]
			}
		}
		return nil
	}
	listA, err := appStore.ListLicenseGroups(ctx, a)
	must(err)
	if find(listA, name) == nil {
		t.Fatalf("tenant a should see the cluster group: %+v", listA)
	}
	mine := find(listA, "a-ns/mine")
	if mine == nil || !mine.InForce || mine.Error == "" || string(mine.Spec) == `{"licenses":["GPLv3"]}` {
		t.Fatalf("a refused edit keeps the valid spec in force and shows the reason: %+v", mine)
	}
	inForce := domain.LicenseGroupsInForce(listA)
	for _, g := range inForce {
		if g.Key == "a-ns/mine" && !reflect.DeepEqual(g.Licenses, []string{"MIT"}) {
			t.Errorf("the spec in force is the last valid one: %+v", g)
		}
	}

	listB, err := appStore.ListLicenseGroups(ctx, b)
	must(err)
	if find(listB, "a-ns/mine") != nil || find(listB, name) == nil {
		t.Fatalf("tenant b sees the cluster group and not a's: %+v", listB)
	}

	must(sys.DeleteClusterPolicy(ctx, domain.LicenseGroupKind, name))
	must(sys.DeleteTenantPolicy(ctx, a, domain.LicenseGroupKind, "a-ns", "mine"))
	listA, err = appStore.ListLicenseGroups(ctx, a)
	must(err)
	if find(listA, name) != nil || find(listA, "a-ns/mine") != nil {
		t.Fatalf("removed groups are gone: %+v", listA)
	}
}

// D158 on PostgreSQL: storing an SBOM keeps the raw licence strings and writes their SPDX reading beside them.
func TestSaveSBOM_WritesLicenceExpressionAndIDs_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "lic-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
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
	comps := []domain.SBOMComponent{
		{TenantID: tn.ID, SBOMID: sbomID, Ref: "a", Purl: "pkg:npm/a@1", PurlBase: "pkg:npm/a", Name: "a", Version: "1", Licenses: []string{"MIT OR Apache-2.0"}},
		{TenantID: tn.ID, SBOMID: sbomID, Ref: "b", Purl: "pkg:maven/b/b@1", PurlBase: "pkg:maven/b/b", Name: "b", Version: "1", Licenses: []string{"The Apache Software License, Version 2.0"}},
		{TenantID: tn.ID, SBOMID: sbomID, Ref: "c", Purl: "pkg:npm/c@1", PurlBase: "pkg:npm/c", Name: "c", Version: "1", Licenses: []string{"MIT", "Custom EULA"}},
		{TenantID: tn.ID, SBOMID: sbomID, Ref: "d", Purl: "pkg:npm/d@1", PurlBase: "pkg:npm/d", Name: "d", Version: "1"},
	}
	if err := appStore.SaveSBOM(ctx, &domain.SBOM{ID: sbomID, TenantID: tn.ID, AssetID: asset.ID, IngestRunID: run.ID, Format: "cyclonedx", SpecVersion: "1.5",
		ComponentCount: len(comps), CreatedAt: time.Now().UTC()}, comps); err != nil {
		t.Fatal(err)
	}
	type row struct {
		raw  []string
		expr *string
		ids  []string
	}
	got := map[string]row{}
	rows, err := sys.Pool().Query(ctx, `SELECT ref, licenses, license_expression, license_ids FROM sbom_component WHERE sbom_id = $1`, sbomID)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var ref string
		var r row
		if err := rows.Scan(&ref, &r.raw, &r.expr, &r.ids); err != nil {
			t.Fatal(err)
		}
		got[ref] = r
	}
	rows.Close()
	str := func(p *string) string {
		if p == nil {
			return "<null>"
		}
		return *p
	}
	if r := got["a"]; str(r.expr) != "MIT OR Apache-2.0" || !reflect.DeepEqual(r.ids, []string{"Apache-2.0", "MIT"}) || r.raw[0] != "MIT OR Apache-2.0" {
		t.Errorf("a: %q %q %q", r.raw, str(r.expr), r.ids)
	}
	if r := got["b"]; str(r.expr) != "Apache-2.0" || r.raw[0] != "The Apache Software License, Version 2.0" {
		t.Errorf("b keeps the raw string and maps it: %q %q", r.raw, str(r.expr))
	}
	if r := got["c"]; r.expr != nil || !reflect.DeepEqual(r.ids, []string{"MIT"}) {
		t.Errorf("c is partly recognised: no expression, the ids it names: %q %q", str(r.expr), r.ids)
	}
	if r := got["d"]; r.expr != nil || len(r.ids) != 0 {
		t.Errorf("d has no licence: %q %q", str(r.expr), r.ids)
	}
}
