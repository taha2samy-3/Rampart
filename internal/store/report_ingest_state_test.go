package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// D177: the server's state for a ReportIngest is per tenant (RLS), replaced on each save, and removed with the resource.
func TestReportIngestState_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	a := &domain.Tenant{ID: uuid.New(), Slug: "ri-a-" + uuid.NewString()[:8], DisplayName: "A", CreatedAt: time.Now().UTC()}
	b := &domain.Tenant{ID: uuid.New(), Slug: "ri-b-" + uuid.NewString()[:8], DisplayName: "B", CreatedAt: time.Now().UTC()}
	for _, x := range []*domain.Tenant{a, b} {
		if err := sys.CreateTenant(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if err := sys.SaveReportIngestState(ctx, a.ID, domain.ReportIngestState{Namespace: "team", Name: "nightly", UploadKey: "k1",
		Reason: "ObjectNotFound", Message: "not yet"}); err != nil {
		t.Fatal(err)
	}
	run := uuid.New()
	if err := sys.SaveReportIngestState(ctx, a.ID, domain.ReportIngestState{Namespace: "team", Name: "nightly", UploadKey: "k1", IngestRunID: &run}); err != nil {
		t.Fatal(err)
	}
	got, err := appStore.GetReportIngestState(ctx, a.ID, "team", "nightly")
	if err != nil || got == nil || got.IngestRunID == nil || *got.IngestRunID != run || got.Reason != "" || got.UpdatedAt.IsZero() {
		t.Fatalf("read back: %+v %v", got, err)
	}
	if other, err := appStore.GetReportIngestState(ctx, b.ID, "team", "nightly"); err != nil || other != nil {
		t.Fatalf("another tenant must not see it (RLS): %+v %v", other, err)
	}
	// The list has the status of the run, and none once the run is gone.
	list, err := appStore.ListReportIngestStates(ctx, a.ID)
	if err != nil || len(list) != 1 || list[0].Name != "nightly" || list[0].IngestRunID == nil || *list[0].IngestRunID != run || list[0].RunStatus != "" {
		t.Fatalf("a run that is not there: %+v %v", list, err)
	}
	app := &domain.Application{ID: uuid.New(), TenantID: a.ID, Slug: "shop", Name: "Shop", BusinessCriticality: "high", Lifecycle: "production", CreatedAt: time.Now().UTC()}
	if err := appStore.CreateApplication(ctx, app); err != nil {
		t.Fatal(err)
	}
	asset := &domain.Asset{ID: uuid.New(), TenantID: a.ID, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/shop", Active: true, FirstSeen: time.Now().UTC(), LastSeen: time.Now().UTC()}
	if err := appStore.CreateAsset(ctx, asset); err != nil {
		t.Fatal(err)
	}
	if err := appStore.CreateIngestRun(ctx, &domain.IngestRun{ID: run, TenantID: a.ID, ApplicationID: app.ID, AssetID: asset.ID, Track: "main", ScannerFamily: "sarif", Format: "sarif", Status: domain.RunFailed, CreatedAt: time.Now().UTC()}); err != nil {
		t.Fatal(err)
	}
	if list, err = appStore.ListReportIngestStates(ctx, a.ID); err != nil || len(list) != 1 || list[0].RunStatus != domain.RunFailed {
		t.Fatalf("the status of the run: %+v %v", list, err)
	}
	if other, err := appStore.ListReportIngestStates(ctx, b.ID); err != nil || len(other) != 0 {
		t.Fatalf("another tenant must not list it (RLS): %+v %v", other, err)
	}

	// The application of an asset, for whoever may act on that application only (D249).
	if got, err := appStore.AssetApplication(ctx, a.ID, asset.ID); err != nil || got == nil || *got != app.ID {
		t.Fatalf("application of the asset: %v %v", got, err)
	}
	for _, q := range [][2]uuid.UUID{{b.ID, asset.ID}, {a.ID, uuid.New()}} {
		if got, err := appStore.AssetApplication(ctx, q[0], q[1]); err != nil || got != nil {
			t.Fatalf("another tenant, or no such asset: %v %v", got, err)
		}
	}
	if err := appStore.DeleteReportIngestState(ctx, a.ID, "team", "nightly"); err != nil {
		t.Fatal(err)
	}
	if got, _ := appStore.GetReportIngestState(ctx, a.ID, "team", "nightly"); got != nil {
		t.Fatalf("deleted: %+v", got)
	}
}
