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
	if err := appStore.DeleteReportIngestState(ctx, a.ID, "team", "nightly"); err != nil {
		t.Fatal(err)
	}
	if got, _ := appStore.GetReportIngestState(ctx, a.ID, "team", "nightly"); got != nil {
		t.Fatalf("deleted: %+v", got)
	}
}
