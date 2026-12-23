package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
)

func TestParityStores_MetadataSnapshotsAndRepoBranch_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)

	tnA := &domain.Tenant{ID: uuid.New(), Slug: "par-a-" + uuid.NewString()[:8], DisplayName: "Tenant A", CreatedAt: time.Now().UTC()}
	tnB := &domain.Tenant{ID: uuid.New(), Slug: "par-b-" + uuid.NewString()[:8], DisplayName: "Tenant B", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tnA); err != nil {
		t.Fatal(err)
	}
	if err := sys.CreateTenant(ctx, tnB); err != nil {
		t.Fatal(err)
	}

	// W8: TenantSnapshot with RLS isolation
	if err := appStore.SaveSnapshot(ctx, store.TenantSnapshot{
		TenantID: tnA.ID, SnapshotDate: time.Now().UTC().Format("2006-01-02"), Critical: 2, High: 5, PostureScore: 720, ComponentsTotal: 40, ComponentsOutdated: 6,
	}); err != nil {
		t.Fatalf("SaveSnapshot: %v", err)
	}
	snapsA, err := appStore.ListSnapshots(ctx, tnA.ID, nil, 10)
	if err != nil || len(snapsA) != 1 || snapsA[0].PostureScore != 720 || snapsA[0].ComponentsOutdated != 6 {
		t.Fatalf("ListSnapshots A: %+v err=%v", snapsA, err)
	}
	snapsB, err := appStore.ListSnapshots(ctx, tnB.ID, nil, 10)
	if err != nil || len(snapsB) != 0 {
		t.Fatalf("RLS broken on tenant_snapshot: %+v err=%v", snapsB, err)
	}
}
