package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// D236: the collector's memory. The system role reads it for the whole cluster, a tenant only its own; the status of a source is of no tenant.
func TestClusterScanSources_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	source := "tools-" + uuid.NewString()[:8]
	const resource = "vulnerabilityreports.reports.example.com"
	state := func(slug string) domain.ClusterReportState {
		tn := &domain.Tenant{ID: uuid.New(), Slug: slug + "-" + uuid.NewString()[:8], DisplayName: slug, CreatedAt: time.Now().UTC()}
		if err := sys.CreateTenant(ctx, tn); err != nil {
			t.Fatal(err)
		}
		w := domain.Workload{Cluster: "prod", Namespace: slug, APIVersion: "apps/v1", Kind: "Deployment", Name: "web"}
		asset := &domain.Asset{ID: uuid.New(), TenantID: tn.ID, Type: domain.AssetWorkload, Key: w.Key(), DisplayName: w.Key(), Active: true}
		if err := app.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		st := domain.ClusterReportState{TenantID: tn.ID, Source: source, Resource: resource, Workload: w, Digest: "d1", Reports: 2, ContentSHA: "c1", AssetID: asset.ID}
		if err := sys.SaveClusterReportState(ctx, st); err != nil {
			t.Fatal(err)
		}
		return st
	}
	a, b := state("a"), state("b")
	list := func() map[uuid.UUID]domain.ClusterReportState {
		t.Helper()
		got, err := sys.ListClusterReportStates(ctx, source, resource)
		if err != nil {
			t.Fatal(err)
		}
		out := map[uuid.UUID]domain.ClusterReportState{}
		for _, st := range got {
			out[st.TenantID] = st
		}
		return out
	}
	if got := list(); len(got) != 2 || got[a.TenantID].Workload != a.Workload || got[b.TenantID].Workload != b.Workload || got[a.TenantID].FewerSince != nil || got[a.TenantID].RunID != nil {
		t.Fatalf("the states of both tenants: %+v", got)
	}
	since, run := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), uuid.New()
	a.Digest, a.Reports, a.ContentSHA, a.FewerSince, a.RunID = "d2", 1, "c2", &since, &run
	if err := sys.SaveClusterReportState(ctx, a); err != nil {
		t.Fatal(err)
	}
	got := list()[a.TenantID]
	if got.Digest != "d2" || got.Reports != 1 || got.ContentSHA != "c2" || got.FewerSince == nil || !got.FewerSince.Equal(since) || got.RunID == nil || *got.RunID != run || got.UpdatedAt.IsZero() {
		t.Fatalf("saved again: %+v", got)
	}
	if other, err := sys.ListClusterReportStates(ctx, source, "auditreports.reports.example.com"); err != nil || len(other) != 0 {
		t.Fatalf("of another resource: %v %v", other, err)
	}
	if none, err := app.ListClusterReportStates(ctx, source, resource); err != nil || len(none) != 0 {
		t.Fatalf("the role of the tenants reads no state without a tenant: %v %v", none, err)
	}
	counts, err := app.ClusterReportCounts(ctx, b.TenantID)
	if err != nil || len(counts) != 1 || counts[0].Source != source || counts[0].Cluster != "prod" || counts[0].Resource != resource || counts[0].Workloads != 1 || counts[0].Reports != 2 || counts[0].ReadAt.IsZero() {
		t.Fatalf("the tenant's own: %+v %v", counts, err)
	}
	if err := sys.DeleteClusterReportState(ctx, a); err != nil {
		t.Fatal(err)
	}
	if got := list(); len(got) != 1 || got[b.TenantID].Digest != "d1" {
		t.Fatalf("one is deleted, the other tenant's is not: %+v", got)
	}

	// A closed asset is not counted, and comes back.
	for _, active := range []bool{false, true} {
		if err := app.SetAssetActive(ctx, b.TenantID, b.AssetID, active); err != nil {
			t.Fatal(err)
		}
		if err := app.SetAssetActive(ctx, a.TenantID, b.AssetID, !active); err != nil { // another tenant changes nothing
			t.Fatal(err)
		}
		if as, err := app.LookupAsset(ctx, b.TenantID, domain.AssetWorkload, b.Workload.Key()); err != nil || as.Active != active {
			t.Fatalf("active %v: %+v %v", active, as, err)
		}
	}

	status := func() *domain.ClusterScanSourceStatus {
		t.Helper()
		all, err := sys.ListClusterScanSourceStatus(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, st := range all {
			if st.Name == source {
				return &st
			}
		}
		return nil
	}
	want := domain.ClusterScanSourceStatus{Name: source, Cluster: "prod", Identity: "uid", CheckedAt: since, Resources: []domain.ClusterResourceStatus{{Resource: resource, Parser: "tool", Reports: 3}}}
	for _, reason := range []string{"", "Forbidden"} {
		want.Reason = reason
		if err := sys.SaveClusterScanSourceStatus(ctx, want); err != nil {
			t.Fatal(err)
		}
		if st := status(); st == nil || st.Reason != reason || st.Identity != "uid" || !st.CheckedAt.Equal(since) || len(st.Resources) != 1 || st.Resources[0].Reports != 3 {
			t.Fatalf("the status: %+v", st)
		}
	}
	if err := app.SaveClusterScanSourceStatus(ctx, want); err == nil {
		t.Error("the role of the tenants may write what is of the whole cluster")
	}
	if err := sys.DeleteClusterScanSourceStatus(ctx, source); err != nil {
		t.Fatal(err)
	}
	if st := status(); st != nil {
		t.Fatalf("deleted: %+v", st)
	}
}
