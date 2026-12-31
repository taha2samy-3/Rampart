package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

func TestTicketTrackerStore_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)

	tnA := &domain.Tenant{ID: uuid.New(), Slug: "tt-a-" + uuid.NewString()[:8], DisplayName: "Tenant A", CreatedAt: time.Now().UTC()}
	tnB := &domain.Tenant{ID: uuid.New(), Slug: "tt-b-" + uuid.NewString()[:8], DisplayName: "Tenant B", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tnA); err != nil {
		t.Fatal(err)
	}
	if err := sys.CreateTenant(ctx, tnB); err != nil {
		t.Fatal(err)
	}

	tt := domain.TicketTracker{
		TenantID:   tnA.ID,
		Namespace:  "acme-ns",
		Name:       "jira-prod",
		Generation: 1,
		Enabled:    true,
		Spec: domain.TicketTrackerSpec{
			TrackerRef:     domain.ExternalTrackerRef{Scope: "cluster", Name: "jira-container"},
			DefaultProject: "SEC",
			Ticketing:      &domain.ConnectorTicketingPolicy{OnCritical: true, MinBand: "high", MaxPerHour: 30},
		},
		Status: domain.ConnectorStatus{
			Conditions: []domain.ConnectorCondition{{Type: "Ready", Status: "True", Reason: "Reconciled"}},
		},
	}
	if err := appStore.SaveTicketTracker(ctx, tt); err != nil {
		t.Fatalf("SaveTicketTracker: %v", err)
	}

	listA, err := appStore.ListTicketTrackers(ctx, tnA.ID)
	if err != nil || len(listA) != 1 || listA[0].Name != "jira-prod" || !listA[0].Spec.Ticketing.OnCritical {
		t.Fatalf("ListTicketTrackers A: len=%d err=%v", len(listA), err)
	}
	listB, err := appStore.ListTicketTrackers(ctx, tnB.ID)
	if err != nil || len(listB) != 0 {
		t.Fatalf("RLS isolation broken: tenantB saw %d ticket trackers (err=%v)", len(listB), err)
	}

	got, err := appStore.GetTicketTracker(ctx, tnA.ID, "acme-ns", "jira-prod")
	if err != nil || got == nil || got.Spec.DefaultProject != "SEC" {
		t.Fatalf("GetTicketTracker: got=%+v err=%v", got, err)
	}

	// The operator saves it every minute, to have its secrets read again. The same once more is no change (D289), and each change is one.
	save := func(what string, changes bool) {
		t.Helper()
		if err := appStore.SaveTicketTracker(ctx, tt); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		now, err := appStore.GetTicketTracker(ctx, tnA.ID, "acme-ns", "jira-prod")
		if err != nil || now == nil || now.ID != got.ID || now.UpdatedAt.Equal(got.UpdatedAt) == changes {
			t.Fatalf("%s: before %+v, now %+v, error %v", what, got, now, err)
		}
		got = now
	}
	save("nothing is new", false)
	tt.Generation = 2
	save("another generation", true)
	tt.Enabled = false
	save("switched off", true)
	tt.Spec.DefaultProject = "PAY"
	save("another project", true)
	tt.Status.Conditions[0].Status = "False"
	save("another condition", true)
	save("nothing is new again", false)
	if got.Generation != 2 || got.Enabled || got.Spec.DefaultProject != "PAY" || got.Status.Conditions[0].Status != "False" {
		t.Fatalf("every change is kept: %+v", got)
	}

	if err := appStore.DeleteTicketTracker(ctx, tnA.ID, "acme-ns", "jira-prod"); err != nil {
		t.Fatalf("DeleteTicketTracker: %v", err)
	}
	gotAfter, err := appStore.GetTicketTracker(ctx, tnA.ID, "acme-ns", "jira-prod")
	if err != nil || gotAfter != nil {
		t.Fatalf("expected nil after delete, got=%+v err=%v", gotAfter, err)
	}
}
