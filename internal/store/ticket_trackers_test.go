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

	if err := appStore.DeleteTicketTracker(ctx, tnA.ID, "acme-ns", "jira-prod"); err != nil {
		t.Fatalf("DeleteTicketTracker: %v", err)
	}
	gotAfter, err := appStore.GetTicketTracker(ctx, tnA.ID, "acme-ns", "jira-prod")
	if err != nil || gotAfter != nil {
		t.Fatalf("expected nil after delete, got=%+v err=%v", gotAfter, err)
	}
}
