package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// B4, D176: team, on-call and labels from an Application resource are stored, read back by every application read,
// replaced (not merged) when the resource changes, and shown by the coverage view, which read them as empty before.
func TestApplicationOwnership_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "own-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	id := uuid.New()
	save := func(spec domain.ApplicationSpec) {
		t.Helper()
		app, err := spec.ToApplication(id, tn.ID, "payments")
		if err != nil {
			t.Fatal(err)
		}
		if err := sys.SaveApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	save(domain.ApplicationSpec{DisplayName: "Payments", Team: " payments-team ", OnCall: "pagerduty:payments",
		Labels: map[string]string{"tier": "1", "acme.com/cost-center": "cc-42"}})

	for name, read := range map[string]func() (*domain.Application, error){
		"by id":   func() (*domain.Application, error) { return appStore.GetApplication(ctx, tn.ID, id) },
		"by slug": func() (*domain.Application, error) { return appStore.GetApplicationBySlug(ctx, tn.ID, "payments") },
	} {
		a, err := read()
		if err != nil || a == nil || a.Team != "payments-team" || a.OnCall != "pagerduty:payments" || a.Labels["tier"] != "1" || a.Labels["acme.com/cost-center"] != "cc-42" {
			t.Fatalf("%s: %+v err=%v", name, a, err)
		}
	}
	cov, err := appStore.ListCoverageApplications(ctx, tn.ID)
	if err != nil || len(cov) != 1 || cov[0].Team != "payments-team" || cov[0].OnCall != "pagerduty:payments" || cov[0].Labels["tier"] != "1" {
		t.Fatalf("coverage: %+v err=%v", cov, err)
	}

	// The resource drops a label and the on-call: they are gone, not kept from before.
	save(domain.ApplicationSpec{DisplayName: "Payments", Team: "payments-team", Labels: map[string]string{"tier": "2"}})
	a, err := appStore.GetApplication(ctx, tn.ID, id)
	if err != nil || a.OnCall != "" || len(a.Labels) != 1 || a.Labels["tier"] != "2" {
		t.Fatalf("after the change: %+v err=%v", a, err)
	}
	save(domain.ApplicationSpec{DisplayName: "Payments"})
	if a, _ = appStore.GetApplication(ctx, tn.ID, id); a.Team != "" || a.Labels != nil {
		t.Fatalf("an application that states nothing keeps nothing: %+v", a)
	}
}
