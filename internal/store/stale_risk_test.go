package store_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// A score that was computed from an older state of a finding is not stored, the others of the batch are, and the caller is told.
func TestUpdateFindingRisk_OneThatChangedMeanwhile(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "sr-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	seedFindings(t, ctx, app, tn.ID, 3) // the first of them is fixed
	fs, err := app.ListActiveFindings(ctx, tn.ID, uuid.Nil, 10)
	if err != nil || len(fs) != 2 {
		t.Fatalf("%d findings, %v", len(fs), err)
	}
	fs[0].Version--
	for _, f := range fs {
		f.RiskScore = 77
	}
	if err := app.UpdateFindingRisk(ctx, tn.ID, fs); !errors.Is(err, domain.ErrStaleFindings) {
		t.Fatalf("%v", err)
	}
	for i, want := range []bool{false, true} {
		got, _, err := app.GetFinding(ctx, tn.ID, fs[i].ID)
		if err != nil || (got.RiskScore == 77) != want {
			t.Errorf("finding %d: %v %v", i, got.RiskScore, err)
		}
	}
}
