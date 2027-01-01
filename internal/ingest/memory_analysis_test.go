package ingest

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

func TestLastRunByParser_OutOfOrderFinish(t *testing.T) {
	st := NewMemoryStore()
	tenantID := uuid.New()
	t0 := time.Date(2027, 1, 1, 10, 0, 0, 0, time.UTC)
	earlierFinish := t0.Add(2 * time.Minute)
	laterFinish := t0.Add(15 * time.Minute)

	// Older run finishes AFTER the newer run.
	older := &domain.IngestRun{
		ID: uuid.New(), TenantID: tenantID, Format: "sarif", Status: domain.RunCompleted,
		CreatedAt: t0, FinishedAt: &laterFinish,
	}
	newer := &domain.IngestRun{
		ID: uuid.New(), TenantID: tenantID, Format: "sarif", Status: domain.RunCompleted,
		CreatedAt: t0.Add(5 * time.Minute), FinishedAt: &earlierFinish,
	}
	// Completed run with unset FinishedAt falls back to CreatedAt.
	fallbackAt := t0.Add(1 * time.Minute)
	fallback := &domain.IngestRun{
		ID: uuid.New(), TenantID: tenantID, Format: "trivy", Status: domain.RunCompleted,
		CreatedAt: fallbackAt,
	}
	for _, r := range []*domain.IngestRun{older, newer, fallback} {
		if err := st.CreateIngestRun(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}

	got, err := st.LastRunByParser(context.Background(), tenantID)
	if err != nil {
		t.Fatal(err)
	}
	if s := got["sarif"]; s.RunID != newer.ID || s.LastSuccess == nil || !s.LastSuccess.Equal(laterFinish) {
		t.Fatalf("sarif: want latest RunID=%s and LastSuccess=%s, got %+v", newer.ID, laterFinish, s)
	}
	if tr := got["trivy"]; tr.LastSuccess == nil || !tr.LastSuccess.Equal(fallbackAt) {
		t.Fatalf("trivy fallback: want LastSuccess=%s, got %+v", fallbackAt, tr)
	}
}
