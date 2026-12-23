package query_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

type snapshotStore struct {
	*ingest.MemoryStore
	broken uuid.UUID
	taken  []uuid.UUID
	at     time.Time
}

func (s *snapshotStore) TakeSnapshots(_ context.Context, t uuid.UUID, now time.Time) (int, error) {
	if t == s.broken {
		return 1, errors.New("no connection")
	}
	s.taken, s.at = append(s.taken, t), now
	return 3, nil
}

// D201: every tenant's counts are taken; one tenant's failure does not stop the next, and a store without the table
// takes none.
func TestSnapshotPosture(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 12, 23, 1, 0, 0, 0, time.UTC)
	a, broken, c := uuid.New(), uuid.New(), uuid.New()
	st := &snapshotStore{MemoryStore: ingest.NewMemoryStore(), broken: broken}
	if n := query.NewAPI(st, enrich.NewFeedStore()).SnapshotPosture(context.Background(), []uuid.UUID{a, broken, c}, now, log); n != 7 {
		t.Errorf("rows %d, want 7 (3 + the one kept before the failure + 3)", n)
	}
	if len(st.taken) != 2 || st.taken[0] != a || st.taken[1] != c || !st.at.Equal(now) {
		t.Errorf("tenants %v at %v", st.taken, st.at)
	}
	if n := query.NewAPI(ingest.NewMemoryStore(), enrich.NewFeedStore()).SnapshotPosture(context.Background(), []uuid.UUID{a}, now, log); n != 0 {
		t.Errorf("a store without snapshots wrote %d", n)
	}
}
