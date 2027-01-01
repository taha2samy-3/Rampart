package query

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// SnapshotCompliance keeps today's reading of every framework of every tenant (D102), so a later question about a
// past day ("what did 6.3.3 read on 30 June?") has the answer that was shown then, not one recomputed from data
// that has since changed. A reading taken twice the same day replaces the first.
func (a *API) SnapshotCompliance(ctx context.Context, tenantIDs []uuid.UUID, now time.Time, log *slog.Logger) (kept int) {
	rd, ok := a.store.(store.ComplianceReader)
	if !ok {
		return 0
	}
	for _, t := range tenantIDs {
		fws, _, err := a.frameworks(ctx, t)
		if err != nil {
			log.Warn("compliance snapshot: listing frameworks failed", "tenant", t, "error", err)
			schedule.FailFor(ctx, t, err)
			continue
		}
		for _, fw := range fws {
			res, err := a.evaluate(ctx, t, fw, nil, now)
			if err != nil {
				log.Warn("compliance snapshot: evaluation failed", "tenant", t, "framework", fw.ID, "error", err)
				schedule.FailFor(ctx, t, err)
				continue
			}
			raw, err := json.Marshal(res)
			if err != nil {
				continue
			}
			if err := rd.SaveComplianceSnapshot(ctx, t, fw.ID, now, raw); err != nil {
				log.Warn("compliance snapshot: saving failed", "tenant", t, "framework", fw.ID, "error", err)
				schedule.FailFor(ctx, t, err)
				continue
			}
			kept++
		}
	}
	return kept
}

// SnapshotPosture keeps today's counts of every tenant and its applications (docs/54 W8, D201). One tenant's failure
// is logged and the rest go on.
func (a *API) SnapshotPosture(ctx context.Context, tenantIDs []uuid.UUID, now time.Time, log *slog.Logger) (kept int) {
	st, ok := a.store.(store.SnapshotTaker)
	if !ok {
		return 0
	}
	for _, t := range tenantIDs {
		n, err := st.TakeSnapshots(ctx, t, now)
		kept += n
		if err != nil {
			log.Warn("posture snapshot failed", "tenant", t, "error", err)
			schedule.FailFor(ctx, t, err)
		}
	}
	return kept
}

// RunComplianceSnapshots takes the compliance readings and the posture counts now and then every interval. One replica
// takes them at a time: lock (rampart_system) holds a session advisory lock for the length of a round. tenants lists
// every tenant.
func (a *API) RunComplianceSnapshots(ctx context.Context, tenants func(context.Context) ([]uuid.UUID, error), lock *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	t := schedule.Task{ID: schedule.Compliance, Lock: 0x52414d50_434f4d50, Every: interval, Pool: lock, Log: log} // "RAMPCOMP"
	t.Loop(ctx, func(ctx context.Context) {
		ids, err := tenants(ctx)
		if err != nil {
			log.Warn("compliance snapshot: listing tenants failed", "error", err)
			schedule.Fail(ctx, err)
			return
		}
		if n := a.SnapshotCompliance(ctx, ids, time.Now().UTC(), log); n > 0 {
			log.Info("compliance readings kept", "readings", n)
		}
		if n := a.SnapshotPosture(ctx, ids, time.Now().UTC(), log); n > 0 {
			log.Info("posture snapshots kept", "rows", n)
		}
	})
}
