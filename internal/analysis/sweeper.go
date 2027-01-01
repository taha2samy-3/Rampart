package analysis

import (
	"context"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/schedule"
)

// SweepInterval is how often the sweep looks for analyses that are due: Dependency-Track's scheduled task runs every minute.
const SweepInterval = time.Minute

// RunSweeper queues the analyses that are due every interval until ctx ends. The service must read across tenants, so it is built on the system
// database role. One replica works at a time: the sweep takes a PostgreSQL advisory lock on pool, and without a pool (a single process) it
// does not lock.
func RunSweeper(ctx context.Context, svc *Service, pool *pgxpool.Pool, interval time.Duration, log *slog.Logger) {
	if log == nil {
		log = slog.Default()
	}
	t := schedule.Task{ID: schedule.Analyses, Lock: 0x52414d50_414e4c5a, Every: interval, Pool: pool, Log: log} // "RAMPANLZ"
	t.Loop(ctx, func(ctx context.Context) {
		n, err := svc.Sweep(ctx)
		switch {
		case err != nil:
			log.Warn("analysis sweep failed", "error", err)
			schedule.Fail(ctx, err)
		case n > 0:
			log.Info("analyses queued by the sweep", "count", n)
		}
	})
}
