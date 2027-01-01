package enrich

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrSyncBusy is returned when a feed sync is already running (on this or another replica).
var ErrSyncBusy = errors.New("a feed sync is already running")

// ErrFeedOff is returned when the feed asked for is not run by this server's configuration (NVD switched off, OSV with
// no ecosystem chosen): a click would mark it "syncing" and then do nothing.
var ErrFeedOff = errors.New("this feed is switched off in the server's configuration")

// OnDemand runs a feed sync when someone asks for it on the feeds page. The query API runs as rampart_app, which
// cannot write the global tables (D19), so the sync must run with the system pool, under the same advisory lock as
// the scheduler: two syncs never run at once, and the one asked for does the same work as the scheduled one.
type OnDemand struct {
	base context.Context // the server's: a sync does not outlive it, and is not tied to the request that asked
	pool *pgxpool.Pool
	cfg  FeedConfig
	log  *slog.Logger
}

// NewOnDemand takes the server's context, the system pool and the same configuration as the scheduler.
func NewOnDemand(base context.Context, pool *pgxpool.Pool, cfg FeedConfig, log *slog.Logger) *OnDemand {
	cfg.defaults()
	return &OnDemand{base: base, pool: pool, cfg: cfg, log: log}
}

// runs reports whether a round would run the feed: under the server's configuration with the ClusterFeed in force
// applied to it, as the round itself does. (The ecosystems of OSV and the egress rule can come from the resource, so
// the configuration alone does not say.)
func (o *OnDemand) runs(ctx context.Context, feed string) bool {
	cfg := o.cfg
	if cfg.Mirror != nil {
		if m, err := cfg.Mirror(ctx); err == nil {
			cfg.applyMirror(m, o.log)
		}
	}
	switch feed {
	case "nvd":
		return !cfg.NVDDisabled
	case "osv":
		return len(cfg.OSVEcosystems) > 0
	}
	return true
}

// Why says why the server's configuration does not run a feed, or "" when it does. The reasons the ClusterFeed gives
// (a switch, an egress rule) are the caller's to know; these are the two only the server's configuration decides.
func (o *OnDemand) Why(ctx context.Context, feed string) string {
	cfg := o.cfg
	if cfg.Mirror != nil {
		if m, err := cfg.Mirror(ctx); err == nil {
			cfg.applyMirror(m, o.log)
		}
	}
	switch feed {
	case "nvd":
		if cfg.NVDDisabled {
			return FeedOffServerConfig
		}
	case "osv":
		if len(cfg.OSVEcosystems) == 0 {
			return FeedOffNoEcosystem
		}
	}
	return ""
}

// Ecosystems are the OSV ecosystems that a round reads: the ClusterFeed's, or else the server's own.
func (o *OnDemand) Ecosystems(ctx context.Context) []string {
	cfg := o.cfg
	if cfg.Mirror != nil {
		if m, err := cfg.Mirror(ctx); err == nil {
			cfg.applyMirror(m, o.log)
		}
	}
	return cfg.OSVEcosystems
}

// Schedule says how often a feed is synced, and how soon one that failed is tried again: the scheduler's own times.
func (o *OnDemand) Schedule() (every, retry time.Duration) { return o.cfg.Interval, o.cfg.checkEvery() }

// The reasons a feed is not run, as the API and the Feeds page name them.
const (
	FeedOffSwitched     = "switched_off"    // the ClusterFeed says enabled: false
	FeedOffEgress       = "egress_denied"   // egress is deny and the feed has no mirror address
	FeedOffNoEcosystem  = "no_ecosystem"    // OSV is large and runs only for the ecosystems named
	FeedOffServerConfig = "server_disabled" // switched off in the server's configuration (feeds.nvdDisabled)
)

// Start marks the feeds as syncing, before it returns, so the page sees the state at once, and runs the sync in the
// background. feed is one feed's name, or empty for those of names; a feed that is in neither is not synced.
func (o *OnDemand) Start(ctx context.Context, feed string, names []string) error {
	if feed != "" {
		if !o.runs(ctx, feed) {
			return ErrFeedOff
		}
		names = []string{feed}
	} else {
		run := []string{} // not nil: when none runs, none is synced
		for _, n := range names {
			if o.runs(ctx, n) {
				run = append(run, n)
			}
		}
		names = run
	}
	conn, err := o.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, FeedLock).Scan(&got); err != nil || !got {
		conn.Release()
		if err != nil {
			return err
		}
		return ErrSyncBusy
	}
	syncer := NewFeedSyncer(o.pool)
	syncer.clearStaleSyncing(ctx) // the lock is ours: whatever still says syncing is left over
	if err := syncer.markSyncing(ctx, names); err != nil {
		unlockAndRelease(o.base, conn, FeedLock)
		return fmt.Errorf("marking the feeds as syncing: %w", err)
	}
	cfg := o.cfg
	cfg.Only = feed
	if feed == "" {
		cfg.among = names
	}
	go func() {
		bg, cancel := context.WithTimeout(o.base, onDemandRoundTimeout)
		defer cancel()
		// What follows must run when the sync itself ran out of time, so it has a context of its own.
		defer func() {
			if r := recover(); r != nil {
				o.log.Error("feed sync (on demand) panicked", "panic", r)
			}
			cctx, ccancel := context.WithTimeout(context.WithoutCancel(o.base), 30*time.Second)
			defer ccancel()
			// A feed asked for that no step ran, or one cut off, must not stay "syncing".
			if o.base.Err() != nil {
				syncer.clearStaleSyncing(cctx) // the server stops: the feeds that were waiting are what they were
			}
			syncer.clearSyncing(cctx, names)
			unlockAndRelease(cctx, conn, FeedLock)
		}()
		if err := syncer.SyncAll(bg, cfg, o.log); err != nil {
			o.log.Warn("feed sync (on demand) finished with errors", "feed", feed, "error", err)
		}
		if cfg.OnSynced != nil && syncer.ranFeeds() > 0 {
			sctx, scancel := context.WithTimeout(context.WithoutCancel(o.base), 2*time.Minute)
			cfg.OnSynced(sctx)
			scancel()
		}
	}()
	return nil
}

// markSyncing puts the feeds in the queue of a round, in the order they run. The error of a feed's last sync stays until
// this one ends: a round that is cut off before it reaches the feed has changed nothing about it.
func (s *FeedSyncer) markSyncing(ctx context.Context, feeds []string) error {
	if len(feeds) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, `
		INSERT INTO feed_state (feed, status, queue_position)
		SELECT f, 'queued', n FROM unnest($1::text[]) WITH ORDINALITY AS q(f, n)
		ON CONFLICT (feed) DO UPDATE SET status = 'queued', queue_position = EXCLUDED.queue_position`, runOrder(feeds))
	return err
}

// runOrder is the order a round runs these feeds in: as they are listed, and NVD last. Without an API key it is by far
// the slowest, and the others should not wait behind it.
func runOrder(feeds []string) []string {
	out := make([]string, 0, len(feeds))
	nvd := false
	for _, f := range feeds {
		if f == "nvd" {
			nvd = true
			continue
		}
		out = append(out, f)
	}
	if nvd {
		out = append(out, "nvd")
	}
	return out
}

// onDemandRoundTimeout bounds a whole round asked for on the page. Each feed has its own deadline inside it (FeedConfig.StepTimeout); this is
// only the most the round may take altogether (eight feeds, the slow ones last).
const onDemandRoundTimeout = 4 * time.Hour

// markRunning says which feed the round is working on: the feeds of a round are marked "queued" when it starts and one is "syncing" at a time, so the
// page does not show six spinners for one download (docs/34 item 21, F3). The feeds behind it move up one place.
func (s *FeedSyncer) markRunning(ctx context.Context, feed string) {
	ctx, cancel := stateCtx(ctx)
	defer cancel()
	_, _ = s.pool.Exec(ctx, `
		WITH began AS (
			UPDATE feed_state SET status = 'syncing', started_at = NOW(), queue_position = NULL, progress = NULL WHERE feed = $1
		)
		UPDATE feed_state SET queue_position = queue_position - 1
		 WHERE feed <> $1 AND status = 'queued' AND queue_position > 1`, feed)
}

// clearSyncing ends the "syncing" of feeds the round did not finish. A feed that still says syncing when the round is over did not run or was
// cut off, and the page must say so: it becomes a failure with the reason, not "not synced yet" (docs/34 item 21, F2).
func (s *FeedSyncer) clearSyncing(ctx context.Context, feeds []string) {
	ctx, cancel := stateCtx(ctx)
	defer cancel()
	_, _ = s.pool.Exec(ctx, `UPDATE feed_state SET status = 'error', error = 'the round ended before this feed finished (it did not run, or it ran out of time)', queue_position = NULL, finished_at = NOW() WHERE status IN ('syncing', 'queued') AND feed = ANY($1)`, feeds)
}

// clearStaleSyncing is called with the sync lock held: no sync is running, so "syncing" is a round a restart cut off.
// The feed that was running failed. A feed that was still waiting goes back to what it was: nothing happened to it.
func (s *FeedSyncer) clearStaleSyncing(ctx context.Context) {
	ctx, cancel := stateCtx(ctx)
	defer cancel()
	_, _ = s.pool.Exec(ctx, `
		UPDATE feed_state SET
			error = CASE WHEN status = 'syncing' THEN 'the sync was interrupted (the server restarted)' ELSE error END,
			finished_at = CASE WHEN status = 'syncing' THEN NOW() ELSE finished_at END,
			status = CASE WHEN status = 'syncing' OR error IS NOT NULL THEN 'error'
			              WHEN last_sync IS NOT NULL THEN 'success' ELSE 'idle' END,
			queue_position = NULL
		WHERE status IN ('syncing', 'queued')`)
}

// unlockAndRelease frees a session advisory lock and returns the connection to the pool. When the unlock fails the
// connection may still hold the lock, so it is closed rather than pooled: every later round would read "busy" for as
// long as that connection lived.
func unlockAndRelease(ctx context.Context, conn *pgxpool.Conn, key int64) {
	if _, err := conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, key); err != nil {
		_ = conn.Hijack().Close(context.WithoutCancel(ctx))
		return
	}
	conn.Release()
}
