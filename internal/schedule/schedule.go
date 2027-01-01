// Package schedule runs what Rampart does by itself at an interval: on one replica at a time, and with a record of when it
// ran and how it went (D261).
package schedule

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The tasks, by the id they are recorded under. The web app has a name for each.
const (
	Feeds           = "feeds"
	Deadlines       = "deadlines"
	Acceptances     = "acceptances"
	Exceptions      = "exceptions"
	Dedup           = "dedup"
	Tickets         = "tickets"
	Reports         = "reports"
	Analyses        = "analyses"
	PackageVersions = "package_versions"
	ReportIngest    = "report_ingest"
	ClusterReports  = "cluster_reports"
	Retention       = "retention"
	Compliance      = "compliance"
)

// Task is one thing that is done again and again.
type Task struct {
	ID    string
	Lock  int64 // the PostgreSQL advisory lock that keeps it on one replica
	Every time.Duration
	Pool  *pgxpool.Pool // the system role's; nil is a single process without PostgreSQL: no lock and no record
	Log   *slog.Logger
}

// Names are what the messages call the tasks. The web app has its own words (en.ts, jobs.schedule).
var Names = map[string]string{
	Feeds: "Vulnerability feeds", Deadlines: "Risk scores and deadlines", Acceptances: "Risk acceptances that end", Exceptions: "Exceptions",
	Dedup: "Matching between tools", Tickets: "Tickets", Reports: "Scheduled reports", Analyses: "SBOMs due for analysis",
	PackageVersions: "Latest package versions", ReportIngest: "Reports from storage", ClusterReports: "Reports from the cluster",
	Retention: "Removal of old data", Compliance: "Compliance snapshots",
}

// AskedEvery is how often a loop looks whether somebody asked for its task.
const AskedEvery = 15 * time.Second

// Loop runs f now, at every interval, and when somebody asks for it (D267), until ctx ends.
func (t Task) Loop(ctx context.Context, f func(context.Context)) {
	t.Once(ctx, f)
	tick := time.NewTicker(t.Every)
	defer tick.Stop()
	asked := time.NewTicker(AskedEvery)
	defer asked.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			t.Once(ctx, f)
		case <-asked.C:
			t.IfAsked(ctx, f)
		}
	}
}

// IfAsked runs f as Once does, when somebody asked for the task and no replica took the request yet.
func (t Task) IfAsked(ctx context.Context, f func(context.Context)) {
	if t.Pool == nil || t.Every <= Frequent || !t.asked(ctx, t.Pool) {
		return
	}
	t.locked(ctx, func(ctx context.Context, db conn) {
		if t.asked(ctx, db) { // another replica may have run it between the two looks
			t.run(ctx, db, f)
		}
	})
}

func (t Task) asked(ctx context.Context, db conn) bool {
	var yes bool
	err := db.QueryRow(ctx, `SELECT requested_at IS NOT NULL FROM scheduled_task WHERE id = $1`, t.ID).Scan(&yes)
	return err == nil && yes // no row: it never ran, so nobody could ask
}

// Once runs f and records it. It does nothing while another replica holds the lock. What f calls says with Fail and FailFor
// what did not work.
func (t Task) Once(ctx context.Context, f func(context.Context)) {
	t.locked(ctx, func(ctx context.Context, db conn) { t.run(ctx, db, f) })
}

func (t Task) run(ctx context.Context, db conn, f func(context.Context)) {
	run := &run{}
	started := time.Now()
	t.begin(ctx, db, started)
	f(context.WithValue(ctx, runKey{}, run))
	if ctx.Err() != nil {
		return // the server stops: this run did not end, and the next one is at the next start
	}
	t.record(ctx, db, Result{Started: started, Took: time.Since(started), Failed: run.failed, Tenants: run.tenants, Reason: run.reason})
}

// Locked runs f under the lock of the task, without a record.
func (t Task) Locked(ctx context.Context, f func(context.Context)) {
	t.locked(ctx, func(ctx context.Context, _ conn) { f(ctx) })
}

type conn interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// locked gives f the connection that holds the lock, so that the record needs no second one: every task holds one already,
// and the pool is small.
func (t Task) locked(ctx context.Context, f func(context.Context, conn)) {
	if t.Pool == nil {
		f(ctx, nil)
		return
	}
	c, err := t.Pool.Acquire(ctx)
	if err != nil {
		if t.Log != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			t.Log.WarnContext(ctx, "scheduled task: acquiring connection for advisory lock failed", "task", t.ID, "err", err)
		}
		return
	}
	defer c.Release()
	var got bool
	if err := c.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, t.Lock).Scan(&got); err != nil {
		if t.Log != nil && ctx.Err() == nil && !errors.Is(err, context.Canceled) {
			t.Log.WarnContext(ctx, "scheduled task: querying advisory lock failed", "task", t.ID, "err", err)
		}
		return
	}
	if !got {
		return
	}
	defer func() { _, _ = c.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, t.Lock) }()
	f(ctx, c)
}

// Frequent is the longest interval of a task whose good runs are not kept one by one: there would be hundreds a day.
const Frequent = 5 * time.Minute

// keepRuns is how long a run is listed.
const keepRuns = 24 * time.Hour

func (t Task) begin(ctx context.Context, db conn, at time.Time) {
	if db == nil {
		return
	}
	_, err := db.Exec(ctx, `
		INSERT INTO scheduled_task (id, lock_key, every_seconds, started_at, steady_since) VALUES ($1, $2, $3, $4, $4)
		ON CONFLICT (id) DO UPDATE SET lock_key = EXCLUDED.lock_key, every_seconds = EXCLUDED.every_seconds, started_at = EXCLUDED.started_at, requested_at = NULL,
			steady_since = CASE WHEN scheduled_task.started_at + 2 * EXCLUDED.every_seconds * interval '1 second' + interval '2 minutes' < EXCLUDED.started_at
				THEN EXCLUDED.started_at ELSE scheduled_task.steady_since END`,
		t.ID, t.Lock, int(t.Every.Seconds()), at)
	t.warn(ctx, err)
}

// Result is how a run went.
type Result struct {
	Started time.Time
	Took    time.Duration
	Failed  bool        // for everyone
	Tenants []uuid.UUID // or for these
	Reason  string
}

// Record keeps the result of a run. Once does it by itself; the feeds have their own loop and call it.
func (t Task) Record(ctx context.Context, r Result) {
	if t.Pool != nil {
		t.record(ctx, t.Pool, r)
	}
}

func (t Task) record(ctx context.Context, db conn, r Result) {
	if db == nil {
		return
	}
	if r.Tenants == nil {
		r.Tenants = []uuid.UUID{}
	}
	_, err := db.Exec(ctx, `
		INSERT INTO scheduled_task (id, lock_key, every_seconds, started_at, ended_at, duration_ms, failed, failed_tenants, reason)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (id) DO UPDATE SET lock_key = EXCLUDED.lock_key, every_seconds = EXCLUDED.every_seconds, started_at = EXCLUDED.started_at,
			ended_at = EXCLUDED.ended_at, duration_ms = EXCLUDED.duration_ms, failed = EXCLUDED.failed, failed_tenants = EXCLUDED.failed_tenants, reason = EXCLUDED.reason`,
		t.ID, t.Lock, int(t.Every.Seconds()), r.Started, r.Started.Add(r.Took), r.Took.Milliseconds(), r.Failed, r.Tenants, r.Reason)
	if err == nil && (t.Every > Frequent || r.Failed || len(r.Tenants) > 0) {
		_, err = db.Exec(ctx, `
			WITH old AS (DELETE FROM scheduled_task_run WHERE task_id = $1 AND started_at < $5)
			INSERT INTO scheduled_task_run (task_id, started_at, failed, failed_tenants) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING`,
			t.ID, r.Started, r.Failed, r.Tenants, r.Started.Add(-keepRuns))
	}
	if err == nil && t.ID != Feeds { // every round of the feeds is a message already
		_, err = db.Exec(ctx, `
			WITH bad AS (SELECT id FROM tenant WHERE $2 OR id = ANY($3)),
			     more AS (INSERT INTO scheduled_task_streak AS s (task_id, tenant_id, failures) SELECT $1, id, 1 FROM bad
			              ON CONFLICT (task_id, tenant_id) DO UPDATE SET failures = s.failures + 1),
			     well AS (DELETE FROM scheduled_task_streak WHERE task_id = $1 AND NOT told AND NOT ($2 OR tenant_id = ANY($3)))
			UPDATE scheduled_task_streak SET failures = 0 WHERE task_id = $1 AND told AND failures > 0 AND NOT ($2 OR tenant_id = ANY($3))`, t.ID, r.Failed, r.Tenants)
	}
	t.warn(ctx, err)
}

// A record that cannot be written does not stop the task.
func (t Task) warn(ctx context.Context, err error) {
	if err != nil && ctx.Err() == nil && t.Log != nil {
		t.Log.Warn("the run of a scheduled task was not recorded", "task", t.ID, "error", err)
	}
}

// Keep forgets the tasks that this configuration does not run, so that none is listed as late for ever.
func Keep(ctx context.Context, pool *pgxpool.Pool, ids []string) error {
	_, err := pool.Exec(ctx, `DELETE FROM scheduled_task WHERE id <> ALL($1)`, ids)
	return err
}

type runKey struct{}

type run struct {
	mu      sync.Mutex
	failed  bool
	tenants []uuid.UUID
	reason  string
}

// Fail says that the task that runs in ctx did not work, for everyone. Outside a run it does nothing.
func Fail(ctx context.Context, err error) { note(ctx, uuid.Nil, err) }

// FailFor says that the task that runs in ctx did not work for one tenant.
func FailFor(ctx context.Context, tenant uuid.UUID, err error) { note(ctx, tenant, err) }

func note(ctx context.Context, tenant uuid.UUID, err error) {
	r, ok := ctx.Value(runKey{}).(*run)
	if !ok || err == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if tenant == uuid.Nil {
		r.failed = true
	} else if !slices.Contains(r.tenants, tenant) {
		r.tenants = append(r.tenants, tenant)
	}
	if r.reason == "" {
		r.reason = Reason(err)
	}
}

// The reasons a member may read. An error can hold an address or a name of another tenant, so it stays in the log.
const (
	ReasonDatabase = "database" // the database did not answer, or not in time
	ReasonOther    = "other"
)

// Reason sorts an error into what may be shown.
func Reason(err error) string {
	var connect *pgconn.ConnectError
	var pg *pgconn.PgError
	switch {
	case errors.As(err, &connect), pgconn.Timeout(err), errors.Is(err, context.DeadlineExceeded):
		return ReasonDatabase
	case errors.As(err, &pg) && (pg.Code == "57014" || pg.Code == "57P01" || pg.Code == "57P03" || pg.Code == "53300"): // cancelled by its timeout, shutting down, starting, too many connections
		return ReasonDatabase
	}
	return ReasonOther
}
