package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// JobController acts on the background work (D267). Only the PostgreSQL store implements it.
type JobController interface {
	RetryJob(ctx context.Context, tenantID uuid.UUID, id int64, retry JobRetry) (*FailedAnalysis, error)
	RequestTask(ctx context.Context, tenantID uuid.UUID, id string) error
}

var _ JobController = (*PostgresStore)(nil)

// JobRetry puts a job back in the queue inside an open transaction. jobs.RiverQueue has one.
type JobRetry func(ctx context.Context, tx pgx.Tx, id int64) error

// FailedAnalysis is the analysis of a failed job. It is asked for again through its claim, never by putting the job back:
// the sweep may have queued the same analysis since.
type FailedAnalysis struct {
	SBOMID   uuid.UUID
	Analyzer domain.AnalyzerRef
}

var (
	// ErrJobNotFailed says that a job runs, waits or ended well.
	ErrJobNotFailed = errors.New("store: the job did not fail")
	// ErrJobFinal says that a job failed and that another attempt could not end differently.
	ErrJobFinal = errors.New("store: the job cannot be tried again")
	// ErrTaskNotOffered says that a task runs every few minutes, or is started in another way.
	ErrTaskNotOffered = errors.New("store: the task cannot be asked for")
	// ErrTaskBusy says that a task runs, or was asked for and has not begun.
	ErrTaskBusy = errors.New("store: the task runs or is about to")
)

// ErrTaskTooSoon says that a task began less than TaskCooldown ago.
type ErrTaskTooSoon struct{ Wait time.Duration }

func (e ErrTaskTooSoon) Error() string {
	return "store: the task ran a moment ago; wait " + e.Wait.String()
}

// TaskCooldown is the shortest time between the start of a scheduled task and the next one that is asked for. A run works for every tenant.
const TaskCooldown = 5 * time.Minute

// retryable says whether a job j of jobColumns that ended without success can be asked for again. A report whose bytes are not the ones
// that were declared, or were removed, stays as it is.
const retryable = `(j.state IN ('cancelled', 'discarded') AND CASE j.kind
	WHEN 'parse' THEN coalesce(r.status = 'failed' AND r.upload_id IS NOT NULL AND r.report_purged_at IS NULL AND coalesce(r.error, '') NOT IN ('sha256_mismatch', 'size_mismatch'), FALSE)
	WHEN 'analyze_sbom' THEN coalesce(an.state = 'failed', FALSE)
	ELSE TRUE END)`

// RetryJob asks again for a job of the tenant that failed for good. A report and a notification go back to the queue here, with retry; an
// analysis is returned, for its service to claim.
func (s *PostgresStore) RetryJob(ctx context.Context, tenantID uuid.UUID, id int64, retry JobRetry) (*FailedAnalysis, error) {
	var analysis *FailedAnalysis
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var kind, state string
		// The lock makes the second of two clicks wait, and find the job in the queue.
		err := tx.QueryRow(ctx, `SELECT kind, state::text FROM river.river_job
			WHERE id = $2 AND kind = ANY($3) AND args @> jsonb_build_object('tenant_id', $1::uuid::text) FOR UPDATE`, tenantID, id, riverKinds()).Scan(&kind, &state)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state != "cancelled" && state != "discarded" {
			return ErrJobNotFailed
		}
		var again bool
		var run, sbom *uuid.UUID
		var ref domain.AnalyzerRef
		if err := tx.QueryRow(ctx, `WITH picked AS (SELECT * FROM river.river_job WHERE id = $2)
			SELECT `+retryable+`, r.id, an.sbom_id, coalesce(an.analyzer_kind, ''), coalesce(an.analyzer_scope, ''), coalesce(an.analyzer_namespace, ''), coalesce(an.analyzer_name, '')`+
			jobJoins, tenantID, id).Scan(&again, &run, &sbom, &ref.Kind, &ref.Scope, &ref.Namespace, &ref.Name); err != nil {
			return err
		}
		if !again {
			return ErrJobFinal
		}
		switch kind {
		case "analyze_sbom":
			analysis = &FailedAnalysis{SBOMID: *sbom, Analyzer: ref}
			return nil
		case "parse":
			tag, err := tx.Exec(ctx, `UPDATE ingest_run SET status = 'queued', error = NULL, finished_at = NULL, stats = '{}' WHERE tenant_id = $1 AND id = $2 AND status = 'failed'`, tenantID, *run)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrJobNotFailed
			}
		}
		return retry(ctx, tx, id)
	})
	if err != nil {
		return nil, err
	}
	return analysis, nil
}

// taskRuns says whether a scheduled task t holds the lock of its runs.
const taskRuns = `EXISTS (SELECT 1 FROM pg_locks l WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1
	AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
	AND (l.classid::bigint << 32) | l.objid::bigint = t.lock_key)`

// taskOffered says whether a task t may be asked for at all. One that comes round every few minutes gains nothing, and a feed has its own button.
const taskOffered = `(t.every_seconds > 300 AND t.id <> 'feeds')`

// RequestTask asks for a scheduled task now. It works for every tenant, so there are at least five minutes between two runs. The replica
// whose loop sees the request first runs it.
func (s *PostgresStore) RequestTask(ctx context.Context, tenantID uuid.UUID, id string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var offered, busy bool
		var since *float64
		err := tx.QueryRow(ctx, `SELECT `+taskOffered+`, t.requested_at IS NOT NULL OR `+taskRuns+`, extract(epoch FROM now() - t.started_at)::float8
			FROM scheduled_task t WHERE t.id = $1`, id).Scan(&offered, &busy, &since)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrNotFound
		case err != nil:
			return err
		case !offered:
			return ErrTaskNotOffered
		case busy:
			return ErrTaskBusy
		}
		if since != nil {
			if wait := TaskCooldown - time.Duration(*since*float64(time.Second)); wait > 0 {
				return ErrTaskTooSoon{Wait: wait}
			}
		}
		tag, err := tx.Exec(ctx, `UPDATE scheduled_task SET requested_at = now() WHERE id = $1 AND requested_at IS NULL`, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrTaskBusy // somebody else asked at the same moment
		}
		return err
	})
}
