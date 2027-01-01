package store

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// JobReader reads the background work of a tenant (D261).
type JobReader interface {
	TenantJobs(ctx context.Context, tenantID uuid.UUID) (*domain.JobBoard, error)
	ScheduledTasks(ctx context.Context, tenantID uuid.UUID) ([]domain.ScheduledTask, error)
}

var _ JobReader = (*PostgresStore)(nil)

// jobKinds is the River kind of each kind of work, in the order of the page. The fourth kind, advisory_refresh, has nobody who adds it.
var jobKinds = []struct{ kind, river string }{
	{domain.JobReport, "parse"},
	{domain.JobAnalysis, "analyze_sbom"},
	{domain.JobNotification, "notify_delivery"},
}

// listedJobs is how many jobs of a kind are read, and how many are listed as recent.
const listedJobs = 20

// jobColumns describes a job j. The queue has no row-level security, so every query of it names the tenant; the joined tables have it.
const jobColumns = `
	SELECT j.id, j.kind, j.state::text, j.attempt, j.max_attempts, j.attempted_at, j.finalized_at, j.scheduled_at,
	       CASE j.kind WHEN 'parse' THEN r.scanner_family WHEN 'analyze_sbom' THEN j.args->>'analyzer_name' ELSE j.args->>'connector' END,
	       r.id, a.id, a.name, a.slug,
	       CASE j.kind WHEN 'parse' THEN r.error WHEN 'analyze_sbom' THEN NULLIF(an.error, '') END,
	       CASE j.kind WHEN 'notify_delivery' THEN j.metadata->'output'->>'` + notifyReasonKey + `' END, ` + retryable + jobJoins

// notifyReasonKey is jobs.NotifyReasonKey.
const notifyReasonKey = "reason"

const jobJoins = `
	FROM picked j
	LEFT JOIN ingest_run r ON j.kind = 'parse' AND r.tenant_id = $1 AND r.id = (j.args->>'ingest_run_id')::uuid
	LEFT JOIN sbom s ON j.kind = 'analyze_sbom' AND s.tenant_id = $1 AND s.id = (j.args->>'sbom_id')::uuid
	LEFT JOIN sbom_analysis an ON an.tenant_id = $1 AND an.sbom_id = s.id AND an.analyzer_kind = j.args->>'analyzer_kind' AND an.analyzer_scope = j.args->>'analyzer_scope'
	      AND an.analyzer_namespace = COALESCE(j.args->>'analyzer_namespace', '') AND an.analyzer_name = j.args->>'analyzer_name'
	LEFT JOIN asset t ON t.tenant_id = $1 AND t.id = s.asset_id
	LEFT JOIN application a ON a.tenant_id = $1 AND a.id = COALESCE(r.application_id, t.application_id)`

// TenantJobs is the queued work of a tenant: what runs, how much waits, and what ended last.
func (s *PostgresStore) TenantJobs(ctx context.Context, tenantID uuid.UUID) (*domain.JobBoard, error) {
	b := &domain.JobBoard{Lanes: make([]domain.JobLane, len(jobKinds)), Running: []domain.BackgroundJob{}, Recent: []domain.BackgroundJob{}}
	lanes := map[string]*domain.JobLane{}
	for i, k := range jobKinds {
		b.Lanes[i].Kind = k.kind
		lanes[k.river] = &b.Lanes[i]
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		// Before an attempt that is due soon River puts a job back to available, so a retry shows in the number of attempts too.
		rows, err := tx.Query(ctx, `
			SELECT kind, count(*) FILTER (WHERE state = 'running'),
			       count(*) FILTER (WHERE state <> 'running' AND state <> 'retryable' AND attempt = 0),
			       count(*) FILTER (WHERE state = 'retryable' OR state <> 'running' AND attempt > 0)
			FROM river.river_job
			WHERE state IN ('available', 'pending', 'scheduled', 'retryable', 'running') AND args @> jsonb_build_object('tenant_id', $1::uuid::text)
			GROUP BY kind`, tenantID)
		if err != nil {
			return err
		}
		var kind string
		var running, waiting, retrying int64
		if _, err := pgx.ForEachRow(rows, []any{&kind, &running, &waiting, &retrying}, func() error {
			if l := lanes[kind]; l != nil {
				l.Running, l.Waiting, l.Retrying = running, waiting, retrying
			}
			return nil
		}); err != nil {
			return err
		}
		if b.Running, err = jobRows(ctx, tx, `
			WITH picked AS (
				SELECT * FROM river.river_job WHERE state = 'running' AND kind = ANY($2) AND args @> jsonb_build_object('tenant_id', $1::uuid::text)
				ORDER BY attempted_at, id LIMIT $3)`+jobColumns+` ORDER BY j.attempted_at, j.id`, tenantID, riverKinds(), listedJobs); err != nil {
			return err
		}
		for i, k := range jobKinds {
			// Each state by itself: its index is in the order of the end.
			ended, err := jobRows(ctx, tx, `
				WITH picked AS (
					(SELECT * FROM river.river_job WHERE state = 'completed' AND finalized_at IS NOT NULL AND kind = $2 AND args @> jsonb_build_object('tenant_id', $1::uuid::text) ORDER BY finalized_at DESC LIMIT $3)
					UNION ALL
					(SELECT * FROM river.river_job WHERE state = 'cancelled' AND finalized_at IS NOT NULL AND kind = $2 AND args @> jsonb_build_object('tenant_id', $1::uuid::text) ORDER BY finalized_at DESC LIMIT $3)
					UNION ALL
					(SELECT * FROM river.river_job WHERE state = 'discarded' AND finalized_at IS NOT NULL AND kind = $2 AND args @> jsonb_build_object('tenant_id', $1::uuid::text) ORDER BY finalized_at DESC LIMIT $3)
					UNION ALL
					(SELECT * FROM river.river_job WHERE state IN ('retryable', 'available', 'scheduled') AND attempt > 0 AND kind = $2 AND args @> jsonb_build_object('tenant_id', $1::uuid::text) ORDER BY attempted_at DESC LIMIT $3))`+
				jobColumns+` ORDER BY COALESCE(j.finalized_at, j.attempted_at) DESC, j.id DESC LIMIT $3`, tenantID, k.river, listedJobs)
			if err != nil {
				return err
			}
			if len(ended) > 0 {
				b.Lanes[i].Last = &ended[0]
			}
			b.Recent = append(b.Recent, ended...)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(b.Recent, func(x, y domain.BackgroundJob) int { return y.At.Compare(x.At) })
	b.Recent = b.Recent[:min(len(b.Recent), listedJobs)]
	return b, nil
}

func riverKinds() []string {
	out := make([]string, len(jobKinds))
	for i, k := range jobKinds {
		out[i] = k.river
	}
	return out
}

func jobRows(ctx context.Context, tx pgx.Tx, sql string, args ...any) ([]domain.BackgroundJob, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.BackgroundJob{}
	for rows.Next() {
		var (
			j                      domain.BackgroundJob
			kind, state            string
			attempted, finalized   *time.Time
			scheduled              time.Time
			name, app, slug, cause *string
			reason                 *string
		)
		if err := rows.Scan(&j.ID, &kind, &state, &j.Attempt, &j.MaxAttempts, &attempted, &finalized, &scheduled, &name, &j.RunID, &j.ApplicationID, &app, &slug, &cause, &reason, &j.CanRetry); err != nil {
			return nil, err
		}
		for _, k := range jobKinds {
			if k.river == kind {
				j.Kind = k.kind
			}
		}
		j.Name, j.ApplicationName, j.ApplicationSlug = deref(name), deref(app), deref(slug)
		if attempted != nil {
			j.At = *attempted
		}
		switch state {
		case "running":
			j.State = domain.JobRunning
		case "completed", "cancelled", "discarded":
			j.State = domain.JobFailed
			if state == "completed" {
				j.State = domain.JobDone
			}
			if finalized != nil {
				if attempted != nil {
					ms := finalized.Sub(*attempted).Milliseconds()
					j.DurationMs = &ms
				}
				j.At = *finalized
			}
		default:
			j.State, j.NextTryAt = domain.JobRetry, &scheduled
		}
		if j.State == domain.JobFailed || j.State == domain.JobRetry {
			j.Error, j.Reason = deref(cause), deref(reason)
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// lateAfter is how much longer than its interval a task may take to come round before it is called late.
const lateAfter = 2 * time.Minute

// ScheduledTasks lists what Rampart does by itself, as one tenant sees it: a run that failed for another tenant went well here.
// A task runs while the lock of its runs is held. One that began and whose server went away holds none, so it is not "running" for ever.
func (s *PostgresStore) ScheduledTasks(ctx context.Context, tenantID uuid.UUID) ([]domain.ScheduledTask, error) {
	out := []domain.ScheduledTask{}
	at := map[string]int{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT t.id, t.every_seconds, t.started_at, t.ended_at, t.duration_ms, NOT (t.failed OR $1 = ANY(t.failed_tenants)), t.reason, t.steady_since, now(), `+taskRuns+`, t.requested_at, `+taskOffered+`
			FROM scheduled_task t ORDER BY t.id`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var (
				t              domain.ScheduledTask
				started, ended *time.Time
				ok, locked     bool
				reason         string
				now            time.Time
			)
			if err := rows.Scan(&t.ID, &t.EverySeconds, &started, &ended, &t.DurationMs, &ok, &reason, &t.SteadySince, &now, &locked, &t.RequestedAt, &t.CanRun); err != nil {
				return err
			}
			t.State, t.Runs = "idle", []domain.ScheduledTaskRun{}
			if ended != nil {
				t.LastAt, t.LastOK = ended, &ok
				if !ok {
					t.Reason = reason
				}
			}
			if started != nil {
				every := time.Duration(t.EverySeconds) * time.Second
				next := started.Add(every)
				t.NextAt = &next
				switch {
				case locked && (ended == nil || ended.Before(*started)):
					t.State = "running"
				case now.After(next.Add(lateAfter)):
					t.State = "late"
				}
			}
			t.CanRun = t.CanRun && !locked && t.RequestedAt == nil
			at[t.ID] = len(out)
			out = append(out, t)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		runs, err := tx.Query(ctx, `
			SELECT task_id, started_at, NOT (failed OR $1 = ANY(failed_tenants)) FROM scheduled_task_run
			WHERE started_at > now() - interval '1 day' ORDER BY started_at`, tenantID)
		if err != nil {
			return err
		}
		var id string
		var r domain.ScheduledTaskRun
		_, err = pgx.ForEachRow(runs, []any{&id, &r.At, &r.OK}, func() error {
			i, known := at[id]
			if known && (!r.OK || time.Duration(out[i].EverySeconds)*time.Second > scheduleFrequent) {
				out[i].Runs = append(out[i].Runs, r)
			}
			return nil
		})
		return err
	})
	return out, err
}

// scheduleFrequent is schedule.Frequent; a frequent task's list holds failures only, also the ones that were another tenant's.
const scheduleFrequent = 5 * time.Minute
