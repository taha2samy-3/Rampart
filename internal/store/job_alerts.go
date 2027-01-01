package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// JobAlerts finds what a tenant is to be told about the background work and the tools that report (D267). The message is written in the
// transaction that marks the news as told, so none is lost between the two, and the ones returned are to be routed.
type JobAlerts interface {
	// TenantsWithTaskNews needs the system role: it reads every tenant's.
	TenantsWithTaskNews(ctx context.Context) ([]uuid.UUID, error)
	AnnounceTasks(ctx context.Context, tenantID uuid.UUID, message func(works bool, tasks []domain.TaskNews) *domain.Notification) ([]*domain.Notification, error)
	WarnSilentSources(ctx context.Context, tenantID uuid.UUID, now time.Time, message func([]domain.SilentSource) *domain.Notification) ([]*domain.Notification, error)
}

var _ JobAlerts = (*PostgresStore)(nil)

// taskNews says whether a streak is to be told: three failures in a row, or the end of a streak that was told.
const taskNews = `(k.failures >= 3 AND NOT k.told OR k.failures = 0 AND k.told)`

func (s *PostgresStore) TenantsWithTaskNews(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT k.tenant_id FROM scheduled_task_streak k WHERE `+taskNews)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// AnnounceTasks makes one message for the tasks that fail and one for those that work again: a database that is slow fails many at once.
func (s *PostgresStore) AnnounceTasks(ctx context.Context, tenantID uuid.UUID, message func(bool, []domain.TaskNews) *domain.Notification) ([]*domain.Notification, error) {
	var sent []*domain.Notification
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		sent = nil
		rows, err := tx.Query(ctx, `SELECT k.task_id, k.failures, t.reason FROM scheduled_task_streak k JOIN scheduled_task t ON t.id = k.task_id
			WHERE k.tenant_id = $1 AND `+taskNews+` ORDER BY k.task_id FOR UPDATE OF k SKIP LOCKED`, tenantID)
		if err != nil {
			return err
		}
		all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[domain.TaskNews])
		if err != nil {
			return err
		}
		var bad, well []domain.TaskNews
		var badIDs, wellIDs []string
		for _, n := range all {
			if n.Failures == 0 {
				well, wellIDs = append(well, n), append(wellIDs, n.ID)
			} else {
				bad, badIDs = append(bad, n), append(badIDs, n.ID)
			}
		}
		if len(bad) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE scheduled_task_streak SET told = TRUE WHERE tenant_id = $1 AND task_id = ANY($2)`, tenantID, badIDs); err != nil {
				return err
			}
			m := message(false, bad)
			if err := insertNotification(ctx, tx, tenantID, m); err != nil {
				return err
			}
			sent = append(sent, m)
		}
		if len(well) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM scheduled_task_streak WHERE tenant_id = $1 AND task_id = ANY($2)`, tenantID, wellIDs); err != nil {
				return err
			}
			m := message(true, well)
			if err := insertNotification(ctx, tx, tenantID, m); err != nil {
				return err
			}
			sent = append(sent, m)
		}
		return nil
	})
	return sent, err
}

func insertNotification(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, m *domain.Notification) error {
	if m.ID == uuid.Nil {
		m.ID = domain.NewID()
	}
	if m.CreatedAt.IsZero() {
		m.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(ctx, `INSERT INTO notification (id, tenant_id, kind, title, body, link, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		m.ID, tenantID, m.Kind, m.Title, m.Body, m.Link, m.CreatedAt)
	return err
}

// WarnSilentSources looks at the sources that say how long their tools may be silent. A tool counts for an application once one of its
// reports there was read; after that any report, also one that failed or was a pull request's, says that it still sends.
func (s *PostgresStore) WarnSilentSources(ctx context.Context, tenantID uuid.UUID, now time.Time, message func([]domain.SilentSource) *domain.Notification) ([]*domain.Notification, error) {
	var sent []*domain.Notification
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		sent = nil
		// Both changes see the table as it was before the statement, and they never touch the same row.
		rows, err := tx.Query(ctx, `
			WITH silent AS (
				SELECT c.id AS source_id, c.name AS source, r.application_id, r.scanner_family, max(r.created_at) AS last, c.days
				FROM (SELECT id, name, (ingestion_policy->>'maxSilenceDays')::int AS days FROM scan_source
				      WHERE tenant_id = $1 AND disabled_at IS NULL AND ingestion_policy->>'maxSilenceDays' IS NOT NULL) c
				JOIN ingest_run r ON r.tenant_id = $1 AND r.scan_source_id = c.id
				GROUP BY c.id, c.name, c.days, r.application_id, r.scanner_family
				HAVING max(r.created_at) < $2::timestamptz - make_interval(days => c.days)
				   AND bool_or(r.status IN ('completed', 'completed_with_errors', 'stale'))
			), again AS (
				DELETE FROM source_silence q WHERE q.tenant_id = $1 AND NOT EXISTS (SELECT 1 FROM silent s
					WHERE s.source_id = q.scan_source_id AND s.application_id = q.application_id AND s.scanner_family = q.scanner_family)
			), news AS (
				INSERT INTO source_silence (tenant_id, scan_source_id, application_id, scanner_family, last_report_at, told_at)
				SELECT $1, source_id, application_id, scanner_family, last, $2 FROM silent ON CONFLICT DO NOTHING
				RETURNING scan_source_id, application_id, scanner_family
			)
			SELECT s.source, a.id, a.name, s.scanner_family, s.last, s.days
			FROM news n JOIN silent s ON s.source_id = n.scan_source_id AND s.application_id = n.application_id AND s.scanner_family = n.scanner_family
			JOIN application a ON a.tenant_id = $1 AND a.id = n.application_id
			ORDER BY s.last, a.name, s.scanner_family`, tenantID, now)
		if err != nil {
			return err
		}
		list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[domain.SilentSource])
		if err != nil || len(list) == 0 {
			return err
		}
		m := message(list)
		sent = append(sent, m)
		return insertNotification(ctx, tx, tenantID, m)
	})
	return sent, err
}
