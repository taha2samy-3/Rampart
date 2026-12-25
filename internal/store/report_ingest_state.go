package store

import (
	"context"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// SaveReportIngestState records what the server last did with a ReportIngest (D177).
func (s *PostgresStore) SaveReportIngestState(ctx context.Context, tenantID uuid.UUID, st domain.ReportIngestState) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO report_ingest_state (tenant_id, namespace, name, upload_key, ingest_run_id, reason, message, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, NOW())
			ON CONFLICT (tenant_id, namespace, name) DO UPDATE SET
				upload_key = EXCLUDED.upload_key, ingest_run_id = EXCLUDED.ingest_run_id, reason = EXCLUDED.reason,
				message = EXCLUDED.message, updated_at = NOW()`,
			tenantID, st.Namespace, st.Name, st.UploadKey, st.IngestRunID, st.Reason, st.Message)
		return err
	})
}

// GetReportIngestState reads it; nil when the server has not looked at the resource yet.
func (s *PostgresStore) GetReportIngestState(ctx context.Context, tenantID uuid.UUID, namespace, name string) (*domain.ReportIngestState, error) {
	var out *domain.ReportIngestState
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var st domain.ReportIngestState
		err := tx.QueryRow(ctx, `SELECT namespace, name, upload_key, ingest_run_id, reason, message, updated_at
			FROM report_ingest_state WHERE tenant_id = $1 AND namespace = $2 AND name = $3`, tenantID, namespace, name).
			Scan(&st.Namespace, &st.Name, &st.UploadKey, &st.IngestRunID, &st.Reason, &st.Message, &st.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out = &st
		}
		return err
	})
	return out, err
}

// ListReportIngestStates reads the state of every ReportIngest of a tenant, with the status of its run.
func (s *PostgresStore) ListReportIngestStates(ctx context.Context, tenantID uuid.UUID) ([]domain.ReportIngestProgress, error) {
	out := []domain.ReportIngestProgress{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT s.namespace, s.name, s.upload_key, s.ingest_run_id, s.reason, s.message, s.updated_at, COALESCE(r.status::text, '')
			FROM report_ingest_state s LEFT JOIN ingest_run r ON r.tenant_id = s.tenant_id AND r.id = s.ingest_run_id
			WHERE s.tenant_id = $1 ORDER BY s.namespace, s.name`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p domain.ReportIngestProgress
			if err := rows.Scan(&p.Namespace, &p.Name, &p.UploadKey, &p.IngestRunID, &p.Reason, &p.Message, &p.UpdatedAt, &p.RunStatus); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// DeleteReportIngestState forgets it, when the resource is deleted. The run and its findings stay.
func (s *PostgresStore) DeleteReportIngestState(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM report_ingest_state WHERE tenant_id = $1 AND namespace = $2 AND name = $3`, tenantID, namespace, name)
		return err
	})
}
