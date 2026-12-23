package store

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// ListClusterReportStates gives what a ClusterScanSource last read of a resource, of every tenant: it is for the collector, which reads the
// whole cluster as the system role.
func (s *PostgresStore) ListClusterReportStates(ctx context.Context, source, resource string) ([]domain.ClusterReportState, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant_id, source, resource, workload, digest, reports, fewer_since, content_sha, asset_id, ingest_run_id, updated_at
		FROM cluster_report_state WHERE source = $1 AND resource = $2 ORDER BY tenant_id, workload_key`, source, resource)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (st domain.ClusterReportState, err error) {
		err = row.Scan(&st.TenantID, &st.Source, &st.Resource, &st.Workload, &st.Digest, &st.Reports, &st.FewerSince, &st.ContentSHA, &st.AssetID, &st.RunID, &st.UpdatedAt)
		return st, err
	})
}

// ClusterReportCounts counts what was read about the workloads of a tenant.
func (s *PostgresStore) ClusterReportCounts(ctx context.Context, tenantID uuid.UUID) ([]domain.ClusterReportCount, error) {
	var out []domain.ClusterReportCount
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT source, workload->>'cluster', resource, count(*), sum(reports), max(updated_at)
			FROM cluster_report_state WHERE tenant_id = $1 GROUP BY 1, 2, 3 ORDER BY 1, 2, 3`, tenantID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[domain.ClusterReportCount])
		return err
	})
	return out, err
}

// SaveClusterReportState replaces it for one workload.
func (s *PostgresStore) SaveClusterReportState(ctx context.Context, st domain.ClusterReportState) error {
	return s.withTenantTx(ctx, st.TenantID, func(tx pgx.Tx) error {
		workload, err := json.Marshal(st.Workload)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO cluster_report_state (tenant_id, source, resource, workload_key, workload, digest, reports, fewer_since, content_sha, asset_id, ingest_run_id)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
			ON CONFLICT (source, resource, tenant_id, workload_key) DO UPDATE SET
				workload = EXCLUDED.workload, digest = EXCLUDED.digest, reports = EXCLUDED.reports, fewer_since = EXCLUDED.fewer_since,
				content_sha = EXCLUDED.content_sha, asset_id = EXCLUDED.asset_id, ingest_run_id = EXCLUDED.ingest_run_id, updated_at = now()`,
			st.TenantID, st.Source, st.Resource, st.Workload.Key(), workload, st.Digest, st.Reports, st.FewerSince, st.ContentSHA, st.AssetID, st.RunID)
		return err
	})
}

// DeleteClusterReportState forgets a workload that is gone. Its findings stay, closed.
func (s *PostgresStore) DeleteClusterReportState(ctx context.Context, st domain.ClusterReportState) error {
	return s.withTenantTx(ctx, st.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM cluster_report_state WHERE tenant_id = $1 AND source = $2 AND resource = $3 AND workload_key = $4`,
			st.TenantID, st.Source, st.Resource, st.Workload.Key())
		return err
	})
}

// ListClusterScanSources gives the sources as the operator keeps them. They are of no tenant, so it is not asked for one.
func (s *PostgresStore) ListClusterScanSources(ctx context.Context) ([]domain.StoredPolicyObject, error) {
	rows, err := s.pool.Query(ctx, `SELECT name, COALESCE(applied_spec, spec), applied_spec IS NOT NULL,
		CASE WHEN compiled_ok THEN '' ELSE coalesce(compile_error, '') END, updated_at FROM cluster_policy WHERE kind = $1 ORDER BY name`, domain.ClusterScanSourceKind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.StoredPolicyObject, error) {
		o := domain.StoredPolicyObject{Origin: "cluster"}
		err := row.Scan(&o.Name, &o.Spec, &o.InForce, &o.Error, &o.UpdatedAt)
		return o, err
	})
}

// SaveClusterScanSourceStatus keeps what the last look of a source gave.
func (s *PostgresStore) SaveClusterScanSourceStatus(ctx context.Context, st domain.ClusterScanSourceStatus) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO cluster_scan_source_status (name, status) VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET status = EXCLUDED.status, updated_at = now()`, st.Name, b)
	return err
}

// ListClusterScanSourceStatus gives them all, by name.
func (s *PostgresStore) ListClusterScanSourceStatus(ctx context.Context) ([]domain.ClusterScanSourceStatus, error) {
	rows, err := s.pool.Query(ctx, `SELECT status FROM cluster_scan_source_status ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[domain.ClusterScanSourceStatus])
}

// DeleteClusterScanSourceStatus forgets a source whose resource was deleted. What it read stays: the same source applied again goes on
// from there. What it saw running does not: nobody looks any more (D238).
func (s *PostgresStore) DeleteClusterScanSourceStatus(ctx context.Context, name string) error {
	return s.withSystemTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM running_image WHERE source = $1`, name); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM cluster_scan_source_status WHERE name = $1`, name)
		return err
	})
}
