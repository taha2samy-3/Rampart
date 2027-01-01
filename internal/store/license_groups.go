package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

var _ domain.LicenseGroupStore = (*PostgresStore)(nil)

// ListLicenseGroups lists the ClusterLicenseGroups and the tenant's LicenseGroups (D158). Spec is the spec in force
// when there is one (the last valid spec, D41), else the latest; Error says why the latest is refused.
func (s *PostgresStore) ListLicenseGroups(ctx context.Context, tenantID uuid.UUID) ([]domain.StoredLicenseGroup, error) {
	var out []domain.StoredLicenseGroup
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT 'cluster' AS origin, '' AS namespace, name, COALESCE(applied_spec, spec), applied_spec IS NOT NULL,
			       CASE WHEN compiled_ok THEN '' ELSE coalesce(compile_error, '') END, updated_at
			  FROM cluster_policy WHERE kind = $2
			UNION ALL
			SELECT 'tenant', namespace, name, COALESCE(applied_spec, spec), applied_spec IS NOT NULL,
			       CASE WHEN compiled_ok THEN '' ELSE coalesce(compile_error, '') END, updated_at
			  FROM policy_object WHERE tenant_id = $1 AND kind = $2
			ORDER BY 1, 2, 3`, tenantID, domain.LicenseGroupKind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g domain.StoredLicenseGroup
			if err := rows.Scan(&g.Origin, &g.Namespace, &g.Name, &g.Spec, &g.InForce, &g.Error, &g.UpdatedAt); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}
