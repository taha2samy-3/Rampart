package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
)

// TenantSnapshot is one daily posture & component summary row (docs/54 W8, D164).
type TenantSnapshot struct {
	ID                 uuid.UUID  `json:"id"`
	TenantID           uuid.UUID  `json:"tenant_id,omitzero"`
	ApplicationID      *uuid.UUID `json:"application_id,omitempty"`
	SnapshotDate       string     `json:"snapshot_date"` // YYYY-MM-DD
	Critical           int        `json:"critical"`
	High               int        `json:"high"`
	Medium             int        `json:"medium"`
	Low                int        `json:"low"`
	Info               int        `json:"info"`
	PostureScore       int        `json:"posture_score"`
	ComponentsTotal    int        `json:"components_total"`
	ComponentsOutdated int        `json:"components_outdated"`
	// The next three are null for a day that was counted before they were kept (D221). LicenseGroups has every group in force
	// that day, also one with no component; a component can be in several.
	ComponentsDirect     *int            `json:"components_direct"`
	ComponentsVulnerable *int            `json:"components_vulnerable"`
	LicenseGroups        *map[string]int `json:"license_groups"`
	CreatedAt            time.Time       `json:"created_at"`
}

// SaveSnapshot upserts a daily tenant or application posture snapshot (W8).
func (s *PostgresStore) SaveSnapshot(ctx context.Context, snap TenantSnapshot) error {
	if snap.ID == uuid.Nil {
		snap.ID = domain.NewID()
	}
	return s.withTenantTx(ctx, snap.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tenant_snapshot (id, tenant_id, application_id, snapshot_date, critical, high, medium, low, info, posture_score, components_total, components_outdated,
			                             components_direct, components_vulnerable, license_groups, created_at)
			VALUES ($1, $2, $3, $4::date, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, NOW())
			ON CONFLICT (tenant_id, application_id, snapshot_date)
			DO UPDATE SET critical = EXCLUDED.critical, high = EXCLUDED.high, medium = EXCLUDED.medium,
			              low = EXCLUDED.low, info = EXCLUDED.info, posture_score = EXCLUDED.posture_score,
			              components_total = EXCLUDED.components_total, components_outdated = EXCLUDED.components_outdated,
			              components_direct = EXCLUDED.components_direct, components_vulnerable = EXCLUDED.components_vulnerable,
			              license_groups = EXCLUDED.license_groups`,
			snap.ID, snap.TenantID, snap.ApplicationID, snap.SnapshotDate,
			snap.Critical, snap.High, snap.Medium, snap.Low, snap.Info,
			snap.PostureScore, snap.ComponentsTotal, snap.ComponentsOutdated,
			snap.ComponentsDirect, snap.ComponentsVulnerable, snap.LicenseGroups,
		)
		return err
	})
}

// ListSnapshots returns the rows of the last days, today included, of a tenant (when appID is nil) or of one application, newest first.
// A day that was not counted has no row.
func (s *PostgresStore) ListSnapshots(ctx context.Context, tenantID uuid.UUID, appID *uuid.UUID, days int) ([]TenantSnapshot, error) {
	if days <= 0 || days > 365 {
		days = 90
	}
	var out []TenantSnapshot
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, application_id, to_char(snapshot_date, 'YYYY-MM-DD'),
			       critical, high, medium, low, info, posture_score, components_total, components_outdated,
			       components_direct, components_vulnerable, license_groups, created_at
			  FROM tenant_snapshot
			 WHERE tenant_id = $1
			   AND (($2::uuid IS NULL AND application_id IS NULL) OR application_id = $2)
			   AND snapshot_date > (now() AT TIME ZONE 'UTC')::date - $3::int
			 ORDER BY snapshot_date DESC`, tenantID, appID, days)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it TenantSnapshot
			if err := rows.Scan(&it.ID, &it.TenantID, &it.ApplicationID, &it.SnapshotDate,
				&it.Critical, &it.High, &it.Medium, &it.Low, &it.Info,
				&it.PostureScore, &it.ComponentsTotal, &it.ComponentsOutdated,
				&it.ComponentsDirect, &it.ComponentsVulnerable, &it.LicenseGroups, &it.CreatedAt); err != nil {
				return err
			}
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}

// ListPoliciesByKind lists cluster_policy and tenant policy_object rows for a given kind.
func (s *PostgresStore) ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error) {
	var out []domain.StoredPolicyObject
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT 'cluster' AS origin, '' AS namespace, name, COALESCE(applied_spec, spec), applied_spec IS NOT NULL,
			       CASE WHEN compiled_ok THEN '' ELSE coalesce(compile_error, '') END, updated_at
			  FROM cluster_policy WHERE kind = $2
			UNION ALL
			SELECT 'tenant', namespace, name, COALESCE(applied_spec, spec), applied_spec IS NOT NULL,
			       CASE WHEN compiled_ok THEN '' ELSE coalesce(compile_error, '') END, updated_at
			  FROM policy_object WHERE tenant_id = $1 AND kind = $2
			ORDER BY 1, 2, 3`, tenantID, kind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var g domain.StoredPolicyObject
			if err := rows.Scan(&g.Origin, &g.Namespace, &g.Name, &g.Spec, &g.InForce, &g.Error, &g.UpdatedAt); err != nil {
				return err
			}
			out = append(out, g)
		}
		return rows.Err()
	})
	return out, err
}

// ListClusterPolicies lists the cluster policies of a kind, which belong to no tenant.
func (s *PostgresStore) ListClusterPolicies(ctx context.Context, kind string) ([]domain.StoredPolicyObject, error) {
	return ClusterPolicies(ctx, s.pool, kind)
}

// ClusterPolicies lists the cluster policies of a kind through a pool of any role that may read them: `rampart maintenance`
// has only the owner's.
func ClusterPolicies(ctx context.Context, pool *pgxpool.Pool, kind string) ([]domain.StoredPolicyObject, error) {
	rows, err := pool.Query(ctx, `SELECT name, COALESCE(applied_spec, spec), applied_spec IS NOT NULL,
		CASE WHEN compiled_ok THEN '' ELSE coalesce(compile_error, '') END, updated_at
		FROM cluster_policy WHERE kind = $1 ORDER BY name`, kind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (domain.StoredPolicyObject, error) {
		g := domain.StoredPolicyObject{Origin: "cluster"}
		return g, row.Scan(&g.Name, &g.Spec, &g.InForce, &g.Error, &g.UpdatedAt)
	})
}
