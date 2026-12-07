package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// TenantSnapshot is one daily posture & component summary row (docs/54 W8, D164).
type TenantSnapshot struct {
	ID                 uuid.UUID  `json:"id"`
	TenantID           uuid.UUID  `json:"tenant_id,omitempty"`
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
	CreatedAt          time.Time  `json:"created_at"`
}

// UpsertPackageMetadata stores or updates cached latest-version metadata for a package (W2/W3).
func (s *PostgresStore) UpsertPackageMetadata(ctx context.Context, m domain.PackageMetadata) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO package_metadata (ecosystem, package_name, latest_version, published_at, fetched_at, source_registry, error)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (ecosystem, package_name)
		DO UPDATE SET latest_version = EXCLUDED.latest_version, published_at = EXCLUDED.published_at,
		              fetched_at = EXCLUDED.fetched_at, source_registry = EXCLUDED.source_registry, error = EXCLUDED.error`,
		m.Ecosystem, m.PackageName, m.LatestVersion, m.PublishedAt, m.FetchedAt, m.SourceRegistry, m.Error,
	)
	return err
}

// GetPackageMetadata reads cached metadata for (ecosystem, packageName).
func (s *PostgresStore) GetPackageMetadata(ctx context.Context, ecosystem, packageName string) (*domain.PackageMetadata, error) {
	var m domain.PackageMetadata
	err := s.pool.QueryRow(ctx, `
		SELECT ecosystem, package_name, latest_version, published_at, fetched_at, source_registry, error
		  FROM package_metadata WHERE ecosystem = $1 AND package_name = $2`,
		ecosystem, packageName,
	).Scan(&m.Ecosystem, &m.PackageName, &m.LatestVersion, &m.PublishedAt, &m.FetchedAt, &m.SourceRegistry, &m.Error)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// SaveSnapshot upserts a daily tenant or application posture snapshot (W8).
func (s *PostgresStore) SaveSnapshot(ctx context.Context, snap TenantSnapshot) error {
	if snap.ID == uuid.Nil {
		snap.ID = domain.NewID()
	}
	return s.withTenantTx(ctx, snap.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tenant_snapshot (id, tenant_id, application_id, snapshot_date, critical, high, medium, low, info, posture_score, components_total, components_outdated, created_at)
			VALUES ($1, $2, $3, $4::date, $5, $6, $7, $8, $9, $10, $11, $12, NOW())
			ON CONFLICT (tenant_id, application_id, snapshot_date)
			DO UPDATE SET critical = EXCLUDED.critical, high = EXCLUDED.high, medium = EXCLUDED.medium,
			              low = EXCLUDED.low, info = EXCLUDED.info, posture_score = EXCLUDED.posture_score,
			              components_total = EXCLUDED.components_total, components_outdated = EXCLUDED.components_outdated`,
			snap.ID, snap.TenantID, snap.ApplicationID, snap.SnapshotDate,
			snap.Critical, snap.High, snap.Medium, snap.Low, snap.Info,
			snap.PostureScore, snap.ComponentsTotal, snap.ComponentsOutdated,
		)
		return err
	})
}

// ListSnapshots returns snapshots for a tenant (all-tenant when appID is nil, or for one application), newest first.
func (s *PostgresStore) ListSnapshots(ctx context.Context, tenantID uuid.UUID, appID *uuid.UUID, limit int) ([]TenantSnapshot, error) {
	if limit <= 0 || limit > 365 {
		limit = 90
	}
	var out []TenantSnapshot
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, application_id, to_char(snapshot_date, 'YYYY-MM-DD'),
			       critical, high, medium, low, info, posture_score, components_total, components_outdated, created_at
			  FROM tenant_snapshot
			 WHERE tenant_id = $1
			   AND (($2::uuid IS NULL AND application_id IS NULL) OR application_id = $2)
			 ORDER BY snapshot_date DESC
			 LIMIT $3`, tenantID, appID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var it TenantSnapshot
			if err := rows.Scan(&it.ID, &it.TenantID, &it.ApplicationID, &it.SnapshotDate,
				&it.Critical, &it.High, &it.Medium, &it.Low, &it.Info,
				&it.PostureScore, &it.ComponentsTotal, &it.ComponentsOutdated, &it.CreatedAt); err != nil {
				return err
			}
			out = append(out, it)
		}
		return rows.Err()
	})
	return out, err
}

// LookupApplicationByRepoBranch resolves a type=repo Application by repository and branch (docs/35 AB2).
func (s *PostgresStore) LookupApplicationByRepoBranch(ctx context.Context, tenantID uuid.UUID, repository, branch string) (*domain.Application, error) {
	if repository == "" || branch == "" {
		return nil, nil
	}
	var app *domain.Application
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var a domain.Application
		err := tx.QueryRow(ctx, `
			SELECT id, tenant_id, slug, name, business_criticality, lifecycle, created_at
			  FROM application
			 WHERE tenant_id = $1 AND type = 'repo' AND repository = $2 AND branch = $3
			 LIMIT 1`, tenantID, repository, branch).
			Scan(&a.ID, &a.TenantID, &a.Slug, &a.Name, &a.BusinessCriticality, &a.Lifecycle, &a.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		app = &a
		return nil
	})
	return app, err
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
