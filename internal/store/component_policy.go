package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
	"rampart/internal/registry"
)

// LatestPackages returns what the registries said about the packages of one SBOM, by purl base (docs/54 W2). A package
// nobody answered for is left out.
func (s *PostgresStore) LatestPackages(ctx context.Context, tenantID, sbomID uuid.UUID) (map[string]registry.Known, error) {
	out := map[string]registry.Known{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT pl.purl_base, pl.ecosystem, pl.latest_version
			  FROM sbom_component c
			  JOIN package_latest pl ON pl.tenant_id = $1 AND pl.purl_base = c.purl_base
			 WHERE c.tenant_id = $1 AND c.sbom_id = $2 AND pl.latest_version <> ''`, tenantID, sbomID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var base string
			var k registry.Known
			if err := rows.Scan(&base, &k.Ecosystem, &k.Latest); err != nil {
				return err
			}
			out[base] = k
		}
		return rows.Err()
	})
	return out, err
}

// EvaluatedPolicies returns the component policies that have a record of an evaluation, whether they still exist or not.
func (s *PostgresStore) EvaluatedPolicies(ctx context.Context, tenantID uuid.UUID) ([]domain.AnalyzerRef, error) {
	var out []domain.AnalyzerRef
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT analyzer_scope, analyzer_namespace, analyzer_name FROM sbom_analysis
			 WHERE tenant_id = $1 AND analyzer_kind = 'policy' ORDER BY 1, 2, 3`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r := domain.AnalyzerRef{Kind: domain.AnalyzerKindPolicy}
			if err := rows.Scan(&r.Scope, &r.Namespace, &r.Name); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// ForgetPolicy removes the records of a policy that is gone, once its newest evaluation of every current SBOM is over
// and used the digest given. It reports whether it did. Only the system role may delete these rows.
func (s *PostgresStore) ForgetPolicy(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, digest string) (bool, error) {
	forgotten := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			WITH latest AS (
			    SELECT DISTINCT ON (asset_id, track) id FROM sbom WHERE tenant_id = $1 ORDER BY asset_id, track, created_at DESC, id
			)
			DELETE FROM sbom_analysis
			 WHERE tenant_id = $1 AND analyzer_kind = 'policy' AND analyzer_scope = $2 AND analyzer_namespace = $3 AND analyzer_name = $4
			   AND NOT EXISTS (
			       SELECT 1 FROM latest l
			         LEFT JOIN sbom_analysis a ON a.tenant_id = $1 AND a.sbom_id = l.id AND a.analyzer_kind = 'policy'
			              AND a.analyzer_scope = $2 AND a.analyzer_namespace = $3 AND a.analyzer_name = $4
			        WHERE a.sbom_id IS NULL OR a.input_digest <> $5 OR a.state NOT IN ('completed', 'cancelled', 'not_applicable'))`,
			tenantID, ref.Scope, ref.Namespace, ref.Name, digest)
		forgotten = err == nil && tag.RowsAffected() > 0
		return err
	})
	return forgotten, err
}
