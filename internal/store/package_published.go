package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PackageVersion is an installed version of a package.
type PackageVersion struct{ PurlBase, Version string }

// VersionPublished is what the tenant's registries said about the date of one version (D222), and for a pinned GitHub
// Actions commit SHA, the resolved tag and comparison against the latest release/tag. PublishedAt is nil when none of
// them has a date for it; Error says why the last try failed.
type VersionPublished struct {
	PackageVersion
	PublishedAt     *time.Time
	FetchedAt       time.Time
	ExpiresAt       time.Time
	Error           string
	ResolvedTag     string
	CompareStatus   string
	BehindBy        *int
	ComparedAgainst string
}

// UndatedVersions returns the versions in the tenant's current SBOMs whose date is not known and may be asked for now, for the purl
// types given: the never-asked first, the versions of one package together, at most limit. For pinned GitHub Actions SHAs, a version
// is also due when its compare metadata is empty or compared against an older latest_version and expires_at has passed.
func (s *PostgresStore) UndatedVersions(ctx context.Context, tenantID uuid.UUID, purlTypes []string, now time.Time, limit int) ([]PackageVersion, error) {
	patterns := make([]string, 0, len(purlTypes))
	for _, t := range purlTypes {
		patterns = append(patterns, "pkg:"+escapeLike(t)+"/%")
	}
	var out []PackageVersion
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH latest AS (
				SELECT DISTINCT ON (asset_id, track) id FROM sbom WHERE tenant_id = $1 ORDER BY asset_id, track, created_at DESC
			), pk AS (
				SELECT DISTINCT c.purl_base, c.version FROM latest l JOIN sbom_component c ON c.sbom_id = l.id AND c.tenant_id = $1
				WHERE c.purl_base LIKE ANY($2) AND c.version <> ''
			), due AS (
				SELECT pk.purl_base, pk.version, p.expires_at FROM pk
				LEFT JOIN package_version_published p ON p.tenant_id = $1 AND p.purl_base = pk.purl_base AND p.version = pk.version
				LEFT JOIN package_latest pl ON pl.tenant_id = $1 AND pl.purl_base = pk.purl_base
				WHERE p.purl_base IS NULL
				   OR (p.published_at IS NULL AND p.expires_at <= $3)
				   OR (pk.purl_base LIKE 'pkg:github/%'
				       AND pk.version ~ '^[0-9a-fA-F]{7,40}$'
				       AND p.expires_at <= $3
				       AND (p.compare_status = '' OR (COALESCE(pl.latest_version, '') <> '' AND p.compared_against <> pl.latest_version)))
				ORDER BY p.expires_at NULLS FIRST, pk.purl_base, pk.version
				LIMIT $4
			)
			SELECT purl_base, version FROM due ORDER BY purl_base, version`, tenantID, patterns, now, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[PackageVersion])
		return err
	})
	return out, err
}

// SaveVersionsPublished records the answers. A date that is known is kept, whatever a later try says; GitHub SHA compare
// metadata is updated when a newer comparison or resolved tag is provided.
func (s *PostgresStore) SaveVersionsPublished(ctx context.Context, tenantID uuid.UUID, versions []VersionPublished) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, v := range versions {
			batch.Queue(`
				INSERT INTO package_version_published AS p (tenant_id, purl_base, version, published_at, fetched_at, expires_at, error, resolved_tag, compare_status, behind_by, compared_against)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
				ON CONFLICT (tenant_id, purl_base, version) DO UPDATE SET
					published_at     = COALESCE(p.published_at, EXCLUDED.published_at),
					fetched_at       = EXCLUDED.fetched_at,
					expires_at       = EXCLUDED.expires_at,
					error            = EXCLUDED.error,
					resolved_tag     = CASE WHEN EXCLUDED.resolved_tag <> '' THEN EXCLUDED.resolved_tag ELSE p.resolved_tag END,
					compare_status   = CASE WHEN EXCLUDED.compare_status <> '' THEN EXCLUDED.compare_status ELSE p.compare_status END,
					behind_by        = CASE WHEN EXCLUDED.compare_status <> '' THEN EXCLUDED.behind_by ELSE p.behind_by END,
					compared_against = CASE WHEN EXCLUDED.compared_against <> '' THEN EXCLUDED.compared_against ELSE p.compared_against END
				WHERE p.published_at IS NULL
				   OR (EXCLUDED.compared_against <> '' AND p.compared_against IS DISTINCT FROM EXCLUDED.compared_against)
				   OR (EXCLUDED.compare_status <> '' AND p.compare_status = '')
				   OR (EXCLUDED.resolved_tag <> '' AND p.resolved_tag = '')`,
				tenantID, v.PurlBase, v.Version, v.PublishedAt, v.FetchedAt, v.ExpiresAt, v.Error, v.ResolvedTag, v.CompareStatus, v.BehindBy, v.ComparedAgainst)
		}
		return tx.SendBatch(ctx, batch).Close()
	})
}

// VersionPublishedReader reads resolved tag/compare metadata for multiple (purl_base, version) pairs at once.
type VersionPublishedReader interface {
	VersionsPublished(ctx context.Context, tenantID uuid.UUID, versions []PackageVersion) (map[PackageVersion]VersionPublished, error)
}

// VersionsPublished returns stored version metadata for the given (purl_base, version) pairs.
func (s *PostgresStore) VersionsPublished(ctx context.Context, tenantID uuid.UUID, versions []PackageVersion) (map[PackageVersion]VersionPublished, error) {
	out := make(map[PackageVersion]VersionPublished, len(versions))
	if len(versions) == 0 {
		return out, nil
	}
	bases := make([]string, len(versions))
	vers := make([]string, len(versions))
	for i, v := range versions {
		bases[i] = v.PurlBase
		vers[i] = v.Version
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT p.purl_base, p.version, p.published_at, p.fetched_at, p.expires_at, p.error,
			       p.resolved_tag, p.compare_status, p.behind_by, p.compared_against
			FROM package_version_published p
			JOIN unnest($2::text[], $3::text[]) AS k(pb, ver)
			  ON p.purl_base = k.pb AND p.version = k.ver
			WHERE p.tenant_id = $1`, tenantID, bases, vers)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r VersionPublished
			if err := rows.Scan(&r.PurlBase, &r.Version, &r.PublishedAt, &r.FetchedAt, &r.ExpiresAt, &r.Error,
				&r.ResolvedTag, &r.CompareStatus, &r.BehindBy, &r.ComparedAgainst); err != nil {
				return err
			}
			out[r.PackageVersion] = r
		}
		return rows.Err()
	})
	return out, err
}

// VersionDates returns when the versions in one SBOM were published. A version without a known date is left out.
func (s *PostgresStore) VersionDates(ctx context.Context, tenantID, sbomID uuid.UUID) (map[PackageVersion]time.Time, error) {
	out := map[PackageVersion]time.Time{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT DISTINCT p.purl_base, p.version, p.published_at
			  FROM sbom_component c
			  JOIN package_version_published p ON p.tenant_id = $1 AND p.purl_base = c.purl_base AND p.version = c.version
			 WHERE c.tenant_id = $1 AND c.sbom_id = $2 AND p.published_at IS NOT NULL`, tenantID, sbomID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var v PackageVersion
			var at time.Time
			if err := rows.Scan(&v.PurlBase, &v.Version, &at); err != nil {
				return err
			}
			out[v] = at
		}
		return rows.Err()
	})
	return out, err
}
