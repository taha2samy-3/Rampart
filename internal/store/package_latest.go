package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// PackageLatest is what the tenant's registries last said about one package (D175).
type PackageLatest struct {
	PurlBase      string
	Ecosystem     string
	LatestVersion string
	PublishedAt   *time.Time
	Registry      string
	FetchedAt     time.Time
	ExpiresAt     time.Time
	Error         string
	LatestCommit  string
}

// StalePackages returns, for the purl types given (pkg:npm/, pkg:gem/...), the packages of the tenant's current
// SBOMs (the newest of every asset and track) and of its open findings that have never been asked about or whose answer
// has expired, the never-asked first, at most limit. A scanner's report names packages that no SBOM may list (D263).
func (s *PostgresStore) StalePackages(ctx context.Context, tenantID uuid.UUID, purlTypes []string, now time.Time, limit int) ([]string, error) {
	patterns := make([]string, 0, len(purlTypes))
	for _, t := range purlTypes {
		patterns = append(patterns, "pkg:"+escapeLike(t)+"/%")
	}
	var out []string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH latest AS (
				SELECT DISTINCT ON (asset_id, track) id FROM sbom WHERE tenant_id = $1 ORDER BY asset_id, track, created_at DESC
			), pk AS (
				SELECT DISTINCT c.purl_base FROM latest l JOIN sbom_component c ON c.sbom_id = l.id AND c.tenant_id = $1
				WHERE c.purl_base LIKE ANY($2)
				UNION
				SELECT location->'package'->>'purl_base' FROM finding
				WHERE tenant_id = $1 AND detection = 'present' AND state IN `+activeStates+` AND location->'package'->>'purl_base' LIKE ANY($2)
			)
			SELECT pk.purl_base FROM pk
			LEFT JOIN package_latest p ON p.tenant_id = $1 AND p.purl_base = pk.purl_base
			WHERE p.purl_base IS NULL OR p.expires_at <= $3
			ORDER BY p.expires_at NULLS FIRST, pk.purl_base
			LIMIT $4`, tenantID, patterns, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var pb string
			if err := rows.Scan(&pb); err != nil {
				return err
			}
			out = append(out, pb)
		}
		return rows.Err()
	})
	return out, err
}

// SavePackageLatest records an answer. A failed attempt (Error set) keeps the last good version, its date and the
// registry that gave it, and records only the error and when to try again.
func (s *PostgresStore) SavePackageLatest(ctx context.Context, tenantID uuid.UUID, p PackageLatest) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO package_latest (tenant_id, purl_base, ecosystem, latest_version, published_at, registry, fetched_at, expires_at, error, latest_commit)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (tenant_id, purl_base) DO UPDATE SET
				latest_version = CASE WHEN EXCLUDED.error = '' THEN EXCLUDED.latest_version ELSE package_latest.latest_version END,
				published_at   = CASE WHEN EXCLUDED.error = '' THEN EXCLUDED.published_at   ELSE package_latest.published_at END,
				registry       = CASE WHEN EXCLUDED.error = '' THEN EXCLUDED.registry       ELSE package_latest.registry END,
				fetched_at     = CASE WHEN EXCLUDED.error = '' THEN EXCLUDED.fetched_at     ELSE package_latest.fetched_at END,
				latest_commit  = CASE
					WHEN EXCLUDED.error = '' AND EXCLUDED.latest_commit <> '' THEN EXCLUDED.latest_commit
					WHEN EXCLUDED.error = '' AND EXCLUDED.latest_version <> package_latest.latest_version THEN ''
					ELSE package_latest.latest_commit
				END,
				expires_at     = EXCLUDED.expires_at,
				error          = EXCLUDED.error`,
			tenantID, p.PurlBase, p.Ecosystem, p.LatestVersion, p.PublishedAt, p.Registry, p.FetchedAt, p.ExpiresAt, p.Error, p.LatestCommit)
		return err
	})
}

// GetPackageLatest reads one package's row; nil when it was never asked about.
func (s *PostgresStore) GetPackageLatest(ctx context.Context, tenantID uuid.UUID, purlBase string) (*PackageLatest, error) {
	var p *PackageLatest
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var r PackageLatest
		err := tx.QueryRow(ctx, `SELECT purl_base, ecosystem, latest_version, published_at, registry, fetched_at, expires_at, error, latest_commit
			FROM package_latest WHERE tenant_id = $1 AND purl_base = $2`, tenantID, purlBase).
			Scan(&r.PurlBase, &r.Ecosystem, &r.LatestVersion, &r.PublishedAt, &r.Registry, &r.FetchedAt, &r.ExpiresAt, &r.Error, &r.LatestCommit)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			p = &r
		}
		return err
	})
	return p, err
}

// PackageLatestReader reads what the registries last said about several packages at once. Only the PostgreSQL store has it.
type PackageLatestReader interface {
	PackagesLatest(ctx context.Context, tenantID uuid.UUID, purlBases []string) (map[string]PackageLatest, error)
}

// PackagesLatest is GetPackageLatest for many packages, by purl base. A package nobody asked about is left out.
func (s *PostgresStore) PackagesLatest(ctx context.Context, tenantID uuid.UUID, purlBases []string) (map[string]PackageLatest, error) {
	out := make(map[string]PackageLatest, len(purlBases))
	if len(purlBases) == 0 {
		return out, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT purl_base, ecosystem, latest_version, published_at, registry, fetched_at, expires_at, error, latest_commit
			FROM package_latest WHERE tenant_id = $1 AND purl_base = ANY($2)`, tenantID, purlBases)
		if err != nil {
			return err
		}
		all, err := pgx.CollectRows(rows, pgx.RowToStructByPos[PackageLatest])
		for _, p := range all {
			out[p.PurlBase] = p
		}
		return err
	})
	return out, err
}
