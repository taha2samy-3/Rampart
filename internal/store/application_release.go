package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rampart/internal/domain"
)

// ListClaimingApplications returns the tenant's applications that claim uploads, in slug order: type repo by repository
// and ref (AB2, D173), type machine by host name (D207).
func (s *PostgresStore) ListClaimingApplications(ctx context.Context, tenantID uuid.UUID) ([]domain.Application, error) {
	var out []domain.Application
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+applicationCols+` FROM application WHERE tenant_id = $1 AND type IN ('repo', 'machine') ORDER BY slug`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a domain.Application
			if err := scanApplication(rows, &a); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// newerReleaseExists is true when the application has a release seen after the given tag was first seen; ties on
// the time are broken by the tag, so exactly one release is the latest.
const newerReleaseExists = `EXISTS (
	SELECT 1 FROM application_release o, application_release r
	WHERE r.tenant_id = $1 AND r.application_id = $2 AND r.tag = $3
	  AND o.tenant_id = $1 AND o.application_id = $2 AND o.tag <> $3
	  AND (o.first_seen > r.first_seen OR (o.first_seen = r.first_seen AND o.tag > r.tag)))`

// RecordApplicationRelease records that a run reported on a release of an application (D173) and says whether that
// release is the latest. A release seen again keeps its place in the order (first_seen) and takes the new run and
// commit; a tag moved to another commit is the same release.
func (s *PostgresStore) RecordApplicationRelease(ctx context.Context, tenantID, appID uuid.UUID, tag, commit string, runID uuid.UUID) (bool, error) {
	var newer bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `
			INSERT INTO application_release (tenant_id, application_id, tag, commit_sha, ingest_run_id)
			VALUES ($1, $2, $3, $4, $5)
			ON CONFLICT (tenant_id, application_id, tag) DO UPDATE SET
				last_seen = NOW(), ingest_run_id = EXCLUDED.ingest_run_id,
				commit_sha = CASE WHEN EXCLUDED.commit_sha <> '' THEN EXCLUDED.commit_sha ELSE application_release.commit_sha END`,
			tenantID, appID, tag, commit, runID); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `SELECT `+newerReleaseExists, tenantID, appID, tag).Scan(&newer)
	})
	return !newer, err
}

// IsLatestApplicationRelease says whether tag is the application's latest release. A tag that is not recorded is not.
func (s *PostgresStore) IsLatestApplicationRelease(ctx context.Context, tenantID, appID uuid.UUID, tag string) (bool, error) {
	var known, newer bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM application_release WHERE tenant_id = $1 AND application_id = $2 AND tag = $3), `+
			newerReleaseExists, tenantID, appID, tag).Scan(&known, &newer)
	})
	return known && !newer, err
}

// ListApplicationReleases returns an application's releases, the latest first.
func (s *PostgresStore) ListApplicationReleases(ctx context.Context, tenantID, appID uuid.UUID) ([]domain.ApplicationRelease, error) {
	var out []domain.ApplicationRelease
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT ar.application_id, ar.tag, ar.commit_sha, ar.ingest_run_id, ar.first_seen, ar.last_seen, sb.id
			FROM application_release ar
			LEFT JOIN LATERAL (
				SELECT s.id FROM sbom s
				JOIN ingest_run r ON r.tenant_id = s.tenant_id AND r.id = s.ingest_run_id
				WHERE s.tenant_id = ar.tenant_id AND s.track = 'release' AND r.application_id = ar.application_id
				  AND (r.context->>'branch' = ar.tag OR r.context->>'branch' = 'refs/tags/' || ar.tag)
				ORDER BY s.created_at DESC LIMIT 1) sb ON true
			WHERE ar.tenant_id = $1 AND ar.application_id = $2
			ORDER BY ar.first_seen DESC, ar.tag DESC`, tenantID, appID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r domain.ApplicationRelease
			if err := rows.Scan(&r.ApplicationID, &r.Tag, &r.Commit, &r.IngestRunID, &r.FirstSeen, &r.LastSeen, &r.SBOMID); err != nil {
				return err
			}
			r.Latest = len(out) == 0
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
