package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
	"rampart/internal/normalize"
)

// SaveRunningImages replaces what a ClusterScanSource saw running, of every tenant (D238): it is for the collector, as the system role. An
// image that was there before keeps the time it was first seen.
func (s *PostgresStore) SaveRunningImages(ctx context.Context, source string, images []*domain.RunningImage) error {
	return s.withSystemTx(ctx, func(tx pgx.Tx) error {
		var now time.Time
		if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, r := range images {
			workload, err := json.Marshal(r.Workload)
			if err != nil {
				return err
			}
			batch.Queue(`INSERT INTO running_image (tenant_id, source, workload_key, workload, container, reference, image_key, digest, application_id, pods, first_seen, seen_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, (SELECT id FROM application WHERE tenant_id = $1 AND slug = $9), $10, $11, $11)
				ON CONFLICT (tenant_id, source, workload_key, container, reference, digest) DO UPDATE SET
					workload = EXCLUDED.workload, application_id = EXCLUDED.application_id, pods = EXCLUDED.pods, seen_at = EXCLUDED.seen_at`,
				r.TenantID, source, r.Workload.Key(), workload, r.Container, r.Reference, normalize.ImageRef(r.Reference), r.Digest, r.Application, r.Pods, now)
		}
		batch.Queue(`DELETE FROM running_image WHERE source = $1 AND seen_at < $2`, source, now)
		return sendBatch(ctx, tx, batch, "keep what runs")
	})
}

// repositoryName compares repositories by host and path: an upload may name one as github.com/acme/shop or git@github.com:acme/shop.git, and
// a provenance as https://github.com/acme/shop.
func repositoryName(expr string) string {
	return `lower(regexp_replace(regexp_replace(regexp_replace(` + expr + `, '^([A-Za-z+]+://)?([^/@]*@)?', ''), '^([^/:]+):(?![0-9]+/)', '\1/'), '(\.git)?/*$', ''))`
}

const runningImageSelect = `SELECT r.source, r.workload, r.container, r.reference, r.digest, r.pods, r.first_seen, r.seen_at,
		p.level, p.source_repository, p.source_digest, p.source_ref, p.invocation, p.signed_at,
		u.repository, u.commit, u.ref, u.created_at
	FROM running_image r
	LEFT JOIN LATERAL (SELECT level, source_repository, source_digest, source_ref, invocation, signed_at FROM build_provenance b
		WHERE b.tenant_id = r.tenant_id AND b.artifact_digest = r.digest ORDER BY b.level DESC, b.signed_at DESC, b.id LIMIT 1) p ON r.digest <> ''
	LEFT JOIN LATERAL (SELECT context->>'repository' AS repository, context->>'commit' AS commit, context->>'branch' AS ref, created_at FROM ingest_run i
		WHERE i.tenant_id = r.tenant_id AND i.context->>'image_digest' = r.digest AND i.context->>'image_digest' <> '' AND i.context->>'commit' <> ''
		ORDER BY i.created_at DESC, i.id LIMIT 1) u ON r.digest <> '' AND p.level IS NULL
	WHERE r.tenant_id = $1 AND `

// RunningImagesOfApplication gives the images that run and belong to an application: the workload has its label, the build is one of its
// builds, or the image is one of its assets. At most limit, by workload.
func (s *PostgresStore) RunningImagesOfApplication(ctx context.Context, tenantID, appID uuid.UUID, limit int) ([]domain.RunningImageView, error) {
	return s.runningImages(ctx, tenantID, `(r.application_id = $2
		OR (r.digest <> '' AND r.digest IN (SELECT artifact_digest FROM build_provenance WHERE tenant_id = $1 AND application_id = $2))
		OR r.image_key IN (SELECT key FROM asset WHERE tenant_id = $1 AND application_id = $2 AND type = 'image'))`, appID, limit)
}

// RunningImagesOfFinding gives where the thing a finding is about runs: the image, the images built from the repository, or the workload
// itself. ErrNotFound when the finding is not the tenant's.
func (s *PostgresStore) RunningImagesOfFinding(ctx context.Context, tenantID, findingID uuid.UUID, limit int) ([]domain.RunningImageView, error) {
	var assetID uuid.UUID
	var kind string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT a.id, a.type FROM finding f JOIN asset a ON a.id = f.asset_id WHERE f.tenant_id = $1 AND f.id = $2`, tenantID, findingID).Scan(&assetID, &kind)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	const key = `(SELECT key FROM asset WHERE tenant_id = $1 AND id = $2)`
	switch domain.AssetType(kind) {
	case domain.AssetImage:
		return s.runningImages(ctx, tenantID, `r.image_key = `+key, assetID, limit)
	case domain.AssetWorkload:
		return s.runningImages(ctx, tenantID, `r.workload_key = `+key, assetID, limit)
	case domain.AssetRepository:
		return s.runningImages(ctx, tenantID, repositoryName(`coalesce(p.source_repository, u.repository)`)+` = `+repositoryName(key), assetID, limit)
	}
	return []domain.RunningImageView{}, nil // a host or an address runs, and is no image
}

func (s *PostgresStore) runningImages(ctx context.Context, tenantID uuid.UUID, where string, arg uuid.UUID, limit int) ([]domain.RunningImageView, error) {
	out := []domain.RunningImageView{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, runningImageSelect+where+` ORDER BY r.workload_key, r.container, r.reference, r.digest, r.source LIMIT $3`, tenantID, arg, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (v domain.RunningImageView, err error) {
			var level *int
			var repo, digest, ref, run, upRepo, commit, branch *string
			var signed, uploaded *time.Time
			if err = row.Scan(&v.Source, &v.Workload, &v.Container, &v.Reference, &v.Digest, &v.Pods, &v.FirstSeen, &v.SeenAt,
				&level, &repo, &digest, &ref, &run, &signed, &upRepo, &commit, &branch, &uploaded); err != nil {
				return v, err
			}
			switch {
			case level != nil:
				v.Build = &domain.ImageBuild{Verified: true, Level: *level, Repository: deref(repo), Commit: deref(digest), Ref: deref(ref), Run: deref(run), At: *signed}
			case uploaded != nil:
				v.Build = &domain.ImageBuild{Repository: deref(upRepo), Commit: deref(commit), Ref: deref(branch), At: *uploaded}
			}
			return v, nil
		})
		return err
	})
	return out, err
}

// ReadsRunningImages says whether a ClusterScanSource in force reads the pods. Without one, nothing is known of what runs.
func (s *PostgresStore) ReadsRunningImages(ctx context.Context) (reads bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM cluster_policy WHERE kind = $1 AND applied_spec->>'runningImages' = 'true')`,
		domain.ClusterScanSourceKind).Scan(&reads)
	return reads, err
}
