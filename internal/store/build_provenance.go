package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// BuildProvenance is a verified SLSA provenance of an application's artifact (G3, D194). Only provenance that
// verified is stored; Level is what the roots of trust gave it then.
type BuildProvenance struct {
	ID                uuid.UUID `json:"id"`
	ApplicationID     uuid.UUID `json:"application_id"`
	BundleSHA256      string    `json:"bundle_sha256"`
	ArtifactDigest    string    `json:"artifact_digest"`
	ArtifactName      string    `json:"artifact_name"`
	Level             int       `json:"level"`
	LevelReason       string    `json:"level_reason"`
	BuildType         string    `json:"build_type"`
	Builder           string    `json:"builder"`
	BuildConfig       string    `json:"build_config"`
	SourceRepository  string    `json:"source_repository"`
	SourceDigest      string    `json:"source_digest"`
	SourceRef         string    `json:"source_ref"`
	RunnerEnvironment string    `json:"runner_environment"`
	Invocation        string    `json:"invocation"`
	IssuerOrg         string    `json:"issuer_org"`
	SignedAt          time.Time `json:"signed_at"`
	VerifiedAt        time.Time `json:"verified_at"`
	SubmittedBy       string    `json:"submitted_by"`
}

const buildProvenanceCols = `id, application_id, bundle_sha256, artifact_digest, artifact_name, level, level_reason, build_type, builder,
	build_config, source_repository, source_digest, source_ref, runner_environment, invocation, issuer_org, signed_at, verified_at,
	submitted_by`

func scanBuildProvenance(row pgx.Row, p *BuildProvenance) error {
	return row.Scan(&p.ID, &p.ApplicationID, &p.BundleSHA256, &p.ArtifactDigest, &p.ArtifactName, &p.Level, &p.LevelReason, &p.BuildType,
		&p.Builder, &p.BuildConfig, &p.SourceRepository, &p.SourceDigest, &p.SourceRef, &p.RunnerEnvironment, &p.Invocation,
		&p.IssuerOrg, &p.SignedAt, &p.VerifiedAt, &p.SubmittedBy)
}

// SaveBuildProvenance keeps a verified provenance with its bundle. The same bundle for the same artifact is one record:
// sent again, the stored one is returned and created is false. ErrNotFound when the application is not the tenant's.
func (s *PostgresStore) SaveBuildProvenance(ctx context.Context, tenantID uuid.UUID, p BuildProvenance, bundle string) (out BuildProvenance, created bool, err error) {
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if p.ID == uuid.Nil {
			p.ID = uuid.New()
		}
		row := tx.QueryRow(ctx, `
			INSERT INTO build_provenance (id, tenant_id, application_id, bundle_sha256, bundle, artifact_digest, artifact_name, level,
				level_reason, build_type, builder, build_config, source_repository, source_digest, source_ref, runner_environment,
				invocation, issuer_org, signed_at, verified_at, submitted_by)
			SELECT $1, $2, a.id, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, NOW(), $20
			FROM application a WHERE a.tenant_id = $2 AND a.id = $3
			ON CONFLICT (tenant_id, application_id, artifact_digest, bundle_sha256) DO NOTHING
			RETURNING `+buildProvenanceCols,
			p.ID, tenantID, p.ApplicationID, p.BundleSHA256, bundle, p.ArtifactDigest, p.ArtifactName, p.Level, p.LevelReason,
			p.BuildType, p.Builder, p.BuildConfig, p.SourceRepository, p.SourceDigest, p.SourceRef, p.RunnerEnvironment, p.Invocation,
			p.IssuerOrg, p.SignedAt, p.SubmittedBy)
		err := scanBuildProvenance(row, &out)
		if err == nil {
			created = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		// Nothing inserted: the application is not the tenant's, or the record exists.
		err = scanBuildProvenance(tx.QueryRow(ctx, `SELECT `+buildProvenanceCols+` FROM build_provenance
			WHERE tenant_id = $1 AND application_id = $2 AND artifact_digest = $3 AND bundle_sha256 = $4`,
			tenantID, p.ApplicationID, p.ArtifactDigest, p.BundleSHA256), &out)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return out, created, err
}

// ListBuildProvenance is an application's verified provenance, newest signature first, at most limit.
func (s *PostgresStore) ListBuildProvenance(ctx context.Context, tenantID, appID uuid.UUID, limit int) ([]BuildProvenance, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	out := []BuildProvenance{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+buildProvenanceCols+` FROM build_provenance
			WHERE tenant_id = $1 AND application_id = $2 ORDER BY signed_at DESC, id LIMIT $3`, tenantID, appID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var p BuildProvenance
			if err := scanBuildProvenance(rows, &p); err != nil {
				return err
			}
			out = append(out, p)
		}
		return rows.Err()
	})
	return out, err
}

// GetBuildProvenanceBundle is the stored bundle of one record, for an auditor to verify again. ErrNotFound when the
// record is not the application's.
func (s *PostgresStore) GetBuildProvenanceBundle(ctx context.Context, tenantID, appID, id uuid.UUID) (string, error) {
	var b string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT bundle FROM build_provenance WHERE tenant_id = $1 AND application_id = $2 AND id = $3`,
			tenantID, appID, id).Scan(&b)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return b, err
}

// AppBuildLevel is an application's newest verified provenance in a window: what the SLSA controls read.
type AppBuildLevel struct {
	Level          int       `json:"level"`
	SignedAt       time.Time `json:"signed_at"`
	ArtifactDigest string    `json:"artifact_digest"`
}

// LatestBuildLevels is, for each application (all of the tenant's when apps is nil), its newest provenance signed
// since since. An application with none is absent.
func (s *PostgresStore) LatestBuildLevels(ctx context.Context, tenantID uuid.UUID, apps []uuid.UUID, since time.Time) (map[uuid.UUID]AppBuildLevel, error) {
	out := map[uuid.UUID]AppBuildLevel{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT DISTINCT ON (application_id) application_id, level, signed_at, artifact_digest
			FROM build_provenance
			WHERE tenant_id = $1 AND signed_at >= $2 AND ($3::uuid[] IS NULL OR application_id = ANY($3))
			ORDER BY application_id, signed_at DESC, id`, tenantID, since, apps)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var l AppBuildLevel
			if err := rows.Scan(&id, &l.Level, &l.SignedAt, &l.ArtifactDigest); err != nil {
				return err
			}
			out[id] = l
		}
		return rows.Err()
	})
	return out, err
}
