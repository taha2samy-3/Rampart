package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rampart/internal/domain"
)

// GateVerdicts keeps what the CI gate answered (D266).
type GateVerdicts interface {
	RecordGateVerdict(ctx context.Context, v *domain.GateVerdict) error
	ListGateVerdicts(ctx context.Context, tenantID uuid.UUID, f GateVerdictFilter) ([]domain.GateVerdict, error)
}

// GateVerdictFilter narrows the list; the zero value is everything, newest first.
type GateVerdictFilter struct {
	Application uuid.UUID
	Outcome     domain.GateOutcome
	Limit       int
	After       *RunPosition // the asked_at and id of the last row of the page before
}

var _ GateVerdicts = (*PostgresStore)(nil)

// gateResultHash is the same for two answers that say the same about a build. A report uploaded again is another run, and
// so another result.
func gateResultHash(v *domain.GateVerdict) string {
	keys := make([]string, 0, len(v.Blocking))
	for _, b := range v.Blocking {
		keys = append(keys, b.Key+"|"+b.Policy)
	}
	runs := make([]string, 0, len(v.Runs))
	for _, r := range v.Runs {
		runs = append(runs, r.String())
	}
	expected := slices.Clone(v.Expected)
	for _, l := range [][]string{keys, runs, expected} {
		slices.Sort(l)
	}
	raw, _ := json.Marshal([]any{v.Outcome, v.FailOn, expected, runs, keys, v.BlockingCount, v.New, v.Fixed, v.Existing, v.Reasons})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// RecordGateVerdict stores an answer. When the newest one for the same build says the same, only its time moves.
func (s *PostgresStore) RecordGateVerdict(ctx context.Context, v *domain.GateVerdict) error {
	hash := gateResultHash(v) // over every blocking finding, before the list is cut
	blocking := v.Blocking[:min(len(v.Blocking), domain.MaxGateBlocking)]
	if blocking == nil {
		blocking = []domain.GateBlocking{}
	}
	list, err := json.Marshal(blocking)
	if err != nil {
		return fmt.Errorf("store: gate verdict: %w", err)
	}
	return s.withTenantTx(ctx, v.TenantID, func(tx pgx.Tx) error {
		// Two jobs of one pipeline can ask at the same moment.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`,
			fmt.Sprintf("gate:%s:%s:%s:%s", v.TenantID, v.ScanSourceID, v.Commit, v.ImageDigest)); err != nil {
			return err
		}
		var id uuid.UUID
		var last string
		err := tx.QueryRow(ctx, `SELECT id, result_hash FROM gate_verdict
			WHERE tenant_id = $1 AND scan_source_id = $2 AND commit_sha = $3 AND image_digest = $4
			ORDER BY created_at DESC, id DESC LIMIT 1`, v.TenantID, v.ScanSourceID, v.Commit, v.ImageDigest).Scan(&id, &last)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if err == nil && last == hash {
			_, err = tx.Exec(ctx, `UPDATE gate_verdict SET asked = asked + 1, asked_at = clock_timestamp() WHERE tenant_id = $1 AND id = $2`, v.TenantID, id)
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO gate_verdict (id, tenant_id, scan_source_id, commit_sha, image_digest, repository, branch,
				pipeline_url, application_ids, run_ids, expected, fail_on, outcome, reasons, new_count, fixed_count, existing_count,
				blocking_count, blocking, result_hash, created_at, asked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, clock_timestamp(), clock_timestamp())`,
			domain.NewID(), v.TenantID, v.ScanSourceID, v.Commit, v.ImageDigest, v.Repository, v.Branch, v.PipelineURL,
			notNil(v.ApplicationIDs), notNil(v.Runs), notNil(v.Expected), string(v.FailOn), string(v.Outcome), notNil(v.Reasons),
			v.New, v.Fixed, v.Existing, v.BlockingCount, list, hash)
		return err
	})
}

func notNil[T any](l []T) []T {
	if l == nil {
		return []T{}
	}
	return l
}

// ListGateVerdicts returns the stored answers, the one asked last first. A blocking finding gets the id it has in the
// inventory now, and an application its name of now.
func (s *PostgresStore) ListGateVerdicts(ctx context.Context, tenantID uuid.UUID, f GateVerdictFilter) ([]domain.GateVerdict, error) {
	var after *time.Time
	var afterID uuid.UUID
	if f.After != nil {
		after, afterID = &f.After.CreatedAt, f.After.ID
	}
	out := []domain.GateVerdict{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, scan_source_id, commit_sha, image_digest, repository, branch, pipeline_url, application_ids,
				run_ids, expected, fail_on, outcome, reasons, new_count, fixed_count, existing_count, blocking_count, blocking, asked, created_at, asked_at
			FROM gate_verdict
			WHERE tenant_id = $1 AND ($2::uuid IS NULL OR application_ids @> ARRAY[$2::uuid]) AND ($3 = '' OR outcome = $3)
			  AND ($4::timestamptz IS NULL OR (asked_at, id) < ($4, $5))
			ORDER BY asked_at DESC, id DESC LIMIT $6`, tenantID, nilIfZero(f.Application), string(f.Outcome), after, afterID, f.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			v := domain.GateVerdict{TenantID: tenantID, Applications: []domain.GateApplication{}}
			var failOn, outcome string
			var blocking []byte
			if err := rows.Scan(&v.ID, &v.ScanSourceID, &v.Commit, &v.ImageDigest, &v.Repository, &v.Branch, &v.PipelineURL, &v.ApplicationIDs,
				&v.Runs, &v.Expected, &failOn, &outcome, &v.Reasons, &v.New, &v.Fixed, &v.Existing, &v.BlockingCount, &blocking, &v.Asked,
				&v.CreatedAt, &v.AskedAt); err != nil {
				return err
			}
			v.FailOn, v.Outcome = domain.Severity(failOn), domain.GateOutcome(outcome)
			if err := json.Unmarshal(blocking, &v.Blocking); err != nil {
				return fmt.Errorf("store: gate verdict %s: %w", v.ID, err)
			}
			out = append(out, v)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		return nameGateVerdicts(ctx, tx, tenantID, out)
	})
	return out, err
}

func nameGateVerdicts(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, list []domain.GateVerdict) error {
	var apps []uuid.UUID
	var keys []string
	for _, v := range list {
		apps = append(apps, v.ApplicationIDs...)
		for _, b := range v.Blocking {
			keys = append(keys, b.Key)
		}
	}
	names := map[uuid.UUID]string{}
	if len(apps) > 0 {
		rows, err := tx.Query(ctx, `SELECT id, name FROM application WHERE tenant_id = $1 AND id = ANY($2)`, tenantID, apps)
		if err != nil {
			return err
		}
		var id uuid.UUID
		var name string
		if _, err := pgx.ForEachRow(rows, []any{&id, &name}, func() error { names[id] = name; return nil }); err != nil {
			return err
		}
	}
	ids := map[string]uuid.UUID{}
	if len(keys) > 0 {
		rows, err := tx.Query(ctx, `SELECT finding_key, id FROM finding WHERE tenant_id = $1 AND finding_key = ANY($2)`, tenantID, keys)
		if err != nil {
			return err
		}
		var key string
		var id uuid.UUID
		if _, err := pgx.ForEachRow(rows, []any{&key, &id}, func() error { ids[key] = id; return nil }); err != nil {
			return err
		}
	}
	for i := range list {
		for _, id := range list[i].ApplicationIDs {
			if name, ok := names[id]; ok { // a deleted application has no page to link to
				list[i].Applications = append(list[i].Applications, domain.GateApplication{ID: id, Name: name})
			}
		}
		for j := range list[i].Blocking {
			if id, ok := ids[list[i].Blocking[j].Key]; ok {
				list[i].Blocking[j].FindingID = &id
			}
		}
	}
	return nil
}
