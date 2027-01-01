package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/crosstool"
	"rampart/internal/domain"
)

// LockTrack holds what several tools report about one asset and track, until the transaction ends. It is taken before any of the
// findings is locked: two tools that report at the same moment must see each other's.
func (s *PostgresStore) LockTrack(ctx context.Context, tenantID, assetID uuid.UUID, track string) error {
	if s.tx == nil {
		return errors.New("store: LockTrack requires InTenantTx")
	}
	_, err := s.tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "cross-tool/"+tenantID.String()+"/"+assetID.String()+"/"+track)
	return err
}

// CorrelatedGroups gives the findings that share each correlation key, locked.
func (s *PostgresStore) CorrelatedGroups(ctx context.Context, tenantID uuid.UUID, keys []string) (map[string][]crosstool.Member, error) {
	out := map[string][]crosstool.Member{}
	if len(keys) == 0 {
		return out, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id FROM finding WHERE tenant_id = $1 AND correlation_key = ANY($2)`, tenantID, keys)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		if err != nil {
			return err
		}
		locked, err := (&PostgresStore{pool: s.pool, tx: tx, txTenant: tenantID}).LockFindings(ctx, tenantID, ids)
		if err != nil {
			return err
		}
		ticketed := map[uuid.UUID]bool{}
		rows, err = tx.Query(ctx, `SELECT finding_id FROM ticket_finding WHERE tenant_id = $1 AND finding_id = ANY($2)
			UNION SELECT finding_id FROM action_ledger WHERE tenant_id = $1 AND finding_id = ANY($2) AND action = $3`, tenantID, ids, domain.ActionCreateTicket)
		if err != nil {
			return err
		}
		var id uuid.UUID
		if _, err := pgx.ForEachRow(rows, []any{&id}, func() error { ticketed[id] = true; return nil }); err != nil {
			return err
		}
		for _, f := range locked {
			out[f.CorrelationKey] = append(out[f.CorrelationKey], crosstool.Member{Finding: f, Ticketed: ticketed[f.ID]})
		}
		return nil
	})
	return out, err
}

// CorrelatedTrack is an asset and track with groups to look at.
type CorrelatedTrack struct {
	AssetID uuid.UUID
	Track   string
	Keys    []string
}

// UnsettledGroups gives the groups to look at. With all, those in which more than one tool reports something, or something was put aside.
// Without, those whose findings were put aside for one that no longer stands: a person closed it, or it is gone.
func (s *PostgresStore) UnsettledGroups(ctx context.Context, tenantID uuid.UUID, all bool) ([]CorrelatedTrack, error) {
	query := `SELECT asset_id, track, array_agg(DISTINCT correlation_key) FROM finding d
		WHERE tenant_id = $1 AND cross_tool = 'aside' AND state = 'duplicate' AND correlation_key IS NOT NULL AND NOT EXISTS (
			SELECT 1 FROM finding f WHERE f.tenant_id = $1 AND f.id = d.duplicate_of_id
			AND f.state IN ('open', 'under_investigation', 'affected', 'not_affected', 'risk_accepted', 'out_of_scope'))
		GROUP BY asset_id, track ORDER BY asset_id, track`
	if all {
		query = `SELECT asset_id, track, array_agg(correlation_key) FROM (
			SELECT asset_id, track, correlation_key FROM finding WHERE tenant_id = $1 AND correlation_key IS NOT NULL
				AND (state IN ('open', 'under_investigation', 'affected', 'not_affected', 'risk_accepted', 'out_of_scope') OR cross_tool = 'aside')
			GROUP BY asset_id, track, correlation_key
			HAVING count(DISTINCT rule_scanner_family) > 1 OR bool_or(cross_tool = 'aside')) g
			GROUP BY asset_id, track ORDER BY asset_id, track`
	}
	var out []CorrelatedTrack
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, query, tenantID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[CorrelatedTrack])
		return err
	})
	return out, err
}

// SaveCrossTool writes what became of findings that a policy put aside or gave back.
func (s *PostgresStore) SaveCrossTool(ctx context.Context, tenantID uuid.UUID, fs []*domain.Finding) error {
	if len(fs) == 0 {
		return nil
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, f := range fs {
			var resolution *string
			if f.Resolution != nil {
				r := string(*f.Resolution)
				resolution = &r
			}
			batch.Queue(`UPDATE finding SET state = $3, previous_state = $4, state_reason = $5, resolution = $6, resolved_at = $7, duplicate_of_id = $8,
				cross_tool = $9, risk_score = $10, risk_band = $11, sla_due_date = $12, decision = $13, version = version + 1, updated_at = NOW() WHERE tenant_id = $1 AND id = $2`,
				tenantID, f.ID, string(f.State), nonEmpty(string(f.PreviousState)), nonEmpty(f.StateReason), resolution, f.ResolvedAt, f.DuplicateOfID,
				nonEmpty(f.CrossTool), f.RiskScore, riskBand(f), f.SLADue, nonEmpty(f.Decision))
			f.Version++
		}
		return sendBatch(ctx, tx, batch, "put findings aside")
	})
}

// DedupState gives the policy with which all the groups of a tenant were last looked at, and when.
func (s *PostgresStore) DedupState(ctx context.Context, tenantID uuid.UUID) (hash string, at time.Time, err error) {
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT policy_hash, checked_at FROM dedup_state WHERE tenant_id = $1`, tenantID).Scan(&hash, &at)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return hash, at, err
}

// SaveDedupState keeps it.
func (s *PostgresStore) SaveDedupState(ctx context.Context, tenantID uuid.UUID, hash string, at time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO dedup_state (tenant_id, policy_hash, checked_at) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id) DO UPDATE SET policy_hash = EXCLUDED.policy_hash, checked_at = EXCLUDED.checked_at`, tenantID, hash, at)
		return err
	})
}

// TenantsWithDedup lists the tenants that have a DedupPolicy, or had one: all of them when there is one for the cluster.
func (s *PostgresStore) TenantsWithDedup(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant_id FROM policy_object WHERE kind = $1 UNION SELECT tenant_id FROM dedup_state
		UNION SELECT t.id FROM tenant t WHERE EXISTS (SELECT 1 FROM cluster_policy WHERE kind = $1)`, crosstool.Kind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// CountSetAside counts the findings that are duplicates because a DedupPolicy says so.
func (s *PostgresStore) CountSetAside(ctx context.Context, tenantID uuid.UUID) (n int, err error) {
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM finding WHERE tenant_id = $1 AND cross_tool = 'aside' AND state = 'duplicate'`, tenantID).Scan(&n)
	})
	return n, err
}
