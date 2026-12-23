package store

import (
	"context"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/automation"
)

// EnforcedAutomation tells which policies already acted on these findings (D228). A policy that was refused, or whose
// condition could not be decided, has not acted and is tried again.
func (s *PostgresStore) EnforcedAutomation(ctx context.Context, tenantID uuid.UUID, findings []uuid.UUID) (map[automation.Key]bool, error) {
	out := map[automation.Key]bool{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT policy_ref, finding_id FROM automation_match
			WHERE tenant_id = $1 AND finding_id = ANY($2) AND mode = 'enforce' AND outcome IN ('applied', 'nothing_to_change')`, tenantID, findings)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var k automation.Key
			if err := rows.Scan(&k.PolicyRef, &k.FindingID); err != nil {
				return err
			}
			out[k] = true
		}
		return rows.Err()
	})
	return out, err
}

// RecordAutomationMatches keeps the last result of each policy on each finding.
func (s *PostgresStore) RecordAutomationMatches(ctx context.Context, tenantID uuid.UUID, matches []automation.Match) error {
	if len(matches) == 0 {
		return nil
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		batch := &pgx.Batch{}
		for _, m := range matches {
			batch.Queue(`INSERT INTO automation_match (tenant_id, policy_ref, finding_id, mode, outcome, detail, matched_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7)
				ON CONFLICT (tenant_id, policy_ref, finding_id) DO UPDATE
				SET mode = EXCLUDED.mode, outcome = EXCLUDED.outcome, detail = EXCLUDED.detail, matched_at = EXCLUDED.matched_at`,
				tenantID, m.PolicyRef, m.FindingID, m.Mode, m.Outcome, m.Detail, m.At)
		}
		return sendBatch(ctx, tx, batch, "record automation matches")
	})
}
