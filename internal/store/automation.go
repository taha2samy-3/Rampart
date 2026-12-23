package store

import (
	"context"
	"time"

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

// deleteAutomationPolicy removes a policy with its results: one made again under the same name starts afresh.
func (s *PostgresStore) deleteAutomationPolicy(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
	return s.withSystemTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM automation_match WHERE tenant_id = $1 AND policy_ref = $2`, tenantID, automation.Ref("tenant", namespace, name)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM policy_object WHERE tenant_id = $1 AND kind = $2 AND namespace = $3 AND name = $4`, tenantID, automation.Kind, namespace, name)
		return err
	})
}

// AutomationResults counts the last results of each policy by outcome, by the policy's reference.
func (s *PostgresStore) AutomationResults(ctx context.Context, tenantID uuid.UUID) (map[string]automation.Results, error) {
	out := map[string]automation.Results{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT policy_ref, outcome, count(*), max(matched_at) FROM automation_match WHERE tenant_id = $1 GROUP BY 1, 2`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var ref, outcome string
			var n int
			var last time.Time
			if err := rows.Scan(&ref, &outcome, &n, &last); err != nil {
				return err
			}
			r := out[ref]
			r.Add(outcome, n, last)
			out[ref] = r
		}
		return rows.Err()
	})
	return out, err
}

// ListAutomationMatches lists the findings a policy matched, newest first, after a position (nil for the start). An empty
// outcome is every outcome.
func (s *PostgresStore) ListAutomationMatches(ctx context.Context, tenantID uuid.UUID, ref, outcome string, after *automation.Position, limit int) ([]automation.MatchedFinding, error) {
	var at *time.Time
	var id *uuid.UUID
	if after != nil {
		at, id = &after.At, &after.FindingID
	}
	out := []automation.MatchedFinding{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT m.finding_id, f.title, f.severity, f.state, coalesce(a.name, ''), m.mode, m.outcome, m.detail, m.matched_at
			  FROM automation_match m
			  JOIN finding f ON f.id = m.finding_id AND f.tenant_id = m.tenant_id
			  LEFT JOIN application a ON a.id = f.application_id AND a.tenant_id = f.tenant_id
			 WHERE m.tenant_id = $1 AND m.policy_ref = $2 AND ($3 = '' OR m.outcome = $3)
			   AND ($4::timestamptz IS NULL OR (m.matched_at, m.finding_id) < ($4, $5::uuid))
			 ORDER BY m.matched_at DESC, m.finding_id DESC LIMIT $6`, tenantID, ref, outcome, at, id, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var m automation.MatchedFinding
			if err := rows.Scan(&m.FindingID, &m.Title, &m.Severity, &m.State, &m.Application, &m.Mode, &m.Outcome, &m.Detail, &m.MatchedAt); err != nil {
				return err
			}
			out = append(out, m)
		}
		return rows.Err()
	})
	return out, err
}
