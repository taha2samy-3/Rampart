package store

import (
	"context"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
	"rampart/internal/exception"
)

// ExceptionStates reads how far the server is with each exception of a tenant (D231).
func (s *PostgresStore) ExceptionStates(ctx context.Context, tenantID uuid.UUID) ([]exception.State, error) {
	var out []exception.State
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT s.namespace, s.name, s.spec_hash, s.risk_acceptance_id, s.problem, s.checked_at,
			       coalesce(r.status, ''), coalesce(r.approver, ''), coalesce(r.decision_note, ''), r.decided_at,
			       (SELECT count(*) FROM risk_acceptance_finding l WHERE l.tenant_id = s.tenant_id AND l.risk_acceptance_id = r.id),
			       (SELECT count(*) FROM risk_acceptance_finding l JOIN finding f ON f.id = l.finding_id AND f.tenant_id = l.tenant_id
			         WHERE l.tenant_id = s.tenant_id AND l.risk_acceptance_id = r.id AND f.state = 'risk_accepted' AND f.risk_acceptance_id = r.id)
			  FROM exception_state s
			  LEFT JOIN risk_acceptance r ON r.id = s.risk_acceptance_id AND r.tenant_id = s.tenant_id
			 WHERE s.tenant_id = $1 ORDER BY s.namespace, s.name`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var st exception.State
			var status string
			if err := rows.Scan(&st.Namespace, &st.Name, &st.SpecHash, &st.AcceptanceID, &st.Problem, &st.CheckedAt,
				&status, &st.Approver, &st.DecisionNote, &st.DecidedAt, &st.Findings, &st.Held); err != nil {
				return err
			}
			st.Status = domain.RiskAcceptanceStatus(status)
			out = append(out, st)
		}
		return rows.Err()
	})
	return out, err
}

// SaveExceptionState keeps how far the server is with an exception.
func (s *PostgresStore) SaveExceptionState(ctx context.Context, tenantID uuid.UUID, st exception.State) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO exception_state (tenant_id, namespace, name, spec_hash, risk_acceptance_id, problem, checked_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, namespace, name) DO UPDATE SET spec_hash = EXCLUDED.spec_hash,
				risk_acceptance_id = EXCLUDED.risk_acceptance_id, problem = EXCLUDED.problem, checked_at = EXCLUDED.checked_at`,
			tenantID, st.Namespace, st.Name, st.SpecHash, st.AcceptanceID, st.Problem, st.CheckedAt)
		return err
	})
}

// DeleteExceptionState forgets an exception that is gone.
func (s *PostgresStore) DeleteExceptionState(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM exception_state WHERE tenant_id = $1 AND namespace = $2 AND name = $3`, tenantID, namespace, name)
		return err
	})
}

// CheckExceptionNow asks to compare all the findings with the condition of the exception of an acceptance.
func (s *PostgresStore) CheckExceptionNow(ctx context.Context, tenantID, acceptanceID uuid.UUID) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE exception_state SET checked_at = NULL WHERE tenant_id = $1 AND risk_acceptance_id = $2`, tenantID, acceptanceID)
		return err
	})
}

// LockRiskAcceptance reads an acceptance with its findings, and holds it until the transaction ends.
func (s *PostgresStore) LockRiskAcceptance(ctx context.Context, tenantID, id uuid.UUID) (*domain.RiskAcceptance, error) {
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT 1 FROM risk_acceptance WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenantID, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetRiskAcceptance(ctx, tenantID, id) // read again: another transaction may have changed it while this one waited
}

// HoldExceptions returns the exceptions in force, in the order they are tried, and keeps them so until the transaction ends:
// one cannot be revoked or run out while findings are being put under it. One whose resource was changed since is left
// out, because what it says now has not been decided.
func (s *PostgresStore) HoldExceptions(ctx context.Context, tenantID uuid.UUID, now time.Time) ([]*exception.InForce, error) {
	var out []*exception.InForce
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT s.namespace, s.name, s.spec_hash, p.applied_spec, r.id
			  FROM exception_state s
			  JOIN policy_object p ON p.tenant_id = s.tenant_id AND p.kind = $3 AND p.namespace = s.namespace AND p.name = s.name AND p.applied_spec IS NOT NULL
			  JOIN risk_acceptance r ON r.tenant_id = s.tenant_id AND r.id = s.risk_acceptance_id
			 WHERE s.tenant_id = $1 AND r.status = 'approved' AND r.expires_at > $2
			 ORDER BY s.namespace, s.name
			   FOR SHARE OF r`, tenantID, now, exception.Kind)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var namespace, name, hash string
			var spec []byte
			ra := &domain.RiskAcceptance{}
			if err := rows.Scan(&namespace, &name, &hash, &spec, &ra.ID); err != nil {
				return err
			}
			ref := exception.Ref(namespace, name)
			e, err := exception.Parse(spec)
			if err != nil { // stored by a version that accepted it
				slog.WarnContext(ctx, "an exception in force cannot be read; it takes no more findings", "exception", ref, "err", err)
				continue
			}
			if e.Hash() == hash {
				out = append(out, &exception.InForce{Ref: ref, Exception: e, Acceptance: ra})
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for _, x := range out {
			if x.Acceptance, err = scanAcceptance(tx.QueryRow(ctx, `SELECT `+acceptanceCols+` FROM risk_acceptance WHERE tenant_id = $1 AND id = $2`, tenantID, x.Acceptance.ID)); err != nil {
				return err
			}
			if err := s.loadAcceptanceFindings(ctx, tx, tenantID, x.Acceptance); err != nil {
				return err
			}
		}
		return nil
	})
	return out, err
}

// LinkFindings puts findings under an acceptance.
func (s *PostgresStore) LinkFindings(ctx context.Context, tenantID, acceptanceID uuid.UUID, findings []uuid.UUID) error {
	if len(findings) == 0 {
		return nil
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO risk_acceptance_finding (tenant_id, risk_acceptance_id, finding_id)
			SELECT $1, $2, unnest($3::uuid[]) ON CONFLICT DO NOTHING`, tenantID, acceptanceID, findings)
		return err
	})
}

// UnlinkFindings takes findings out of an acceptance.
func (s *PostgresStore) UnlinkFindings(ctx context.Context, tenantID, acceptanceID uuid.UUID, findings []uuid.UUID) error {
	if len(findings) == 0 {
		return nil
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM risk_acceptance_finding WHERE tenant_id = $1 AND risk_acceptance_id = $2 AND finding_id = ANY($3)`, tenantID, acceptanceID, findings)
		return err
	})
}

// TenantsWithExceptions lists the tenants that have an exception, or had one that is still to be ended. It reads across
// tenants, so it only works through a role that bypasses row-level security (rampart_system).
func (s *PostgresStore) TenantsWithExceptions(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant_id FROM policy_object WHERE kind = $1 UNION SELECT tenant_id FROM exception_state`, exception.Kind)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}
