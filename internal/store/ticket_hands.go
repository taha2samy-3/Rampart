package store

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

var _ domain.TicketsByHand = (*PostgresStore)(nil)

// lockTicketLinks lets the people of a tenant who link and unlink at the same moment come one after the other. Without it one finding gets two
// tickets, or the last two findings are taken off a ticket and nobody sees that it is empty.
func lockTicketLinks(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ticket-link:' || $1::text, 0))`, tenantID)
	return err
}

func (s *PostgresStore) TicketWithFindings(ctx context.Context, tenantID, ticketID uuid.UUID) (*domain.TicketSummary, []uuid.UUID, error) {
	var out *domain.TicketSummary
	var ids []uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		found, err := ticketSummaries(ctx, tx, `t.id = $3`, `t.id`, tenantID, 1, ticketID)
		if err != nil || len(found) == 0 {
			return err
		}
		out = &found[0]
		rows, err := tx.Query(ctx, `SELECT finding_id FROM ticket_finding WHERE tenant_id = $1 AND ticket_id = $2 ORDER BY finding_id`, tenantID, ticketID)
		if err != nil {
			return err
		}
		ids, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	return out, ids, err
}

func (s *PostgresStore) LinkTicket(ctx context.Context, tenantID uuid.UUID, connector string, t domain.FoundTicket, findings []uuid.UUID) (*domain.TicketSummary, []uuid.UUID, error) {
	did, err := json.Marshal(map[string]string{"ticket_id": t.Ref, "url": t.URL, "connector": connector})
	if err != nil {
		return nil, nil, err
	}
	var out *domain.TicketSummary
	var linked []uuid.UUID
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := lockTicketLinks(ctx, tx, tenantID); err != nil {
			return err
		}
		// The reservation says that this finding has its ticket, so the policy opens none. One that waits for its ticket keeps waiting.
		rows, err := tx.Query(ctx, `INSERT INTO action_ledger (tenant_id, policy_id, finding_id, action, created_at, status, updated_at, result)
			SELECT f.tenant_id, $2, f.id, $3, NOW(), 'done', NOW(), $5 FROM finding f
			WHERE f.tenant_id = $1 AND f.id = ANY($4) AND f.state IN `+activeStates+` AND NOT EXISTS (
				SELECT 1 FROM ticket_finding tf JOIN ticket t ON t.tenant_id = tf.tenant_id AND t.id = tf.ticket_id
				WHERE tf.tenant_id = f.tenant_id AND tf.finding_id = f.id AND t.state <> 'missing')
			AND NOT EXISTS (SELECT 1 FROM finding_group_member m JOIN finding_group g ON g.tenant_id = m.tenant_id AND g.id = m.group_id
				WHERE m.tenant_id = f.tenant_id AND m.finding_id = f.id AND g.ticket_status = 'reserved') -- it waits for the ticket of its group
			ON CONFLICT (tenant_id, policy_id, finding_id, action) DO UPDATE
			SET status = 'done', attempts = 0, last_error = NULL, updated_at = NOW(), result = EXCLUDED.result
			WHERE action_ledger.status <> 'reserved'
			RETURNING finding_id`, tenantID, domain.PolicyTicketOnCriticalID, ticketAction, findings, did)
		if err != nil {
			return err
		}
		if linked, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID]); err != nil || len(linked) == 0 {
			return err
		}
		// Rampart may know the ticket: from another finding, or because it was left as it is. It is followed from now on.
		id := domain.NewID()
		if err := tx.QueryRow(ctx, `INSERT INTO ticket (id, tenant_id, connector, external_ref, url, platform_id, state, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, 'open', NOW(), NOW())
			ON CONFLICT (tenant_id, connector, external_ref) DO UPDATE SET url = EXCLUDED.url, state = 'open', held = FALSE, `+clearSync+`, `+clearSeen+`,
				platform_id = CASE EXCLUDED.platform_id WHEN '' THEN ticket.platform_id ELSE EXCLUDED.platform_id END, updated_at = NOW()
			RETURNING id`, id, tenantID, connector, t.Ref, t.URL, t.PlatformID).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ticket_finding (tenant_id, ticket_id, finding_id) SELECT $1, $2, x FROM unnest($3::uuid[]) x
			ON CONFLICT (tenant_id, ticket_id, finding_id) DO NOTHING`, tenantID, id, linked); err != nil {
			return err
		}
		found, err := ticketSummaries(ctx, tx, `t.id = $3`, `t.id`, tenantID, 1, id)
		if err == nil && len(found) == 1 {
			out = &found[0]
		}
		return err
	})
	if err != nil {
		return nil, nil, err
	}
	return out, linked, nil
}

func (s *PostgresStore) UnlinkTicket(ctx context.Context, tenantID, ticketID, findingID uuid.UUID) (bool, error) {
	was := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := lockTicketLinks(ctx, tx, tenantID); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM ticket_finding WHERE tenant_id = $1 AND ticket_id = $2 AND finding_id = $3`, tenantID, ticketID, findingID)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		was = true
		// A finding that got its ticket through a group has no reservation yet. It needs one, or the policy opens a ticket with the next scan.
		// One that is closed now asks again when it comes back, as every other one does.
		if _, err := tx.Exec(ctx, `INSERT INTO action_ledger (tenant_id, policy_id, finding_id, action, created_at, status, last_error, updated_at)
			SELECT f.tenant_id, $2, f.id, $4, NOW(), 'skipped', CASE WHEN f.state IN `+activeStates+` THEN $5 ELSE $6 END, NOW() FROM finding f
			WHERE f.tenant_id = $1 AND f.id = $3 AND NOT EXISTS (
				SELECT 1 FROM ticket_finding tf JOIN ticket t ON t.tenant_id = tf.tenant_id AND t.id = tf.ticket_id
				WHERE tf.tenant_id = f.tenant_id AND tf.finding_id = f.id AND t.state <> 'missing')
			ON CONFLICT (tenant_id, policy_id, finding_id, action) DO UPDATE SET status = 'skipped', last_error = EXCLUDED.last_error, updated_at = NOW(), result = '{}'
			WHERE action_ledger.status = 'done'`, tenantID, domain.PolicyTicketOnCriticalID, findingID, ticketAction, domain.TicketSkipUnlinked, domain.TicketSkipNotOpen); err != nil {
			return err
		}
		// Without a finding nothing says what the ticket should be. Closing it would say that something was fixed.
		_, err = tx.Exec(ctx, `UPDATE ticket t SET state = 'kept', held = FALSE, `+clearSync+`, `+clearSeen+`, updated_at = NOW()
			WHERE t.tenant_id = $1 AND t.id = $2 AND NOT EXISTS (SELECT 1 FROM ticket_finding tf WHERE tf.tenant_id = t.tenant_id AND tf.ticket_id = t.id)`, tenantID, ticketID)
		return err
	})
	return was, err
}

func (s *PostgresStore) TicketGivenTo(ctx context.Context, tenantID, ticketID uuid.UUID, name string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE ticket SET assignee = $3, read_due = clock_timestamp() - INTERVAL '10 years', updated_at = NOW() WHERE tenant_id = $1 AND id = $2`, tenantID, ticketID, name)
		return err
	})
}
