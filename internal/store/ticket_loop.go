package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// TicketLoop is what keeps tickets as they should be (docs/58, D281). What a ticket should be is not stored: it is read from its findings
// each time, so nothing that is missed or lost can leave the two apart. Only the PostgreSQL store implements it.
type TicketLoop interface {
	// TicketTenants gives the tenants that have something that may be a tracker. It reads across tenants: it needs rampart_system.
	TicketTenants(ctx context.Context) ([]uuid.UUID, error)
	// TrackerHealths gives how the trackers of a tenant do, by name.
	TrackerHealths(ctx context.Context, tenantID uuid.UUID) (map[string]domain.TrackerHealth, error)
	SaveTrackerHealth(ctx context.Context, tenantID uuid.UUID, connector string, h domain.TrackerHealth) error
	// SaveTrackerHands records what a person can do with the tickets of this tracker (D292).
	SaveTrackerHands(ctx context.Context, tenantID uuid.UUID, connector string, can domain.TrackerHands) error
	// StartTracker makes a tracker the one that opens tickets, for findings from this band on. The first time, tickets that are not as they
	// should be are held for a person. Findings that are open already when the band begins to count get no ticket.
	StartTracker(ctx context.Context, tenantID uuid.UUID, connector string, band domain.Severity, now time.Time) (held int, err error)
	// StopTrackers notes that the tenant has no tracker any more. Its tickets stay as they are.
	StopTrackers(ctx context.Context, tenantID uuid.UUID) error
	// TidyTickets forgets what was tried on tickets that are as they should be, and lets closed findings ask again when they come back.
	TidyTickets(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time) error
	// ListTicketWork gives tickets of this tracker that are not as they should be and whose turn it is.
	ListTicketWork(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time, limit int) ([]domain.TicketWork, error)
	// TicketWorkStands says whether a ticket is still not as it should be, and want is what it should be.
	TicketWorkStands(ctx context.Context, tenantID, ticketID uuid.UUID, want string) (bool, error)
	SaveTicketSync(ctx context.Context, tenantID, ticketID uuid.UUID, sync domain.TicketSync) error
	// SetTicketState records what a ticket is now. It clears what was being tried. A ticket that a person left as it is stays so.
	SetTicketState(ctx context.Context, tenantID, ticketID uuid.UUID, state string) error
	// ReplaceTicket records a new ticket that goes on in the place of one that cannot be opened again, for those of these findings that are
	// still on the old one.
	ReplaceTicket(ctx context.Context, tenantID, oldID uuid.UUID, connector, ref, url string, findings []uuid.UUID) error
	// DeferTenantTickets lets the waiting tickets of a tenant wait until then, without counting an attempt.
	DeferTenantTickets(ctx context.Context, tenantID uuid.UUID, until time.Time) error
	// RequeueTickets makes the waiting tickets of a tenant due now, and with failed those too that were given up.
	RequeueTickets(ctx context.Context, tenantID uuid.UUID, now time.Time, failed bool) (int, error)
}

// TicketPolicies answers which findings get a ticket.
type TicketPolicies interface {
	// TicketBand gives the band from which on tickets are asked for, as the tracker's policy was last applied.
	TicketBand(ctx context.Context, tenantID uuid.UUID) (domain.Severity, error)
	// ReserveTickets reserves the tickets of these findings and gives those that had none reserved.
	ReserveTickets(ctx context.Context, tenantID uuid.UUID, findings []uuid.UUID) ([]uuid.UUID, error)
}

// TrackerStates is what the Ticketing page reads and decides.
type TrackerStates interface {
	ListTrackerStates(ctx context.Context, tenantID uuid.UUID) ([]domain.TrackerState, error)
	// DecideHeldTickets lets Rampart follow the held tickets of a tracker (follow), or leave them as they are.
	DecideHeldTickets(ctx context.Context, tenantID uuid.UUID, connector string, follow bool) (int, error)
	// RetryTracker has the tracker tried at once, and what was given up tried again. It gives false when the tenant has no such tracker.
	RetryTracker(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time) (bool, error)
}

var (
	_ TicketLoop     = (*PostgresStore)(nil)
	_ TicketPolicies = (*PostgresStore)(nil)
	_ TrackerStates  = (*PostgresStore)(nil)
)

const (
	// ticketNeeded is true when a finding of ticket t still needs it. A finding that is the duplicate of an open one keeps its ticket, unless
	// that one has its own.
	ticketNeeded = `EXISTS (SELECT 1 FROM ticket_finding tf
		JOIN finding f ON f.tenant_id = tf.tenant_id AND f.id = tf.finding_id
		LEFT JOIN finding d ON f.state = 'duplicate' AND d.tenant_id = f.tenant_id AND d.id = f.duplicate_of_id AND d.state IN ` + activeStates + `
		WHERE tf.tenant_id = t.tenant_id AND tf.ticket_id = t.id AND (f.state IN ` + activeStates + ` OR d.id IS NOT NULL AND NOT EXISTS (
			SELECT 1 FROM ticket_finding o JOIN ticket ot ON ot.tenant_id = o.tenant_id AND ot.id = o.ticket_id
			WHERE o.tenant_id = t.tenant_id AND o.finding_id = d.id AND ot.id <> t.id AND ot.state = 'open')))`

	// ticketMissed is true when a finding of the closed ticket t is open and no other ticket is there for it: none that is open, and none that
	// was closed later, because then that one is opened again.
	ticketMissed = `EXISTS (SELECT 1 FROM ticket_finding tf
		JOIN finding f ON f.tenant_id = tf.tenant_id AND f.id = tf.finding_id AND f.state IN ` + activeStates + `
		WHERE tf.tenant_id = t.tenant_id AND tf.ticket_id = t.id AND NOT EXISTS (
			SELECT 1 FROM ticket_finding o JOIN ticket ot ON ot.tenant_id = o.tenant_id AND ot.id = o.ticket_id
			WHERE o.tenant_id = t.tenant_id AND o.finding_id = f.id AND ot.id <> t.id
			  AND (ot.state = 'open' OR ot.state = 'closed' AND ot.connector = t.connector AND (ot.created_at, ot.id) > (t.created_at, t.id))))`

	// ticketOff is true when ticket t is not as it should be.
	ticketOff = `(t.state = 'open' AND NOT ` + ticketNeeded + ` OR t.state = 'closed' AND ` + ticketMissed + `)`

	// ticketLost is true when another ticket was asked for in the place of the closed ticket t, nobody knows the answer, and nobody needs it now.
	ticketLost = `(t.state = 'closed' AND t.sync_called AND NOT ` + ticketMissed + `)`

	// wasClosed is true when the finding of a reservation was closed after the reservation was decided. TidyTickets says the same of a finding that
	// is closed when it looks, and one can be fixed and come back between two of its rounds. The kinds are those of loadTransitions.
	wasClosed = `EXISTS (SELECT 1 FROM finding_event e WHERE e.tenant_id = action_ledger.tenant_id AND e.finding_id = action_ledger.finding_id
		AND e.at > action_ledger.updated_at AND (e.type IN ('closed_by_rescan', 'closed_asset_gone', 'risk_acceptance_approved')
			OR e.type = 'state_changed' AND (e."to" #>> '{}') IN ('fixed', 'not_affected', 'risk_accepted', 'out_of_scope', 'duplicate')))`

	clearSync = `sync_for = '', sync_attempts = 0, sync_next_at = NULL, sync_error = '', sync_told = FALSE, sync_called = FALSE, sync_given_up = FALSE`
)

func (s *PostgresStore) TicketTenants(ctx context.Context) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT tenant_id FROM ticket_tracker UNION
		SELECT tenant_id FROM connector WHERE type IN ('externalTracker', 'plugin')`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

func (s *PostgresStore) TrackerHealths(ctx context.Context, tenantID uuid.UUID) (map[string]domain.TrackerHealth, error) {
	out := map[string]domain.TrackerHealth{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT connector, health, message, since, tries, next_try_at, told, needs_create FROM tracker_state WHERE tenant_id = $1`, tenantID)
		if err != nil {
			return err
		}
		var name string
		var h domain.TrackerHealth
		_, err = pgx.ForEachRow(rows, []any{&name, &h.State, &h.Message, &h.Since, &h.Tries, &h.NextTryAt, &h.Told, &h.NeedsCreate}, func() error {
			out[name] = h
			h = domain.TrackerHealth{} // the pointers belong to the map now
			return nil
		})
		return err
	})
	return out, err
}

func (s *PostgresStore) SaveTrackerHealth(ctx context.Context, tenantID uuid.UUID, connector string, h domain.TrackerHealth) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tracker_state (tenant_id, connector, health, message, since, tries, next_try_at, told, needs_create)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (tenant_id, connector) DO UPDATE SET health = EXCLUDED.health, message = EXCLUDED.message, since = EXCLUDED.since,
				tries = EXCLUDED.tries, next_try_at = EXCLUDED.next_try_at, told = EXCLUDED.told, needs_create = EXCLUDED.needs_create, updated_at = NOW()`,
			tenantID, connector, h.State, h.Message, h.Since, h.Tries, h.NextTryAt, h.Told, h.NeedsCreate)
		return err
	})
}

func (s *PostgresStore) SaveTrackerHands(ctx context.Context, tenantID uuid.UUID, connector string, can domain.TrackerHands) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tracker_state SET can_find = $3, can_assign = $4, updated_at = NOW()
			WHERE tenant_id = $1 AND connector = $2 AND (can_find, can_assign) IS DISTINCT FROM ($3::boolean, $4::boolean)`, tenantID, connector, can.Find, can.Assign)
		return err
	})
}

func (s *PostgresStore) StartTracker(ctx context.Context, tenantID uuid.UUID, connector string, band domain.Severity, now time.Time) (int, error) {
	held := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var was string
		var started *time.Time
		var active bool
		err := tx.QueryRow(ctx, `SELECT band, started_at, active FROM tracker_state WHERE tenant_id = $1 AND connector = $2 FOR UPDATE`,
			tenantID, connector).Scan(&was, &started, &active)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if started != nil && active && was == string(band) {
			return nil
		}
		if started == nil { // the first time
			var known bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ticket WHERE tenant_id = $1 AND connector = $2)`, tenantID, connector).Scan(&known); err != nil {
				return err
			}
			if known { // an upgrade: this tracker opened tickets before anybody followed them
				tag, err := tx.Exec(ctx, `UPDATE ticket t SET held = TRUE WHERE t.tenant_id = $1 AND t.connector = $2 AND `+ticketOff, tenantID, connector)
				if err != nil {
					return err
				}
				held = int(tag.RowsAffected())
			} else if _, err := tx.Exec(ctx, `UPDATE action_ledger SET status = 'skipped', last_error = $3, updated_at = NOW()
				WHERE tenant_id = $1 AND action = $2 AND status = 'reserved' AND attempts = 0 AND called_at IS NULL AND NOT result ? 'asked_by'`,
				tenantID, ticketAction, domain.TicketSkipBefore); err != nil {
				return err
			}
		}
		bands := domain.TicketBands(band)
		if started == nil || band.Rank() < domain.TicketBandOf(was).Rank() {
			if _, err := tx.Exec(ctx, `INSERT INTO action_ledger (tenant_id, policy_id, finding_id, action, created_at, status, last_error, updated_at)
				SELECT f.tenant_id, $2, f.id, $3, NOW(), 'skipped', $4, NOW() FROM finding f
				WHERE f.tenant_id = $1 AND f.state IN `+activeStates+` AND (f.severity = ANY($5) OR f.risk_band = ANY($5))
				ON CONFLICT (tenant_id, policy_id, finding_id, action) DO NOTHING`,
				tenantID, domain.PolicyTicketOnCriticalID, ticketAction, domain.TicketSkipBefore, bands); err != nil {
				return err
			}
		} else if band.Rank() > domain.TicketBandOf(was).Rank() {
			// Fewer findings get a ticket now. What nobody asked the tracker for yet is not asked for, and may ask again when it gets worse.
			if _, err := tx.Exec(ctx, `DELETE FROM action_ledger a USING finding f WHERE a.tenant_id = $1 AND a.action = $2 AND a.status = 'reserved'
				AND a.attempts = 0 AND a.called_at IS NULL AND NOT a.result ? 'asked_by' AND f.tenant_id = a.tenant_id AND f.id = a.finding_id
				AND NOT (f.severity = ANY($3) OR f.risk_band = ANY($3))`, tenantID, ticketAction, bands); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE tracker_state SET active = FALSE WHERE tenant_id = $1 AND connector <> $2 AND active`, tenantID, connector); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO tracker_state (tenant_id, connector, active, band, started_at) VALUES ($1, $2, TRUE, $3, $4)
			ON CONFLICT (tenant_id, connector) DO UPDATE SET active = TRUE, band = EXCLUDED.band,
				started_at = COALESCE(tracker_state.started_at, EXCLUDED.started_at), updated_at = NOW()`, tenantID, connector, string(band), now)
		return err
	})
	return held, err
}

func (s *PostgresStore) StopTrackers(ctx context.Context, tenantID uuid.UUID) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE tracker_state SET active = FALSE, updated_at = NOW() WHERE tenant_id = $1 AND active`, tenantID)
		return err
	})
}

func (s *PostgresStore) TidyTickets(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		// 'back' is over too: the finding was closed before the ticket was opened again.
		if _, err := tx.Exec(ctx, `UPDATE ticket t SET held = FALSE, `+clearSync+`, answer = CASE t.answer WHEN 'back' THEN '' ELSE t.answer END,
				answer_note = CASE t.answer WHEN 'back' THEN '' ELSE t.answer_note END, sent_back = CASE t.answer WHEN 'back' THEN 0 ELSE t.sent_back END
			WHERE t.tenant_id = $1 AND t.connector = $2 AND (t.held OR t.sync_for <> '' OR t.answer = 'back') AND NOT `+ticketOff+` AND NOT `+ticketLost, tenantID, connector); err != nil {
			return err
		}
		// A ticket that was given up after the tracker was asked may exist all the same: the outbox looks once more before it lets go.
		_, err := tx.Exec(ctx, `UPDATE action_ledger a SET
				status = CASE WHEN a.status = 'failed' AND a.called_at IS NOT NULL THEN 'reserved' ELSE 'skipped' END,
				last_error = $3, next_attempt_at = $4, updated_at = NOW()
			WHERE a.tenant_id = $1 AND a.action = $2 AND (a.status = 'failed' OR a.status = 'skipped' AND a.last_error IS DISTINCT FROM $3)
			  AND NOT EXISTS (SELECT 1 FROM finding f WHERE f.tenant_id = a.tenant_id AND f.id = a.finding_id AND f.state IN `+activeStates+`)`,
			tenantID, ticketAction, domain.TicketSkipNotOpen, now)
		return err
	})
}

func (s *PostgresStore) ListTicketWork(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time, limit int) ([]domain.TicketWork, error) {
	var out []domain.TicketWork
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT w.*, `+ticketFindings+`
			FROM (SELECT t.id, t.external_ref, t.url, CASE t.state WHEN 'open' THEN 'closed' ELSE 'open' END AS want, `+ticketLost+` AS lost,
					CASE t.answer WHEN 'back' THEN t.answer_note ELSE '' END AS why,
					t.sync_for, t.sync_attempts, t.sync_next_at, t.sync_error, t.sync_told, t.sync_called, t.sync_given_up
				FROM ticket t WHERE t.tenant_id = $1 AND t.connector = $2 AND NOT t.held AND NOT `+ticketSeenRight+` AND (`+ticketOff+` OR `+ticketLost+`)
				  AND (t.sync_for = t.state OR NOT t.sync_given_up AND (t.sync_next_at IS NULL OR t.sync_next_at <= $3))
				ORDER BY t.sync_next_at NULLS FIRST, t.updated_at LIMIT $4) w`, tenantID, connector, now, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			w := domain.TicketWork{TenantID: tenantID, Connector: connector}
			var ids []uuid.UUID
			var states []string
			if err := rows.Scan(&w.ID, &w.Ref, &w.URL, &w.Want, &w.Lost, &w.Why, &w.Sync.For, &w.Sync.Attempts, &w.Sync.NextAt, &w.Sync.Error, &w.Sync.Told,
				&w.Sync.Called, &w.Sync.GivenUp, &ids, &states); err != nil {
				return err
			}
			w.Findings = findingsOf(ids, states)
			if w.Sync.For != w.Want { // what was tried was about the other state
				w.Sync = domain.TicketSync{For: w.Want}
			}
			out = append(out, w)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) TicketWorkStands(ctx context.Context, tenantID, ticketID uuid.UUID, want string) (bool, error) {
	stands := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ticket t WHERE t.tenant_id = $1 AND t.id = $2 AND t.state = CASE $3 WHEN 'open' THEN 'closed' ELSE 'open' END
			AND NOT t.held AND NOT `+ticketSeenRight+` AND `+ticketOff+`)`, tenantID, ticketID, want).Scan(&stands)
	})
	return stands, err
}

func (s *PostgresStore) SaveTicketSync(ctx context.Context, tenantID, ticketID uuid.UUID, y domain.TicketSync) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE ticket SET sync_for = $3, sync_attempts = $4, sync_next_at = $5, sync_error = $6, sync_told = $7,
			sync_called = $8, sync_given_up = $9, updated_at = NOW() WHERE tenant_id = $1 AND id = $2 AND state <> 'kept'`,
			tenantID, ticketID, y.For, y.Attempts, y.NextAt, y.Error, y.Told, y.Called, y.GivenUp)
		return err
	})
}

func (s *PostgresStore) ReplaceTicket(ctx context.Context, tenantID, oldID uuid.UUID, connector, ref, url string, findings []uuid.UUID) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		id := domain.NewID()
		if err := tx.QueryRow(ctx, `INSERT INTO ticket (id, tenant_id, connector, external_ref, url, state, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, 'open', NOW(), NOW())
			ON CONFLICT (tenant_id, connector, external_ref) DO UPDATE SET url = EXCLUDED.url, state = 'open', updated_at = NOW()
			RETURNING id`, id, tenantID, connector, ref, url).Scan(&id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ticket n SET sent_back = o.sent_back FROM ticket o WHERE n.tenant_id = $1 AND n.id = $2 AND o.tenant_id = $1 AND o.id = $3`,
			tenantID, id, oldID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO ticket_finding (tenant_id, ticket_id, finding_id)
			SELECT $1, $2, o.finding_id FROM ticket_finding o WHERE o.tenant_id = $1 AND o.ticket_id = $4 AND o.finding_id = ANY($3) ON CONFLICT DO NOTHING`,
			tenantID, id, findings, oldID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE ticket SET state = 'replaced', updated_at = NOW(), `+clearSync+` WHERE tenant_id = $1 AND id = $2 AND state <> 'kept'`, tenantID, oldID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE finding_group SET ticket_id = $3, updated_at = NOW() WHERE tenant_id = $1 AND ticket_id = $2`, tenantID, oldID, id)
		return err
	})
}

func (s *PostgresStore) DeferTenantTickets(ctx context.Context, tenantID uuid.UUID, until time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE action_ledger SET next_attempt_at = $3 WHERE tenant_id = $1 AND action = $2 AND status = 'reserved' AND next_attempt_at < $3`,
			tenantID, ticketAction, until); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE finding_group SET ticket_next_at = $2 WHERE tenant_id = $1 AND ticket_status = 'reserved' AND ticket_next_at < $2`, tenantID, until)
		return err
	})
}

func (s *PostgresStore) RequeueTickets(ctx context.Context, tenantID uuid.UUID, now time.Time, failed bool) (int, error) {
	n := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE action_ledger SET next_attempt_at = $3, updated_at = NOW() WHERE tenant_id = $1 AND action = $2 AND status = 'reserved' AND next_attempt_at > $3`,
			tenantID, ticketAction, now)
		if err != nil {
			return err
		}
		n = int(tag.RowsAffected())
		if _, err := tx.Exec(ctx, `UPDATE finding_group SET ticket_next_at = $2 WHERE tenant_id = $1 AND ticket_status = 'reserved' AND ticket_next_at > $2`, tenantID, now); err != nil {
			return err
		}
		if !failed {
			return nil
		}
		tag, err = tx.Exec(ctx, `UPDATE action_ledger SET status = 'reserved', attempts = 0, last_error = NULL, next_attempt_at = $3, updated_at = NOW(),
			called_at = COALESCE(called_at, updated_at) WHERE tenant_id = $1 AND action = $2 AND status = 'failed'`, tenantID, ticketAction, now)
		if err != nil {
			return err
		}
		n += int(tag.RowsAffected())
		tag, err = tx.Exec(ctx, `UPDATE ticket SET sync_given_up = FALSE, sync_attempts = 0, sync_next_at = NULL WHERE tenant_id = $1 AND sync_for <> ''
			AND (sync_given_up OR sync_next_at > $2)`, tenantID, now)
		n += int(tag.RowsAffected())
		return err
	})
	return n, err
}

func (s *PostgresStore) TicketBand(ctx context.Context, tenantID uuid.UUID) (domain.Severity, error) {
	band := ""
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT band FROM tracker_state WHERE tenant_id = $1 AND active`, tenantID).Scan(&band)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return domain.TicketBandOf(band), err
}

func (s *PostgresStore) ReserveTickets(ctx context.Context, tenantID uuid.UUID, findings []uuid.UUID) ([]uuid.UUID, error) {
	if len(findings) == 0 {
		return nil, nil
	}
	var out []uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `INSERT INTO action_ledger (tenant_id, policy_id, finding_id, action, created_at, status, next_attempt_at, updated_at)
			SELECT DISTINCT $1::uuid, $2::uuid, x, $3::text, NOW(), 'reserved', NOW(), NOW() FROM unnest($4::uuid[]) x
			ON CONFLICT (tenant_id, policy_id, finding_id, action) DO UPDATE
			SET status = 'reserved', attempts = 0, last_error = NULL, called_at = NULL, created_at = NOW(), next_attempt_at = NOW(), updated_at = NOW()
			WHERE action_ledger.status = 'skipped' AND (action_ledger.last_error = $5 OR `+wasClosed+`)
			RETURNING finding_id`, tenantID, domain.PolicyTicketOnCriticalID, ticketAction, findings, domain.TicketSkipNotOpen)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
		return err
	})
	return out, err
}

func (s *PostgresStore) ListTrackerStates(ctx context.Context, tenantID uuid.UUID) ([]domain.TrackerState, error) {
	var out []domain.TrackerState
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT s.connector, s.active, s.band, s.started_at, s.health, s.message, s.since, s.tries, s.next_try_at,
				s.last_read_at, s.cannot_read, s.can_find, s.can_assign, s.last_hook_at, s.hook_error, s.hook_error_at,
				(SELECT COUNT(*) FROM ticket t WHERE t.tenant_id = s.tenant_id AND t.connector = s.connector AND t.held),
				CASE WHEN s.active THEN (SELECT COUNT(*) FROM action_ledger a JOIN finding f ON f.tenant_id = a.tenant_id AND f.id = a.finding_id
					WHERE a.tenant_id = s.tenant_id AND a.action = $2 AND a.status = 'skipped' AND COALESCE(a.last_error, '') <> ALL($3) AND f.state IN `+activeStates+`) ELSE 0 END
			FROM tracker_state s WHERE s.tenant_id = $1 ORDER BY s.active DESC, s.connector`, tenantID, ticketAction, []string{domain.TicketSkipNotOpen, domain.TicketSkipUnlinked})
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var t domain.TrackerState
			if err := rows.Scan(&t.Connector, &t.Active, &t.Band, &t.StartedAt, &t.Health.State, &t.Health.Message, &t.Health.Since, &t.Health.Tries,
				&t.Health.NextTryAt, &t.LastReadAt, &t.CannotRead, &t.CanFind, &t.CanAssign, &t.LastHookAt, &t.HookError, &t.HookErrorAt, &t.Held, &t.Before); err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) DecideHeldTickets(ctx context.Context, tenantID uuid.UUID, connector string, follow bool) (int, error) {
	n := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE ticket SET held = FALSE, state = CASE WHEN $3 THEN state ELSE 'kept' END, read_due = NULL, updated_at = NOW()
			WHERE tenant_id = $1 AND connector = $2 AND held`, tenantID, connector, follow)
		n = int(tag.RowsAffected())
		return err
	})
	return n, err
}

func (s *PostgresStore) RetryTracker(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time) (bool, error) {
	found := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE tracker_state SET next_try_at = CASE WHEN health = 'working' THEN NULL ELSE $3::timestamptz END, updated_at = NOW()
			WHERE tenant_id = $1 AND connector = $2`, tenantID, connector, now)
		found = tag.RowsAffected() > 0
		return err
	})
	if err != nil || !found {
		return found, err
	}
	_, err = s.RequeueTickets(ctx, tenantID, now, true)
	return true, err
}

// TicketBacklog says how many tickets wait to be opened in the whole installation, and since when the oldest does. A tenant without a tracker
// is left out: nobody is late there. It needs rampart_system.
func (s *PostgresStore) TicketBacklog(ctx context.Context) (waiting int64, oldest *time.Time, err error) {
	err = s.pool.QueryRow(ctx, `SELECT COUNT(*), MIN(at) FROM (
		SELECT tenant_id, created_at AS at FROM action_ledger WHERE action = $1 AND status = 'reserved'
		UNION ALL SELECT tenant_id, updated_at FROM finding_group WHERE ticket_status = 'reserved') w
		WHERE EXISTS (SELECT 1 FROM tracker_state s WHERE s.tenant_id = w.tenant_id AND (s.active OR s.connector = '' AND s.health <> 'working'))`, ticketAction).Scan(&waiting, &oldest)
	return waiting, oldest, err
}
