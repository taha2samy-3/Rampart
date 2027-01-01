package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// TicketReadings is the way back: what people do on the platform (docs/58, D287). Only the PostgreSQL store implements it.
type TicketReadings interface {
	// TicketsToRead gives tickets of this tracker whose turn to be read it is, and how many open ones it has. One for which another ticket is
	// being opened waits until that is settled: it would forget the other one, whose answer may have been lost.
	TicketsToRead(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time, limit int) (due []domain.TicketReading, open int, err error)
	// SaveTicketReadings records tickets as they were seen, with when each is read again. A ticket that changed in Rampart meanwhile is left out.
	SaveTicketReadings(ctx context.Context, tenantID uuid.UUID, connector string, at time.Time, seen []SeenTicket) error
	// TrackerCannotRead forgets what was seen: the tracker has no such operation, or lost it.
	TrackerCannotRead(ctx context.Context, tenantID uuid.UUID, connector string) error
	// TicketsToAnswer gives the tickets that a person closed while their finding is open, and about which something is to be done now.
	TicketsToAnswer(ctx context.Context, tenantID uuid.UUID, connector string, limit int) ([]domain.TicketAnswer, error)
	// AnswerTicket records what was answered.
	AnswerTicket(ctx context.Context, tenantID, ticketID uuid.UUID, answer, note string) error
	// SendTicketBack has the loop open the ticket again, and say why. count: a scan still found the fault.
	SendTicketBack(ctx context.Context, tenantID, ticketID uuid.UUID, note string, count bool) error
}

// TrackerHooks is what a webhook of a platform needs. Its caller is not signed in.
type TrackerHooks interface {
	// TrackerByHook finds a tracker by the id in its webhook address, or gives nil.
	TrackerByHook(ctx context.Context, id uuid.UUID) (*domain.TrackerHook, error)
	// HookTicket has a ticket read again in the next pass. False: the tracker has no such ticket.
	HookTicket(ctx context.Context, tenantID uuid.UUID, connector, ref string) (bool, error)
	// NoteHook records that a webhook came, and why it was refused.
	NoteHook(ctx context.Context, tenantID uuid.UUID, connector, refused string, at time.Time) error
}

// ErrAmbiguousTrackerHook is returned when a TicketTracker and a legacy externalTracker Connector
// share the same name inside one tenant, so name-keyed ticket/status updates cannot tell them apart.
var ErrAmbiguousTrackerHook = errors.New("store: tracker webhook binding name is ambiguous")

// SeenTicket is a ticket as it was seen, and when it was as it was.
type SeenTicket struct {
	domain.TicketReading
	Was  string // the state it had when it was taken up
	Next time.Time
}

var (
	_ TicketReadings = (*PostgresStore)(nil)
	_ TrackerHooks   = (*PostgresStore)(nil)
)

const (
	// ticketSeenRight is true when the platform showed ticket t as it should be, and Rampart still has it otherwise. It is read again at once,
	// and nobody is asked to change it.
	ticketSeenRight = `(t.missing_at IS NULL AND (t.state = 'open' AND t.seen = 'done' OR t.state = 'closed' AND t.seen IN ('todo', 'doing')))`

	// clearSeen forgets what a reading said about the state of a ticket. It is for a change that Rampart made itself.
	clearSeen = `seen = '', seen_status = '', seen_reason = '', seen_by = '', read_due = NULL, missing_at = NULL, done_at = NULL, answer = '', answer_note = ''`

	// ticketStill is true when a scan that was made after the ticket was closed reports one of its open findings. An analysis of the same
	// list of packages finds what it found before, so it counts only when a newer list came.
	ticketStill = `EXISTS (SELECT 1 FROM ticket_finding tf
		JOIN finding f ON f.tenant_id = tf.tenant_id AND f.id = tf.finding_id AND f.state IN ` + activeStates + `
		JOIN occurrence o ON o.tenant_id = f.tenant_id AND o.finding_id = f.id AND o.present AND o.last_seen > t.done_at
		LEFT JOIN ingest_run r ON r.tenant_id = o.tenant_id AND r.id = o.ingest_run_id
		WHERE tf.tenant_id = t.tenant_id AND tf.ticket_id = t.id AND (r.format IS DISTINCT FROM 'sbom-analysis' OR EXISTS (
			SELECT 1 FROM sbom b WHERE b.tenant_id = o.tenant_id AND b.asset_id = o.asset_id AND b.track = o.track AND b.created_at > t.done_at)))`
)

const ticketFindings = `ARRAY(SELECT tf.finding_id FROM ticket_finding tf WHERE tf.tenant_id = $1 AND tf.ticket_id = w.id ORDER BY tf.finding_id),
	ARRAY(SELECT f.state FROM ticket_finding tf JOIN finding f ON f.tenant_id = tf.tenant_id AND f.id = tf.finding_id
		WHERE tf.tenant_id = $1 AND tf.ticket_id = w.id ORDER BY tf.finding_id)`

func findingsOf(ids []uuid.UUID, states []string) (out []domain.TicketFinding) {
	for i, id := range ids {
		if i < len(states) {
			out = append(out, domain.TicketFinding{ID: id, State: domain.FindingState(states[i])})
		}
	}
	return out
}

func (s *PostgresStore) TicketsToRead(ctx context.Context, tenantID uuid.UUID, connector string, now time.Time, limit int) (due []domain.TicketReading, open int, err error) {
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT COUNT(*) FROM ticket WHERE tenant_id = $1 AND connector = $2 AND state = 'open'`, tenantID, connector).Scan(&open); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT w.*, `+ticketFindings+`
			FROM (SELECT t.id, t.external_ref, t.url, t.platform_id, t.state, t.held, `+ticketOff+` AS off, t.seen, t.seen_status, t.seen_reason, t.seen_by,
					t.assignee, t.missing_at, t.done_at, t.answer, t.answer_note, t.sent_back, t.updated_at, t.read_due
				FROM ticket t WHERE t.tenant_id = $1 AND t.connector = $2 AND t.state IN ('open', 'closed', 'missing') AND (NOT t.sync_called OR t.sync_given_up)
				  AND (t.read_due IS NULL OR t.read_due <= $3 OR `+ticketSeenRight+` AND `+ticketOff+`)
				ORDER BY t.read_due NULLS LAST, t.created_at DESC LIMIT $4) w`, tenantID, connector, now, limit)
		if err != nil {
			return err
		}
		var r domain.TicketReading
		var ids []uuid.UUID
		var states []string
		_, err = pgx.ForEachRow(rows, []any{&r.ID, &r.Ref, &r.URL, &r.PlatformID, &r.State, &r.Held, &r.Off, &r.Phase, &r.Status, &r.Reason, &r.ClosedBy,
			&r.Assignee, &r.MissingAt, &r.DoneAt, &r.Answer, &r.Note, &r.SentBack, &r.Updated, &r.Due, &ids, &states}, func() error {
			r.Findings = findingsOf(ids, states)
			due = append(due, r)
			r, ids, states = domain.TicketReading{}, nil, nil // the pointers belong to the list now
			return nil
		})
		return err
	})
	return due, open, err
}

func (s *PostgresStore) SaveTicketReadings(ctx context.Context, tenantID uuid.UUID, connector string, at time.Time, seen []SeenTicket) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE tracker_state SET last_read_at = $3, cannot_read = FALSE WHERE tenant_id = $1 AND connector = $2`, tenantID, connector, at); err != nil {
			return err
		}
		batch := &pgx.Batch{}
		for _, r := range seen {
			// What was being tried is forgotten when the state is another one. read_due: a webhook that came after the ticket was taken up counts.
			batch.Queue(`UPDATE ticket t SET
					external_ref = CASE WHEN EXISTS (SELECT 1 FROM ticket o WHERE o.tenant_id = $1 AND o.connector = $2 AND o.external_ref = $4 AND o.id <> t.id)
						THEN t.external_ref ELSE $4 END,
					url = $5, platform_id = $6, state = $7, held = $8, seen = $9, seen_status = $10, seen_reason = $11, seen_by = $12, assignee = $13,
					seen_at = $14, missing_at = $15, done_at = $16, answer = $17, answer_note = $18, sent_back = $19,
					read_due = CASE WHEN t.read_due IS NOT DISTINCT FROM $20 THEN $21 ELSE t.read_due END,
					updated_at = CASE WHEN (t.external_ref, t.state, t.held, t.seen, t.seen_status, t.seen_reason, t.assignee, t.answer)
						IS DISTINCT FROM ($4, $7, $8, $9, $10, $11, $13, $17) THEN $14 ELSE t.updated_at END,
					sync_for = CASE WHEN t.state = $7 THEN t.sync_for ELSE '' END, sync_attempts = CASE WHEN t.state = $7 THEN t.sync_attempts ELSE 0 END,
					sync_next_at = CASE WHEN t.state = $7 THEN t.sync_next_at END, sync_error = CASE WHEN t.state = $7 THEN t.sync_error ELSE '' END,
					sync_told = t.sync_told AND t.state = $7, sync_called = t.sync_called AND t.state = $7, sync_given_up = t.sync_given_up AND t.state = $7
				WHERE t.tenant_id = $1 AND t.connector = $2 AND t.id = $3 AND t.state = $22`,
				tenantID, connector, r.ID, r.Ref, r.URL, r.PlatformID, r.State, r.Held, r.Phase, r.Status, r.Reason, r.ClosedBy, r.Assignee,
				at, r.MissingAt, r.DoneAt, r.Answer, r.Note, r.SentBack, r.Due, r.Next, r.Was)
		}
		return sendBatch(ctx, tx, batch, "save what was read of the tickets")
	})
}

func (s *PostgresStore) TrackerCannotRead(ctx context.Context, tenantID uuid.UUID, connector string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE ticket SET `+clearSeen+`, seen_at = NULL, assignee = '' WHERE tenant_id = $1 AND connector = $2 AND seen_at IS NOT NULL`, tenantID, connector); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE tracker_state SET cannot_read = TRUE, last_read_at = NULL WHERE tenant_id = $1 AND connector = $2 AND NOT cannot_read`, tenantID, connector)
		return err
	})
}

func (s *PostgresStore) TicketsToAnswer(ctx context.Context, tenantID uuid.UUID, connector string, limit int) ([]domain.TicketAnswer, error) {
	var out []domain.TicketAnswer
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT w.*, `+ticketFindings+`
			FROM (SELECT t.id, t.external_ref, t.url, t.state, t.seen_status, t.seen_reason, t.seen_by, t.done_at, t.answer, t.sent_back,
					t.answer = 'waiting' AND `+ticketStill+` AS still, a.id AS decision_id, a.status AS decision, a.decision_note
				FROM ticket t
				LEFT JOIN LATERAL (SELECT ra.id, ra.status, COALESCE(ra.decision_note, '') AS decision_note FROM risk_acceptance ra
					WHERE ra.tenant_id = t.tenant_id AND ra.requester = $3 AND ra.created_at >= t.done_at AND EXISTS (
						SELECT 1 FROM risk_acceptance_finding rf JOIN ticket_finding tf ON tf.tenant_id = rf.tenant_id AND tf.finding_id = rf.finding_id
						WHERE rf.tenant_id = t.tenant_id AND rf.risk_acceptance_id = ra.id AND tf.ticket_id = t.id)
					ORDER BY ra.created_at DESC LIMIT 1) a ON t.answer IN ('', 'requested')
				WHERE t.tenant_id = $1 AND t.connector = $2 AND t.state = 'open' AND t.done_at IS NOT NULL AND t.missing_at IS NULL AND NOT t.held
				  AND `+ticketNeeded+`
				  AND (t.answer = '' OR t.answer = 'requested' AND a.status <> 'pending' OR t.answer = 'waiting' AND `+ticketStill+`)
				ORDER BY t.done_at LIMIT $4) w`, tenantID, connector, domain.TicketRequester(connector), limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a domain.TicketAnswer
			var ids []uuid.UUID
			var states []string
			var decisionID *uuid.UUID
			var decision, note *string
			if err := rows.Scan(&a.ID, &a.Ref, &a.URL, &a.State, &a.Status, &a.Reason, &a.ClosedBy, &a.DoneAt, &a.Answer, &a.SentBack, &a.Still,
				&decisionID, &decision, &note, &ids, &states); err != nil {
				return err
			}
			a.Findings = findingsOf(ids, states)
			if decisionID != nil {
				a.Decision = &domain.RiskAcceptance{ID: *decisionID, Status: domain.RiskAcceptanceStatus(*decision), DecisionNote: *note}
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) AnswerTicket(ctx context.Context, tenantID, ticketID uuid.UUID, answer, note string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE ticket SET answer = $3, answer_note = $4, updated_at = NOW() WHERE tenant_id = $1 AND id = $2 AND done_at IS NOT NULL`,
			tenantID, ticketID, answer, note)
		return err
	})
}

func (s *PostgresStore) SendTicketBack(ctx context.Context, tenantID, ticketID uuid.UUID, note string, count bool) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE ticket SET state = 'closed', `+clearSync+`, answer = 'back', answer_note = $3, done_at = NULL,
				sent_back = sent_back + CASE WHEN $4 THEN 1 ELSE 0 END, updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2 AND state = 'open' AND done_at IS NOT NULL`, tenantID, ticketID, note, count)
		return err
	})
}

func (s *PostgresStore) TrackerByHook(ctx context.Context, id uuid.UUID) (*domain.TrackerHook, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.webhook_connector_id', $1, true)`, id.String()); err != nil {
		return nil, err
	}
	var h domain.TrackerHook
	err = tx.QueryRow(ctx, `SELECT id, tenant_id, name, 'ticket_tracker', enabled AND COALESCE((spec->'twoWaySync'->>'enabled')::boolean, FALSE) FROM ticket_tracker WHERE id = $1
		UNION ALL SELECT id, tenant_id, name, 'connector', COALESCE((spec->'externalTracker'->>'twoWaySync')::boolean, FALSE) AND COALESCE(spec->>'direction', '') <> 'outbound' AND COALESCE(spec->'externalTracker'->>'direction', '') <> 'outbound' FROM connector WHERE id = $1 AND type = 'externalTracker'`,
		id).Scan(&h.ID, &h.TenantID, &h.Name, &h.Kind, &h.Enabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', $1, true)`, h.TenantID.String()); err != nil {
		return nil, err
	}
	if conflict, err := trackerNameAmbiguous(ctx, tx, h.TenantID, h.Name); err != nil {
		return nil, err
	} else if conflict {
		return nil, ErrAmbiguousTrackerHook
	}
	return &h, nil
}

func trackerNameAmbiguous(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, name string) (bool, error) {
	var conflict bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM ticket_tracker WHERE tenant_id = $1 AND name = $2)
		AND EXISTS (SELECT 1 FROM connector WHERE tenant_id = $1 AND type = 'externalTracker' AND name = $2)`,
		tenantID, name).Scan(&conflict)
	return conflict, err
}

func (s *PostgresStore) HookTicket(ctx context.Context, tenantID uuid.UUID, connector, ref string) (bool, error) {
	found := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if conflict, err := trackerNameAmbiguous(ctx, tx, tenantID, connector); err != nil {
			return err
		} else if conflict {
			return ErrAmbiguousTrackerHook
		}
		// The time is long ago, so that it comes before the others, and never the same twice, so that a reading that is under way sees it.
		tag, err := tx.Exec(ctx, `UPDATE ticket SET read_due = clock_timestamp() - INTERVAL '10 years' WHERE tenant_id = $1 AND connector = $2 AND external_ref = $3`,
			tenantID, connector, ref)
		found = tag.RowsAffected() > 0
		return err
	})
	return found, err
}

func (s *PostgresStore) NoteHook(ctx context.Context, tenantID uuid.UUID, connector, refused string, at time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if conflict, err := trackerNameAmbiguous(ctx, tx, tenantID, connector); err != nil {
			return err
		} else if conflict {
			return ErrAmbiguousTrackerHook
		}
		q := `INSERT INTO tracker_state (tenant_id, connector, last_hook_at) VALUES ($1, $2, $3) ON CONFLICT (tenant_id, connector) DO UPDATE
			SET last_hook_at = EXCLUDED.last_hook_at, hook_error = '', hook_error_at = NULL
			WHERE tracker_state.hook_error <> '' OR tracker_state.last_hook_at IS NULL OR tracker_state.last_hook_at < $3::timestamptz - INTERVAL '1 minute'`
		args := []any{tenantID, connector, at}
		if refused != "" {
			q = `INSERT INTO tracker_state (tenant_id, connector, hook_error_at, hook_error) VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, connector) DO UPDATE
				SET hook_error_at = EXCLUDED.hook_error_at, hook_error = EXCLUDED.hook_error
				WHERE tracker_state.hook_error <> EXCLUDED.hook_error OR tracker_state.hook_error_at IS NULL OR tracker_state.hook_error_at < $3::timestamptz - INTERVAL '1 minute'`
			args = append(args, refused)
		}
		_, err := tx.Exec(ctx, q, args...)
		return err
	})
}
