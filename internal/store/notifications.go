package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rampart/internal/domain"
)

// Notifications keeps the in-app messages and the one-time warnings that feed them (docs/16 D45). Only the
// PostgreSQL store implements it; callers ask with a type assertion, like Aggregator.
type Notifications interface {
	CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error
	// ListNotifications returns the newest first, each marked unread for this user, and the unread count.
	ListNotifications(ctx context.Context, tenantID uuid.UUID, user string, limit int) ([]domain.Notification, int, error)
	MarkNotificationsRead(ctx context.Context, tenantID uuid.UUID, user string, at time.Time) error
	// The three below mark what they announce, so each is announced once. The message is written inside the same transaction as the marker
	// (build makes it from what was found and is never nil), so a marker never exists without its message. What they return is to be routed.

	// WarnSLADueSoon marks the findings whose deadline falls within `within`.
	WarnSLADueSoon(ctx context.Context, tenantID uuid.UUID, now time.Time, within time.Duration, build func([]domain.DueSoon) *domain.Notification) ([]domain.DueSoon, *domain.Notification, error)
	// WarnExpiringAcceptances marks the approved acceptances that end within 14 days, then within 1 day, with a message for each.
	WarnExpiringAcceptances(ctx context.Context, tenantID uuid.UUID, now time.Time, build func(domain.ExpiringAcceptance) *domain.Notification) ([]domain.ExpiringAcceptance, []*domain.Notification, error)
	// WarnExpiringAttestations does the same for the current "passed" attestation of each manual control (D123).
	WarnExpiringAttestations(ctx context.Context, tenantID uuid.UUID, now time.Time, build func([]domain.ExpiringAttestation) *domain.Notification) ([]domain.ExpiringAttestation, *domain.Notification, error)
}

func (s *PostgresStore) CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error { return insertNotification(ctx, tx, tenantID, n) })
}

// errNoMessage ends a warning that has nothing to say, before or together with its marker.
var errNoMessage = errors.New("store: a warning needs a message")

func insertNotification(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, n *domain.Notification) error {
	if n == nil {
		return errNoMessage
	}
	if n.ID == uuid.Nil {
		n.ID = domain.NewID()
	}
	if n.CreatedAt.IsZero() {
		n.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(ctx, `INSERT INTO notification (id, tenant_id, kind, title, body, link, created_at, recipient)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
		n.ID, tenantID, n.Kind, n.Title, n.Body, n.Link, n.CreatedAt, nonEmpty(strings.ToLower(n.Recipient)))
	return err
}

// forUser keeps the notifications for everyone and those for this one user ($2, as actorOf names them): a mention of
// someone else is not shown to you (D188).
const forUser = `(n.recipient IS NULL OR n.recipient = lower($2))`

func (s *PostgresStore) ListNotifications(ctx context.Context, tenantID uuid.UUID, user string, limit int) ([]domain.Notification, int, error) {
	out := []domain.Notification{}
	unread := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT n.id, n.kind, n.title, n.body, n.link, n.created_at,
			       n.created_at > coalesce((SELECT read_at FROM notification_marker WHERE tenant_id = $1 AND user_ref = lower($2)), '-infinity')
			FROM notification n WHERE n.tenant_id = $1 AND `+forUser+`
			ORDER BY n.created_at DESC, n.id LIMIT $3`, tenantID, user, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var n domain.Notification
			if err := rows.Scan(&n.ID, &n.Kind, &n.Title, &n.Body, &n.Link, &n.CreatedAt, &n.Unread); err != nil {
				return err
			}
			out = append(out, n)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		// The count is of all unread, not only of the page returned.
		return tx.QueryRow(ctx, `SELECT count(*) FROM notification n WHERE n.tenant_id = $1 AND `+forUser+`
			AND created_at > coalesce((SELECT read_at FROM notification_marker WHERE tenant_id = $1 AND user_ref = lower($2)), '-infinity')`,
			tenantID, user).Scan(&unread)
	})
	return out, unread, err
}

func (s *PostgresStore) MarkNotificationsRead(ctx context.Context, tenantID uuid.UUID, user string, at time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO notification_marker (tenant_id, user_ref, read_at) VALUES ($1,lower($2),$3)
			ON CONFLICT (tenant_id, user_ref) DO UPDATE SET read_at = GREATEST(notification_marker.read_at, EXCLUDED.read_at)`, tenantID, user, at)
		return err
	})
}

func (s *PostgresStore) WarnSLADueSoon(ctx context.Context, tenantID uuid.UUID, now time.Time, within time.Duration, build func([]domain.DueSoon) *domain.Notification) ([]domain.DueSoon, *domain.Notification, error) {
	if build == nil {
		return nil, nil, errNoMessage
	}
	var note *domain.Notification
	var out []domain.DueSoon
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE finding SET sla_warned_at = $2
			WHERE tenant_id = $1 AND state IN `+activeStates+`
			  AND sla_due_date IS NOT NULL AND sla_due_date > $2 AND sla_due_date <= $2 + make_interval(secs => $3)
			  AND sla_breached_at IS NULL AND sla_paused_at IS NULL AND sla_warned_at IS NULL
			RETURNING id, title, coalesce(nullif(risk_band, ''), 'low'), sla_due_date`, tenantID, now, within.Seconds())
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d domain.DueSoon
			if err := rows.Scan(&d.ID, &d.Title, &d.Band, &d.Due); err != nil {
				return err
			}
			out = append(out, d)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		if len(out) == 0 {
			return nil
		}
		note = build(out)
		return insertNotification(ctx, tx, tenantID, note)
	})
	if err != nil {
		return nil, nil, err
	}
	return out, note, nil
}

func (s *PostgresStore) WarnExpiringAcceptances(ctx context.Context, tenantID uuid.UUID, now time.Time, build func(domain.ExpiringAcceptance) *domain.Notification) ([]domain.ExpiringAcceptance, []*domain.Notification, error) {
	if build == nil {
		return nil, nil, errNoMessage
	}
	var notes []*domain.Notification
	var out []domain.ExpiringAcceptance
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH due AS (
				SELECT id FROM risk_acceptance
				WHERE tenant_id = $1 AND status = 'approved' AND expires_at > $2 AND expires_at <= $2 + interval '14 days'
				  AND (expiry_warned_days IS NULL
				       OR expiry_warned_days > CASE WHEN expires_at <= $2 + interval '1 day' THEN 1 ELSE 14 END)
				ORDER BY expires_at, id
				LIMIT 500
				FOR UPDATE SKIP LOCKED
			)
			UPDATE risk_acceptance ra SET expiry_warned_days =
				CASE WHEN ra.expires_at <= $2 + interval '1 day' THEN 1 ELSE 14 END
			FROM due
			WHERE ra.tenant_id = $1 AND ra.id = due.id
			RETURNING ra.id, ra.justification, ra.owner, ra.expires_at, ra.expiry_warned_days,
			          (SELECT count(*) FROM risk_acceptance_finding f WHERE f.risk_acceptance_id = ra.id)`, tenantID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e domain.ExpiringAcceptance
			if err := rows.Scan(&e.ID, &e.Justification, &e.Owner, &e.ExpiresAt, &e.DaysLeft, &e.Findings); err != nil {
				return err
			}
			out = append(out, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		for _, e := range out {
			n := build(e)
			if err := insertNotification(ctx, tx, tenantID, n); err != nil {
				return err
			}
			notes = append(notes, n)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, notes, nil
}

// WarnExpiringAttestations announces the attestations that end within 14 days, then within 1 day, once each. Only the
// current one of a control counts (the newest for that control and application): a superseded one ending is no news,
// and one that says "failed" has nothing to renew.
func (s *PostgresStore) WarnExpiringAttestations(ctx context.Context, tenantID uuid.UUID, now time.Time, build func([]domain.ExpiringAttestation) *domain.Notification) ([]domain.ExpiringAttestation, *domain.Notification, error) {
	if build == nil {
		return nil, nil, errNoMessage
	}
	var out []domain.ExpiringAttestation
	var note *domain.Notification
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH cur AS (
				SELECT DISTINCT ON (framework_id, control_id, application_id)
				       id, tenant_id, framework_id, control_id, application_id, status, owner, attested_by, expires_at
				FROM compliance_attestation WHERE tenant_id = $1
				ORDER BY framework_id, control_id, application_id, attested_at DESC, id DESC
			), due AS (
				SELECT id, framework_id, control_id, application_id, owner, attested_by, expires_at,
				       CASE WHEN expires_at <= $2::timestamptz + interval '1 day' THEN 1 ELSE 14 END AS d
				FROM cur WHERE status = 'passed' AND expires_at > $2 AND expires_at <= $2::timestamptz + interval '14 days'
				  AND NOT `+coveredByTenant("cur")+`
			), ins AS (
				INSERT INTO compliance_attestation_warning (attestation_id, tenant_id, days)
				SELECT id, $1, d FROM due
				ON CONFLICT (attestation_id) DO UPDATE SET days = EXCLUDED.days, warned_at = NOW()
				WHERE compliance_attestation_warning.days > EXCLUDED.days
				RETURNING attestation_id, days
			)
			SELECT due.framework_id, due.control_id, coalesce(a.name, ''), CASE WHEN due.owner <> '' THEN due.owner ELSE due.attested_by END,
			       due.expires_at, ins.days
			FROM ins JOIN due ON due.id = ins.attestation_id LEFT JOIN application a ON a.id = due.application_id
			ORDER BY due.expires_at, due.control_id`, tenantID, now)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var e domain.ExpiringAttestation
			if err := rows.Scan(&e.FrameworkID, &e.ControlID, &e.Application, &e.Owner, &e.ExpiresAt, &e.DaysLeft); err != nil {
				return err
			}
			out = append(out, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		rows.Close()
		if len(out) == 0 {
			return nil
		}
		if note = build(out); note != nil && note.CreatedAt.IsZero() {
			note.CreatedAt = now
		}
		return insertNotification(ctx, tx, tenantID, note)
	})
	if err != nil {
		return nil, nil, err
	}
	return out, note, nil
}
