package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

var _ auth.AssistantStore = (*PostgresStore)(nil)

const grantCols = `g.id, g.tenant_id, g.user_id, g.client_id, g.client_name, g.redirect_uri, g.may_write, g.code_hash, g.code_challenge, g.code_expires_at,
	g.idp_id, coalesce(g.idp_name, ''), coalesce(g.idp_subject, ''), g.idp_groups, g.created_at, g.expires_at`

// refreshOverlap is how long a refresh token that was changed is taken for a second request of the same client, and not for a stolen one.
const refreshOverlap = 30 * time.Second

func grantFields(g *auth.AssistantGrant, idp **uuid.UUID) []any {
	return []any{&g.ID, &g.TenantID, &g.UserID, &g.ClientID, &g.ClientName, &g.RedirectURI, &g.MayWrite, &g.CodeHash, &g.CodeChallenge, &g.CodeExpiresAt,
		idp, &g.IdP.Name, &g.IdP.Subject, &g.Groups, &g.CreatedAt, &g.ExpiresAt}
}

// CreateAssistantGrant stores what a person agreed to.
func (s *PostgresStore) CreateAssistantGrant(ctx context.Context, g auth.AssistantGrant) error {
	return s.withTenantTx(ctx, g.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO assistant_grant (id, tenant_id, user_id, client_id, client_name, redirect_uri, may_write, code_hash, code_challenge,
				code_expires_at, idp_id, idp_name, idp_subject, idp_groups, created_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, nullif($12, ''), nullif($13, ''), $14, $15, $16)`,
			g.ID, g.TenantID, g.UserID, g.ClientID, g.ClientName, g.RedirectURI, g.MayWrite, g.CodeHash, g.CodeChallenge,
			g.CodeExpiresAt, nullUUID(g.IdP.ID), g.IdP.Name, g.IdP.Subject, nonNil(g.Groups), g.CreatedAt, g.ExpiresAt)
		return err
	})
}

// changeGrant finds one grant, holds it, and lets change say what becomes of it. A grant that change calls stolen is deleted, and that stays.
func (s *PostgresStore) changeGrant(ctx context.Context, tenantID uuid.UUID, where, hash string, change func(tx pgx.Tx, g *auth.AssistantGrant, usedAt, refreshedAt *time.Time, current bool) (stolen bool, err error)) (*auth.AssistantGrant, error) {
	var g auth.AssistantGrant
	var refused error
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var idp *uuid.UUID
		var usedAt, refreshedAt *time.Time
		var current bool
		err := tx.QueryRow(ctx, `SELECT `+grantCols+`, g.code_used_at, g.refreshed_at, g.refresh_hash IS NOT DISTINCT FROM $2
			FROM assistant_grant g WHERE g.tenant_id = $1 AND `+where+` FOR UPDATE`, tenantID, hash).
			Scan(append(grantFields(&g, &idp), &usedAt, &refreshedAt, &current)...)
		if errors.Is(err, pgx.ErrNoRows) {
			return auth.ErrUnauthorized
		}
		if err != nil {
			return err
		}
		if idp != nil {
			g.IdP.ID = *idp
		}
		stolen, err := change(tx, &g, usedAt, refreshedAt, current)
		if stolen {
			refused = auth.ErrUnauthorized
			_, err = tx.Exec(ctx, `DELETE FROM assistant_grant WHERE tenant_id = $1 AND id = $2`, tenantID, g.ID)
		}
		return err
	})
	if err == nil {
		err = refused
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// ExchangeAssistantCode implements auth.AssistantStore.
func (s *PostgresStore) ExchangeAssistantCode(ctx context.Context, tenantID uuid.UUID, codeHash string, check func(auth.AssistantGrant) error, t auth.AssistantTokens, now time.Time) (*auth.AssistantGrant, error) {
	return s.changeGrant(ctx, tenantID, `g.code_hash = $2`, codeHash, func(tx pgx.Tx, g *auth.AssistantGrant, usedAt, _ *time.Time, _ bool) (bool, error) {
		if usedAt != nil {
			return true, nil
		}
		if now.After(g.CodeExpiresAt) {
			return true, nil // nothing came of it
		}
		if err := check(*g); err != nil {
			return true, nil // whoever has the code is not who asked for it
		}
		_, err := tx.Exec(ctx, `UPDATE assistant_grant SET code_used_at = $3, access_hash = $4, access_expires_at = $5, refresh_hash = $6, refreshed_at = $3 WHERE tenant_id = $1 AND id = $2`,
			tenantID, g.ID, now, t.Access, t.AccessExpiresAt, t.Refresh)
		return false, err
	})
}

// RefreshAssistantGrant implements auth.AssistantStore.
func (s *PostgresStore) RefreshAssistantGrant(ctx context.Context, tenantID uuid.UUID, refreshHash, clientID string, t auth.AssistantTokens, now time.Time) (*auth.AssistantGrant, error) {
	return s.changeGrant(ctx, tenantID, `(g.refresh_hash = $2 OR g.previous_refresh_hash = $2)`, refreshHash, func(tx pgx.Tx, g *auth.AssistantGrant, _, refreshedAt *time.Time, current bool) (bool, error) {
		switch {
		case g.ClientID != clientID:
			return false, auth.ErrUnauthorized
		case !current:
			if refreshedAt != nil && now.Sub(*refreshedAt) < refreshOverlap {
				return false, auth.ErrUnauthorized
			}
			return true, nil
		case now.After(g.ExpiresAt):
			return true, nil
		}
		_, err := tx.Exec(ctx, `UPDATE assistant_grant SET access_hash = $3, access_expires_at = $4, previous_refresh_hash = refresh_hash, refresh_hash = $5, refreshed_at = $6 WHERE tenant_id = $1 AND id = $2`,
			tenantID, g.ID, t.Access, t.AccessExpiresAt, t.Refresh, now)
		return false, err
	})
}

// LookupAssistantGrant implements auth.AssistantStore. Like a session, it ends with the membership and with the person.
func (s *PostgresStore) LookupAssistantGrant(ctx context.Context, tenantID uuid.UUID, accessHash string, now time.Time) (*auth.AssistantPrincipal, error) {
	var p auth.AssistantPrincipal
	var idp *uuid.UUID
	var role string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var used *time.Time
		err := tx.QueryRow(ctx, `SELECT `+grantCols+`, coalesce(u.email, ''), coalesce(u.display_name, ''), m.role, g.access_expires_at, g.last_used_at
			FROM assistant_grant g
			JOIN app_user u ON u.id = g.user_id AND u.status = 'active'
			JOIN tenant_member m ON m.tenant_id = g.tenant_id AND m.user_id = g.user_id
			WHERE g.tenant_id = $1 AND g.access_hash = $2 AND g.access_expires_at > $3 AND g.expires_at > $3`, tenantID, accessHash, now).
			Scan(append(grantFields(&p.AssistantGrant, &idp), &p.Email, &p.Name, &role, &p.AccessExpiresAt, &used)...)
		if err != nil {
			return err
		}
		if used == nil || now.Sub(*used) > time.Minute { // a write per request would be wasteful
			_, err = tx.Exec(ctx, `UPDATE assistant_grant SET last_used_at = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, p.ID, now)
		}
		return err
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, auth.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	if idp != nil {
		p.IdP.ID = *idp
	}
	p.Role = auth.Role(role)
	return &p, nil
}

// RevokeAssistantToken implements auth.AssistantStore.
func (s *PostgresStore) RevokeAssistantToken(ctx context.Context, tenantID uuid.UUID, tokenHash, clientID string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM assistant_grant WHERE tenant_id = $1 AND client_id = $3 AND (access_hash = $2 OR refresh_hash = $2 OR previous_refresh_hash = $2)`,
			tenantID, tokenHash, clientID)
		return err
	})
}

// ListAssistants lists the assistants that are connected: those of one person, or everybody's when userID is nil.
func (s *PostgresStore) ListAssistants(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID) ([]domain.Assistant, error) {
	var out []domain.Assistant
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT g.id, g.client_name, g.redirect_uri, coalesce(u.email, ''), g.may_write, g.created_at, g.last_used_at, g.expires_at
			FROM assistant_grant g JOIN app_user u ON u.id = g.user_id
			WHERE g.tenant_id = $1 AND g.code_used_at IS NOT NULL AND g.expires_at > now() AND ($2::uuid IS NULL OR g.user_id = $2)
			ORDER BY coalesce(g.last_used_at, g.created_at) DESC, g.id LIMIT 500`, tenantID, userID)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (a domain.Assistant, err error) {
			return a, row.Scan(&a.ID, &a.Client, &a.Address, &a.Person, &a.MayWrite, &a.CreatedAt, &a.LastUsedAt, &a.ExpiresAt)
		})
		return err
	})
	return out, err
}

// DisconnectAssistant ends what a person agreed to. userID limits it to that person's own; nil does not.
func (s *PostgresStore) DisconnectAssistant(ctx context.Context, tenantID, id uuid.UUID, userID *uuid.UUID) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM assistant_grant WHERE tenant_id = $1 AND id = $2 AND ($3::uuid IS NULL OR user_id = $3)`, tenantID, id, userID)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}
