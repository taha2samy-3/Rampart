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

// signInsMax is the most sessions, or tokens, in a list: the ones used last.
const signInsMax = 500

// ListSignIns lists the open sessions: those of one person, or everybody's when userID is nil. idle is the idle timeout of the server; one
// that was idle for longer is over, though its row is still there.
func (s *PostgresStore) ListSignIns(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID, idle time.Duration) (list []domain.SignIn, total int, err error) {
	list = []domain.SignIn{}
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT s.id, coalesce(nullif(u.email, ''), u.display_name, ''), coalesce(s.idp_name, ''), s.created_at, s.last_seen_at, s.expires_at, count(*) OVER ()
			FROM session s
			JOIN app_user u ON u.id = s.user_id AND u.status = 'active'
			JOIN tenant_member m ON m.tenant_id = s.tenant_id AND m.user_id = s.user_id
			WHERE s.tenant_id = $1 AND ($2::uuid IS NULL OR s.user_id = $2) AND s.expires_at > now()
			  AND s.last_seen_at >= now() - make_interval(secs => least($3::float8, coalesce(nullif(s.idle_timeout_seconds, 0), $3::float8)))
			ORDER BY s.last_seen_at DESC, s.id LIMIT $4`, tenantID, userID, idle.Seconds(), signInsMax)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (x domain.SignIn, err error) {
			return x, row.Scan(&x.ID, &x.Person, &x.Provider, &x.SignedInAt, &x.LastSeenAt, &x.ExpiresAt, &total)
		})
		return err
	})
	return list, total, err
}

// EndSignIn ends a session and says whose it was. userID limits it to that person's own; nil does not.
func (s *PostgresStore) EndSignIn(ctx context.Context, tenantID, id uuid.UUID, userID *uuid.UUID) (person string, err error) {
	return person, s.endOne(ctx, tenantID, &person, `DELETE FROM session s USING app_user u
		WHERE s.tenant_id = $1 AND s.id = $2 AND ($3::uuid IS NULL OR s.user_id = $3) AND u.id = s.user_id
		RETURNING coalesce(nullif(u.email, ''), u.display_name, '')`, tenantID, id, userID)
}

// ListAccessTokens lists the tokens that are good now: those of one person, or everybody's when userID is nil.
func (s *PostgresStore) ListAccessTokens(ctx context.Context, tenantID uuid.UUID, userID *uuid.UUID) (list []domain.AccessToken, total int, err error) {
	list = []domain.AccessToken{}
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT t.id, CASE WHEN t.user_id IS NOT NULL THEN 'person' WHEN t.scan_source_id IS NOT NULL THEN 'pipeline' ELSE 'server' END,
			       t.name, t.role, coalesce(m.role, ''), coalesce(c.name, ''), t.created_at, t.last_used_at, t.expires_at, count(*) OVER ()
			FROM api_token t
			LEFT JOIN app_user u ON u.id = t.user_id AND u.status = 'active'
			LEFT JOIN tenant_member m ON m.tenant_id = t.tenant_id AND m.user_id = u.id
			LEFT JOIN scan_source c ON c.tenant_id = t.tenant_id AND c.id = t.scan_source_id
			WHERE t.tenant_id = $1 AND ($2::uuid IS NULL OR t.user_id = $2) AND t.revoked_at IS NULL AND (t.expires_at IS NULL OR t.expires_at > now())
			  AND (t.user_id IS NULL OR m.user_id IS NOT NULL)
			ORDER BY t.scan_source_id IS NOT NULL, coalesce(t.last_used_at, t.created_at) DESC, t.id LIMIT $3`, tenantID, userID, signInsMax)
		if err != nil {
			return err
		}
		list, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (x domain.AccessToken, err error) {
			var held string
			if err := row.Scan(&x.ID, &x.Kind, &x.Name, &x.Role, &held, &x.ScanSource, &x.CreatedAt, &x.LastUsedAt, &x.ExpiresAt, &total); err != nil {
				return x, err
			}
			if x.Kind == domain.TokenOfPerson {
				x.Role = string(auth.LowerRole(auth.Role(x.Role), auth.Role(held)))
			}
			return x, nil
		})
		return err
	})
	return list, total, err
}

// EndAccessToken ends a token and says whose it was. userID limits it to that person's own; nil does not.
func (s *PostgresStore) EndAccessToken(ctx context.Context, tenantID, id uuid.UUID, userID *uuid.UUID) (name string, err error) {
	return name, s.endOne(ctx, tenantID, &name, `UPDATE api_token SET revoked_at = now()
		WHERE tenant_id = $1 AND id = $2 AND ($3::uuid IS NULL OR user_id = $3) AND revoked_at IS NULL RETURNING name`, tenantID, id, userID)
}

func (s *PostgresStore) endOne(ctx context.Context, tenantID uuid.UUID, whose *string, sql string, args ...any) error {
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error { return tx.QueryRow(ctx, sql, args...).Scan(whose) })
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}
