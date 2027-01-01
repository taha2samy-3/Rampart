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

// UpsertUser creates or updates the global person row for (issuer, subject) (D8). app_user has no RLS. A person of a
// tenant's own provider is kept under that tenant (auth.User.IssuerKey, D212).
func (s *PostgresStore) UpsertUser(ctx context.Context, u auth.User) (uuid.UUID, error) {
	const upsert = `
		INSERT INTO app_user (id, issuer, subject, email, display_name, last_login)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (issuer, subject) DO UPDATE SET
			email = EXCLUDED.email, display_name = EXCLUDED.display_name, last_login = now()
		RETURNING id, (xmax = 0)`
	var id uuid.UUID
	var created bool
	if u.Tenant == uuid.Nil {
		err := s.pool.QueryRow(ctx, upsert, domain.NewID(), u.Issuer, u.Subject, u.Email, u.Name).Scan(&id, &created)
		return id, err
	}
	err := s.withTenantTx(ctx, u.Tenant, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, upsert, domain.NewID(), u.IssuerKey(), u.Subject, u.Email, u.Name).Scan(&id, &created); err != nil {
			return err
		}
		if !created || u.Issuer == auth.LocalIssuer {
			return nil
		}
		// Before D212 the same person was stored under the bare issuer: the role they hold in this tenant comes along,
		// once. Memberships elsewhere do not.
		_, err := tx.Exec(ctx, `
			INSERT INTO tenant_member (tenant_id, user_id, role)
			SELECT m.tenant_id, $2, m.role FROM tenant_member m JOIN app_user o ON o.id = m.user_id
			WHERE m.tenant_id = $1 AND o.issuer = $3 AND o.subject = $4
			ON CONFLICT (tenant_id, user_id) DO NOTHING`, u.Tenant, id, u.Issuer, u.Subject)
		return err
	})
	return id, err
}

// UpsertMember sets the role of a person in a tenant (tenant_member, under that tenant's RLS).
func (s *PostgresStore) UpsertMember(ctx context.Context, tenantID, userID uuid.UUID, role auth.Role) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO tenant_member (tenant_id, user_id, role) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id, user_id) DO UPDATE SET role = EXCLUDED.role`, tenantID, userID, string(role))
		return err
	})
}

// GetMemberRole returns the role of a person in a tenant and whether they are a member.
func (s *PostgresStore) GetMemberRole(ctx context.Context, tenantID, userID uuid.UUID) (auth.Role, bool, error) {
	var role string
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT role FROM tenant_member WHERE tenant_id = $1 AND user_id = $2`, tenantID, userID).Scan(&role)
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return auth.Role(role), true, nil
}

// ListUserTenants lists the tenants a person belongs to. tenant_member is under row-level
// security, so this runs with app.user_id set; the member_reads_own policy then exposes only the
// caller's own rows.
func (s *PostgresStore) ListUserTenants(ctx context.Context, userID uuid.UUID) ([]auth.TenantRef, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.user_id', $1, true)`, userID.String()); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `
		SELECT t.id, t.slug, t.display_name FROM tenant_member m
		JOIN tenant t ON t.id = m.tenant_id WHERE m.user_id = $1 ORDER BY t.slug`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []auth.TenantRef{}
	for rows.Next() {
		var t auth.TenantRef
		if err := rows.Scan(&t.ID, &t.Slug, &t.Name); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CreateSession stores a session (hash only) under its tenant.
func (s *PostgresStore) CreateSession(ctx context.Context, r auth.SessionRecord) error {
	return s.withTenantTx(ctx, r.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO session (id, tenant_id, user_id, token_hash, expires_at, last_seen_at, created_at,
			                     idp_id, idp_name, idp_subject, idp_session, idp_token, idp_groups, idle_timeout_seconds)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, nullif($9, ''), nullif($10, ''), nullif($11, ''), $12, $13, $14)`,
			r.ID, r.TenantID, r.UserID, r.TokenHash, r.ExpiresAt, r.LastSeenAt, r.CreatedAt,
			nullUUID(r.IdP.ID), r.IdP.Name, r.IdP.Subject, r.IdP.Session, r.IdP.Token, nonNil(r.Groups), int64(r.Idle/time.Second))
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE tenant_member SET last_sign_in_at = $3 WHERE tenant_id = $1 AND user_id = $2`, r.TenantID, r.UserID, r.CreatedAt)
		return err
	})
}

// LookupSession finds a session by token hash and joins the person and the role they hold in the
// tenant. A removed membership or a disabled user yields no row, which revokes the session at once.
func (s *PostgresStore) LookupSession(ctx context.Context, tenantID uuid.UUID, tokenHash string) (*auth.SessionPrincipal, error) {
	var p auth.SessionPrincipal
	var role string
	var idpID *uuid.UUID
	var idleSeconds int64
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `
			SELECT s.id, s.tenant_id, s.user_id, s.token_hash, s.expires_at, s.last_seen_at, s.created_at,
			       coalesce(u.email, ''), coalesce(u.display_name, ''), m.role,
			       s.idp_id, coalesce(s.idp_name, ''), coalesce(s.idp_subject, ''), coalesce(s.idp_session, ''), s.idp_token, s.idp_groups, s.idle_timeout_seconds
			FROM session s
			JOIN app_user u ON u.id = s.user_id AND u.status = 'active'
			JOIN tenant_member m ON m.tenant_id = s.tenant_id AND m.user_id = s.user_id
			WHERE s.tenant_id = $1 AND s.token_hash = $2`, tenantID, tokenHash).Scan(
			&p.Session.ID, &p.Session.TenantID, &p.Session.UserID, &p.Session.TokenHash,
			&p.Session.ExpiresAt, &p.Session.LastSeenAt, &p.Session.CreatedAt, &p.Email, &p.Name, &role,
			&idpID, &p.Session.IdP.Name, &p.Session.IdP.Subject, &p.Session.IdP.Session, &p.Session.IdP.Token, &p.Session.Groups, &idleSeconds)
	})
	p.Session.Idle = time.Duration(idleSeconds) * time.Second
	if idpID != nil {
		p.Session.IdP.ID = *idpID
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, auth.ErrUnauthorized
	}
	if err != nil {
		return nil, err
	}
	p.Role = auth.Role(role)
	return &p, nil
}

// TouchSession records activity for the idle timeout.
func (s *PostgresStore) TouchSession(ctx context.Context, tenantID, sessionID uuid.UUID, at time.Time) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE session SET last_seen_at = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, sessionID, at)
		return err
	})
}

// DeleteSession ends a session.
func (s *PostgresStore) DeleteSession(ctx context.Context, tenantID, sessionID uuid.UUID) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM session WHERE tenant_id = $1 AND id = $2`, tenantID, sessionID)
		return err
	})
}

// RevokeIdPSessions ends the sessions an identity provider says are over (D199): those signed in with provider idpID
// for subject, and, when sessions is not empty, only those with one of these session ids (OIDC sid, SAML
// SessionIndex). One of subject and sessions must be given: a request naming neither never ends every session of a
// provider. Sessions span tenants for a cluster-wide provider, so this runs on the system connection.
func (s *PostgresStore) RevokeIdPSessions(ctx context.Context, idpID uuid.UUID, subject string, sessions []string) (int64, error) {
	if idpID == uuid.Nil {
		return 0, errors.New("revoke: no identity provider")
	}
	if subject == "" && len(sessions) == 0 {
		return 0, errors.New("revoke: neither a subject nor a session id")
	}
	if sessions == nil {
		sessions = []string{}
	}
	var n int64
	err := s.withSystemTx(ctx, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `
			DELETE FROM session
			WHERE idp_id = $1
			  AND ($2 = '' OR idp_subject = $2)
			  AND (cardinality($3::text[]) = 0 OR idp_session = ANY($3::text[]))`, idpID, subject, sessions)
		n = tag.RowsAffected()
		return err
	})
	return n, err
}

// IsTenantMemberEmail says whether an active person with this e-mail (any case) is a member of the tenant (D59).
func (s *PostgresStore) IsTenantMemberEmail(ctx context.Context, tenantID uuid.UUID, email string) (bool, error) {
	var ok bool
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT EXISTS (
			SELECT 1 FROM tenant_member m JOIN app_user u ON u.id = m.user_id
			WHERE m.tenant_id = $1 AND lower(u.email) = lower($2) AND u.status = 'active')`, tenantID, email).Scan(&ok)
	})
	return ok, err
}

// ConsumeSAMLAssertion records a SAML assertion as used until expiresAt (docs/14 section 5, D172). It returns false
// when the key is already recorded and not expired: a replay. Expired records are removed on the way.
func (s *PostgresStore) ConsumeSAMLAssertion(ctx context.Context, key string, expiresAt time.Time) (bool, error) {
	if _, err := s.pool.Exec(ctx, `DELETE FROM saml_assertion_seen WHERE expires_at < now()`); err != nil {
		return false, err
	}
	tag, err := s.pool.Exec(ctx, `INSERT INTO saml_assertion_seen (key, expires_at) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, key, expiresAt)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ReleaseSAMLAssertion deletes a replay key so a transient failure can be retried.
func (s *PostgresStore) ReleaseSAMLAssertion(ctx context.Context, key string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM saml_assertion_seen WHERE key = $1`, key)
	return err
}

// RevokeOIDCBackchannelLogout records the logout token jti and deletes matching sessions in one transaction so a
// revocation failure rolls back the replay entry and allows provider retries.
func (s *PostgresStore) RevokeOIDCBackchannelLogout(ctx context.Context, key string, expiresAt time.Time, idpID uuid.UUID, subject string, sessions []string) (bool, int64, error) {
	if idpID == uuid.Nil {
		return false, 0, errors.New("revoke: no identity provider")
	}
	if subject == "" && len(sessions) == 0 {
		return false, 0, errors.New("revoke: neither a subject nor a session id")
	}
	if sessions == nil {
		sessions = []string{}
	}
	var (
		fresh bool
		n     int64
	)
	err := s.withSystemTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM saml_assertion_seen WHERE expires_at < now()`); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO saml_assertion_seen (key, expires_at) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, key, expiresAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return nil
		}
		fresh = true
		delTag, err := tx.Exec(ctx, `
			DELETE FROM session
			WHERE idp_id = $1
			  AND ($2 = '' OR idp_subject = $2)
			  AND (cardinality($3::text[]) = 0 OR idp_session = ANY($3::text[]))`, idpID, subject, sessions)
		if err != nil {
			return err
		}
		n = delTag.RowsAffected()
		return nil
	})
	if err != nil {
		return false, 0, err
	}
	return fresh, n, nil
}

// nullUUID is NULL for the nil UUID.
func nullUUID(id uuid.UUID) *uuid.UUID {
	if id == uuid.Nil {
		return nil
	}
	return &id
}
