package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// ErrSCIMTaken: another live user of the connection has the user name, or another group the name.
var ErrSCIMTaken = errors.New("store: the name is taken")

// ErrSCIMNoSuchUser: a group names a member the connection does not have.
var ErrSCIMNoSuchUser = errors.New("store: there is no such user")

const scimUserCols = `u.id, u.external_id, u.user_name, u.display_name, u.name, u.emails, u.active, u.user_id, u.created_at, u.updated_at`

func scanSCIMUser(row pgx.Row, extra ...any) (domain.SCIMUser, error) {
	var u domain.SCIMUser
	var name, emails []byte
	if err := row.Scan(append([]any{&u.ID, &u.ExternalID, &u.UserName, &u.DisplayName, &name, &emails, &u.Active, &u.UserID, &u.CreatedAt, &u.UpdatedAt}, extra...)...); err != nil {
		return u, err
	}
	if err := json.Unmarshal(name, &u.Name); err != nil {
		return u, err
	}
	return u, json.Unmarshal(emails, &u.Emails)
}

// scimWhere is the conditions of a filter as SQL on alias u (users) or g (groups), after the two parameters of the connection.
func scimWhere(alias string, conds []domain.SCIMCondition, args []any) (string, []any, error) {
	var b strings.Builder
	for _, c := range conds {
		n := func(v any) int { args = append(args, v); return len(args) }
		switch {
		case c.Attribute == "id":
			fmt.Fprintf(&b, " AND %s.id::text = $%d", alias, n(strings.ToLower(c.Value)))
		case c.Attribute == "externalid":
			fmt.Fprintf(&b, " AND %s.external_id = $%d", alias, n(c.Value))
		case c.Attribute == "displayname":
			fmt.Fprintf(&b, " AND lower(%s.display_name) = lower($%d)", alias, n(c.Value))
		case c.Attribute == "members" && alias == "g":
			fmt.Fprintf(&b, " AND EXISTS (SELECT 1 FROM scim_group_member m WHERE m.tenant_id = g.tenant_id AND m.group_id = g.id AND m.scim_user_id::text = $%d)", n(strings.ToLower(c.Value)))
		case c.Attribute == "username" && alias == "u":
			fmt.Fprintf(&b, " AND lower(u.user_name) = lower($%d)", n(c.Value))
		case c.Attribute == "active" && alias == "u":
			fmt.Fprintf(&b, " AND u.active = $%d", n(c.Bool))
		case c.Attribute == "emails" && alias == "u":
			fmt.Fprintf(&b, " AND EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e WHERE lower(e->>'value') = lower($%d)", n(c.Value))
			if c.HasEmailType || c.EmailType != "" {
				fmt.Fprintf(&b, " AND lower(coalesce(e->>'type', '')) = lower($%d)", n(c.EmailType))
			}
			b.WriteString(")")
		default:
			return "", nil, fmt.Errorf("store: scim: no filter on %q", c.Attribute)
		}
	}
	return b.String(), args, nil
}

// ListSCIMUsers gives one page, oldest first so that pages do not move when people are added, and how many there are in all.
func (s *PostgresStore) ListSCIMUsers(ctx context.Context, c domain.SCIMConnection, conds []domain.SCIMCondition, offset, limit int) ([]domain.SCIMUser, int, error) {
	where, args, err := scimWhere("u", conds, []any{c.TenantID, c.IdPID})
	if err != nil {
		return nil, 0, err
	}
	out, total := []domain.SCIMUser{}, 0
	err = s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		from := ` FROM scim_user u WHERE u.tenant_id = $1 AND u.idp_id = $2 AND u.deleted_at IS NULL` + where
		if err := tx.QueryRow(ctx, `SELECT count(*)`+from, args...).Scan(&total); err != nil || limit == 0 {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+scimUserCols+from+fmt.Sprintf(` ORDER BY u.created_at, u.id OFFSET $%d LIMIT $%d`, len(args)+1, len(args)+2), append(args, offset, limit)...)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			u, err := scanSCIMUser(rows)
			if err != nil {
				return err
			}
			out = append(out, u)
		}
		return rows.Err()
	})
	return out, total, err
}

func (s *PostgresStore) GetSCIMUser(ctx context.Context, c domain.SCIMConnection, id uuid.UUID) (*domain.SCIMUser, error) {
	var u domain.SCIMUser
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) (err error) {
		u, err = lockSCIMUser(ctx, tx, c, id, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	return &u, nil
}

func lockSCIMUser(ctx context.Context, tx pgx.Tx, c domain.SCIMConnection, id uuid.UUID, lock string) (domain.SCIMUser, error) {
	u, err := scanSCIMUser(tx.QueryRow(ctx, `SELECT `+scimUserCols+` FROM scim_user u WHERE u.tenant_id = $1 AND u.idp_id = $2 AND u.id = $3 AND u.deleted_at IS NULL`+lock, c.TenantID, c.IdPID, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return u, ErrNotFound
	}
	return u, err
}

func scimConflict(err error) error {
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return ErrSCIMTaken
	}
	return err
}

// CreateSCIMUser adds a person. Somebody of that name whom the provider deleted is forgotten: this is who the name means now.
func (s *PostgresStore) CreateSCIMUser(ctx context.Context, c domain.SCIMConnection, u *domain.SCIMUser) error {
	u.ID = domain.NewID()
	return s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM scim_user WHERE tenant_id = $1 AND idp_id = $2 AND deleted_at IS NOT NULL AND (lower(user_name) = lower($3) OR ($4 <> '' AND external_id = $4))`,
			c.TenantID, c.IdPID, u.UserName, u.ExternalID); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO scim_user (id, tenant_id, idp_id, user_name, external_id, display_name, name, emails, active) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING created_at, updated_at`,
			u.ID, c.TenantID, c.IdPID, u.UserName, u.ExternalID, u.DisplayName, mustJSON(u.Name), mustJSON(nonNilSlice(u.Emails)), u.Active).Scan(&u.CreatedAt, &u.UpdatedAt); err != nil {
			return scimConflict(err)
		}
		return settleSCIMUser(ctx, tx, c, u)
	})
}

// UpdateSCIMUser applies change to a person, in one transaction with what follows from it. It says whether anything changed.
func (s *PostgresStore) UpdateSCIMUser(ctx context.Context, c domain.SCIMConnection, id uuid.UUID, change func(*domain.SCIMUser) error) (*domain.SCIMUser, bool, error) {
	var u domain.SCIMUser
	changed := false
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		was, err := lockSCIMUser(ctx, tx, c, id, " FOR UPDATE")
		if err != nil {
			return err
		}
		u = was
		u.Emails = slices.Clone(was.Emails)
		if err := change(&u); err != nil {
			return err
		}
		if u.Same(was) {
			return nil // no new time of change (RFC 7644 section 3.5.2.1)
		}
		changed = true
		if err := tx.QueryRow(ctx, `UPDATE scim_user SET user_name = $4, external_id = $5, display_name = $6, name = $7, emails = $8, active = $9, updated_at = now()
			WHERE tenant_id = $1 AND idp_id = $2 AND id = $3 RETURNING updated_at`,
			c.TenantID, c.IdPID, id, u.UserName, u.ExternalID, u.DisplayName, mustJSON(u.Name), mustJSON(nonNilSlice(u.Emails)), u.Active).Scan(&u.UpdatedAt); err != nil {
			return scimConflict(err)
		}
		return settleSCIMUser(ctx, tx, c, &u)
	})
	if err != nil {
		return nil, false, err
	}
	return &u, changed, nil
}

// DeleteSCIMUser switches a person off and hides them from the provider. The row stays, so that they are refused at the sign-in instead
// of being taken for somebody the provider never sent.
func (s *PostgresStore) DeleteSCIMUser(ctx context.Context, c domain.SCIMConnection, id uuid.UUID) (*domain.SCIMUser, error) {
	var u domain.SCIMUser
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) (err error) {
		if u, err = lockSCIMUser(ctx, tx, c, id, " FOR UPDATE"); err != nil {
			return err
		}
		u.Active = false
		if _, err := tx.Exec(ctx, `UPDATE scim_user SET active = FALSE, deleted_at = now(), updated_at = now() WHERE tenant_id = $1 AND id = $2`, c.TenantID, id); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM scim_group_member WHERE tenant_id = $1 AND scim_user_id = $2`, c.TenantID, id); err != nil {
			return err
		}
		return settleSCIMUser(ctx, tx, c, &u)
	})
	if err != nil {
		return nil, err
	}
	return &u, nil
}

// settleSCIMUser finds the person who signed in before the provider sent them, and, when they are switched off, ends all they have in
// the tenant: sessions, the tokens the device login gave them, and the membership.
func settleSCIMUser(ctx context.Context, tx pgx.Tx, c domain.SCIMConnection, u *domain.SCIMUser) error {
	if u.UserID == nil {
		var id uuid.UUID
		// Somebody of this provider: by its issuer, or by a session it opened (the issuer of SAML is known at the sign-in only).
		err := tx.QueryRow(ctx, `
			SELECT a.id FROM tenant_member m JOIN app_user a ON a.id = m.user_id
			WHERE m.tenant_id = $1
			  AND (($3 <> '' AND a.issuer = $3) OR EXISTS (SELECT 1 FROM session s WHERE s.tenant_id = $1 AND s.user_id = a.id AND s.idp_id = $2))
			  AND (a.subject = ANY($4) OR lower(a.email) = ANY($5))
			  AND NOT EXISTS (SELECT 1 FROM scim_user o WHERE o.tenant_id = $1 AND o.idp_id = $2 AND o.user_id = a.id AND o.deleted_at IS NULL)
			ORDER BY a.subject = ANY($4) DESC, a.last_login DESC NULLS LAST LIMIT 1`,
			c.TenantID, c.IdPID, c.IssuerKey, subjectsOf(*u), u.Addresses()).Scan(&id)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
		case err != nil:
			return err
		default:
			if _, err := tx.Exec(ctx, `UPDATE scim_user SET user_id = $3 WHERE tenant_id = $1 AND id = $2`, c.TenantID, u.ID, id); err != nil {
				return err
			}
			u.UserID = &id
		}
	}
	if u.Active {
		return refreshSessionGroups(ctx, tx, c, []uuid.UUID{u.ID}, nil)
	}
	if u.UserID == nil {
		return nil
	}
	return endAccess(ctx, tx, c.TenantID, *u.UserID)
}

// endAccess takes from a person all they have in a tenant.
func endAccess(ctx context.Context, tx pgx.Tx, tenant, user uuid.UUID) error {
	for _, q := range []string{
		`UPDATE api_token t SET revoked_at = now() FROM app_user a WHERE t.tenant_id = $1 AND a.id = $2 AND t.revoked_at IS NULL AND t.scan_source_id IS NULL
			AND (t.user_id = $2 OR t.user_id IS NULL AND (lower(t.name) = lower(a.email) OR t.name = a.subject))`,
		`DELETE FROM session WHERE tenant_id = $1 AND user_id = $2`,
		`DELETE FROM assistant_grant WHERE tenant_id = $1 AND user_id = $2`,
		`DELETE FROM tenant_member WHERE tenant_id = $1 AND user_id = $2`,
	} {
		if _, err := tx.Exec(ctx, q, tenant, user); err != nil {
			return err
		}
	}
	return nil
}

func subjectsOf(u domain.SCIMUser) []string {
	out := []string{u.UserName}
	if u.ExternalID != "" {
		out = append(out, u.ExternalID)
	}
	return out
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }

func nonNilSlice[T any](v []T) []T {
	if v == nil {
		return []T{}
	}
	return v
}

// ListSCIMGroups gives one page of groups. Their members are not read: a list never carries them (they can be asked for one group).
func (s *PostgresStore) ListSCIMGroups(ctx context.Context, c domain.SCIMConnection, conds []domain.SCIMCondition, offset, limit int, members bool) ([]domain.SCIMGroup, int, error) {
	where, args, err := scimWhere("g", conds, []any{c.TenantID, c.IdPID})
	if err != nil {
		return nil, 0, err
	}
	out, total := []domain.SCIMGroup{}, 0
	err = s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		from := ` FROM scim_group g WHERE g.tenant_id = $1 AND g.idp_id = $2` + where
		if err := tx.QueryRow(ctx, `SELECT count(*)`+from, args...).Scan(&total); err != nil || limit == 0 {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT g.id, g.external_id, g.display_name, g.created_at, g.updated_at`+from+fmt.Sprintf(` ORDER BY g.created_at, g.id OFFSET $%d LIMIT $%d`, len(args)+1, len(args)+2), append(args, offset, limit)...)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.SCIMGroup, error) {
			var g domain.SCIMGroup
			err := r.Scan(&g.ID, &g.ExternalID, &g.DisplayName, &g.CreatedAt, &g.UpdatedAt)
			return g, err
		})
		if err != nil || !members {
			return err
		}
		return readSCIMMembers(ctx, tx, c, out)
	})
	return out, total, err
}

func readSCIMMembers(ctx context.Context, tx pgx.Tx, c domain.SCIMConnection, groups []domain.SCIMGroup) error {
	at, ids := map[uuid.UUID]int{}, make([]uuid.UUID, len(groups))
	for i := range groups {
		groups[i].Members = []domain.SCIMMember{}
		at[groups[i].ID], ids[i] = i, groups[i].ID
	}
	rows, err := tx.Query(ctx, `SELECT m.group_id, u.id, coalesce(nullif(u.display_name, ''), u.user_name) FROM scim_group_member m JOIN scim_user u ON u.id = m.scim_user_id
		WHERE m.tenant_id = $1 AND m.group_id = ANY($2) ORDER BY u.created_at, u.id`, c.TenantID, ids)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var g uuid.UUID
		var m domain.SCIMMember
		if err := rows.Scan(&g, &m.ID, &m.Display); err != nil {
			return err
		}
		groups[at[g]].Members = append(groups[at[g]].Members, m)
	}
	return rows.Err()
}

func getSCIMGroup(ctx context.Context, tx pgx.Tx, c domain.SCIMConnection, id uuid.UUID, members bool, lock string) (domain.SCIMGroup, error) {
	g := domain.SCIMGroup{}
	err := tx.QueryRow(ctx, `SELECT g.id, g.external_id, g.display_name, g.created_at, g.updated_at FROM scim_group g WHERE g.tenant_id = $1 AND g.idp_id = $2 AND g.id = $3`+lock, c.TenantID, c.IdPID, id).
		Scan(&g.ID, &g.ExternalID, &g.DisplayName, &g.CreatedAt, &g.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return g, ErrNotFound
	}
	if err != nil || !members {
		return g, err
	}
	one := []domain.SCIMGroup{g}
	err = readSCIMMembers(ctx, tx, c, one)
	return one[0], err
}

func (s *PostgresStore) GetSCIMGroup(ctx context.Context, c domain.SCIMConnection, id uuid.UUID, members bool) (*domain.SCIMGroup, error) {
	var g domain.SCIMGroup
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) (err error) {
		g, err = getSCIMGroup(ctx, tx, c, id, members, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// CreateSCIMGroup adds a group with its members.
func (s *PostgresStore) CreateSCIMGroup(ctx context.Context, c domain.SCIMConnection, name, externalID string, members []uuid.UUID) (*domain.SCIMGroup, error) {
	var g domain.SCIMGroup
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) (err error) {
		id := domain.NewID()
		if _, err := tx.Exec(ctx, `INSERT INTO scim_group (id, tenant_id, idp_id, display_name, external_id) VALUES ($1,$2,$3,$4,$5)`, id, c.TenantID, c.IdPID, name, externalID); err != nil {
			return scimConflict(err)
		}
		if err := addSCIMMembers(ctx, tx, c, id, members); err != nil {
			return err
		}
		if err := refreshSessionGroups(ctx, tx, c, nil, []string{name}); err != nil {
			return err
		}
		g, err = getSCIMGroup(ctx, tx, c, id, true, "")
		return err
	})
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// UpdateSCIMGroup changes a group, and the groups of everybody in it who is signed in now. It says whether anything changed.
func (s *PostgresStore) UpdateSCIMGroup(ctx context.Context, c domain.SCIMConnection, id uuid.UUID, ch domain.SCIMGroupChange) (*domain.SCIMGroup, bool, error) {
	var g domain.SCIMGroup
	changed := false
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		was, err := getSCIMGroup(ctx, tx, c, id, true, " FOR UPDATE")
		if err != nil {
			return err
		}
		name, external := was.DisplayName, was.ExternalID
		if ch.DisplayName != nil {
			name = *ch.DisplayName
		}
		if ch.ExternalID != nil {
			external = *ch.ExternalID
		}
		have := map[uuid.UUID]bool{}
		for _, m := range was.Members {
			have[m.ID] = true
		}
		want := map[uuid.UUID]bool{}
		if !ch.Replace {
			for m := range have {
				want[m] = true
			}
		}
		for _, m := range append(slices.Clone(ch.Members), ch.Add...) {
			want[m] = true
		}
		for _, m := range ch.Remove {
			delete(want, m)
		}
		var add, remove []uuid.UUID
		for m := range want {
			if !have[m] {
				add = append(add, m)
			}
		}
		for m := range have {
			if !want[m] {
				remove = append(remove, m)
			}
		}
		if changed = name != was.DisplayName || external != was.ExternalID || len(add)+len(remove) > 0; changed {
			if _, err := tx.Exec(ctx, `UPDATE scim_group SET display_name = $3, external_id = $4, updated_at = now() WHERE tenant_id = $1 AND id = $2`, c.TenantID, id, name, external); err != nil {
				return scimConflict(err)
			}
			if err := addSCIMMembers(ctx, tx, c, id, add); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `DELETE FROM scim_group_member WHERE tenant_id = $1 AND group_id = $2 AND scim_user_id = ANY($3)`, c.TenantID, id, nonNilSlice(remove)); err != nil {
				return err
			}
			var err error
			if name != was.DisplayName || external != was.ExternalID {
				err = refreshSessionGroups(ctx, tx, c, nil, []string{was.DisplayName, was.ExternalID, name})
			} else {
				err = refreshSessionGroups(ctx, tx, c, append(add, remove...), nil)
			}
			if err != nil {
				return err
			}
		}
		g, err = getSCIMGroup(ctx, tx, c, id, true, "")
		return err
	})
	if err != nil {
		return nil, false, err
	}
	return &g, changed, nil
}

func (s *PostgresStore) DeleteSCIMGroup(ctx context.Context, c domain.SCIMConnection, id uuid.UUID) (*domain.SCIMGroup, error) {
	var g domain.SCIMGroup
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) (err error) {
		if g, err = getSCIMGroup(ctx, tx, c, id, false, " FOR UPDATE"); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM scim_group WHERE tenant_id = $1 AND id = $2`, c.TenantID, id); err != nil {
			return err
		}
		return refreshSessionGroups(ctx, tx, c, nil, []string{g.DisplayName, g.ExternalID})
	})
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func addSCIMMembers(ctx context.Context, tx pgx.Tx, c domain.SCIMConnection, group uuid.UUID, members []uuid.UUID) error {
	if len(members) == 0 {
		return nil
	}
	slices.SortFunc(members, func(a, b uuid.UUID) int { return strings.Compare(a.String(), b.String()) })
	members = slices.Compact(members)
	var known int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM scim_user WHERE tenant_id = $1 AND idp_id = $2 AND deleted_at IS NULL AND id = ANY($3)`, c.TenantID, c.IdPID, members).Scan(&known); err != nil {
		return err
	}
	if known != len(members) {
		return ErrSCIMNoSuchUser
	}
	_, err := tx.Exec(ctx, `INSERT INTO scim_group_member (tenant_id, group_id, scim_user_id) SELECT $1, $2, m FROM unnest($3::uuid[]) m ON CONFLICT DO NOTHING`, c.TenantID, group, members)
	return err
}

// refreshSessionGroups brings the groups of sessions that are open now in line with what the provider pushed: those of the given SCIM
// users, or of everybody of the connection when users is nil. A name in gone is a group that is no longer called so.
func refreshSessionGroups(ctx context.Context, tx pgx.Tx, c domain.SCIMConnection, users []uuid.UUID, gone []string) error {
	if users != nil && len(users) == 0 {
		return nil
	}
	for _, table := range []string{"session", "assistant_grant"} { // an assistant acts with the groups of its person (D242)
		if err := refreshGroups(ctx, tx, c, table, users, gone); err != nil {
			return err
		}
	}
	return nil
}

func refreshGroups(ctx context.Context, tx pgx.Tx, c domain.SCIMConnection, table string, users []uuid.UUID, gone []string) error {
	type open struct {
		id, scim uuid.UUID
		groups   []string
	}
	rows, err := tx.Query(ctx, `SELECT s.id, u.id, s.idp_groups FROM `+table+` s JOIN scim_user u ON u.tenant_id = s.tenant_id AND u.user_id = s.user_id AND u.idp_id = $2 AND u.deleted_at IS NULL
		WHERE s.tenant_id = $1 AND s.idp_id = $2 AND ($3::uuid[] IS NULL OR u.id = ANY($3)) FOR UPDATE OF s`, c.TenantID, c.IdPID, users)
	if err != nil {
		return err
	}
	sessions, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (open, error) {
		var o open
		err := r.Scan(&o.id, &o.scim, &o.groups)
		return o, err
	})
	if err != nil || len(sessions) == 0 {
		return err
	}
	pushed, err := scimGroupNames(ctx, tx, `SELECT display_name FROM scim_group WHERE tenant_id = $1 AND idp_id = $2 UNION SELECT external_id FROM scim_group WHERE tenant_id = $1 AND idp_id = $2`, c.TenantID, c.IdPID)
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, g := range c.Keep(append(pushed, gone...)) {
		known[strings.ToLower(g)] = true
	}
	for _, o := range sessions {
		mine, err := scimGroupNames(ctx, tx, scimGroupsOfUser, c.TenantID, o.scim)
		if err != nil {
			return err
		}
		next := slices.DeleteFunc(slices.Clone(o.groups), func(g string) bool { return known[strings.ToLower(g)] })
		next, _ = auth.SessionGroups(append(next, c.Keep(mine)...))
		if slices.Equal(next, o.groups) {
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE `+table+` SET idp_groups = $3 WHERE tenant_id = $1 AND id = $2`, c.TenantID, o.id, nonNil(next)); err != nil {
			return err
		}
	}
	return nil
}

const scimGroupsOfUser = `SELECT g.display_name FROM scim_group_member m JOIN scim_group g ON g.id = m.group_id WHERE m.tenant_id = $1 AND m.scim_user_id = $2 ORDER BY g.display_name`

func scimGroupNames(ctx context.Context, tx pgx.Tx, q string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SCIMSignInOf says what the provider sent about somebody who is signing in with it: whether they are switched off, and their groups.
// Somebody is found by the person they are linked to, by the subject of the sign-in, and by the e-mail address, in this order. Of several with
// the address, one that is not deleted counts: an address may have gone to somebody else.
func (s *PostgresStore) SCIMSignInOf(ctx context.Context, c domain.SCIMConnection, issuerKey, subject, email string, groups []string) (domain.SCIMSignIn, error) {
	out := domain.SCIMSignIn{Groups: groups}
	err := s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		var id uuid.UUID
		err := tx.QueryRow(ctx, `
			WITH person AS (SELECT id FROM app_user WHERE issuer = $3 AND subject = $4)
			SELECT u.id, u.active FROM scim_user u
			WHERE u.tenant_id = $1 AND u.idp_id = $2 AND (
			      u.user_id = (SELECT id FROM person)
			   OR u.external_id = $4 OR lower(u.user_name) = lower($4)
			   OR ((u.user_id IS NULL OR u.user_id = (SELECT id FROM person)) AND $5 <> '' AND (lower(u.user_name) = lower($5) OR EXISTS (SELECT 1 FROM jsonb_array_elements(u.emails) e WHERE lower(e->>'value') = lower($5)))))
			ORDER BY (u.user_id IS NOT NULL AND u.user_id = (SELECT id FROM person)) DESC NULLS LAST,
			         (u.external_id = $4) DESC, (lower(u.user_name) = lower($4)) DESC,
			         (u.deleted_at IS NULL) DESC, (u.user_id IS NULL) DESC, u.active DESC, u.created_at DESC
			LIMIT 1`, c.TenantID, c.IdPID, issuerKey, subject, email).Scan(&id, &out.Active)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out.ID = &id
		if !out.Active {
			return nil
		}
		// A group the provider pushes is what it pushed; the sign-in speaks only of the others.
		out.Groups, err = scimGroupNames(ctx, tx, `SELECT c FROM unnest($3::text[]) c WHERE NOT EXISTS (
			SELECT 1 FROM scim_group g WHERE g.tenant_id = $1 AND g.idp_id = $2 AND (lower(g.display_name) = lower(c) OR (g.external_id <> '' AND lower(g.external_id) = lower(c))))`, c.TenantID, c.IdPID, nonNil(groups))
		if err != nil {
			return err
		}
		mine, err := scimGroupNames(ctx, tx, scimGroupsOfUser, c.TenantID, id)
		out.Groups = append(out.Groups, mine...)
		return err
	})
	return out, err
}

// LinkSCIMUser remembers who a SCIM user turned out to be. It comes after the session was made: a change by the provider that came
// between the check of the sign-in and the session did not see that session, so it is applied here. in is false when they were switched off.
func (s *PostgresStore) LinkSCIMUser(ctx context.Context, c domain.SCIMConnection, id, userID uuid.UUID) (in bool, err error) {
	err = s.withTenantTx(ctx, c.TenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE scim_user SET user_id = $4 WHERE tenant_id = $1 AND idp_id = $2 AND id = $3 AND active AND deleted_at IS NULL AND (user_id IS NULL OR user_id = $4)`, c.TenantID, c.IdPID, id, userID)
		if err != nil {
			return err
		}
		if in = tag.RowsAffected() > 0; !in {
			return endAccess(ctx, tx, c.TenantID, userID)
		}
		return refreshSessionGroups(ctx, tx, c, []uuid.UUID{id}, nil)
	})
	return in, err
}

// SCIMSummary is what the Administration page says about a connection.
type SCIMSummary struct {
	Users       int        `json:"users"`
	SwitchedOff int        `json:"switched_off"`
	Groups      int        `json:"groups"`
	LastChange  *time.Time `json:"last_change,omitempty"`
}

func (s *PostgresStore) SCIMSummaryOf(ctx context.Context, tenantID, idpID uuid.UUID) (SCIMSummary, error) {
	var m SCIMSummary
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT
			(SELECT count(*) FROM scim_user WHERE tenant_id = $1 AND idp_id = $2 AND deleted_at IS NULL),
			(SELECT count(*) FROM scim_user WHERE tenant_id = $1 AND idp_id = $2 AND deleted_at IS NULL AND NOT active),
			(SELECT count(*) FROM scim_group WHERE tenant_id = $1 AND idp_id = $2),
			greatest((SELECT max(updated_at) FROM scim_user WHERE tenant_id = $1 AND idp_id = $2), (SELECT max(updated_at) FROM scim_group WHERE tenant_id = $1 AND idp_id = $2))`,
			tenantID, idpID).Scan(&m.Users, &m.SwitchedOff, &m.Groups, &m.LastChange)
	})
	return m, err
}
