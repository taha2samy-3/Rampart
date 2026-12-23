package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// ListPeople gives one page of who is in a tenant, by name: its members, and whoever an identity provider sent that is not one (D235).
// after is the position of the last one of the page before. total counts every page.
func (s *PostgresStore) ListPeople(ctx context.Context, tenantID uuid.UUID, search string, after domain.PersonPosition, limit int) (people []domain.Person, next *domain.PersonPosition, total int, err error) {
	// What a provider sent counts while its resource says scim. The groups are those of the last sign-in that is still open, which
	// include what was pushed since, else what was pushed.
	const all = `WITH sent AS (
			SELECT u.*, i.name AS idp_name, i.spec->'provisioning' AS rules FROM scim_user u JOIN identity_provider i ON i.id = u.idp_id
			WHERE u.tenant_id = $1 AND u.deleted_at IS NULL AND i.spec#>'{provisioning,scim}' IS NOT NULL
		), who AS (
			SELECT m.user_id AS id, coalesce(nullif(a.display_name, ''), nullif(s.display_name, ''), '') AS name, coalesce(nullif(a.email, ''), s.user_name, a.subject) AS email,
			       m.role, m.last_sign_in_at, 'active' AS state, coalesce(s.idp_name, o.idp_name, '') AS provider, s.id AS scim_id, s.rules, o.idp_groups AS groups
			FROM tenant_member m JOIN app_user a ON a.id = m.user_id
			LEFT JOIN LATERAL (SELECT * FROM sent WHERE sent.user_id = m.user_id ORDER BY sent.active DESC, sent.created_at LIMIT 1) s ON true
			LEFT JOIN LATERAL (SELECT idp_name, idp_groups FROM session WHERE tenant_id = $1 AND user_id = m.user_id ORDER BY created_at DESC LIMIT 1) o ON true
			WHERE m.tenant_id = $1
			UNION ALL
			SELECT sent.id, coalesce(nullif(display_name, ''), nullif(name->>'formatted', ''), trim(concat_ws(' ', name->>'givenName', name->>'familyName'))), user_name,
			       '', NULL, CASE WHEN active THEN 'waiting' ELSE 'off' END, idp_name, sent.id, rules, NULL
			FROM sent WHERE NOT EXISTS (SELECT 1 FROM tenant_member m WHERE m.tenant_id = $1 AND m.user_id = sent.user_id)
		), found AS (
			SELECT *, lower(coalesce(nullif(name, ''), email)) AS key FROM who WHERE $2 = '' OR strpos(lower(name || ' ' || email), lower($2)) > 0
		) `
	people = []domain.Person{}
	err = s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, all+`SELECT count(*) FROM found`, tenantID, search).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, all+`SELECT id, name, email, role, last_sign_in_at, state, provider, rules, groups, key,
				ARRAY(SELECT g.display_name FROM scim_group_member m JOIN scim_group g ON g.id = m.group_id WHERE m.tenant_id = $1 AND m.scim_user_id = found.scim_id ORDER BY g.display_name)
			FROM found WHERE $3::uuid IS NULL OR (key, id) > ($4, $3) ORDER BY key, id LIMIT $5`, tenantID, search, nullUUID(after.ID), after.Key, limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		var last domain.PersonPosition
		for rows.Next() {
			if len(people) == limit {
				next = &last
				return nil
			}
			var p domain.Person
			var rules []byte
			var pushed []string
			var at *time.Time
			var key string
			if err := rows.Scan(&p.ID, &p.Name, &p.Email, &p.Role, &at, &p.State, &p.Provider, &rules, &p.Groups, &key, &pushed); err != nil {
				return err
			}
			p.LastSignIn = at
			if p.Groups == nil {
				var c domain.IdPProvisioningConfig
				if len(rules) > 0 {
					if err := json.Unmarshal(rules, &c); err != nil {
						return err
					}
				}
				p.Groups = nonNil(c.KeepGroups(pushed))
			}
			people = append(people, p)
			last = domain.PersonPosition{Key: key, ID: p.ID}
		}
		return rows.Err()
	})
	return people, next, total, err
}
