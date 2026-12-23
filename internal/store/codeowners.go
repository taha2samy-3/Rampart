package store

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// ApplicationCodeowners is an application's stored CODEOWNERS file (D186).
type ApplicationCodeowners struct {
	Content   string    `json:"content"`
	UpdatedBy string    `json:"updated_by"`
	UpdatedAt time.Time `json:"updated_at"`
}

// CodeownersApplied says what applying the file changed.
type CodeownersApplied struct {
	Findings int `json:"findings"` // findings with a path that the file was matched against
	Changed  int `json:"changed"`  // findings whose code owners or owner changed
}

// SaveApplicationCodeowners stores the file, replacing the one before. An empty content removes it.
func (s *PostgresStore) SaveApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID, content, by string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if content == "" {
			_, err := tx.Exec(ctx, `DELETE FROM application_codeowners WHERE tenant_id = $1 AND application_id = $2`, tenantID, appID)
			return err
		}
		// Only for an application of this tenant: the foreign key alone would take another tenant's id.
		tag, err := tx.Exec(ctx, `
			INSERT INTO application_codeowners (tenant_id, application_id, content, updated_by, updated_at)
			SELECT $1, a.id, $3, $4, NOW() FROM application a WHERE a.tenant_id = $1 AND a.id = $2
			ON CONFLICT (tenant_id, application_id) DO UPDATE SET
				content = EXCLUDED.content, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
			tenantID, appID, content, by)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// GetApplicationCodeowners reads the file; nil when the application has none.
func (s *PostgresStore) GetApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID) (*ApplicationCodeowners, error) {
	var out *ApplicationCodeowners
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var c ApplicationCodeowners
		err := tx.QueryRow(ctx, `SELECT content, updated_by, updated_at FROM application_codeowners
			WHERE tenant_id = $1 AND application_id = $2`, tenantID, appID).Scan(&c.Content, &c.UpdatedBy, &c.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out = &c
		}
		return err
	})
	return out, err
}

// codeownersFindingPath is the repository path a finding is matched on: the code file, else the dependency manifest,
// else the legacy file_path column. Paths are relative to the repository root, without a leading slash.
const codeownersFindingPath = `COALESCE(NULLIF(location->'code'->>'file_path', ''), NULLIF(location->'package'->>'manifest_path', ''),
	NULLIF(file_path, ''), '')`

// ApplyApplicationCodeowners matches the application's stored file against every finding of the application that has a
// path (D186). Each finding gets the file's owners for its path; its owner becomes the first of them who is an active
// member of the tenant, unless a person set the owner (owner_source 'manual', or an owner set before CODEOWNERS existed).
// With no stored file every list is emptied and owners the file had set are cleared. Only changed rows are written.
func (s *PostgresStore) ApplyApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID) (CodeownersApplied, error) {
	var res CodeownersApplied
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var content string
		err := tx.QueryRow(ctx, `SELECT content FROM application_codeowners WHERE tenant_id = $1 AND application_id = $2`,
			tenantID, appID).Scan(&content)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		file := domain.ParseCodeowners(content)

		members := map[string]bool{}
		rows, err := tx.Query(ctx, `SELECT lower(u.email) FROM tenant_member m JOIN app_user u ON u.id = m.user_id
			WHERE m.tenant_id = $1 AND u.status = 'active' AND u.email <> ''`, tenantID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var e string
			if err := rows.Scan(&e); err != nil {
				rows.Close()
				return err
			}
			members[e] = true
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		isMember := func(email string) bool { return members[strings.ToLower(email)] }

		type row struct {
			id          uuid.UUID
			path        string
			owner       string
			ownerSource string
			codeowners  []string
		}
		var all []row
		rows, err = tx.Query(ctx, `SELECT id, `+codeownersFindingPath+`, coalesce(owner, ''), coalesce(owner_source, ''), codeowners
			FROM finding WHERE tenant_id = $1 AND application_id = $2`, tenantID, appID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.path, &r.owner, &r.ownerSource, &r.codeowners); err != nil {
				rows.Close()
				return err
			}
			all = append(all, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}

		batch := &pgx.Batch{}
		for _, r := range all {
			var owners []string
			if r.path != "" {
				res.Findings++
				owners = file.Match(r.path)
			}
			if owners == nil {
				owners = []string{}
			}
			owner, source := r.owner, r.ownerSource
			if codeownersMayAssign(r.owner, r.ownerSource) {
				owner = domain.CodeownersAssignee(owners, isMember)
				source = ""
				if owner != "" {
					source = "codeowners"
				}
			}
			if slices.Equal(owners, r.codeowners) && owner == r.owner && source == r.ownerSource {
				continue
			}
			res.Changed++
			batch.Queue(`UPDATE finding SET codeowners = $3, owner = $4, owner_source = $5,
				version = version + 1, updated_at = NOW() WHERE tenant_id = $1 AND id = $2`,
				tenantID, r.id, owners, nonEmpty(owner), nonEmpty(source))
		}
		if batch.Len() == 0 {
			return nil
		}
		return tx.SendBatch(ctx, batch).Close()
	})
	return res, err
}

// codeownersMayAssign says whether the file may set a finding's owner: when nobody owns it, or when the file set the
// owner itself. An owner a person chose, or one set before Rampart read CODEOWNERS, stays.
func codeownersMayAssign(owner, source string) bool {
	return source == "codeowners" || (source == "" && owner == "")
}
