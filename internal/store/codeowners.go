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
			var locked uuid.UUID
			if err := tx.QueryRow(ctx, `SELECT id FROM application WHERE tenant_id = $1 AND id = $2 FOR SHARE`, tenantID, appID).Scan(&locked); errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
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
//
// It also gives each finding its team (D264): the team the file names for the path, else the application's own team. A
// team a person chose stays. When the application does not take its assignments from the file, the lists are kept to
// read, and the file sets neither an owner nor a team.
func (s *PostgresStore) ApplyApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID) (CodeownersApplied, error) {
	var res CodeownersApplied
	changed := 0
	for range 3 { // a finding still being changed by others after three rounds waits for the next scan
		var moved int
		var err error
		res, moved, err = s.applyApplicationCodeowners(ctx, tenantID, appID)
		changed += res.Changed
		res.Changed = changed
		if err != nil || moved == 0 {
			return res, err
		}
	}
	return res, nil
}

func (s *PostgresStore) applyApplicationCodeowners(ctx context.Context, tenantID, appID uuid.UUID) (CodeownersApplied, int, error) {
	var res CodeownersApplied
	moved := 0
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		// One at a time for an application: a run that read the settings before a person changed them must not write after.
		var chosen, resource, catalogOwner string
		var assigns bool
		err := tx.QueryRow(ctx, `SELECT a.codeowners_assigns, a.assigned_team, a.team, coalesce(e.owner_ref, '')
			FROM application a LEFT JOIN application_catalog_entity e ON e.tenant_id = a.tenant_id AND e.application_id = a.id
			WHERE a.tenant_id = $1 AND a.id = $2 FOR NO KEY UPDATE OF a`, tenantID, appID).Scan(&assigns, &chosen, &resource, &catalogOwner)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // removed since: nothing to assign
		}
		if err != nil {
			return err
		}
		appTeam, _ := domain.ApplicationTeam(chosen, resource, catalogOwner)
		appTeam = domain.TeamName(appTeam)
		var content string
		err = tx.QueryRow(ctx, `SELECT content FROM application_codeowners WHERE tenant_id = $1 AND application_id = $2`,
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
			team        string
			teamSource  string
			version     int
		}
		var all []row
		rows, err = tx.Query(ctx, `SELECT id, `+codeownersFindingPath+`, coalesce(owner, ''), coalesce(owner_source, ''), codeowners, coalesce(team, ''), coalesce(team_source, ''), version
			FROM finding WHERE tenant_id = $1 AND application_id = $2`, tenantID, appID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.path, &r.owner, &r.ownerSource, &r.codeowners, &r.team, &r.teamSource, &r.version); err != nil {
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
				owner, source = "", ""
				if assigns {
					owner = domain.CodeownersAssignee(owners, isMember)
				}
				if owner != "" {
					source = "codeowners"
				}
			}
			team, teamSource := r.team, r.teamSource
			if teamSource != "manual" {
				team, teamSource = "", ""
				if assigns {
					team = domain.CodeownersTeam(owners)
				}
				if team != "" {
					teamSource = "codeowners"
				} else if appTeam != "" {
					team, teamSource = appTeam, "application"
				}
			}
			if slices.Equal(owners, r.codeowners) && owner == r.owner && source == r.ownerSource && team == r.team && teamSource == r.teamSource {
				continue
			}
			batch.Queue(`UPDATE finding SET codeowners = $3, owner = $4, owner_source = $5,
				team = $6, team_source = $7, version = version + 1, updated_at = NOW() WHERE tenant_id = $1 AND id = $2 AND version = $8`,
				tenantID, r.id, owners, nonEmpty(owner), nonEmpty(source), nonEmpty(team), nonEmpty(teamSource), r.version)
		}
		if batch.Len() == 0 {
			return nil
		}
		br := tx.SendBatch(ctx, batch)
		for range batch.Len() {
			tag, err := br.Exec()
			if err != nil {
				_ = br.Close()
				return err
			}
			if tag.RowsAffected() == 0 {
				moved++ // somebody changed it since it was read: read it again rather than write over them
			} else {
				res.Changed++
			}
		}
		return br.Close()
	})
	return res, moved, err
}

// codeownersMayAssign says whether the file may set a finding's owner: when nobody owns it, or when the file set the
// owner itself. An owner a person chose, or one set before Rampart read CODEOWNERS, stays.
func codeownersMayAssign(owner, source string) bool {
	return source == "codeowners" || (source == "" && owner == "")
}

// ApplicationOwnership is what a person decided about who gets an application's findings (D264).
type ApplicationOwnership struct {
	FromCodeowners bool       `json:"from_codeowners"` // the CODEOWNERS file assigns the findings; the default
	AssignedTeam   string     `json:"assigned_team"`   // the team chosen in Rampart; empty: the resource's or the catalog's
	UpdatedBy      string     `json:"updated_by,omitempty"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
}

// ApplicationOwnershipPatch changes one or both; nil leaves the value.
type ApplicationOwnershipPatch struct {
	FromCodeowners *bool
	AssignedTeam   *string
	By             string
}

// GetApplicationOwnership reads it; ErrNotFound without the application.
func (s *PostgresStore) GetApplicationOwnership(ctx context.Context, tenantID, appID uuid.UUID) (ApplicationOwnership, error) {
	var o ApplicationOwnership
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT codeowners_assigns, assigned_team, ownership_by, ownership_at FROM application
			WHERE tenant_id = $1 AND id = $2`, tenantID, appID).Scan(&o.FromCodeowners, &o.AssignedTeam, &o.UpdatedBy, &o.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return err
	})
	return o, err
}

// UpdateApplicationOwnership stores the change. The caller applies it to the findings with ApplyApplicationCodeowners.
func (s *PostgresStore) UpdateApplicationOwnership(ctx context.Context, tenantID, appID uuid.UUID, p ApplicationOwnershipPatch) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE application SET codeowners_assigns = coalesce($3, codeowners_assigns),
				assigned_team = coalesce($4, assigned_team), ownership_by = $5, ownership_at = NOW()
			WHERE tenant_id = $1 AND id = $2`, tenantID, appID, p.FromCodeowners, p.AssignedTeam, p.By)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// TeamCount is a team that Rampart knows by name, and its open findings.
type TeamCount struct {
	Name string `json:"name"`
	Open int    `json:"open"`
}

// maxTeams bounds the list of teams: it fills a menu.
const maxTeams = 500

// Teams returns the names of teams that a finding or an application has, those with the most open findings first. Two
// spellings that differ only in case are one team. Rampart keeps no list of teams of its own (D264).
func (s *PostgresStore) Teams(ctx context.Context, tenantID uuid.UUID) ([]TeamCount, error) {
	out := []TeamCount{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT min(name), sum(open)::int FROM (
				SELECT team AS name, count(*) FILTER (WHERE state IN `+activeStates+`) AS open
				  FROM finding WHERE tenant_id = $1 AND team IS NOT NULL GROUP BY team
				UNION ALL SELECT assigned_team, 0 FROM application WHERE tenant_id = $1 AND assigned_team <> ''
				UNION ALL SELECT team, 0 FROM application WHERE tenant_id = $1 AND coalesce(team, '') <> ''
				UNION ALL SELECT regexp_replace(owner_ref, '^group:(.*/)?', ''), 0 FROM application_catalog_entity
				  WHERE tenant_id = $1 AND owner_ref LIKE 'group:%') t
			GROUP BY lower(name) ORDER BY 2 DESC, 1 LIMIT $2`, tenantID, maxTeams)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[TeamCount])
		return err
	})
	return out, err
}
