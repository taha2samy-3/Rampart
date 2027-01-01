package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// Campaigns tells people about the campaigns (D240). Only the PostgreSQL store implements it.
type Campaigns interface {
	// TenantsWithCampaignNews reads across tenants: it needs rampart_system.
	TenantsWithCampaignNews(ctx context.Context, now time.Time) ([]uuid.UUID, error)
	// AnnounceCampaigns writes one message for each campaign that there is something to tell about, made by message, and remembers in the
	// same transaction that it was told. It returns the messages, for the connectors.
	AnnounceCampaigns(ctx context.Context, tenantID uuid.UUID, now time.Time, message func(domain.CampaignNotice) *domain.Notification) ([]*domain.Notification, error)
}

// UpdateFindingGroup implements GroupStore.
func (s *PostgresStore) UpdateFindingGroup(ctx context.Context, tenantID, id uuid.UUID, p domain.GroupPatch) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE finding_group SET
				name = coalesce($3, name), description = coalesce($4, description), owner = coalesce($5, owner),
				due_on = CASE WHEN $6::text IS NULL THEN due_on ELSE nullif($6, '')::date END,
				-- Another date is not a new start, and its reminders are new.
				announced = CASE WHEN $6::text IS NOT NULL AND announced IS NOT NULL AND nullif($6, '')::date IS DISTINCT FROM due_on THEN 100 ELSE announced END,
				contact = CASE WHEN $7::text IS NULL THEN contact ELSE nullif($7, '') END,
				closed_at = CASE WHEN $8::boolean IS NULL THEN closed_at WHEN $8 THEN coalesce(closed_at, NOW()) END,
				closed_by = CASE WHEN $8::boolean IS NULL THEN closed_by WHEN $8 THEN coalesce(closed_by, $9) END,
				updated_at = NOW()
			WHERE tenant_id = $1 AND id = $2`, tenantID, id, p.Name, p.Description, p.Owner, p.DueOn, p.Contact, p.Closed, p.By)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// GroupProgressByApplication implements GroupStore.
func (s *PostgresStore) GroupProgressByApplication(ctx context.Context, tenantID, id uuid.UUID) ([]domain.GroupApplication, error) {
	out := []domain.GroupApplication{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT a.id, a.name, a.slug, p.open, p.in_progress, p.fixed, p.dismissed
			FROM (SELECT f.application_id, `+memberProgress+` WHERE m.tenant_id = $1 AND m.group_id = $2 GROUP BY f.application_id) p
			JOIN application a ON a.tenant_id = $1 AND a.id = p.application_id
			ORDER BY p.open + p.in_progress DESC, a.name`, tenantID, id)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a domain.GroupApplication
			if err := rows.Scan(&a.ID, &a.Name, &a.Slug, &a.Progress.Open, &a.Progress.InProgress, &a.Progress.Fixed, &a.Progress.Dismissed); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ApplicationsOfFindings implements GroupStore.
func (s *PostgresStore) ApplicationsOfFindings(ctx context.Context, tenantID uuid.UUID, findingIDs []uuid.UUID) (map[uuid.UUID]uuid.UUID, error) {
	out := make(map[uuid.UUID]uuid.UUID, len(findingIDs))
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, application_id FROM finding WHERE tenant_id = $1 AND id = ANY($2)`, tenantID, findingIDs)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id, app uuid.UUID
			if err := rows.Scan(&id, &app); err != nil {
				return err
			}
			out[id] = app
		}
		return rows.Err()
	})
	return out, err
}

// The stage of a campaign on day $1, as finding_group.announced keeps it, and whether it is news.
const (
	campaignStage = `(CASE WHEN g.due_on < $1::date THEN -1 WHEN g.due_on <= $1::date + 1 THEN 1 WHEN g.due_on <= $1::date + 7 THEN 7 ELSE 100 END)`
	campaignNews  = `g.due_on IS NOT NULL AND g.closed_at IS NULL AND (g.announced IS NULL OR g.announced > ` + campaignStage + `)`
)

// TenantsWithCampaignNews implements Campaigns.
func (s *PostgresStore) TenantsWithCampaignNews(ctx context.Context, now time.Time) ([]uuid.UUID, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT g.tenant_id FROM finding_group g WHERE `+campaignNews, now.UTC().Format(time.DateOnly))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
}

// AnnounceCampaigns implements Campaigns. A campaign with nothing left to do is passed over, and one that gets an open finding again is not.
func (s *PostgresStore) AnnounceCampaigns(ctx context.Context, tenantID uuid.UUID, now time.Time, message func(domain.CampaignNotice) *domain.Notification) ([]*domain.Notification, error) {
	var sent []*domain.Notification
	today := now.UTC().Format(time.DateOnly)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		sent = nil
		rows, err := tx.Query(ctx, `SELECT g.id, g.name, coalesce(g.description, ''), coalesce(g.owner, ''), to_char(g.due_on, 'YYYY-MM-DD'),
				g.announced IS NULL, `+campaignStage+`, g.due_on - $1::date,
				p.open, p.in_progress, p.applications
			FROM finding_group g CROSS JOIN LATERAL (SELECT count(DISTINCT f.application_id) FILTER (WHERE coalesce(d.state, f.state) IN `+activeStates+`) AS applications,
				`+memberProgress+` WHERE m.tenant_id = g.tenant_id AND m.group_id = g.id) p
			WHERE g.tenant_id = $2 AND `+campaignNews+` AND p.open + p.in_progress > 0
			ORDER BY g.due_on, g.id FOR UPDATE OF g SKIP LOCKED`, today, tenantID)
		if err != nil {
			return err
		}
		type news struct {
			domain.CampaignNotice
			stage int
		}
		all, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (news, error) {
			var n news
			err := row.Scan(&n.Group.ID, &n.Group.Name, &n.Group.Description, &n.Group.Owner, &n.Group.DueOn, &n.Started, &n.stage, &n.DaysLeft,
				&n.Group.Progress.Open, &n.Group.Progress.InProgress, &n.Applications)
			n.Late = n.stage < 0
			return n, err
		})
		if err != nil {
			return err
		}
		for _, n := range all {
			m := message(n.CampaignNotice)
			if m.ID == uuid.Nil {
				m.ID = domain.NewID()
			}
			if _, err := tx.Exec(ctx, `INSERT INTO notification (id, tenant_id, kind, title, body, link, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
				m.ID, tenantID, m.Kind, m.Title, m.Body, m.Link, m.CreatedAt); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE finding_group SET announced = $3 WHERE tenant_id = $1 AND id = $2`, tenantID, n.Group.ID, n.stage); err != nil {
				return err
			}
			sent = append(sent, m)
		}
		return nil
	})
	return sent, err
}
