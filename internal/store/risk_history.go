package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// lateGroups is how many applications and teams TenantCharts names.
const lateGroups = 10

// overdue is an active finding past its deadline whose clock runs: the overdue queue and sla:breached count the same.
const overdue = `f.sla_due_date < now() AND f.sla_paused_at IS NULL`

// ApplicationHistory is what the charts of one application are drawn from.
func (s *PostgresStore) ApplicationHistory(ctx context.Context, tenantID, appID uuid.UUID, days int) (*domain.RiskHistory, error) {
	var h *domain.RiskHistory
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) (err error) {
		h, err = riskHistory(ctx, tx, tenantID, &appID, days)
		return err
	})
	return h, err
}

// TenantCharts is what the charts of the overview are drawn from.
func (s *PostgresStore) TenantCharts(ctx context.Context, tenantID uuid.UUID, days int) (*domain.TenantCharts, error) {
	c := &domain.TenantCharts{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		h, err := riskHistory(ctx, tx, tenantID, nil, days)
		if err != nil {
			return err
		}
		c.RiskHistory = *h
		if c.MTTR, err = meanTimeToFix(ctx, tx, tenantID, nil); err != nil {
			return err
		}
		if c.LateApps, err = late(ctx, tx, tenantID, `a.id, a.slug, a.name`); err != nil {
			return err
		}
		c.LateTeams, err = late(ctx, tx, tenantID, `NULL::uuid, '', coalesce(CASE WHEN f.team_source IS NOT NULL THEN coalesce(f.team, '') END,
			nullif(a.assigned_team, ''), nullif(a.team, ''), regexp_replace(e.owner_ref, '^group:.*/', ''), '')`)
		return err
	})
	return c, err
}

func riskHistory(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, appID *uuid.UUID, days int) (*domain.RiskHistory, error) {
	h := &domain.RiskHistory{Days: max(7, min(days, 180))}
	var err error
	if h.Points, err = bandTrend(ctx, tx, tenantID, only(appID), h.Days, time.Now()); err != nil {
		return nil, err
	}
	a, d := &h.Aging, &h.Due
	err = tx.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE f.first_seen >= now() - interval '30 days'),
		count(*) FILTER (WHERE f.first_seen < now() - interval '30 days' AND f.first_seen >= now() - interval '90 days'),
		count(*) FILTER (WHERE f.first_seen < now() - interval '90 days' AND f.first_seen >= now() - interval '180 days'),
		count(*) FILTER (WHERE f.first_seen < now() - interval '180 days'),
		count(*) FILTER (WHERE `+overdue+`),
		count(*) FILTER (WHERE f.sla_paused_at IS NULL AND f.sla_due_date >= now() AND f.sla_due_date <= now() + interval '7 days'),
		count(*) FILTER (WHERE f.sla_paused_at IS NULL AND f.sla_due_date > now() + interval '7 days' AND f.sla_due_date <= now() + interval '30 days'),
		count(*) FILTER (WHERE f.sla_paused_at IS NULL AND f.sla_due_date > now() + interval '30 days'),
		count(*) FILTER (WHERE f.sla_due_date IS NOT NULL AND f.sla_paused_at IS NOT NULL),
		count(*) FILTER (WHERE f.sla_due_date IS NULL)
		FROM finding f WHERE f.tenant_id = $1 AND ($2::uuid IS NULL OR f.application_id = $2) AND f.state IN `+activeStates, tenantID, appID).
		Scan(&a.Under30, &a.To90, &a.To180, &a.Over180, &d.Overdue, &d.Week, &d.Month, &d.Later, &d.Paused, &d.None)
	return h, err
}

// bandTrend is the open inventory at the end of each of the last days days (UTC), the oldest first. It reads the findings
// once: what arrived and what left per day, added up from the day before the first. A finding is counted in the band it
// has now, because bands are not stored per day: a finding that was scored again takes its whole history with it, and
// the charts say so.
func bandTrend(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, apps []uuid.UUID, days int, now time.Time) ([]domain.BandTrendPoint, error) {
	start := now.UTC().Truncate(24*time.Hour).AddDate(0, 0, 1-days)
	rows, err := tx.Query(ctx, `
		WITH f AS (
			SELECT coalesce(nullif(risk_band, ''), 'low') AS band, first_seen, CASE WHEN resolved_at IS NOT NULL THEN greatest(resolved_at, first_seen) END AS left_at,
			       resolution IS NOT DISTINCT FROM 'fixed' AS fixed
			FROM finding WHERE tenant_id = $1 AND ($2::uuid[] IS NULL OR application_id = ANY($2))
			  AND (resolved_at IS NULL OR resolved_at >= $3::timestamptz OR first_seen >= $3::timestamptz)
		)
		SELECT greatest(-1, floor(extract(epoch FROM first_seen - $3::timestamptz) / 86400))::int, band, count(*), 0, 0 FROM f GROUP BY 1, 2
		UNION ALL
		SELECT floor(extract(epoch FROM left_at - $3::timestamptz) / 86400)::int, band, 0, count(*), count(*) FILTER (WHERE fixed)
		FROM f WHERE left_at IS NOT NULL GROUP BY 1, 2`, tenantID, apps, start)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]domain.BandTrendPoint, days)
	before := map[string]int{}
	change := make([]map[string]int, days)
	for i := range out {
		out[i].Day = start.AddDate(0, 0, i).Format(time.DateOnly)
		change[i] = map[string]int{}
	}
	for rows.Next() {
		var day, came, went, fixed int
		var band string
		if err := rows.Scan(&day, &band, &came, &went, &fixed); err != nil {
			return nil, err
		}
		switch {
		case day < 0:
			before[band] += came - went
		case day < days: // a date in the future is not in the history yet
			change[day][band] += came - went
			out[day].New += came
			out[day].Fixed += fixed
		}
	}
	for i := range out {
		for band, n := range change[i] {
			before[band] += n
		}
		out[i].Critical, out[i].High, out[i].Medium, out[i].Low = before["critical"], before["high"], before["medium"], before["low"]
	}
	return out, rows.Err()
}

// meanTimeToFix is the mean of the days from first seen to fixed over the last 90 days, the worst band first, only the
// bands that had a fix.
func meanTimeToFix(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, apps []uuid.UUID) ([]domain.MTTR, error) {
	rows, err := tx.Query(ctx, `SELECT coalesce(nullif(risk_band, ''), 'low'), avg(extract(epoch FROM (resolved_at - first_seen)) / 86400)::float8, count(*)
		FROM finding WHERE tenant_id = $1 AND ($2::uuid[] IS NULL OR application_id = ANY($2)) AND resolution = 'fixed' AND resolved_at >= now() - interval '90 days'
		GROUP BY 1`, tenantID, apps)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byBand := map[string]domain.MTTR{}
	for rows.Next() {
		var m domain.MTTR
		if err := rows.Scan(&m.Band, &m.Days, &m.Fixed); err != nil {
			return nil, err
		}
		byBand[m.Band] = m
	}
	out := []domain.MTTR{}
	for _, b := range domain.Bands {
		if m, ok := byBand[b]; ok {
			out = append(out, m)
		}
	}
	return out, rows.Err()
}

// only is the list with one application, or none for all of them.
func only(appID *uuid.UUID) []uuid.UUID {
	if appID == nil {
		return nil
	}
	return []uuid.UUID{*appID}
}

// late lists the groups with open findings past their deadline, those with the most first. columns are the id, the slug
// and the name of a group, from application a and its catalog entity e.
func late(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, columns string) ([]domain.LateGroup, error) {
	rows, err := tx.Query(ctx, `SELECT `+columns+`, count(*) FILTER (WHERE `+overdue+`), count(*)
		FROM finding f
		JOIN application a ON a.id = f.application_id AND a.tenant_id = f.tenant_id
		LEFT JOIN application_catalog_entity e ON e.tenant_id = a.tenant_id AND e.application_id = a.id
		WHERE f.tenant_id = $1 AND f.state IN `+activeStates+`
		GROUP BY 1, 2, 3 HAVING count(*) FILTER (WHERE `+overdue+`) > 0
		ORDER BY 4 DESC, 3, 2 LIMIT $2`, tenantID, lateGroups)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []domain.LateGroup{}
	for rows.Next() {
		var g domain.LateGroup
		if err := rows.Scan(&g.ID, &g.Slug, &g.Name, &g.Late, &g.Open); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
