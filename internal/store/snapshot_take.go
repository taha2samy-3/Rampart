package store

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/registry"
)

// SnapshotTaker keeps a tenant's counts of the day. Only the PostgreSQL store implements it.
type SnapshotTaker interface {
	TakeSnapshots(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error)
}

type componentCount struct{ total, outdated int }

// TakeSnapshots writes today's row of the tenant and of each of its applications (docs/54 W8, D201) and returns how
// many rows it wrote. The numbers are those the screens show at that moment: open findings by risk band and the
// posture score as the overview and the application list compute them, and the components of the newest SBOM of every
// asset and track, as the inventory lists them. A second reading the same day replaces the first.
func (s *PostgresStore) TakeSnapshots(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error) {
	now = now.UTC()
	day := now.Format("2006-01-02")
	ov, err := s.Overview(ctx, tenantID, now.Add(-24*time.Hour))
	if err != nil {
		return 0, err
	}
	apps, err := s.ApplicationSummaries(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	byApp, all, err := s.componentCounts(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	row := func(app *uuid.UUID, open map[string]int, score int, c componentCount) TenantSnapshot {
		return TenantSnapshot{TenantID: tenantID, ApplicationID: app, SnapshotDate: day,
			Critical: open["critical"], High: open["high"], Medium: open["medium"], Low: open["low"],
			PostureScore: score, ComponentsTotal: c.total, ComponentsOutdated: c.outdated}
	}
	rows := []TenantSnapshot{row(nil, ov.Open, ov.PostureScore, all)}
	for i := range apps {
		rows = append(rows, row(&apps[i].ID, apps[i].Open, apps[i].PostureScore, byApp[apps[i].ID]))
	}
	for i, r := range rows {
		if err := s.SaveSnapshot(ctx, r); err != nil {
			return i, err
		}
	}
	return len(rows), nil
}

// componentCounts counts the components of the newest SBOM of every asset and track, per application and in all
// (which includes assets without an application). A component is outdated when a newer version is known; the order is
// the ecosystem's own, so SQL only groups and registry.Outdated compares. An unknown latest version is not outdated.
func (s *PostgresStore) componentCounts(ctx context.Context, tenantID uuid.UUID) (map[uuid.UUID]componentCount, componentCount, error) {
	byApp := map[uuid.UUID]componentCount{}
	var all componentCount
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH latest AS (
				SELECT DISTINCT ON (asset_id, track) id, asset_id FROM sbom WHERE tenant_id = $1 ORDER BY asset_id, track, created_at DESC
			)
			SELECT a.application_id, COALESCE(pl.ecosystem, ''), CASE WHEN pl.latest_version > '' THEN c.version ELSE '' END,
			       COALESCE(pl.latest_version, ''), count(*)
			FROM latest l
			JOIN sbom_component c ON c.sbom_id = l.id AND c.tenant_id = $1
			JOIN asset a ON a.id = l.asset_id AND a.tenant_id = $1
			LEFT JOIN package_latest pl ON pl.tenant_id = $1 AND pl.purl_base = c.purl_base
			GROUP BY 1, 2, 3, 4`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var app *uuid.UUID
			var ecosystem, version, latest string
			var n int
			if err := rows.Scan(&app, &ecosystem, &version, &latest, &n); err != nil {
				return err
			}
			c := componentCount{total: n}
			if d := registry.Outdated(ecosystem, version, latest); d != "" && d != "current" {
				c.outdated = n
			}
			all.total += c.total
			all.outdated += c.outdated
			if app != nil {
				sum := byApp[*app]
				sum.total += c.total
				sum.outdated += c.outdated
				byApp[*app] = sum
			}
		}
		return rows.Err()
	})
	return byApp, all, err
}
