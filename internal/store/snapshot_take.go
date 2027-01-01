package store

import (
	"context"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
	"rampart/internal/license"
	"rampart/internal/registry"
)

// SnapshotTaker keeps a tenant's counts of the day. Only the PostgreSQL store implements it.
type SnapshotTaker interface {
	TakeSnapshots(ctx context.Context, tenantID uuid.UUID, now time.Time) (int, error)
}

type componentCount struct {
	total, outdated, direct, vulnerable int
	groups                              map[string]int // by the key of the licence group
}

// newComponentCount starts at zero for every group in force: a group with no component is a count too.
func newComponentCount(groups []license.Group) *componentCount {
	c := &componentCount{groups: make(map[string]int, len(groups))}
	for _, g := range groups {
		c.groups[g.Key] = 0
	}
	return c
}

func (c *componentCount) add(n componentCount, groups []string) {
	c.total, c.outdated, c.direct, c.vulnerable = c.total+n.total, c.outdated+n.outdated, c.direct+n.direct, c.vulnerable+n.vulnerable
	for _, g := range groups {
		c.groups[g] += n.total
	}
}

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
	stored, err := s.ListLicenseGroups(ctx, tenantID)
	if err != nil {
		return 0, err
	}
	groups := domain.LicenseGroupsInForce(stored)
	byApp, all, err := s.componentCounts(ctx, tenantID, groups)
	if err != nil {
		return 0, err
	}
	row := func(app *uuid.UUID, open map[string]int, score int, c *componentCount) TenantSnapshot {
		if c == nil {
			c = newComponentCount(groups)
		}
		return TenantSnapshot{TenantID: tenantID, ApplicationID: app, SnapshotDate: day,
			Critical: open["critical"], High: open["high"], Medium: open["medium"], Low: open["low"],
			PostureScore: score, ComponentsTotal: c.total, ComponentsOutdated: c.outdated,
			ComponentsDirect: &c.direct, ComponentsVulnerable: &c.vulnerable, LicenseGroups: &c.groups}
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
// A component is vulnerable when the inventory shows a vulnerability for it. Its licence groups are read from the raw
// strings, as the inventory reads them.
func (s *PostgresStore) componentCounts(ctx context.Context, tenantID uuid.UUID, groups []license.Group) (map[uuid.UUID]*componentCount, *componentCount, error) {
	byApp := map[uuid.UUID]*componentCount{}
	all := newComponentCount(groups)
	inGroups := map[string][]string{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH latest AS (
				SELECT DISTINCT ON (asset_id, track) id, asset_id, track FROM sbom WHERE tenant_id = $1 ORDER BY asset_id, track, created_at DESC
			), vulnerable AS (
				SELECT DISTINCT o.asset_id, o.track, o.location->'package'->>'purl_base' AS purl_base
				FROM occurrence o JOIN finding f ON f.id = o.finding_id AND f.tenant_id = o.tenant_id
				WHERE o.tenant_id = $1 AND o.location ? 'package' AND f.state IN `+activeStates+` AND f.detection = 'present'
				  AND f.category NOT IN `+notVulnerabilities+`
			)
			SELECT a.application_id, COALESCE(pl.ecosystem, ''), CASE WHEN pl.latest_version > '' THEN c.version ELSE '' END,
			       COALESCE(pl.latest_version, ''), COALESCE(pl.latest_commit, ''),
			       COALESCE(pv.resolved_tag, ''), COALESCE(pv.compare_status, ''),
			       COALESCE(c.licenses, '{}'), count(*), count(*) FILTER (WHERE c.direct),
			       count(v.purl_base)
			FROM latest l
			JOIN sbom_component c ON c.sbom_id = l.id AND c.tenant_id = $1
			JOIN asset a ON a.id = l.asset_id AND a.tenant_id = $1
			LEFT JOIN package_latest pl ON pl.tenant_id = $1 AND pl.purl_base = c.purl_base
			LEFT JOIN package_version_published pv ON pv.tenant_id = $1 AND pv.purl_base = c.purl_base AND pv.version = c.version
			LEFT JOIN vulnerable v ON v.asset_id = l.asset_id AND v.track = l.track AND v.purl_base = c.purl_base
			GROUP BY 1, 2, 3, 4, 5, 6, 7, 8`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var app *uuid.UUID
			var ecosystem, version, latest, latestCommit, resolvedTag, compareStatus string
			var licenses []string
			var c componentCount
			if err := rows.Scan(&app, &ecosystem, &version, &latest, &latestCommit, &resolvedTag, &compareStatus, &licenses, &c.total, &c.direct, &c.vulnerable); err != nil {
				return err
			}
			if d := registry.OutdatedWithRef(ecosystem, version, latest, latestCommit, resolvedTag, compareStatus); d != "" && d != "current" {
				c.outdated = c.total
			}
			key := strings.Join(licenses, "\x00")
			in, known := inGroups[key]
			if !known {
				in = license.Normalize(licenses).Groups(groups)
				inGroups[key] = in
			}
			all.add(c, in)
			if app != nil {
				if byApp[*app] == nil {
					byApp[*app] = newComponentCount(groups)
				}
				byApp[*app].add(c, in)
			}
		}
		return rows.Err()
	})
	return byApp, all, err
}
