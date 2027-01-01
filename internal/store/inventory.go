package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
	"rampart/internal/registry"
)

// InventoryAsset is a scanned target with the open findings it has, for the inventory page.
type InventoryAsset struct {
	ID            uuid.UUID  `json:"id"`
	Name          string     `json:"name"`
	Kind          string     `json:"kind"` // repository, image, workload, url, package, host
	ApplicationID *uuid.UUID `json:"application_id,omitempty"`
	Application   string     `json:"application_name,omitempty"`
	Critical      int        `json:"critical_findings"`
	High          int        `json:"high_findings"`
	Medium        int        `json:"medium_findings"`
	Low           int        `json:"low_findings"`
	Total         int        `json:"total_findings"`
	Components    int        `json:"component_count"`
	LastSeen      *time.Time `json:"last_seen_at,omitempty"`
}

// InventoryComponent is a package of the latest SBOM of an asset.
type InventoryComponent struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Purl    string `json:"purl"`
	Type    string `json:"type"`              // the purl type: npm, maven, apk, golang...
	Track   string `json:"track"`             // the track (branch or environment) whose SBOM lists it
	License string `json:"license,omitempty"` // the raw strings joined, as before (kept for older clients)
	// D158: the licence read as SPDX. Licenses are the raw strings; LicenseExpression is the valid SPDX expression for
	// all of them (null when any is not recognised); LicenseIDs the SPDX ids it names; LicensesNotRecognised the raw
	// strings that are not SPDX; LicenseGroups the keys of the licence groups the component is in. The query layer
	// fills all but Licenses.
	Licenses              []string  `json:"licenses"`
	LicenseExpression     *string   `json:"license_expression"`
	LicenseIDs            []string  `json:"license_ids"`
	LicensesNotRecognised []string  `json:"licenses_not_recognised"`
	LicenseGroups         []string  `json:"license_groups"`
	Direct                bool      `json:"direct"`
	AssetID               uuid.UUID `json:"asset_id"`
	Asset                 string    `json:"asset_name"`
	Application           string    `json:"application_name,omitempty"`
	Vulnerabilities       int       `json:"vulnerabilities"` // open vulnerabilities of this package on this asset; not licence or policy findings

	// NotCompared says why the built-in matcher could not compare this package, on the list of one application (D259). Absent when
	// it could, when a vulnerability of the package is open, and when another analyzer or a scanner looked at the asset.
	NotCompared *matcher.Gap `json:"not_compared,omitempty"`

	// PublishedAt is when the installed version was published, as the registries say it (docs/54 W3, D222); absent when none has said.
	PublishedAt *time.Time `json:"published_at,omitempty"`

	// The latest version the tenant's package registries report (docs/54 W2/W3, D175). Empty when no registry was
	// asked yet, none is declared for the ecosystem, or none has the package; LatestError says why the last attempt
	// failed (the last good answer is kept). Outdated is current, major, minor, patch or behind; empty when unknown.
	LatestVersion     string     `json:"latest_version,omitempty"`
	LatestCommit      string     `json:"latest_commit,omitempty"`
	LatestPublishedAt *time.Time `json:"latest_published_at,omitempty"`
	LatestRegistry    string     `json:"latest_registry,omitempty"`
	LatestFetchedAt   *time.Time `json:"latest_fetched_at,omitempty"` // when a registry last answered
	LatestError       string     `json:"latest_error,omitempty"`
	Outdated          string     `json:"outdated,omitempty"`
	// Resolved tag and compare status for pinned GitHub Actions commit SHAs.
	InstalledTag  string `json:"installed_tag,omitempty"`
	CompareStatus string `json:"compare_status,omitempty"`
	BehindBy      *int   `json:"behind_by,omitempty"`

	// Identity as the SBOM states it (docs/54 W7, D160); omitted when it states nothing.
	CPE           string               `json:"cpe,omitempty"`
	Supplier      string               `json:"supplier,omitempty"`
	Authors       []string             `json:"authors,omitempty"`
	Publisher     string               `json:"publisher,omitempty"`
	Copyright     string               `json:"copyright,omitempty"`
	ComponentType string               `json:"component_type,omitempty"`
	ExternalRefs  []domain.ExternalRef `json:"external_refs,omitempty"`
	// Internal is computed on read from the tenant's internalPackages; the handler sets it.
	Internal bool `json:"internal"`
}

// PackageRisk is the open vulnerabilities one package has on an asset, by severity band (info counts as low). Version is
// the version the findings were reported for; empty when a scanner did not say, which then covers every version.
type PackageRisk struct {
	PurlBase string
	Version  string
	Critical int
	High     int
	Medium   int
	Low      int
}

// PackageRiskReader tells which packages of an asset have open findings. Only the PostgreSQL store implements it.
type PackageRiskReader interface {
	ListPackageRisk(ctx context.Context, tenantID, assetID uuid.UUID, track string) ([]PackageRisk, error)
}

// ListPackageRisk returns, for the packages of one asset and track that have open vulnerabilities, how many there are by
// severity. A finding counts once however many occurrences it has.
func (s *PostgresStore) ListPackageRisk(ctx context.Context, tenantID, assetID uuid.UUID, track string) ([]PackageRisk, error) {
	out := []PackageRisk{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT pb, ver,
			       count(*) FILTER (WHERE severity = 'critical'),
			       count(*) FILTER (WHERE severity = 'high'),
			       count(*) FILTER (WHERE severity = 'medium'),
			       count(*) FILTER (WHERE severity NOT IN ('critical', 'high', 'medium'))
			FROM (
				SELECT DISTINCT f.id, f.severity,
				       COALESCE(o.location->'package'->>'purl_base', '') AS pb,
				       COALESCE(o.location->'package'->>'installed_version', '') AS ver
				FROM occurrence o JOIN finding f ON f.id = o.finding_id AND f.tenant_id = o.tenant_id
				WHERE o.tenant_id = $1 AND o.asset_id = $2 AND o.track = $3 AND o.location ? 'package'
				  AND f.state IN `+activeStates+` AND f.detection = 'present'
				  AND f.category NOT IN `+notVulnerabilities+`
			) x
			WHERE pb <> ''
			GROUP BY pb, ver
			ORDER BY pb, ver`, tenantID, assetID, track)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r PackageRisk
			if err := rows.Scan(&r.PurlBase, &r.Version, &r.Critical, &r.High, &r.Medium, &r.Low); err != nil {
				return err
			}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}

// InventoryReader lists the assets and the SBOM packages of a tenant. Only the PostgreSQL store implements it.
type InventoryReader interface {
	ListInventoryAssets(ctx context.Context, tenantID uuid.UUID, limit int) ([]InventoryAsset, error)
	ListInventoryComponents(ctx context.Context, tenantID uuid.UUID, q ComponentQuery) (components []InventoryComponent, total int, err error)
}

// ListInventoryAssets returns the active assets, the ones with most open findings first.
func (s *PostgresStore) ListInventoryAssets(ctx context.Context, tenantID uuid.UUID, limit int) ([]InventoryAsset, error) {
	out := []InventoryAsset{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH fc AS (
				SELECT asset_id,
				       count(*) FILTER (WHERE severity = 'critical') AS crit,
				       count(*) FILTER (WHERE severity = 'high')     AS high,
				       count(*) FILTER (WHERE severity = 'medium')   AS med,
				       count(*) FILTER (WHERE severity IN ('low','info')) AS low,
				       count(*) AS total
				FROM finding
				WHERE tenant_id = $1 AND state IN `+activeStates+` AND detection = 'present'
				GROUP BY asset_id
			), latest AS (
				SELECT asset_id, max(component_count) AS component_count FROM (
					SELECT DISTINCT ON (asset_id, track) asset_id, track, component_count
					FROM sbom WHERE tenant_id = $1 ORDER BY asset_id, track, created_at DESC
				) t GROUP BY asset_id
			)
			SELECT a.id, COALESCE(NULLIF(a.display_name, ''), a.key), a.type, a.application_id, COALESCE(app.name, ''),
			       COALESCE(fc.crit, 0), COALESCE(fc.high, 0), COALESCE(fc.med, 0), COALESCE(fc.low, 0), COALESCE(fc.total, 0),
			       COALESCE(latest.component_count, 0), a.last_seen
			FROM asset a
			LEFT JOIN application app ON app.id = a.application_id AND app.tenant_id = a.tenant_id
			LEFT JOIN fc ON fc.asset_id = a.id
			LEFT JOIN latest ON latest.asset_id = a.id
			WHERE a.tenant_id = $1 AND a.active
			ORDER BY COALESCE(fc.crit, 0) DESC, COALESCE(fc.total, 0) DESC, 2
			LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a InventoryAsset
			if err := rows.Scan(&a.ID, &a.Name, &a.Kind, &a.ApplicationID, &a.Application, &a.Critical, &a.High, &a.Medium,
				&a.Low, &a.Total, &a.Components, &a.LastSeen); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// ComponentQuery says which packages ListInventoryComponents reads.
type ComponentQuery struct {
	// Search matches the name, the purl or the version; empty matches every package.
	Search string
	// Application is the id, the name or the slug of one application; empty reads the whole tenant. It is part of the
	// query, not a filter over its rows: cutting the tenant's list first lost packages of an application (D249).
	Application string
	Limit       int
}

// ListInventoryComponents returns the packages of the latest SBOM of every asset that q asks for, those with the most
// open vulnerabilities first. total is the number that match, which can be more than the rows returned.
func (s *PostgresStore) ListInventoryComponents(ctx context.Context, tenantID uuid.UUID, q ComponentQuery) ([]InventoryComponent, int, error) {
	out := []InventoryComponent{}
	total := 0
	pattern := "%" + escapeLike(strings.TrimSpace(q.Search)) + "%"
	app := strings.TrimSpace(q.Application)
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		const base = `
			WITH latest AS (
				SELECT DISTINCT ON (asset_id, track) id, asset_id, track FROM sbom
				WHERE tenant_id = $1 AND ($3 = '' OR asset_id IN (
					SELECT a.id FROM asset a JOIN application p ON p.id = a.application_id AND p.tenant_id = a.tenant_id
					WHERE a.tenant_id = $1 AND (p.id::text = lower($3) OR lower(p.name) = lower($3) OR lower(p.slug) = lower($3))))
				ORDER BY asset_id, track, created_at DESC
			), comp AS (
				SELECT c.name, c.version, c.purl, c.purl_base, c.licenses, c.direct, l.asset_id, l.track,
				       c.cpe, c.supplier, c.authors, c.publisher, c.copyright, c.component_type, c.external_refs
				FROM latest l
				JOIN sbom_component c ON c.sbom_id = l.id AND c.tenant_id = $1
				LEFT JOIN asset ca ON ca.id = l.asset_id AND ca.tenant_id = $1
				LEFT JOIN application capp ON capp.id = ca.application_id AND capp.tenant_id = $1
				WHERE $2 = '%%' OR c.name ILIKE $2 OR c.purl ILIKE $2 OR c.version ILIKE $2
				   OR COALESCE(NULLIF(ca.display_name, ''), ca.key, '') ILIKE $2
				   OR COALESCE(capp.name, '') ILIKE $2
				   OR l.track ILIKE $2
			)`
		if err := tx.QueryRow(ctx, base+` SELECT count(*) FROM comp`, tenantID, pattern, app).Scan(&total); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, base+`,
			vc AS (
				SELECT o.asset_id, o.track, o.location->'package'->>'purl_base' AS pb, count(DISTINCT o.finding_id) AS n
				FROM occurrence o JOIN finding f ON f.id = o.finding_id AND f.tenant_id = o.tenant_id
				WHERE o.tenant_id = $1 AND o.location ? 'package' AND f.state IN `+activeStates+` AND f.detection = 'present'
				  AND f.category NOT IN `+notVulnerabilities+`
				  AND o.asset_id IN (SELECT asset_id FROM latest)
				GROUP BY 1, 2, 3
			)
			SELECT comp.name, comp.version, comp.purl, comp.licenses, comp.direct, comp.asset_id, comp.track,
			       COALESCE(NULLIF(a.display_name, ''), a.key), COALESCE(app.name, ''), COALESCE(vc.n, 0),
			       COALESCE(comp.cpe, ''), COALESCE(comp.supplier, ''), comp.authors, COALESCE(comp.publisher, ''),
			       COALESCE(comp.copyright, ''), COALESCE(comp.component_type, ''), comp.external_refs,
			       COALESCE(pl.latest_version, ''), COALESCE(pl.latest_commit, ''), pl.published_at, COALESCE(pl.registry, ''), pl.fetched_at, COALESCE(pl.error, ''),
			       COALESCE(pl.ecosystem, ''), pv.published_at,
			       COALESCE(pv.resolved_tag, ''), COALESCE(pv.compare_status, ''), pv.behind_by
			FROM comp
			JOIN asset a ON a.id = comp.asset_id AND a.tenant_id = $1
			LEFT JOIN package_latest pl ON pl.tenant_id = $1 AND pl.purl_base = comp.purl_base
			LEFT JOIN package_version_published pv ON pv.tenant_id = $1 AND pv.purl_base = comp.purl_base AND pv.version = comp.version
			LEFT JOIN application app ON app.id = a.application_id AND app.tenant_id = $1
			LEFT JOIN vc ON vc.asset_id = comp.asset_id AND vc.track = comp.track AND vc.pb = comp.purl_base
			ORDER BY COALESCE(vc.n, 0) DESC, comp.name, comp.version, comp.track
			LIMIT $4`, tenantID, pattern, app, q.Limit)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var c InventoryComponent
			var licenses []string
			var refsJSON []byte
			var ecosystem string
			if err := rows.Scan(&c.Name, &c.Version, &c.Purl, &licenses, &c.Direct, &c.AssetID, &c.Track, &c.Asset, &c.Application, &c.Vulnerabilities,
				&c.CPE, &c.Supplier, &c.Authors, &c.Publisher, &c.Copyright, &c.ComponentType, &refsJSON,
				&c.LatestVersion, &c.LatestCommit, &c.LatestPublishedAt, &c.LatestRegistry, &c.LatestFetchedAt, &c.LatestError, &ecosystem, &c.PublishedAt,
				&c.InstalledTag, &c.CompareStatus, &c.BehindBy); err != nil {
				return err
			}
			c.Outdated = registry.OutdatedWithRef(ecosystem, c.Version, c.LatestVersion, c.LatestCommit, c.InstalledTag, c.CompareStatus)
			if len(refsJSON) > 0 {
				_ = json.Unmarshal(refsJSON, &c.ExternalRefs)
			}
			c.License = strings.Join(licenses, ", ")
			c.Licenses = licenses
			c.Type = purlType(c.Purl)
			out = append(out, c)
		}
		return rows.Err()
	})
	return out, total, err
}

// purlType is the type of a package url (pkg:npm/lodash@4 is npm); empty when it is not one.
func purlType(purl string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return ""
	}
	t, _, _ := strings.Cut(rest, "/")
	return strings.ToLower(t)
}

// escapeLike makes a user's text match literally in ILIKE: % and _ are wildcards, \ escapes them.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// AppAsset is one asset of an application, for the merged SBOM.
type AppAsset struct {
	ID   uuid.UUID
	Name string
}

// ListApplicationAssets lists the assets attached to an application.
func (s *PostgresStore) ListApplicationAssets(ctx context.Context, tenantID, appID uuid.UUID) ([]AppAsset, error) {
	var out []AppAsset
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT id, COALESCE(NULLIF(display_name, ''), key) FROM asset WHERE tenant_id = $1 AND application_id = $2 ORDER BY key`, tenantID, appID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var a AppAsset
			if err := rows.Scan(&a.ID, &a.Name); err != nil {
				return err
			}
			out = append(out, a)
		}
		return rows.Err()
	})
	return out, err
}

// AssetApplication is the application an asset is attached to; nil when it has none or there is no such asset.
func (s *PostgresStore) AssetApplication(ctx context.Context, tenantID, assetID uuid.UUID) (*uuid.UUID, error) {
	var app *uuid.UUID
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT application_id FROM asset WHERE tenant_id = $1 AND id = $2`, tenantID, assetID).Scan(&app)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return app, err
}
