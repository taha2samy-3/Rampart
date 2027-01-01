package store

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// Component history and SBOM retention (docs/54 W4, docs/16 D159). Every SBOM an application uploads is kept, one
// per upload and per asset and track (D114), until retention removes it, so the history of a package is read from the
// documents themselves: no second table can drift from them.

// SBOMListMax bounds one list of SBOMs. Retention keeps 50 per track by default; a larger list says it was cut.
const SBOMListMax = 200

// SBOMSummary is one stored SBOM, without its components.
type SBOMSummary struct {
	ID             uuid.UUID  `json:"id"`
	AssetID        uuid.UUID  `json:"asset_id"`
	Asset          string     `json:"asset"` // the asset's display name
	Track          string     `json:"track"`
	CreatedAt      time.Time  `json:"created_at"`
	IngestRunID    *uuid.UUID `json:"ingest_run_id"` // null when the run was removed
	Format         string     `json:"format"`
	SpecVersion    string     `json:"spec_version"`
	ComponentCount int        `json:"component_count"`
	// Newest is true for the newest SBOM of its asset and track: the one the analyzers read, and the one retention
	// never removes. The order is the analyzers' (created_at, then id), so both agree on which one it is.
	Newest bool `json:"newest"`
}

// SBOMList is the SBOMs of an application, newest first.
type SBOMList struct {
	Items []SBOMSummary `json:"items"`
	// Tracks are every track the application has an SBOM on, whatever the filter, so a page can offer them.
	Tracks    []string `json:"tracks"`
	Truncated bool     `json:"truncated"`
}

// DiffComponent is a package (by purl_base) as one SBOM lists it. A package can appear more than once in a document
// (two versions bundled side by side), so versions and licences are sets.
type DiffComponent struct {
	PurlBase string   `json:"purl_base"`
	Name     string   `json:"name"`
	Versions []string `json:"versions"`
	Licenses []string `json:"licenses"`
}

// ComponentChange is a package both SBOMs list, with what each says.
type ComponentChange struct {
	PurlBase     string   `json:"purl_base"`
	Name         string   `json:"name"`
	FromVersions []string `json:"from_versions"`
	ToVersions   []string `json:"to_versions"`
	FromLicenses []string `json:"from_licenses"`
	ToLicenses   []string `json:"to_licenses"`
}

// SBOMDiff is what changed between two SBOMs of an application, keyed by purl_base. A package whose versions and
// licences both changed is in both lists.
type SBOMDiff struct {
	From           SBOMSummary       `json:"from"`
	To             SBOMSummary       `json:"to"`
	Added          []DiffComponent   `json:"added"`
	Removed        []DiffComponent   `json:"removed"`
	VersionChanged []ComponentChange `json:"version_changed"`
	LicenseChanged []ComponentChange `json:"license_changed"`
	Unchanged      int               `json:"unchanged"`
}

// VersionSeen is one version of a package across an application's SBOMs.
type VersionSeen struct {
	Version   string    `json:"version"`
	FirstSeen time.Time `json:"first_seen"` // the oldest SBOM held that lists it
	LastSeen  time.Time `json:"last_seen"`  // the newest SBOM that lists it
	SBOMs     int       `json:"sboms"`      // how many SBOMs held list it
	Tracks    []string  `json:"tracks"`
}

// ComponentHistory is the life of one package (purl_base) in an application, as far back as the SBOMs held go.
type ComponentHistory struct {
	PurlBase  string     `json:"purl_base"`
	Name      string     `json:"name"`
	FirstSeen *time.Time `json:"first_seen"` // null when no SBOM held lists it
	LastSeen  *time.Time `json:"last_seen"`
	// Present is true when the newest SBOM of at least one asset and track lists it.
	Present  bool          `json:"present"`
	Versions []VersionSeen `json:"versions"` // in the order they first appeared
	// SBOMsHeld and OldestHeld say how far back the answer can see: retention removes old SBOMs, so a first seen
	// equal to OldestHeld may be older in fact.
	SBOMsHeld  int        `json:"sboms_held"`
	OldestHeld *time.Time `json:"oldest_held"`
}

// SBOMHistoryReader reads the SBOMs of an application and how its packages changed. Only PostgreSQL implements it.
type SBOMHistoryReader interface {
	ListApplicationSBOMs(ctx context.Context, tenantID, appID uuid.UUID, track string, limit int) (*SBOMList, error)
	DiffApplicationSBOMs(ctx context.Context, tenantID, appID, from, to uuid.UUID) (*SBOMDiff, error)
	ComponentHistory(ctx context.Context, tenantID, appID uuid.UUID, purlBase, track string) (*ComponentHistory, error)
}

// sbomSummarySQL selects SBOMs of one application with their newest flag. $1 tenant, $2 application.
const sbomSummarySQL = `
	SELECT s.id, s.asset_id, coalesce(nullif(a.display_name, ''), a.key), s.track, s.created_at, s.ingest_run_id,
	       s.format, s.spec_version, s.component_count,
	       NOT EXISTS (SELECT 1 FROM sbom n
	                    WHERE n.tenant_id = s.tenant_id AND n.asset_id = s.asset_id AND n.track = s.track
	                      AND (n.created_at > s.created_at OR (n.created_at = s.created_at AND n.id < s.id)))
	  FROM sbom s
	  JOIN asset a ON a.tenant_id = s.tenant_id AND a.id = s.asset_id
	 WHERE s.tenant_id = $1 AND a.application_id = $2`

func scanSBOMSummary(row pgx.Row) (SBOMSummary, error) {
	var b SBOMSummary
	err := row.Scan(&b.ID, &b.AssetID, &b.Asset, &b.Track, &b.CreatedAt, &b.IngestRunID, &b.Format, &b.SpecVersion, &b.ComponentCount, &b.Newest)
	return b, err
}

// ListApplicationSBOMs lists the SBOMs of an application, newest first; track "" lists every track.
func (s *PostgresStore) ListApplicationSBOMs(ctx context.Context, tenantID, appID uuid.UUID, track string, limit int) (*SBOMList, error) {
	if limit <= 0 || limit > SBOMListMax {
		limit = SBOMListMax
	}
	out := &SBOMList{Items: []SBOMSummary{}, Tracks: []string{}}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sbomSummarySQL+` AND ($3 = '' OR s.track = $3)
			 ORDER BY s.created_at DESC, s.id LIMIT $4`, tenantID, appID, track, limit+1)
		if err != nil {
			return err
		}
		for rows.Next() {
			b, err := scanSBOMSummary(rows)
			if err != nil {
				rows.Close()
				return err
			}
			out.Items = append(out.Items, b)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(out.Items) > limit {
			out.Items, out.Truncated = out.Items[:limit], true
		}
		trows, err := tx.Query(ctx, `
			SELECT DISTINCT s.track FROM sbom s JOIN asset a ON a.tenant_id = s.tenant_id AND a.id = s.asset_id
			 WHERE s.tenant_id = $1 AND a.application_id = $2 ORDER BY 1`, tenantID, appID)
		if err != nil {
			return err
		}
		defer trows.Close()
		for trows.Next() {
			var t string
			if err := trows.Scan(&t); err != nil {
				return err
			}
			out.Tracks = append(out.Tracks, t)
		}
		return trows.Err()
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// DiffApplicationSBOMs compares two SBOMs of one application. Both must belong to it (to one of its assets, in the
// caller's tenant), or the answer is ErrNotFound: an id from elsewhere is never read.
func (s *PostgresStore) DiffApplicationSBOMs(ctx context.Context, tenantID, appID, from, to uuid.UUID) (*SBOMDiff, error) {
	out := &SBOMDiff{Added: []DiffComponent{}, Removed: []DiffComponent{}, VersionChanged: []ComponentChange{}, LicenseChanged: []ComponentChange{}}
	sides := map[uuid.UUID]map[string]*DiffComponent{from: {}, to: {}}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, sbomSummarySQL+` AND s.id = ANY($3)`, tenantID, appID, []uuid.UUID{from, to})
		if err != nil {
			return err
		}
		found := 0
		for rows.Next() {
			b, err := scanSBOMSummary(rows)
			if err != nil {
				rows.Close()
				return err
			}
			if b.ID == from {
				out.From, found = b, found+1
			}
			if b.ID == to {
				out.To, found = b, found+1
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if found < 2 {
			return ErrNotFound
		}
		// The primary key (tenant_id, sbom_id, ref) reads each document's rows in one index range.
		crows, err := tx.Query(ctx, `
			SELECT sbom_id, purl_base, name, version, licenses FROM sbom_component
			 WHERE tenant_id = $1 AND sbom_id = ANY($2)`, tenantID, []uuid.UUID{from, to})
		if err != nil {
			return err
		}
		defer crows.Close()
		for crows.Next() {
			var (
				id                  uuid.UUID
				base, name, version string
				licenses            []string
			)
			if err := crows.Scan(&id, &base, &name, &version, &licenses); err != nil {
				return err
			}
			if base == "" {
				base = name // a component with no purl is keyed by its name, as the SBOM gave it
			}
			add := func(side map[string]*DiffComponent) {
				c := side[base]
				if c == nil {
					c = &DiffComponent{PurlBase: base, Name: name, Versions: []string{}, Licenses: []string{}}
					side[base] = c
				}
				c.Versions = appendUnique(c.Versions, version)
				for _, l := range licenses {
					c.Licenses = appendUnique(c.Licenses, l)
				}
			}
			if id == from {
				add(sides[from])
			}
			if id == to {
				add(sides[to])
			}
		}
		return crows.Err()
	})
	if err != nil {
		return nil, err
	}
	before, after := sides[from], sides[to]
	for _, c := range before {
		sort.Strings(c.Versions)
		sort.Strings(c.Licenses)
	}
	for _, c := range after {
		sort.Strings(c.Versions)
		sort.Strings(c.Licenses)
	}
	for base, a := range after {
		b, ok := before[base]
		if !ok {
			out.Added = append(out.Added, *a)
			continue
		}
		ch := ComponentChange{PurlBase: base, Name: a.Name, FromVersions: b.Versions, ToVersions: a.Versions, FromLicenses: b.Licenses, ToLicenses: a.Licenses}
		vc, lc := !slices.Equal(a.Versions, b.Versions), !slices.Equal(a.Licenses, b.Licenses)
		if vc {
			out.VersionChanged = append(out.VersionChanged, ch)
		}
		if lc {
			out.LicenseChanged = append(out.LicenseChanged, ch)
		}
		if !vc && !lc {
			out.Unchanged++
		}
	}
	for base, b := range before {
		if _, ok := after[base]; !ok {
			out.Removed = append(out.Removed, *b)
		}
	}
	byBase := func(x, y DiffComponent) int { return strings.Compare(x.PurlBase, y.PurlBase) }
	slices.SortFunc(out.Added, byBase)
	slices.SortFunc(out.Removed, byBase)
	byChange := func(x, y ComponentChange) int { return strings.Compare(x.PurlBase, y.PurlBase) }
	slices.SortFunc(out.VersionChanged, byChange)
	slices.SortFunc(out.LicenseChanged, byChange)
	return out, nil
}

// ComponentHistory reads one package across an application's SBOMs (every track, or one). The rows come through
// idx_sbom_comp_tenant_purl (tenant_id, purl_base).
func (s *PostgresStore) ComponentHistory(ctx context.Context, tenantID, appID uuid.UUID, purlBase, track string) (*ComponentHistory, error) {
	out := &ComponentHistory{PurlBase: purlBase, Versions: []VersionSeen{}}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT sc.version, min(sc.name), min(s.created_at), max(s.created_at), count(DISTINCT s.id),
			       array_agg(DISTINCT s.track ORDER BY s.track)
			  FROM sbom_component sc
			  JOIN sbom s ON s.tenant_id = sc.tenant_id AND s.id = sc.sbom_id
			  JOIN asset a ON a.tenant_id = s.tenant_id AND a.id = s.asset_id
			 WHERE sc.tenant_id = $1 AND (sc.purl_base = $2 OR (sc.purl_base = '' AND sc.name = $2)) AND a.application_id = $3 AND ($4 = '' OR s.track = $4)
			 GROUP BY sc.version
			 ORDER BY min(s.created_at), sc.version`, tenantID, purlBase, appID, track)
		if err != nil {
			return err
		}
		for rows.Next() {
			var v VersionSeen
			var name string
			if err := rows.Scan(&v.Version, &name, &v.FirstSeen, &v.LastSeen, &v.SBOMs, &v.Tracks); err != nil {
				rows.Close()
				return err
			}
			if out.Name == "" {
				out.Name = name
			}
			if out.FirstSeen == nil || v.FirstSeen.Before(*out.FirstSeen) {
				fs := v.FirstSeen
				out.FirstSeen = &fs
			}
			if out.LastSeen == nil || v.LastSeen.After(*out.LastSeen) {
				ls := v.LastSeen
				out.LastSeen = &ls
			}
			out.Versions = append(out.Versions, v)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		var oldest *time.Time
		if err := tx.QueryRow(ctx, `
			SELECT count(*), min(s.created_at) FROM sbom s JOIN asset a ON a.tenant_id = s.tenant_id AND a.id = s.asset_id
			 WHERE s.tenant_id = $1 AND a.application_id = $2 AND ($3 = '' OR s.track = $3)`, tenantID, appID, track).Scan(&out.SBOMsHeld, &oldest); err != nil {
			return err
		}
		out.OldestHeld = oldest
		if len(out.Versions) == 0 {
			return nil
		}
		// The newest SBOM of each asset and track, in the analyzers' order (LatestSBOMs).
		return tx.QueryRow(ctx, `
			SELECT EXISTS (
			  SELECT 1 FROM (
			    SELECT DISTINCT ON (s.asset_id, s.track) s.id FROM sbom s
			      JOIN asset a ON a.tenant_id = s.tenant_id AND a.id = s.asset_id
			     WHERE s.tenant_id = $1 AND a.application_id = $2 AND ($4 = '' OR s.track = $4)
			     ORDER BY s.asset_id, s.track, s.created_at DESC, s.id) n
			  JOIN sbom_component sc ON sc.tenant_id = $1 AND sc.sbom_id = n.id AND sc.purl_base = $3)`,
			tenantID, appID, purlBase, track).Scan(&out.Present)
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// sbomRetentionBatch is how many SBOMs one transaction removes: each takes its components with it (thousands of rows
// for a large image), so the batch is small to keep locks short.
const sbomRetentionBatch = 20

// SBOMPurge says what SBOM retention removed.
type SBOMPurge struct {
	SBOMs      int64
	Components int64
}

// PurgeSBOMs removes a tenant's SBOMs past retention (docs/54 W4, D159): those beyond the newest keepPerTrack of their
// asset and track (0: no count bound), and those created before cutoff (zero: no age bound). The newest SBOM of each
// asset and track is never removed, whatever its age, and neither is one an analysis is still working on. Its
// components and analysis records go with it (ON DELETE CASCADE); findings stay, because they hang on the ingest run.
func (s *PostgresStore) PurgeSBOMs(ctx context.Context, tenantID uuid.UUID, keepPerTrack int, cutoff time.Time) (SBOMPurge, error) {
	var total SBOMPurge
	if keepPerTrack <= 0 && cutoff.IsZero() {
		return total, nil
	}
	var before *time.Time
	if !cutoff.IsZero() {
		before = &cutoff
	}
	for {
		var n SBOMPurge
		err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `
				WITH ranked AS (
				    SELECT id, created_at,
				           row_number() OVER (PARTITION BY asset_id, track ORDER BY created_at DESC, id) AS rn
				      FROM sbom WHERE tenant_id = $1),
				doomed AS (
				    SELECT r.id, (SELECT count(*) FROM sbom_component c WHERE c.tenant_id = $1 AND c.sbom_id = r.id) AS components
				      FROM ranked r
				     WHERE r.rn > 1
				       AND (($2 > 0 AND r.rn > $2) OR ($3::timestamptz IS NOT NULL AND r.created_at < $3))
				       AND NOT EXISTS (SELECT 1 FROM sbom_analysis sa
				                        WHERE sa.tenant_id = $1 AND sa.sbom_id = r.id AND sa.state IN ('pending', 'running')
				                          AND sa.updated_at >= NOW() - make_interval(secs => $5))
				     LIMIT $4),
				gone AS (
				    DELETE FROM sbom WHERE tenant_id = $1 AND id IN (SELECT id FROM doomed) RETURNING id)
				SELECT count(*), coalesce(sum(d.components), 0) FROM gone g JOIN doomed d ON d.id = g.id`,
				tenantID, keepPerTrack, before, sbomRetentionBatch, domain.AnalysisStaleAfter.Seconds()).Scan(&n.SBOMs, &n.Components)
		})
		total.SBOMs += n.SBOMs
		total.Components += n.Components
		if err != nil || n.SBOMs < sbomRetentionBatch {
			return total, err
		}
		if ctx.Err() != nil {
			return total, ctx.Err()
		}
	}
}

func appendUnique(xs []string, v string) []string {
	if v == "" || slices.Contains(xs, v) {
		return xs
	}
	return append(xs, v)
}
