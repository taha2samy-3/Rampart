package store

import (
	"context"
	"slices"
	"strings"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
)

// FixedVersionKey is one installed package with a vulnerability whose scanner named no fix. Make it with NewFixedVersionKey.
type FixedVersionKey struct {
	VulnerabilityID  string
	PurlBase         string
	InstalledVersion string
	// Purl is the whole package URL of a package of a Linux distribution: its qualifiers name the release and the source package,
	// and the same version is fixed in one release and open in another. Empty for any other package.
	Purl string
}

// NewFixedVersionKey gives the key of a package. purl may be empty when only the base is known.
func NewFixedVersionKey(vulnerabilityID, purl, purlBase, installed string) FixedVersionKey {
	k := FixedVersionKey{VulnerabilityID: vulnerabilityID, PurlBase: purlBase, InstalledVersion: installed}
	if DistributionPurl(purlBase) {
		k.Purl = purl
	}
	return k
}

// DistributionPurl says whether a package URL is of a package of a Linux distribution.
func DistributionPurl(purl string) bool {
	return strings.HasPrefix(purl, "pkg:deb/") || strings.HasPrefix(purl, "pkg:apk/") || strings.HasPrefix(purl, "pkg:rpm/")
}

func (k FixedVersionKey) component() domain.SBOMComponent {
	purl := k.Purl
	if purl == "" {
		purl = k.PurlBase // without a release a distribution's package is compared with nothing
	}
	return domain.SBOMComponent{Purl: purl, PurlBase: k.PurlBase, Version: k.InstalledVersion}
}

// AgreedFix is the fix of a row that stands for several packages: the one they all have. When they differ, or one has none, there is no
// version to show for the row.
func AgreedFix(fixes map[FixedVersionKey]string, keys []FixedVersionKey) string {
	if len(keys) == 0 {
		return ""
	}
	fix := fixes[keys[0]]
	for _, k := range keys[1:] {
		if fixes[k] != fix {
			return ""
		}
	}
	return fix
}

// FixedVersionReader finds the fix a scanner did not name in the affected ranges of the feeds. It changes no finding.
type FixedVersionReader interface {
	FixedVersions(ctx context.Context, keys []FixedVersionKey) (map[FixedVersionKey]string, error)
}

var _ FixedVersionReader = (*PostgresStore)(nil)

// FixedVersions gives the lowest fixed version for the packages that have one (matcher.FixedVersion). A vulnerability is found under
// its own id, under the id of the advisory (GHSA-*, DEBIAN-*), and as one of the CVEs that an advisory of a distribution lists, as
// FindCandidatesByPurlBase reads them (D215, D216).
func (s *PostgresStore) FixedVersions(ctx context.Context, keys []FixedVersionKey) (map[FixedVersionKey]string, error) {
	var vulns, bases []string
	for _, k := range keys {
		if k.VulnerabilityID == "" || k.PurlBase == "" || k.InstalledVersion == "" {
			continue
		}
		vulns = append(vulns, k.VulnerabilityID)
		bases = append(bases, matcher.AdvisoryBases(k.component())...)
	}
	if len(vulns) == 0 || len(bases) == 0 {
		return nil, nil
	}
	slices.Sort(vulns)
	slices.Sort(bases)
	rows, err := s.pool.Query(ctx, `
		SELECT va.vulnerability_id, va.source_id, coalesce(about.cve, ''), va.purl_base, va.ecosystem, va.range_type,
		       coalesce(va.introduced, ''), coalesce(va.fixed, ''), coalesce(va.last_affected, '')
		  FROM vulnerability_affected va
		  LEFT JOIN vulnerability v ON v.id = va.vulnerability_id
		  LEFT JOIN LATERAL (SELECT a AS cve FROM unnest(v.aliases) a WHERE a LIKE 'CVE-%' AND va.vulnerability_id NOT LIKE 'CVE-%'
		                       AND (va.cves IS NULL OR a = ANY(va.cves))) about ON TRUE
		 WHERE va.purl_base = ANY($2) AND va.withdrawn IS NULL AND va.range_type IN ('SEMVER', 'ECOSYSTEM')
		   AND (va.vulnerability_id = ANY($1) OR va.source_id = ANY($1) OR about.cve = ANY($1))`, slices.Compact(vulns), slices.Compact(bases))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byVuln := map[string][]matcher.Advisory{}
	for rows.Next() {
		var a matcher.Advisory
		var sourceID, cve string
		if err := rows.Scan(&a.ID, &sourceID, &cve, &a.PurlBase, &a.Ecosystem, &a.RangeType, &a.Introduced, &a.Fixed, &a.LastAffected); err != nil {
			return nil, err
		}
		names := []string{a.ID}
		for _, id := range []string{sourceID, cve} { // nvd:<CVE> keys the rows of NVD: nobody asks for it
			if id != "" && !slices.Contains(names, id) {
				names = append(names, id)
			}
		}
		for _, id := range names {
			byVuln[id] = append(byVuln[id], a)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return pickFixedVersions(keys, byVuln), nil
}

func pickFixedVersions(keys []FixedVersionKey, byVuln map[string][]matcher.Advisory) map[FixedVersionKey]string {
	out := map[FixedVersionKey]string{}
	for _, k := range keys {
		if fix := matcher.FixedVersion(k.component(), byVuln[k.VulnerabilityID]); fix != "" {
			out[k] = fix
		}
	}
	return out
}
