package query

import (
	"cmp"
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/registry"
	"rampart/internal/store"
)

// PackageVersions is what the tenant's package registries say of a package (D175), beside a finding of it (D263).
type PackageVersions struct {
	// Ecosystem is the registry ecosystem of the package. Empty when no registry can be asked: the packages of a Linux
	// distribution have none.
	Ecosystem string `json:"ecosystem,omitempty"`
	// LatestVersion is empty until a declared registry has answered; LatestError says why the last attempt failed.
	LatestVersion     string     `json:"latest_version,omitempty"`
	LatestCommit      string     `json:"latest_commit,omitempty"`
	LatestPublishedAt *time.Time `json:"latest_published_at,omitempty"`
	LatestRegistry    string     `json:"latest_registry,omitempty"`
	LatestError       string     `json:"latest_error,omitempty"`
	// Outdated is current, major, minor, patch or behind; empty when the versions cannot be compared.
	Outdated string `json:"outdated,omitempty"`
	// Resolved tag and compare status for pinned GitHub Actions commit SHAs.
	InstalledTag  string `json:"installed_tag,omitempty"`
	CompareStatus string `json:"compare_status,omitempty"`
	BehindBy      *int   `json:"behind_by,omitempty"`
}

// ImpactPackage is one installed version of a package that has the vulnerability.
type ImpactPackage struct {
	Name             string `json:"name"`
	PurlBase         string `json:"purl_base,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"` // scanner-reported fix, or the lowest matching fix from synced OSV/NVD affected ranges
	Open             int    `json:"open"`
	PackageVersions
}

func packageOf(f *domain.Finding) *domain.PackageLocation {
	if f == nil || f.Location.Package == nil || (f.Location.Package.PurlBase == "" && f.Location.Package.ComponentName == "") {
		return nil
	}
	return f.Location.Package
}

// packageVersions reads what is known of the findings' packages in one query, and returns the function that gives it for
// each: nil for a finding that names no package. When it cannot be read the findings are still answered.
func (a *API) packageVersions(ctx context.Context, tenantID uuid.UUID, findings ...*domain.Finding) func(*domain.Finding) *PackageVersions {
	none := func(*domain.Finding) *PackageVersions { return nil }
	rd, ok := a.store.(store.PackageLatestReader)
	if !ok {
		return none
	}
	var bases []string
	var vers []store.PackageVersion
	seenVer := map[store.PackageVersion]bool{}
	for _, f := range findings {
		if p := packageOf(f); p != nil && p.PurlBase != "" {
			bases = append(bases, p.PurlBase)
			if p.InstalledVersion != "" && strings.HasPrefix(strings.ToLower(p.PurlBase), "pkg:github/") && registry.IsGitSHA(p.InstalledVersion) {
				pv := store.PackageVersion{PurlBase: p.PurlBase, Version: p.InstalledVersion}
				if !seenVer[pv] {
					seenVer[pv] = true
					vers = append(vers, pv)
				}
			}
		}
	}
	slices.Sort(bases)
	known, err := rd.PackagesLatest(ctx, tenantID, slices.Compact(bases))
	if err != nil {
		slog.Default().Warn("findings: the newest versions could not be read", "tenant", tenantID, "error", err)
		return none
	}
	var pub map[store.PackageVersion]store.VersionPublished
	if len(vers) > 0 {
		if pvr, ok := a.store.(store.VersionPublishedReader); ok {
			if m, perr := pvr.VersionsPublished(ctx, tenantID, vers); perr == nil {
				pub = m
			} else {
				slog.Default().Warn("findings: resolved github refs could not be read", "tenant", tenantID, "error", perr)
			}
		}
	}
	return func(f *domain.Finding) *PackageVersions {
		p := packageOf(f)
		if p == nil {
			return nil
		}
		out := &PackageVersions{}
		if pkg, ok := registry.PackageOfPurl(p.PurlBase); ok {
			out.Ecosystem = pkg.Ecosystem
		}
		if pv, ok := pub[store.PackageVersion{PurlBase: p.PurlBase, Version: p.InstalledVersion}]; ok {
			out.InstalledTag, out.CompareStatus, out.BehindBy = pv.ResolvedTag, pv.CompareStatus, pv.BehindBy
		}
		if l, ok := known[p.PurlBase]; ok {
			out.LatestVersion, out.LatestCommit, out.LatestPublishedAt, out.LatestRegistry, out.LatestError = l.LatestVersion, l.LatestCommit, l.PublishedAt, l.Registry, l.Error
			out.Outdated = registry.OutdatedWithRef(l.Ecosystem, p.InstalledVersion, l.LatestVersion, l.LatestCommit, out.InstalledTag, out.CompareStatus)
		}
		return out
	}
}

// impactPackages folds the open findings of one vulnerability by package, installed version and fix.
func (a *API) impactPackages(ctx context.Context, tenantID uuid.UUID, vulnID string, findings []*domain.Finding) []ImpactPackage {
	versions := a.packageVersions(ctx, tenantID, findings...)
	out := []ImpactPackage{}
	at := map[[4]string]int{}
	for _, f := range findings {
		p := packageOf(f)
		if p == nil || !f.State.IsActive() {
			continue
		}
		name := p.ComponentName
		if name == "" {
			name = p.PurlBase[strings.LastIndex(p.PurlBase, "/")+1:]
		}
		key := [4]string{p.PurlBase, name, p.InstalledVersion, p.FixedVersion}
		i, seen := at[key]
		if !seen {
			i = len(out)
			at[key] = i
			row := ImpactPackage{Name: name, PurlBase: p.PurlBase, InstalledVersion: p.InstalledVersion, FixedVersion: p.FixedVersion}
			if v := versions(f); v != nil {
				row.PackageVersions = *v
			}
			out = append(out, row)
		}
		out[i].Open++
	}
	if vulnID != "" {
		if fr, ok := a.store.(store.FixedVersionReader); ok {
			var keys []store.FixedVersionKey
			seen := map[store.FixedVersionKey]bool{}
			for _, row := range out {
				if row.FixedVersion == "" && row.PurlBase != "" && row.InstalledVersion != "" {
					k := store.FixedVersionKey{VulnerabilityID: vulnID, PurlBase: row.PurlBase, InstalledVersion: row.InstalledVersion}
					if !seen[k] {
						seen[k] = true
						keys = append(keys, k)
					}
				}
			}
			if len(keys) > 0 {
				if fixes, err := fr.FixedVersions(ctx, keys); err == nil {
					for i := range out {
						if out[i].FixedVersion == "" {
							k := store.FixedVersionKey{VulnerabilityID: vulnID, PurlBase: out[i].PurlBase, InstalledVersion: out[i].InstalledVersion}
							if fix := fixes[k]; fix != "" {
								out[i].FixedVersion = fix
							}
						}
					}
				} else {
					slog.Default().Warn("vulnerability impact: fallback fixed versions could not be read", "tenant", tenantID, "vuln", vulnID, "error", err)
				}
			}
		}
	}
	slices.SortFunc(out, func(x, y ImpactPackage) int {
		return cmp.Or(cmp.Compare(y.Open, x.Open), cmp.Compare(x.Name, y.Name), cmp.Compare(x.InstalledVersion, y.InstalledVersion), cmp.Compare(x.FixedVersion, y.FixedVersion))
	})
	return out
}
