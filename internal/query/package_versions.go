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
	LatestPublishedAt *time.Time `json:"latest_published_at,omitempty"`
	LatestRegistry    string     `json:"latest_registry,omitempty"`
	LatestError       string     `json:"latest_error,omitempty"`
	// Outdated is current, major, minor, patch or behind; empty when the versions cannot be compared.
	Outdated string `json:"outdated,omitempty"`
}

// ImpactPackage is one installed version of a package that has the vulnerability.
type ImpactPackage struct {
	Name             string `json:"name"`
	PurlBase         string `json:"purl_base,omitempty"`
	InstalledVersion string `json:"installed_version,omitempty"`
	FixedVersion     string `json:"fixed_version,omitempty"` // as the report says it; a report may name several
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
	for _, f := range findings {
		if p := packageOf(f); p != nil && p.PurlBase != "" {
			bases = append(bases, p.PurlBase)
		}
	}
	slices.Sort(bases)
	known, err := rd.PackagesLatest(ctx, tenantID, slices.Compact(bases))
	if err != nil {
		slog.Default().Warn("findings: the newest versions could not be read", "tenant", tenantID, "error", err)
		return none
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
		if l, ok := known[p.PurlBase]; ok {
			out.LatestVersion, out.LatestPublishedAt, out.LatestRegistry, out.LatestError = l.LatestVersion, l.PublishedAt, l.Registry, l.Error
			out.Outdated = registry.Outdated(l.Ecosystem, p.InstalledVersion, l.LatestVersion)
		}
		return out
	}
}

// impactPackages folds the open findings of one vulnerability by package, installed version and fix.
func (a *API) impactPackages(ctx context.Context, tenantID uuid.UUID, findings []*domain.Finding) []ImpactPackage {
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
	slices.SortFunc(out, func(x, y ImpactPackage) int {
		return cmp.Or(cmp.Compare(y.Open, x.Open), cmp.Compare(x.Name, y.Name), cmp.Compare(x.InstalledVersion, y.InstalledVersion), cmp.Compare(x.FixedVersion, y.FixedVersion))
	})
	return out
}
