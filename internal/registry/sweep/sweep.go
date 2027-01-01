// Package sweep keeps the latest version of every package of every tenant's current SBOMs, by asking the package
// registries the tenant declares (docs/54 W2, D175). It runs inside the server, as Dependency-Track's repository
// meta analyzer runs inside its API server: a PackageRegistry is configuration, not a separate service.
package sweep

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"rampart/internal/domain"
	"rampart/internal/registry"
	"rampart/internal/schedule"
	"rampart/internal/store"
)

// Store is what the sweep reads and writes, as the system role.
type Store interface {
	ListTenantIDs(ctx context.Context) ([]uuid.UUID, error)
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	StalePackages(ctx context.Context, tenantID uuid.UUID, purlTypes []string, now time.Time, limit int) ([]string, error)
	SavePackageLatest(ctx context.Context, tenantID uuid.UUID, p store.PackageLatest) error
	PackagesLatest(ctx context.Context, tenantID uuid.UUID, purlBases []string) (map[string]store.PackageLatest, error)
	UndatedVersions(ctx context.Context, tenantID uuid.UUID, purlTypes []string, now time.Time, limit int) ([]store.PackageVersion, error)
	SaveVersionsPublished(ctx context.Context, tenantID uuid.UUID, versions []store.VersionPublished) error
	// TenantInternalPackages is Tenant.spec.internalPackages (docs/54 W7, D160).
	TenantInternalPackages(ctx context.Context, tenantID uuid.UUID) ([]string, error)
}

// Secrets reads a tenant's decrypted secret material.
type Secrets interface {
	GetSecretMaterial(ctx context.Context, tenantID uuid.UUID, key string) ([]byte, error)
}

const (
	// PerTenant bounds the packages, and apart from them the installed versions, asked about per tenant and round, so one tenant with thousands of new packages
	// does not hold the others back; the rest are asked in the next rounds.
	PerTenant = 200
	// retryAfter is when a failed attempt is tried again.
	retryAfter = time.Hour
	// Interval is the time between rounds.
	Interval = 10 * time.Minute
)

// Sweeper asks registries about stale packages.
type Sweeper struct {
	Store    Store
	Secrets  Secrets
	Resolver *registry.Resolver
	// Client is the HTTP client for one tenant: the SSRF-guarded client scoped to it (connectors.SafeClient).
	Client func(tenantID uuid.UUID) *http.Client
	Log    *slog.Logger
	Now    func() time.Time
}

// Registries are the tenant's PackageRegistry and ClusterPackageRegistry resources in force, with credentials. A
// registry whose Secret cannot be read is left out, with a warning: asking it without its password would fail or,
// worse, reach a different answer.
func (s *Sweeper) Registries(ctx context.Context, tenantID uuid.UUID) ([]registry.Registry, error) {
	objs, err := s.Store.ListPoliciesByKind(ctx, tenantID, domain.PackageRegistryKind)
	if err != nil {
		return nil, err
	}
	var out []registry.Registry
	for _, o := range objs {
		if !o.InForce {
			continue
		}
		parse, key := domain.ParsePackageRegistrySpec, o.Namespace+"/"+o.Name
		if o.Origin == "cluster" {
			parse, key = domain.ParseClusterPackageRegistrySpec, "cluster/"+o.Name
		}
		spec, err := parse(o.Spec)
		if err != nil || !spec.IsEnabled() {
			continue
		}
		validity, _ := time.ParseDuration(spec.CacheValidity)
		r := registry.Registry{TenantID: tenantID.String(), Key: key, Ecosystem: spec.Ecosystem, URL: spec.URL, Order: spec.ResolutionOrder,
			Internal: spec.Internal, Packages: spec.Packages, CacheValidity: validity, RateLimitPerMinute: spec.RateLimitPerMinute}
		if spec.HasCredentials() {
			if s.Secrets == nil {
				s.Log.Warn("package registry unavailable: no secret storage", "registry", key)
				if r.Internal {
					r.Unavailable = true
					out = append(out, r)
				}
				continue
			}
			slot := func(name string) string {
				b, err := s.Secrets.GetSecretMaterial(ctx, tenantID, domain.PackageRegistrySecretStorageKey(o.Namespace, o.Name, name))
				if err != nil {
					return ""
				}
				return string(b)
			}
			r.Username, r.Password, r.Token = slot("username"), slot("password"), slot("token")
			if (r.Username == "" || r.Password == "") && r.Token == "" {
				s.Log.Warn("package registry unavailable: its credentials are not synced yet", "registry", key, "tenant", tenantID)
				if r.Internal {
					r.Unavailable = true
					out = append(out, r)
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out, nil
}

// Tenant asks about the tenant's stale packages, and when its installed versions were published, and records the answers. It returns how
// many were asked about.
// A tenant that declares no registry is asked about nothing: no package name leaves the cluster unless a registry
// was declared for its ecosystem (D175).
func (s *Sweeper) Tenant(ctx context.Context, tenantID uuid.UUID) (int, error) {
	regs, err := s.Registries(ctx, tenantID)
	if err != nil || len(regs) == 0 {
		return 0, err
	}
	seen := map[string]bool{}
	var ecosystems []string
	for _, r := range regs {
		if !seen[r.Ecosystem] {
			seen[r.Ecosystem] = true
			ecosystems = append(ecosystems, r.Ecosystem)
		}
	}
	now := s.now()
	stale, err := s.Store.StalePackages(ctx, tenantID, registry.PurlTypes(ecosystems), now, PerTenant)
	if err != nil {
		return 0, err
	}
	// A package the tenant lists in Tenant.spec.internalPackages is asked of its internal registries only, never of a
	// public one, whatever the registries' own packages lists say (D160, D175). When the list cannot be read nothing is
	// asked: sending every name out would be the one wrong answer, as for external analyzers.
	patterns, err := s.Store.TenantInternalPackages(ctx, tenantID)
	if err != nil {
		return 0, fmt.Errorf("reading the tenant's internal packages: %w", err)
	}
	internalPkg := domain.NewInternalMatcher(patterns)
	var internalRegs []registry.Registry
	for _, r := range regs {
		if r.Internal {
			internalRegs = append(internalRegs, r)
		}
	}
	hc := s.Client(tenantID)
	limited := map[string]*registry.RateLimitError{}
	for _, pb := range stale {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		pkg, ok := registry.PackageOfPurl(pb)
		if !ok {
			continue
		}
		row := store.PackageLatest{PurlBase: pb, Ecosystem: pkg.Ecosystem}
		asked := regs
		if internalPkg.Internal(domain.SBOMComponent{PurlBase: pb}) {
			asked = internalRegs
		}
		eligible := registry.Eligible(asked, pkg)
		var callable []registry.Registry
		for _, er := range eligible {
			if !er.Unavailable {
				callable = append(callable, er)
			}
		}
		if len(eligible) > 0 && len(callable) == 0 {
			// Internal owner exists but its credentials are unavailable: defer without querying public registries (H28).
			now = s.now()
			row.Error, row.FetchedAt, row.ExpiresAt = "internal registry credentials unavailable", now, now.Add(5*time.Minute)
			if err := s.Store.SavePackageLatest(ctx, tenantID, row); err != nil {
				return 0, err
			}
			continue
		}
		eligible = callable
		active, rlSkip := filterNotLimited(eligible, limited)
		if len(eligible) > 0 && len(active) == 0 {
			now = s.now()
			row.Error, row.FetchedAt, row.ExpiresAt = truncate(rlSkip.Error(), 500), now, rlSkip.ResetAt
			if err := s.Store.SavePackageLatest(ctx, tenantID, row); err != nil {
				return 0, fmt.Errorf("saving %s: %w", pb, err)
			}
			continue
		}
		l, rerr := s.Resolver.ResolveWith(ctx, hc, active, pkg)
		now = s.now()
		var rl *registry.RateLimitError
		switch {
		case rerr == nil:
			row.LatestVersion, row.LatestCommit, row.PublishedAt, row.Registry, row.FetchedAt = l.Version, l.CommitSHA, l.Published, l.Registry, now
			row.ExpiresAt = now.Add(validity(regs, l.Registry))
		case errors.Is(rerr, context.Canceled) || errors.Is(rerr, context.DeadlineExceeded):
			return 0, rerr
		case errors.As(rerr, &rl):
			recordRateLimit(limited, rl, active)
			row.Error, row.FetchedAt, row.ExpiresAt = truncate(rl.Error(), 500), now, rl.ResetAt
		default:
			row.Error, row.FetchedAt, row.ExpiresAt = truncate(rerr.Error(), 500), now, now.Add(retryAfter)
			if errors.Is(rerr, registry.ErrNotFound) && !hasOther(rerr) {
				// No registry has it (a package only in a registry not declared here): asked again when the cache
				// expires, not every hour.
				row.Error = "no declared registry has this package"
				row.ExpiresAt = now.Add(validity(regs, ""))
			}
		}
		if err := s.Store.SavePackageLatest(ctx, tenantID, row); err != nil {
			return 0, fmt.Errorf("saving %s: %w", pb, err)
		}
	}

	versions, err := s.Store.UndatedVersions(ctx, tenantID, registry.PurlTypes(ecosystems), s.now(), PerTenant)
	if err != nil {
		return len(stale), err
	}
	var ghBases []string
	seenGH := map[string]bool{}
	for _, v := range versions {
		if pkg, ok := registry.PackageOfPurl(v.PurlBase); ok && pkg.Ecosystem == "github" && registry.IsGitSHA(v.Version) && !seenGH[v.PurlBase] {
			seenGH[v.PurlBase] = true
			ghBases = append(ghBases, v.PurlBase)
		}
	}
	var latestByPurl map[string]store.PackageLatest
	if len(ghBases) > 0 {
		latestByPurl, err = s.Store.PackagesLatest(ctx, tenantID, ghBases)
		if err != nil {
			return len(stale), fmt.Errorf("reading latest github refs: %w", err)
		}
	}
	for from := 0; from < len(versions); {
		to := from + 1
		for to < len(versions) && versions[to].PurlBase == versions[from].PurlBase {
			to++
		}
		asked := regs
		if internalPkg.Internal(domain.SBOMComponent{PurlBase: versions[from].PurlBase}) {
			asked = internalRegs
		}
		if err := s.published(ctx, tenantID, hc, regs, asked, versions[from:to], latestByPurl[versions[from].PurlBase], limited); err != nil {
			return len(stale) + from, err
		}
		from = to
	}
	return len(stale) + len(versions), nil
}

// published asks when the versions of one package were published (D222), and for pinned GitHub Actions SHAs resolves
// their tag and comparison against latest.
func (s *Sweeper) published(ctx context.Context, tenantID uuid.UUID, hc *http.Client, regs, asked []registry.Registry, versions []store.PackageVersion, latest store.PackageLatest, limited map[string]*registry.RateLimitError) error {
	pkg, ok := registry.PackageOfPurl(versions[0].PurlBase)
	if !ok {
		return nil
	}
	eligible := registry.Eligible(asked, pkg)
	active, rlSkip := filterNotLimited(eligible, limited)
	if len(eligible) > 0 && len(active) == 0 {
		now := s.now()
		rows := make([]store.VersionPublished, 0, len(versions))
		for _, v := range versions {
			rows = append(rows, store.VersionPublished{PackageVersion: v, FetchedAt: now, ExpiresAt: rlSkip.ResetAt, Error: truncate(rlSkip.Error(), 500)})
		}
		if err := s.Store.SaveVersionsPublished(ctx, tenantID, rows); err != nil {
			return fmt.Errorf("saving the dates of %s: %w", versions[0].PurlBase, err)
		}
		return nil
	}

	var normal, shas []store.PackageVersion
	for _, v := range versions {
		if pkg.Ecosystem == "github" && registry.IsGitSHA(v.Version) {
			shas = append(shas, v)
		} else {
			normal = append(normal, v)
		}
	}

	rows := make([]store.VersionPublished, 0, len(versions))
	if len(normal) > 0 {
		names := make([]string, 0, len(normal))
		for _, v := range normal {
			names = append(names, v.Version)
		}
		dates, err := s.Resolver.Published(ctx, hc, active, pkg, names)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		now := s.now()
		var rl *registry.RateLimitError
		if errors.As(err, &rl) {
			recordRateLimit(limited, rl, active)
		}
		for _, v := range normal {
			row := store.VersionPublished{PackageVersion: v, FetchedAt: now, ExpiresAt: now.Add(validity(regs, ""))}
			if at, ok := dates[v.Version]; ok {
				row.PublishedAt = &at
			} else if rl != nil {
				row.Error, row.ExpiresAt = truncate(rl.Error(), 500), rl.ResetAt
			} else if err != nil {
				row.Error, row.ExpiresAt = truncate(err.Error(), 500), now.Add(retryAfter)
			}
			rows = append(rows, row)
		}
	}

	for _, v := range shas {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		curActive, curSkip := filterNotLimited(eligible, limited)
		now := s.now()
		row := store.VersionPublished{PackageVersion: v, FetchedAt: now, ExpiresAt: now.Add(validity(regs, ""))}
		if len(eligible) > 0 && len(curActive) == 0 {
			row.Error, row.ExpiresAt = truncate(curSkip.Error(), 500), curSkip.ResetAt
			rows = append(rows, row)
			continue
		}
		ref, err := s.Resolver.ResolveGitHubRef(ctx, hc, curActive, pkg, v.Version, latest.LatestVersion, latest.LatestCommit)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		now = s.now()
		row.FetchedAt = now
		row.ResolvedTag = ref.ResolvedTag
		row.CompareStatus = ref.CompareStatus
		row.BehindBy = ref.BehindBy
		row.PublishedAt = ref.PublishedAt
		if err == nil && latest.LatestVersion != "" && ref.CompareStatus != "" {
			row.ComparedAgainst = registry.CompareKey(latest.LatestVersion, latest.LatestCommit)
		}
		var rl *registry.RateLimitError
		if errors.As(err, &rl) {
			recordRateLimit(limited, rl, curActive)
			row.Error, row.ExpiresAt = truncate(rl.Error(), 500), rl.ResetAt
		} else if err != nil {
			row.Error, row.ExpiresAt = truncate(err.Error(), 500), now.Add(retryAfter)
		}
		rows = append(rows, row)
	}

	if err := s.Store.SaveVersionsPublished(ctx, tenantID, rows); err != nil {
		return fmt.Errorf("saving the dates of %s: %w", versions[0].PurlBase, err)
	}
	return nil
}

func filterNotLimited(regs []registry.Registry, limited map[string]*registry.RateLimitError) ([]registry.Registry, *registry.RateLimitError) {
	if len(limited) == 0 {
		return regs, nil
	}
	var out []registry.Registry
	var earliest *registry.RateLimitError
	for _, r := range regs {
		if rl, ok := limited[r.Key]; ok {
			if earliest == nil || rl.ResetAt.Before(earliest.ResetAt) {
				earliest = rl
			}
			continue
		}
		out = append(out, r)
	}
	return out, earliest
}

func recordRateLimit(limited map[string]*registry.RateLimitError, rl *registry.RateLimitError, active []registry.Registry) {
	if rl.Registry != "" {
		limited[rl.Registry] = rl
		return
	}
	for _, r := range active {
		limited[r.Key] = rl
	}
}

func (s *Sweeper) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// validity is the cache validity of the registry that answered; with none, the shortest one declared.
func validity(regs []registry.Registry, key string) time.Duration {
	shortest := time.Duration(0)
	for _, r := range regs {
		if r.Key == key && r.CacheValidity > 0 {
			return r.CacheValidity
		}
		if r.CacheValidity > 0 && (shortest == 0 || r.CacheValidity < shortest) {
			shortest = r.CacheValidity
		}
	}
	if shortest == 0 {
		return 24 * time.Hour
	}
	return shortest
}

// hasOther reports whether a joined error holds an error other than ErrNotFound (a registry that failed).
func hasOther(err error) bool {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range j.Unwrap() {
			if !errors.Is(e, registry.ErrNotFound) {
				return true
			}
		}
		return false
	}
	return !errors.Is(err, registry.ErrNotFound)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// Run sweeps every tenant every interval while ctx lives. With a pool, an advisory lock keeps one replica sweeping.
func Run(ctx context.Context, s *Sweeper, pool *pgxpool.Pool, interval time.Duration) {
	task := schedule.Task{ID: schedule.PackageVersions, Lock: 0x52414d50_504b4721, Every: interval, Pool: pool, Log: s.Log} // "RAMPPKG!"
	task.Loop(ctx, func(ctx context.Context) {
		tenants, err := s.Store.ListTenantIDs(ctx)
		if err != nil {
			s.Log.Warn("package registry sweep: listing tenants failed", "error", err)
			schedule.Fail(ctx, err)
			return
		}
		for _, t := range tenants {
			n, err := s.Tenant(ctx, t)
			if err != nil {
				s.Log.Warn("package registry sweep failed", "tenant", t, "error", err)
				schedule.FailFor(ctx, t, err)
				continue
			}
			if n > 0 {
				s.Log.Info("package registry sweep", "tenant", t, "packages", n)
			}
		}
	})
}
