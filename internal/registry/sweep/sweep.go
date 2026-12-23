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
	"rampart/internal/store"
)

// Store is what the sweep reads and writes, as the system role.
type Store interface {
	ListTenantIDs(ctx context.Context) ([]uuid.UUID, error)
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	StalePackages(ctx context.Context, tenantID uuid.UUID, purlTypes []string, now time.Time, limit int) ([]string, error)
	SavePackageLatest(ctx context.Context, tenantID uuid.UUID, p store.PackageLatest) error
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
		r := registry.Registry{Key: key, Ecosystem: spec.Ecosystem, URL: spec.URL, Order: spec.ResolutionOrder,
			Internal: spec.Internal, Packages: spec.Packages, CacheValidity: validity, RateLimitPerMinute: spec.RateLimitPerMinute}
		if spec.HasCredentials() {
			if s.Secrets == nil {
				s.Log.Warn("package registry skipped: no secret storage", "registry", key)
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
				s.Log.Warn("package registry skipped: its credentials are not synced yet", "registry", key, "tenant", tenantID)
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
		l, rerr := s.Resolver.ResolveWith(ctx, hc, asked, pkg)
		now = s.now()
		switch {
		case rerr == nil:
			row.LatestVersion, row.PublishedAt, row.Registry, row.FetchedAt = l.Version, l.Published, l.Registry, now
			row.ExpiresAt = now.Add(validity(regs, l.Registry))
		case errors.Is(rerr, context.Canceled) || errors.Is(rerr, context.DeadlineExceeded):
			return 0, rerr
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
	for from := 0; from < len(versions); {
		to := from + 1
		for to < len(versions) && versions[to].PurlBase == versions[from].PurlBase {
			to++
		}
		asked := regs
		if internalPkg.Internal(domain.SBOMComponent{PurlBase: versions[from].PurlBase}) {
			asked = internalRegs
		}
		if err := s.published(ctx, tenantID, hc, regs, asked, versions[from:to]); err != nil {
			return len(stale) + from, err
		}
		from = to
	}
	return len(stale) + len(versions), nil
}

// published asks when the versions of one package were published (D222).
func (s *Sweeper) published(ctx context.Context, tenantID uuid.UUID, hc *http.Client, regs, asked []registry.Registry, versions []store.PackageVersion) error {
	pkg, ok := registry.PackageOfPurl(versions[0].PurlBase)
	if !ok {
		return nil
	}
	names := make([]string, 0, len(versions))
	for _, v := range versions {
		names = append(names, v.Version)
	}
	dates, err := s.Resolver.Published(ctx, hc, asked, pkg, names)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	now := s.now()
	rows := make([]store.VersionPublished, 0, len(versions))
	for _, v := range versions {
		row := store.VersionPublished{PackageVersion: v, FetchedAt: now, ExpiresAt: now.Add(validity(regs, ""))}
		if at, ok := dates[v.Version]; ok {
			row.PublishedAt = &at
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
	const lockKey = int64(0x52414d50_504b4721) // "RAMPPKG!"
	round := func() {
		if pool != nil {
			conn, err := pool.Acquire(ctx)
			if err != nil {
				return
			}
			defer conn.Release()
			var got bool
			if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, lockKey).Scan(&got); err != nil || !got {
				return
			}
			defer func() { _, _ = conn.Exec(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, lockKey) }()
		}
		tenants, err := s.Store.ListTenantIDs(ctx)
		if err != nil {
			s.Log.Warn("package registry sweep: listing tenants failed", "error", err)
			return
		}
		for _, t := range tenants {
			n, err := s.Tenant(ctx, t)
			if err != nil {
				s.Log.Warn("package registry sweep failed", "tenant", t, "error", err)
				continue
			}
			if n > 0 {
				s.Log.Info("package registry sweep", "tenant", t, "packages", n)
			}
		}
	}
	round()
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			round()
		}
	}
}
