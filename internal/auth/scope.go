package auth

import (
	"context"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/telemetry"
)

var lastBindingErrLog atomic.Int64

// Permissions is what the role of the caller allows (D234).
func (r Role) Permissions() domain.Permissions { return domain.PermissionsOfRole(string(r)) }

// Grant is what a caller holds in one place: what they may do there, and the highest built-in role among what gave it, which
// is only shown.
type Grant struct {
	Role        Role
	Permissions domain.Permissions
}

// GrantOf is what a built-in role gives.
func GrantOf(r Role) Grant { return Grant{Role: r, Permissions: r.Permissions()} }

// With adds up two grants: roles only ever add (D48).
func (g Grant) With(o Grant) Grant {
	if o.Role.Rank() > g.Role.Rank() {
		g.Role = o.Role
	}
	g.Permissions |= o.Permissions
	return g
}

// Scope is what a caller holds on the tenant, on applications and on nodes of the hierarchy (D48, D213).
type Scope struct {
	Tenant      Grant
	Apps        map[uuid.UUID]Grant
	Hierarchies map[string]Grant
	// AppPath is where an application is in the hierarchy.
	AppPath func(uuid.UUID) string
}

// On is what the caller holds on an application.
func (s Scope) On(app uuid.UUID) Grant {
	best := s.Tenant.With(s.Apps[app])
	if len(s.Hierarchies) > 0 && s.AppPath != nil {
		if path := s.AppPath(app); path != "" {
			for node, g := range s.Hierarchies {
				if under(path, node) {
					best = best.With(g)
				}
			}
		}
	}
	return best
}

// Anywhere is everything the caller holds in any place. An endpoint uses it as its door; the decision on a particular
// application is checked where the application is known.
func (s Scope) Anywhere() Grant {
	best := s.Tenant
	for _, g := range s.Apps {
		best = best.With(g)
	}
	for _, g := range s.Hierarchies {
		best = best.With(g)
	}
	return best
}

// Allows says whether the caller may do p on an application.
func (s Scope) Allows(app uuid.UUID, p domain.Permissions) bool { return s.On(app).Permissions.Has(p) }

// AllowsTenant says whether the caller may do p on the whole tenant.
func (s Scope) AllowsTenant(p domain.Permissions) bool { return s.Tenant.Permissions.Has(p) }

// OnHierarchy is what the caller holds on a node of the hierarchy.
func (s Scope) OnHierarchy(path string) Grant {
	best := s.Tenant
	for node, g := range s.Hierarchies {
		if under(path, node) {
			best = best.With(g)
		}
	}
	return best
}

func under(path, node string) bool { return path == node || strings.HasPrefix(path, node+".") }

// Bindings gives the roles a caller has beyond that of the tenant.
type Bindings interface {
	BindingsFor(ctx context.Context, tenantID uuid.UUID, who domain.BindingCaller) ([]domain.AccessBinding, error)
}

// LoadScope adds the caller's bindings to their tenant role. A store without bindings (the in-memory one) gives the tenant
// role alone, and so does one that cannot be read: a failure takes rights away and never gives any.
func LoadScope(ctx context.Context, st any, user *ContextUser, appPath func(uuid.UUID) string) Scope {
	sc := Scope{Tenant: GrantOf(user.Role), Apps: map[uuid.UUID]Grant{}, Hierarchies: map[string]Grant{}, AppPath: appPath}
	bs, ok := st.(Bindings)
	if !ok || user.Role == RoleIngest { // a CI token does one thing (D80): no binding widens it
		return sc
	}
	list, err := bs.BindingsFor(ctx, user.TenantID, user.BindingCaller())
	if err != nil {
		now := time.Now().UnixNano()
		prev := lastBindingErrLog.Load()
		if now-prev >= int64(10*time.Second) && lastBindingErrLog.CompareAndSwap(prev, now) {
			slog.WarnContext(ctx, "access bindings lookup failed; falling back to tenant role",
				"tenant", user.TenantID, "request_id", telemetry.RequestID(ctx), "err", err)
		}
		return sc
	}
	for _, b := range list {
		role, ok := ParseRole(b.BaseRole())
		if !ok {
			continue
		}
		g := Grant{Role: role, Permissions: b.Permissions}
		if string(role) == b.Role {
			g = GrantOf(role) // a built-in role is what its name says, whoever read the binding
		}
		switch {
		case b.TenantScope:
			sc.Tenant = sc.Tenant.With(g)
		case b.HierarchyPath != "":
			sc.Hierarchies[b.HierarchyPath] = sc.Hierarchies[b.HierarchyPath].With(g)
		case b.ApplicationID != uuid.Nil:
			sc.Apps[b.ApplicationID] = sc.Apps[b.ApplicationID].With(g)
		}
	}
	return sc
}
