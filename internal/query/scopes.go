package query

import (
	"context"
	"net/http"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// scopeOf loads what the caller holds: the role in the tenant, and what their bindings add to it (docs/16 D48, D213, D234).
func (a *API) scopeOf(ctx context.Context, tenantID uuid.UUID, user *auth.ContextUser) auth.Scope {
	var path func(uuid.UUID) string
	if a.store != nil {
		path = func(appID uuid.UUID) string {
			app, err := a.store.GetApplication(ctx, tenantID, appID)
			if err != nil || app == nil {
				return ""
			}
			return app.HierarchyPath
		}
	}
	return auth.LoadScope(ctx, a.store, user, path)
}

// refuse says which permission is missing, and the lowest built-in role that has it.
func refuse(w http.ResponseWriter, need domain.Permissions, where string) {
	problem(w, http.StatusForbidden, "forbidden", "Your role does not allow this"+where+": it needs "+need.String()+", which the role "+need.NeededRole()+" has")
}

// requireAny authenticates, and lets the caller through when they hold one of the permissions somewhere, on the tenant or on
// any one application. The caller then checks the application with scope.Allows.
func (a *API) requireAny(w http.ResponseWriter, r *http.Request, need ...domain.Permissions) (uuid.UUID, *auth.ContextUser, auth.Scope, bool) {
	tenantID, user, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return uuid.Nil, nil, auth.Scope{}, false
	}
	sc := a.scopeOf(r.Context(), tenantID, user)
	held := sc.Anywhere().Permissions
	for _, p := range need {
		if held.Has(p) {
			return tenantID, user, sc, true
		}
	}
	refuse(w, need[0], "")
	return uuid.Nil, nil, auth.Scope{}, false
}

// allowFor is the check triageOne makes once it knows the finding's application.
func allowFor(s auth.Scope, need domain.Permissions) func(uuid.UUID) bool {
	return func(app uuid.UUID) bool { return s.Allows(app, need) }
}
