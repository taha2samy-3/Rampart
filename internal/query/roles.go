package query

import (
	"net/http"

	"rampart/internal/domain"
)

// RoleItem is a role a binding can name (D234).
type RoleItem struct {
	// Role is what a binding says: viewer, or custom:<name>.
	Role        string `json:"role"`
	DisplayName string `json:"display_name,omitempty"`
	Description string `json:"description,omitempty"`
	Custom      bool   `json:"custom"`
	// Extends is the built-in role under a custom one.
	Extends string `json:"extends,omitempty"`
	// Permissions is everything the role allows, what it takes from the role it extends included.
	Permissions []string `json:"permissions"`
	// Resource is the CustomRole, <namespace>/<name>.
	Resource string `json:"resource,omitempty"`
	// Problem says why the role gives nothing, when it does not.
	Problem string `json:"problem,omitempty"`
	// Error is why the last change of the resource was refused. What it said before stays in force.
	Error string `json:"error,omitempty"`
}

// handleListRoles handles GET /api/v1/roles: the built-in roles, the CustomRoles of the tenant, and every permission with what
// it allows.
func (a *API) handleListRoles(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	items := make([]RoleItem, 0, len(domain.BuiltinRoles))
	for _, role := range domain.BuiltinRoles {
		items = append(items, RoleItem{Role: role, Permissions: domain.PermissionsOfRole(role).Names()})
	}
	if st, ok := a.store.(PolicyObjectReader); ok {
		stored, err := st.ListPoliciesByKind(r.Context(), tenantID, domain.CustomRoleKind)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Could not list the custom roles")
			return
		}
		items = append(items, customRoleItems(stored)...)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "permissions": domain.PermissionCatalogue()})
}

func customRoleItems(stored []domain.StoredPolicyObject) []RoleItem {
	inForce := make([]domain.StoredCustomRole, 0, len(stored))
	for _, p := range stored {
		if p.InForce {
			inForce = append(inForce, domain.StoredCustomRole{Namespace: p.Namespace, Name: p.Name, Spec: p.Spec})
		}
	}
	roles := domain.CustomRolesOf(inForce)
	out := make([]RoleItem, 0, len(stored))
	for _, p := range stored {
		it := RoleItem{Role: domain.CustomRolePrefix + p.Name, Custom: true, Resource: p.Namespace + "/" + p.Name, Error: p.Error, Permissions: []string{}}
		_, set, problem := roles.Resolve(it.Role)
		it.Problem = problem
		if spec, err := domain.ParseCustomRoleSpec(p.Spec); err == nil {
			it.DisplayName, it.Description, it.Extends = spec.DisplayName, spec.Description, spec.Base()
		}
		if problem == "" {
			it.Permissions = set.Names()
		}
		out = append(out, it)
	}
	return out
}
