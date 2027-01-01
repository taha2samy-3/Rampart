package query

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/store"
)

func (a *API) bindingStore(w http.ResponseWriter) (store.AccessBindings, bool) {
	bs, ok := a.store.(store.AccessBindings)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "Access bindings need PostgreSQL")
	}
	return bs, ok
}

// handleListBindings is GET /api/v1/access-bindings?application=: the bindings of the applications the caller
// owns (an admin owns them all).
func (a *API) handleListBindings(w http.ResponseWriter, r *http.Request) {
	tenantID, _, scope, ok := a.requireAny(w, r, domain.PermManageAccess)
	if !ok {
		return
	}
	bs, ok := a.bindingStore(w)
	if !ok {
		return
	}
	var app *uuid.UUID
	if s := r.URL.Query().Get("application"); s != "" {
		id, err := uuid.Parse(s)
		if err != nil {
			problem(w, http.StatusBadRequest, "validation", "application is not an application id")
			return
		}
		app = &id
	}
	all, err := bs.ListAccessBindings(r.Context(), tenantID, app)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to list access bindings")
		return
	}
	out := []domain.AccessBinding{}
	for _, b := range all {
		if heldAt(scope, &b).Has(domain.PermManageAccess) {
			out = append(out, b)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

// heldAt is what the caller holds in the place of a binding.
func heldAt(scope auth.Scope, b *domain.AccessBinding) domain.Permissions {
	switch {
	case b.TenantScope:
		return scope.Tenant.Permissions
	case b.HierarchyPath != "":
		return scope.OnHierarchy(b.HierarchyPath).Permissions
	case b.ApplicationID != uuid.Nil:
		return scope.On(b.ApplicationID).Permissions
	}
	return scope.Tenant.Permissions // a resource that names an application that is not there
}

// mayHandOut says whether someone who holds held may give or take away a role: nobody hands out more than they hold
// themselves, or a role that only manages access could make its holder an owner (D234).
func mayHandOut(held, role domain.Permissions) bool { return held&role == role }

// BindingBody is POST /api/v1/access-bindings.
type BindingBody struct {
	Subject       string `json:"subject"`
	SubjectKind   string `json:"subjectKind,omitempty"`
	IdP           string `json:"idp,omitempty"`
	Role          string `json:"role"`
	ApplicationID string `json:"applicationId,omitempty"`
	HierarchyPath string `json:"hierarchyPath,omitempty"`
	TenantScope   bool   `json:"tenantScope,omitempty"`
}

// handleCreateBinding gives a person or token a role on one application, hierarchy subtree, or tenant.
func (a *API) handleCreateBinding(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermManageAccess)
	if !ok {
		return
	}
	bs, ok := a.bindingStore(w)
	if !ok {
		return
	}
	var body BindingBody
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body) != nil {
		problem(w, http.StatusBadRequest, "validation", "Invalid JSON payload")
		return
	}
	subject := strings.TrimSpace(body.Subject)
	role := strings.TrimSpace(body.Role)
	if err := domain.ValidateBindingRole(role); err != nil {
		problem(w, http.StatusBadRequest, "validation", err.Error())
		return
	}
	roles, err := bs.CustomRoles(r.Context(), tenantID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the roles")
		return
	}
	_, gives, missing := roles.Resolve(role)
	if missing != "" {
		problem(w, http.StatusBadRequest, "validation", missing)
		return
	}
	body.SubjectKind = strings.ToLower(strings.TrimSpace(body.SubjectKind))
	if body.SubjectKind == "" {
		body.SubjectKind = domain.SubjectUser
	}
	if body.SubjectKind != domain.SubjectUser && body.SubjectKind != domain.SubjectGroup {
		problem(w, http.StatusBadRequest, "validation", "subjectKind is user or group")
		return
	}
	body.IdP = strings.TrimSpace(body.IdP)
	if err := domain.ValidateBindingSubject(body.SubjectKind, body.IdP, subject); err != nil {
		problem(w, http.StatusBadRequest, "validation", "subject is an e-mail address, a token subject, or the name of a group: "+err.Error())
		return
	}

	var b *domain.AccessBinding
	if body.TenantScope {
		if !scope.AllowsTenant(domain.PermAdminister) {
			problem(w, http.StatusForbidden, "forbidden", "Only a tenant administrator can grant tenant-wide roles")
			return
		}
		b = &domain.AccessBinding{
			Subject:     subject,
			SubjectKind: body.SubjectKind,
			IdP:         body.IdP,
			Role:        role,
			TenantScope: true,
			CreatedBy:   actorOf(user),
		}
	} else if body.HierarchyPath != "" {
		if role == string(auth.RoleAdmin) {
			problem(w, http.StatusBadRequest, "validation", "role is viewer, triager, maintainer or owner; admin belongs to the whole tenant")
			return
		}
		if err := domain.ValidateHierarchyScope(body.HierarchyPath); err != nil {
			problem(w, http.StatusBadRequest, "validation", "hierarchyPath: "+err.Error())
			return
		}
		if !scope.OnHierarchy(body.HierarchyPath).Permissions.Has(domain.PermManageAccess) {
			problem(w, http.StatusForbidden, "forbidden", "Only an owner of this hierarchy node or an admin can give access to it")
			return
		}
		b = &domain.AccessBinding{
			Subject:       subject,
			SubjectKind:   body.SubjectKind,
			IdP:           body.IdP,
			Role:          role,
			HierarchyPath: body.HierarchyPath,
			CreatedBy:     actorOf(user),
		}
	} else {
		app, aerr := uuid.Parse(body.ApplicationID)
		if aerr != nil {
			problem(w, http.StatusBadRequest, "validation", "applicationId is not an application id")
			return
		}
		if role == string(auth.RoleAdmin) {
			problem(w, http.StatusBadRequest, "validation", "role is viewer, triager, maintainer or owner; admin belongs to the whole tenant")
			return
		}
		if !scope.Allows(app, domain.PermManageAccess) {
			problem(w, http.StatusForbidden, "forbidden", "Only an owner of the application, or an admin, can give access to it")
			return
		}
		b = &domain.AccessBinding{
			Subject:       subject,
			SubjectKind:   body.SubjectKind,
			IdP:           body.IdP,
			Role:          role,
			ApplicationID: app,
			CreatedBy:     actorOf(user),
		}
	}

	held := heldAt(scope, b)
	if !mayHandOut(held, gives) {
		problem(w, http.StatusForbidden, "forbidden", "You cannot give more than you hold there yourself: "+(gives&^held).String())
		return
	}
	// A second binding for the same subject and place replaces the first, so replacing one is also taking it away.
	list, err := bs.ListAccessBindings(r.Context(), tenantID, nil)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the bindings that are there")
		return
	}
	for i := range list {
		have := &list[i]
		if have.Resource == "" && strings.EqualFold(have.Subject, b.Subject) && have.TenantScope == b.TenantScope && have.HierarchyPath == b.HierarchyPath &&
			have.ApplicationID == b.ApplicationID && !mayHandOut(held, have.Permissions) {
			problem(w, http.StatusForbidden, "forbidden", "The role this would replace is more than you hold there yourself")
			return
		}
	}

	errBindingUpgrade := errors.New("existing binding exceeds caller permissions")
	var upsertErr error
	if authz, ok := bs.(store.AccessBindingsAuthorized); ok {
		upsertErr = authz.UpsertAccessBindingIf(r.Context(), tenantID, b, func(have *domain.AccessBinding) error {
			if have != nil && !mayHandOut(held, have.Permissions) {
				return errBindingUpgrade
			}
			return nil
		})
	} else {
		upsertErr = bs.UpsertAccessBinding(r.Context(), tenantID, b)
	}
	if upsertErr != nil {
		if errors.Is(upsertErr, errBindingUpgrade) {
			problem(w, http.StatusForbidden, "forbidden", "The role this would replace is more than you hold there yourself")
			return
		}
		if errors.Is(upsertErr, store.ErrNotFound) {
			problem(w, http.StatusNotFound, "not-found", "Target not found")
			return
		}
		if errors.Is(upsertErr, store.ErrBindingTaken) {
			problem(w, http.StatusConflict, "conflict", "This name already has a binding here, for another kind of subject or another identity provider. Remove that one first.")
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "Failed to save the binding")
		return
	}
	if got, err := bs.GetAccessBinding(r.Context(), tenantID, b.ID); err == nil {
		b = got
	}
	writeJSON(w, http.StatusCreated, b)
}

// handleDeleteBinding removes a binding; the caller must own its scope.
func (a *API) handleDeleteBinding(w http.ResponseWriter, r *http.Request) {
	tenantID, _, scope, ok := a.requireAny(w, r, domain.PermManageAccess)
	if !ok {
		return
	}
	bs, ok := a.bindingStore(w)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Access binding not found")
		return
	}
	b, err := bs.GetAccessBinding(r.Context(), tenantID, id)
	if errors.Is(err, store.ErrNotFound) { // not a row: perhaps what a resource grants
		b, err = grantOfResource(r.Context(), bs, tenantID, id)
	}
	if err != nil {
		notFound(w, err, "Access binding not found")
		return
	}
	held := heldAt(scope, b)
	if !held.Has(domain.PermManageAccess) || b.TenantScope && !held.Has(domain.PermAdminister) {
		problem(w, http.StatusNotFound, "not-found", "Access binding not found")
		return
	}
	if b.Resource != "" {
		problem(w, http.StatusConflict, "managed", "This role comes from the resource "+b.Resource+" and is changed there")
		return
	}
	if !mayHandOut(held, b.Permissions) {
		problem(w, http.StatusForbidden, "forbidden", "You cannot take away more than you hold there yourself: "+(b.Permissions&^held).String())
		return
	}
	errDeleteDenied := errors.New("binding delete exceeds caller permissions")
	var delErr error
	if authz, ok := bs.(store.AccessBindingsAuthorized); ok {
		delErr = authz.DeleteAccessBindingIf(r.Context(), tenantID, id, func(cur *domain.AccessBinding) error {
			curHeld := heldAt(scope, cur)
			if !curHeld.Has(domain.PermManageAccess) || cur.TenantScope && !curHeld.Has(domain.PermAdminister) || !mayHandOut(curHeld, cur.Permissions) {
				return errDeleteDenied
			}
			return nil
		})
	} else {
		delErr = bs.DeleteAccessBinding(r.Context(), tenantID, id)
	}
	if delErr != nil {
		if errors.Is(delErr, errDeleteDenied) {
			problem(w, http.StatusForbidden, "forbidden", "You cannot take away more than you hold there yourself")
			return
		}
		if errors.Is(delErr, store.ErrNotFound) {
			problem(w, http.StatusNotFound, "not-found", "Access binding not found")
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "Failed to remove the binding")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// grantOfResource finds, by its id, what an AccessBinding or ClusterAccessBinding resource grants.
func grantOfResource(ctx context.Context, bs store.AccessBindings, tenantID, id uuid.UUID) (*domain.AccessBinding, error) {
	all, err := bs.ListAccessBindings(ctx, tenantID, nil)
	if err != nil {
		return nil, err
	}
	for i := range all {
		if all[i].ID == id && all[i].Resource != "" {
			return &all[i], nil
		}
	}
	return nil, store.ErrNotFound
}

// MyAccess is what the caller holds: on the tenant, and beyond it on applications and nodes of the hierarchy. The roles are
// the built-in ones, for people to read; what the server checks is the permissions (D234).
type MyAccess struct {
	Role                   auth.Role            `json:"role"`
	Permissions            []string             `json:"permissions"`
	Applications           map[string]auth.Role `json:"applications"`
	ApplicationPermissions map[string][]string  `json:"application_permissions"`
	Hierarchies            map[string]auth.Role `json:"hierarchies"`
	HierarchyPermissions   map[string][]string  `json:"hierarchy_permissions"`
}

// handleMyAccess is GET /api/v1/me/access, so that the UI offers a decision only where it will be accepted.
func (a *API) handleMyAccess(w http.ResponseWriter, r *http.Request) {
	tenantID, user, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	sc := a.scopeOf(r.Context(), tenantID, user)
	out := MyAccess{Role: sc.Tenant.Role, Permissions: sc.Tenant.Permissions.Names(), Applications: map[string]auth.Role{}, ApplicationPermissions: map[string][]string{},
		Hierarchies: map[string]auth.Role{}, HierarchyPermissions: map[string][]string{}}
	app := func(id uuid.UUID, g auth.Grant) {
		out.Applications[id.String()], out.ApplicationPermissions[id.String()] = g.Role, g.Permissions.Names()
	}
	for id, g := range sc.Apps {
		app(id, g)
	}
	nodes := make([]string, 0, len(sc.Hierarchies))
	for path, g := range sc.Hierarchies {
		out.Hierarchies[path], out.HierarchyPermissions[path] = g.Role, g.Permissions.Names()
		nodes = append(nodes, path)
	}
	// The applications under a node are named too, so a client needs no rule of its own to know where a role holds.
	if bs, ok := a.store.(store.AccessBindings); ok && len(nodes) > 0 {
		under, err := bs.ApplicationsUnder(r.Context(), tenantID, nodes)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Failed to read where your roles hold")
			return
		}
		for id, path := range under {
			sc.AppPath = func(uuid.UUID) string { return path }
			app(id, sc.On(id))
		}
	}
	writeJSON(w, http.StatusOK, out)
}
