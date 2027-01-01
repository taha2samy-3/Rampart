package query

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
	"rampart/internal/query/grammar"
	"rampart/internal/store"
)

// --- Saved Views Handlers (docs/21 §6.2) ---

type createViewRequest struct {
	Name  string `json:"name"`
	Query string `json:"query"`
	Sort  string `json:"sort,omitempty"`
	Scope string `json:"scope,omitempty"` // tenant | user
}

func (a *API) handleListViews(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		writeJSONProblem(w, http.StatusUnauthorized, "https://rampart.aspm.dev/problems/unauthorized", "Authentication required")
		return
	}

	owner := a.callerEmail(r)
	views, err := a.store.ListSavedViews(r.Context(), tenantID, owner)
	if err != nil {
		internalProblem(w, r, "The saved views could not be read", err)
		return
	}
	if views == nil {
		views = []domain.SavedView{}
	}

	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, map[string]any{"views": views})
}

func (a *API) handleCreateView(w http.ResponseWriter, r *http.Request) {
	tenantID, err := a.resolveTenant(r)
	if err != nil {
		writeJSONProblem(w, http.StatusUnauthorized, "https://rampart.aspm.dev/problems/unauthorized", "Authentication required")
		return
	}

	var req createViewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONProblem(w, http.StatusBadRequest, "https://rampart.aspm.dev/problems/bad-request", "Invalid request payload")
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	req.Query = strings.TrimSpace(req.Query)
	if req.Name == "" || req.Query == "" {
		writeJSONProblem(w, http.StatusBadRequest, "https://rampart.aspm.dev/problems/validation", "Name and query are required")
		return
	}
	if len([]rune(req.Name)) > 255 {
		writeJSONProblem(w, http.StatusBadRequest, "https://rampart.aspm.dev/problems/validation", "View name cannot exceed 255 characters")
		return
	}

	// Validate query syntax through the grammar (D59)
	if _, err := grammar.Parse(req.Query); err != nil {
		writeJSONProblem(w, http.StatusBadRequest, "https://rampart.aspm.dev/problems/validation", fmt.Sprintf("Invalid query grammar: %v", err))
		return
	}

	owner := a.callerEmail(r)
	scope := req.Scope
	if scope != "user" {
		scope = "tenant"
	} else if owner == "" {
		writeJSONProblem(w, http.StatusBadRequest, "https://rampart.aspm.dev/problems/validation", "Personal saved views require a caller email")
		return
	}

	view := &domain.SavedView{
		ID:       uuid.New(),
		TenantID: tenantID,
		Owner:    owner,
		Name:     req.Name,
		Query:    req.Query,
		Sort:     req.Sort,
		Scope:    scope,
	}

	if err := a.store.CreateSavedView(r.Context(), view); err != nil {
		internalProblem(w, r, "The view could not be saved", err)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = httpjson.Encode(w, view)
}

// handleDeleteView is DELETE /api/v1/views/{id}. Whoever saved a view deletes it. One that everybody sees can also be deleted by an
// administrator; one that somebody saved for themselves is not there for anybody else (D278).
func (a *API) handleDeleteView(w http.ResponseWriter, r *http.Request) {
	tenantID, user, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}

	idStr := r.PathValue("id")
	viewID, err := uuid.Parse(idStr)
	if err != nil {
		writeJSONProblem(w, http.StatusBadRequest, "https://rampart.aspm.dev/problems/bad-request", "Invalid view ID")
		return
	}

	view, err := a.store.GetSavedView(r.Context(), tenantID, viewID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalProblem(w, r, "The view could not be read", err)
		return
	}
	mine := view != nil && view.Owner != "" && strings.EqualFold(view.Owner, meOf(user))
	if view == nil || (view.Scope == "user" && !mine) {
		problem(w, http.StatusNotFound, "not-found", "Saved view not found")
		return
	}
	if !mine && !user.Role.Permissions().Has(domain.PermAdminister) {
		problem(w, http.StatusForbidden, "forbidden", "Only the person who saved this view, or an administrator, can delete it")
		return
	}
	if err := a.store.DeleteSavedView(r.Context(), tenantID, viewID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeJSONProblem(w, http.StatusNotFound, "https://rampart.aspm.dev/problems/not-found", "Saved view not found")
			return
		}
		internalProblem(w, r, "The view could not be deleted", err)
		return
	}

	w.WriteHeader(http.StatusNoContent)
}

// --- Finding Groups Handlers (docs/21 §6.1; docs/16 D90) ---
//
// Who may do what (docs/07, docs/23 C8):
//   - read: viewer;
//   - create, change or delete: maintainer on the group's application, or admin for a tenant-wide group (no application);
//   - add a finding: triager on that finding's application, and the finding must belong to the group's application;
//   - remove a finding: triager on its application (a finding that is gone needs the group's own role);
//   - open the group's ticket: maintainer on every application in the group.

type createGroupRequest struct {
	Name          string     `json:"name"`
	Description   string     `json:"description,omitempty"`
	ApplicationID *uuid.UUID `json:"application_id,omitempty"`
	// Owner leads it; the caller when it is left out. DueOn makes it a campaign (D240).
	Owner   string `json:"owner,omitempty"`
	DueOn   string `json:"due_on,omitempty"`
	Contact string `json:"contact,omitempty"`
	// Its first findings: named, or the open ones that a filter matches now.
	FindingIDs []uuid.UUID `json:"finding_ids,omitempty"`
	Q          string      `json:"q,omitempty"`
}

type groupMembersRequest struct {
	FindingIDs []uuid.UUID `json:"finding_ids,omitempty"`
	// Q adds the open findings that match it (POST only).
	Q string `json:"q,omitempty"`
}

// maxGroupMembersPerCall bounds one add or remove call, so a request cannot make the server read without limit.
const maxGroupMembersPerCall = 500

// groupAllows checks a permission in the group's own scope: on its application, or, when it has none, as an administrator.
func groupAllows(scope auth.Scope, g *domain.FindingGroup, need domain.Permissions) bool {
	if g.ApplicationID == nil {
		return scope.AllowsTenant(domain.PermAdminister)
	}
	return scope.Allows(*g.ApplicationID, need)
}

func (a *API) handleListGroups(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	var groups []domain.FindingGroup
	var err error
	if of := r.URL.Query().Get("finding"); of != "" {
		id, perr := uuid.Parse(of)
		if perr != nil {
			problem(w, http.StatusBadRequest, "bad-request", "Invalid finding ID")
			return
		}
		groups, err = a.store.ListGroupsOfFinding(r.Context(), tenantID, id)
	} else {
		groups, err = a.store.ListFindingGroups(r.Context(), tenantID)
	}
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Listing the groups failed")
		return
	}
	if groups == nil {
		groups = []domain.FindingGroup{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, map[string]any{"groups": groups})
}

func (a *API) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermManageGroups)
	if !ok {
		return
	}
	var req createGroupRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "bad-request", "Invalid request payload")
		return
	}
	grp := &domain.FindingGroup{
		ID: uuid.New(), TenantID: tenantID, Name: strings.TrimSpace(req.Name), Description: strings.TrimSpace(req.Description),
		Owner: actorOf(user), ApplicationID: req.ApplicationID, DueOn: req.DueOn, Contact: strings.TrimSpace(req.Contact), Query: strings.TrimSpace(req.Q),
	}
	if o := strings.TrimSpace(req.Owner); o != "" {
		grp.Owner = o
	}
	patch := domain.GroupPatch{Name: &grp.Name, Description: &grp.Description, Contact: &grp.Contact, DueOn: &grp.DueOn}
	if req.Owner != "" {
		patch.Owner = &grp.Owner
	}
	if !a.checkGroup(w, r, tenantID, patch) {
		return
	}
	var ids []uuid.UUID
	var apps map[uuid.UUID]uuid.UUID
	if len(req.FindingIDs) > 0 || grp.Query != "" {
		if ids, ok = a.pickFindings(w, r, tenantID, req.FindingIDs, grp.Query); !ok {
			return
		}
		var err error
		if apps, err = a.store.ApplicationsOfFindings(r.Context(), tenantID, ids); err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Reading the findings failed")
			return
		}
		if grp.ApplicationID == nil {
			grp.ApplicationID = onlyApplication(apps)
		}
		if strings.Contains(strings.ToLower(grp.Query), "owner:me") {
			grp.Query = "" // "me" is another person when somebody else asks for what is new
		}
	}
	if !groupAllows(scope, grp, domain.PermManageGroups) {
		if grp.ApplicationID == nil {
			problem(w, http.StatusForbidden, "forbidden", "A group of several applications, or of none, is tenant-wide and needs admin")
		} else {
			problem(w, http.StatusForbidden, "forbidden", "Creating a group needs maintainer on its application")
		}
		return
	}
	if grp.ApplicationID != nil {
		if app, err := a.store.GetApplication(r.Context(), tenantID, *grp.ApplicationID); err != nil || app == nil {
			problem(w, http.StatusUnprocessableEntity, "validation", "No such application")
			return
		}
	}
	if !a.mayJoinFrom(w, scope, grp, ids, apps) {
		return
	}
	if err := a.store.CreateFindingGroup(r.Context(), grp, ids...); err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Creating the group failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if made, err := a.store.GetFindingGroup(r.Context(), tenantID, grp.ID); err == nil {
		grp = made
	}
	w.WriteHeader(http.StatusCreated)
	_ = httpjson.Encode(w, grp)
}

// onlyApplication is the application that all the findings belong to, or nil when they are of several.
func onlyApplication(apps map[uuid.UUID]uuid.UUID) *uuid.UUID {
	var one *uuid.UUID
	for _, app := range apps {
		if one != nil && *one != app {
			return nil
		}
		one = &app
	}
	return one
}

// checkGroup checks what a person writes about a group, answering 400 itself.
func (a *API) checkGroup(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, p domain.GroupPatch) bool {
	bad := func(msg string) bool { problem(w, http.StatusBadRequest, "validation", msg); return false }
	switch {
	case p.Name != nil && *p.Name == "":
		return bad("Group name is required")
	case p.Name != nil && len([]rune(*p.Name)) > 255:
		return bad("Group name cannot exceed 255 characters")
	case p.Description != nil && len([]rune(*p.Description)) > 2000:
		return bad("The description cannot exceed 2000 characters")
	}
	if p.DueOn != nil && *p.DueOn != "" {
		day, err := time.Parse(time.DateOnly, *p.DueOn)
		if err != nil {
			return bad("due_on must be a date, such as 2027-01-31")
		}
		if today := time.Now().UTC().Truncate(24 * time.Hour); day.Before(today) || day.After(today.AddDate(5, 0, 0)) {
			return bad("due_on must be today or later, and within five years")
		}
	}
	if p.Contact != nil && *p.Contact != "" { // it becomes a link that others follow
		u, err := url.Parse(*p.Contact)
		if err != nil || len(*p.Contact) > 500 || (u.Scheme != "https" && u.Scheme != "http" || u.Host == "") && (u.Scheme != "mailto" || u.Opaque == "") {
			return bad("contact must be an http, https or mailto link")
		}
	}
	if p.Owner != nil && *p.Owner != "" {
		email := strings.TrimPrefix(*p.Owner, "user:")
		ok, err := a.isMember(r.Context(), tenantID, email)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Looking for the owner failed")
			return false
		}
		if !ok {
			return bad("the owner must be a member of this tenant: " + email + " is not")
		}
		*p.Owner = domain.NotificationRecipient(email) // as actorOf names a person
	}
	return true
}

// handleUpdateGroup changes the details of a group, and closes it or opens it again (D240).
func (a *API) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermManageGroups)
	if !ok {
		return
	}
	grp, ok := a.loadGroup(w, r, tenantID)
	if !ok {
		return
	}
	if !groupAllows(scope, grp, domain.PermManageGroups) {
		problem(w, http.StatusForbidden, "forbidden", "Changing this group needs maintainer on its application (admin for a tenant-wide group)")
		return
	}
	var p domain.GroupPatch
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		problem(w, http.StatusBadRequest, "bad-request", "Invalid request payload")
		return
	}
	for _, text := range []*string{p.Name, p.Description, p.Owner, p.Contact} {
		if text != nil {
			*text = strings.TrimSpace(*text)
		}
	}
	if p.DueOn != nil && *p.DueOn == grp.DueOn {
		p.DueOn = nil // a form sends all it has, also a date that has passed
	}
	if p.Owner != nil && strings.EqualFold(strings.TrimPrefix(*p.Owner, "user:"), strings.TrimPrefix(grp.Owner, "user:")) {
		p.Owner = nil
	}
	if !a.checkGroup(w, r, tenantID, p) {
		return
	}
	p.By = actorOf(user)
	if err := a.store.UpdateFindingGroup(r.Context(), tenantID, grp.ID, p); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			problem(w, http.StatusNotFound, "not-found", "Group not found")
			return
		}
		problem(w, http.StatusInternalServerError, "internal", "Changing the group failed")
		return
	}
	if grp, ok = a.loadGroup(w, r, tenantID); !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, grp)
}

// loadGroup reads the group named in the path, answering 400 or 404 itself.
func (a *API) loadGroup(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) (*domain.FindingGroup, bool) {
	groupID, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusBadRequest, "bad-request", "Invalid group ID")
		return nil, false
	}
	grp, err := a.store.GetFindingGroup(r.Context(), tenantID, groupID)
	if errors.Is(err, store.ErrNotFound) || (err == nil && grp == nil) {
		problem(w, http.StatusNotFound, "not-found", "Group not found")
		return nil, false
	}
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Reading the group failed")
		return nil, false
	}
	return grp, true
}

// GroupResponse is a group with its findings and how far each application is.
type GroupResponse struct {
	Group        domain.FindingGroup       `json:"group"`
	FindingIDs   []uuid.UUID               `json:"finding_ids"`
	Applications []domain.GroupApplication `json:"applications"`
}

func (a *API) handleGetGroup(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	grp, ok := a.loadGroup(w, r, tenantID)
	if !ok {
		return
	}
	findings, err := a.store.ListGroupFindings(r.Context(), tenantID, grp.ID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Reading the group's findings failed")
		return
	}
	if findings == nil {
		findings = []uuid.UUID{}
	}
	apps, err := a.store.GroupProgressByApplication(r.Context(), tenantID, grp.ID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Reading how far the applications are failed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, GroupResponse{Group: *grp, FindingIDs: findings, Applications: apps})
}

func (a *API) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	tenantID, _, scope, ok := a.requireAny(w, r, domain.PermManageGroups)
	if !ok {
		return
	}
	grp, ok := a.loadGroup(w, r, tenantID)
	if !ok {
		return
	}
	if !groupAllows(scope, grp, domain.PermManageGroups) {
		problem(w, http.StatusForbidden, "forbidden", "Deleting this group needs maintainer on its application (admin for a tenant-wide group)")
		return
	}
	if err := a.store.DeleteFindingGroup(r.Context(), tenantID, grp.ID); err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Deleting the group failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// readMembers reads which findings an add or remove call is about: ids, or for an add also a filter.
func (a *API) readMembers(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, filter bool) ([]uuid.UUID, bool) {
	var req groupMembersRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil || len(req.FindingIDs) == 0 && (!filter || strings.TrimSpace(req.Q) == "") {
		problem(w, http.StatusBadRequest, "bad-request", "Invalid finding_ids array")
		return nil, false
	}
	return a.pickFindings(w, r, tenantID, req.FindingIDs, req.Q)
}

// pickFindings gives the findings a group is made of: those named, each once, or the open ones that a filter matches (D240).
func (a *API) pickFindings(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, named []uuid.UUID, q string) ([]uuid.UUID, bool) {
	if len(named) > 0 && q != "" {
		problem(w, http.StatusBadRequest, "validation", "Give finding_ids or q, not both")
		return nil, false
	}
	if q == "" {
		seen := map[uuid.UUID]bool{}
		var ids []uuid.UUID
		for _, id := range named {
			if !seen[id] {
				seen[id] = true
				ids = append(ids, id)
			}
		}
		if len(ids) > maxGroupMembersPerCall {
			problem(w, http.StatusBadRequest, "validation", fmt.Sprintf("At most %d findings per call", maxGroupMembersPerCall))
			return nil, false
		}
		return ids, true
	}
	ids, err := a.matchIDs(r.Context(), tenantID, q+" is:open", a.callerEmail(r))
	var ge *grammarError
	switch {
	case errors.As(err, &ge):
		problem(w, http.StatusBadRequest, "validation", ge.msg)
	case err != nil:
		problem(w, http.StatusInternalServerError, "internal", "Looking for the findings failed")
	case len(ids) == 0:
		problem(w, http.StatusUnprocessableEntity, "validation", "No open finding matches the filter")
	case len(ids) > MaxBulk:
		problem(w, http.StatusUnprocessableEntity, "validation", fmt.Sprintf("More than %d open findings match. Narrow the filter; work of this size is better split.", MaxBulk))
	default:
		return ids, true
	}
	return nil, false
}

// mayJoin checks that each finding exists, belongs to the application of the group when it has one, and is one the caller may work on.
func (a *API) mayJoin(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, scope auth.Scope, grp *domain.FindingGroup, ids []uuid.UUID) ([]uuid.UUID, bool) {
	apps, err := a.store.ApplicationsOfFindings(r.Context(), tenantID, ids)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Reading the findings failed")
		return nil, false
	}
	return ids, a.mayJoinFrom(w, scope, grp, ids, apps)
}

func (a *API) mayJoinFrom(w http.ResponseWriter, scope auth.Scope, grp *domain.FindingGroup, ids []uuid.UUID, apps map[uuid.UUID]uuid.UUID) bool {
	for _, id := range ids {
		app, found := apps[id]
		switch {
		case !found:
			problem(w, http.StatusUnprocessableEntity, "validation", "No such finding: "+id.String())
		case grp.ApplicationID != nil && app != *grp.ApplicationID:
			problem(w, http.StatusUnprocessableEntity, "validation", "Finding "+id.String()+" belongs to another application than the group")
		case !scope.Allows(app, domain.PermTriage):
			problem(w, http.StatusForbidden, "forbidden", "Adding finding "+id.String()+" needs triager on its application")
		default:
			continue
		}
		return false
	}
	return true
}

func (a *API) handleAddGroupMembers(w http.ResponseWriter, r *http.Request) {
	tenantID, _, scope, ok := a.requireAny(w, r, domain.PermTriage)
	if !ok {
		return
	}
	grp, ok := a.loadGroup(w, r, tenantID)
	if !ok {
		return
	}
	ids, ok := a.readMembers(w, r, tenantID, true)
	if !ok {
		return
	}
	if ids, ok = a.mayJoin(w, r, tenantID, scope, grp, ids); !ok {
		return
	}
	if err := a.store.AddGroupMembers(r.Context(), tenantID, grp.ID, ids); err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Adding the findings failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) handleRemoveGroupMembers(w http.ResponseWriter, r *http.Request) {
	tenantID, _, scope, ok := a.requireAny(w, r, domain.PermTriage)
	if !ok {
		return
	}
	grp, ok := a.loadGroup(w, r, tenantID)
	if !ok {
		return
	}
	ids, ok := a.readMembers(w, r, tenantID, false)
	if !ok {
		return
	}
	for _, id := range ids {
		f, _, err := a.store.GetFinding(r.Context(), tenantID, id)
		allowed := false
		if err == nil && f != nil {
			allowed = scope.Allows(f.ApplicationID, domain.PermTriage)
		} else {
			allowed = groupAllows(scope, grp, domain.PermTriage)
		}
		if !allowed {
			problem(w, http.StatusForbidden, "forbidden", "Removing finding "+id.String()+" needs triager on its application")
			return
		}
	}
	if err := a.store.RemoveGroupMembers(r.Context(), tenantID, grp.ID, ids); err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Removing the findings failed")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleGroupTicket reserves one ticket for the whole group (doc 11, docs/23 C8). The ticket sweeper opens it on
// the tenant's tracker and links it to every member; nothing is sent to the tracker inside this request (D70).
func (a *API) handleGroupTicket(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermManageGroups)
	if !ok {
		return
	}
	grp, ok := a.loadGroup(w, r, tenantID)
	if !ok {
		return
	}
	apps, err := a.store.GroupMemberApplications(r.Context(), tenantID, grp.ID)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Reading the group's applications failed")
		return
	}
	if len(apps) == 0 {
		problem(w, http.StatusUnprocessableEntity, "validation", "The group has no findings to ticket")
		return
	}
	for _, app := range apps {
		if !scope.Allows(app, domain.PermManageGroups) {
			problem(w, http.StatusForbidden, "forbidden", "Opening a ticket for this group needs maintainer on every application in it")
			return
		}
	}
	reserved, err := a.store.RequestGroupTicket(r.Context(), tenantID, grp.ID, actorOf(user))
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Reserving the ticket failed")
		return
	}
	if !reserved {
		problem(w, http.StatusConflict, "conflict", "The group already has a ticket, or one is being opened")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = httpjson.Encode(w, map[string]any{"group_id": grp.ID, "ticket": map[string]string{"status": "reserved"}})
}

func writeJSONProblem(w http.ResponseWriter, status int, probType, title string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = httpjson.Encode(w, map[string]any{
		"type":   probType,
		"title":  title,
		"status": status,
	})
}
