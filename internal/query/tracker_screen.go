package query

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// The screen of a tracker (docs/58, D282): the container describes it, the web app draws it, and what is chosen on it is stored here.

const (
	trackerScreenTimeout = 25 * time.Second
	maxMappingRows       = 500
	maxSuggestions       = 25 // values asked about in one call
	suggestionsAtOnce    = 4  // calls to the platform at the same time
)

// SetTrackerOpener gives the API the trackers of the tenants, to draw their screens. Without it there are no screens.
func (a *API) SetTrackerOpener(o domain.TrackerOpener) { a.trackerOpener = o }

type trackerScreenRow struct {
	Source  string                 `json:"source"`
	Open    int                    `json:"open"`
	Mapping *domain.TrackerMapping `json:"mapping,omitempty"`
}

type trackerScreenKind struct {
	domain.TrackerMappingKind
	Rows []trackerScreenRow `json:"rows"`
	More bool               `json:"more"`
}

type trackerScreenResponse struct {
	Name      string              `json:"name"`
	Supported bool                `json:"supported"` // false: the container is older than the screens
	Place     string              `json:"place,omitempty"`
	Preview   bool                `json:"preview"`
	Kinds     []trackerScreenKind `json:"kinds"`
	Pages     []domain.ScreenPage `json:"pages"` // pages of the container's own
}

type trackerSuggestion struct {
	Source  string                 `json:"source"`
	Choices []domain.TrackerChoice `json:"choices"`
	More    bool                   `json:"more"`
	Error   string                 `json:"error,omitempty"`
}

// openTracker checks the caller and opens the tracker that the path names. The caller must call done.
func (a *API) openTracker(w http.ResponseWriter, r *http.Request) (ctx context.Context, done context.CancelFunc, t domain.ScreenTracker, tenantID uuid.UUID, user *auth.ContextUser, ok bool) {
	tenantID, user, ok = a.requireRole(w, r, domain.PermManageIntegrations)
	if !ok {
		return nil, nil, nil, tenantID, nil, false
	}
	if a.trackerOpener == nil {
		problem(w, http.StatusNotImplemented, "unsupported", "This server cannot open the screen of a tracker")
		return nil, nil, nil, tenantID, nil, false
	}
	ctx, done = context.WithTimeout(r.Context(), trackerScreenTimeout)
	t, err := a.trackerOpener.OpenTracker(ctx, tenantID, r.PathValue("name"))
	if err != nil && !errors.Is(err, domain.ErrTrackerCannot) {
		done()
		trackerProblem(w, err)
		return nil, nil, nil, tenantID, nil, false
	}
	return ctx, done, t, tenantID, user, true
}

// trackerProblem says what a tracker answered. 502: the platform or its container is what does not work.
func trackerProblem(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, domain.ErrNoSuchTracker):
		problem(w, http.StatusNotFound, "not-found", "No tracker of this tenant has this name")
	case errors.Is(err, domain.ErrTrackerCannot):
		problem(w, http.StatusNotImplemented, "unsupported", "The container of this tracker has no such operation. A newer version may have it")
	case errors.Is(err, context.DeadlineExceeded):
		problem(w, http.StatusGatewayTimeout, "tracker-failed", "The tracker gave no answer in time")
	default:
		msg := []rune(err.Error())
		if len(msg) > 300 {
			msg = append(msg[:299], '…')
		}
		problem(w, http.StatusBadGateway, "tracker-failed", string(msg))
	}
}

// handleTrackerScreen handles GET /api/v1/ticket-trackers/{name}/screen: what the container describes, with the values of Rampart in every
// table and what was chosen for them. The platform itself is not asked.
func (a *API) handleTrackerScreen(w http.ResponseWriter, r *http.Request) {
	ctx, done, t, tenantID, _, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	out := trackerScreenResponse{Name: r.PathValue("name"), Kinds: []trackerScreenKind{}, Pages: []domain.ScreenPage{}}
	if t == nil {
		writeJSON(w, http.StatusOK, out)
		return
	}
	screen, err := t.Describe(ctx)
	if errors.Is(err, domain.ErrTrackerCannot) {
		writeJSON(w, http.StatusOK, out)
		return
	}
	if err != nil {
		trackerProblem(w, err)
		return
	}
	out.Supported, out.Place, out.Preview = true, screen.Place, screen.Preview
	if screen.Pages != nil {
		out.Pages = screen.Pages
	}
	st, ok := a.store.(domain.TrackerMappings)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The screen of a tracker needs PostgreSQL")
		return
	}
	chosen, err := st.ListTrackerMappings(ctx, tenantID, out.Name)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Could not read what was chosen for this tracker")
		return
	}
	for _, k := range screen.Kinds {
		sources, err := st.TrackerSources(ctx, tenantID, k.Kind, maxMappingRows+1)
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal", "Could not read the values of Rampart")
			return
		}
		out.Kinds = append(out.Kinds, mappingTable(k, sources, chosen, t.ResourceMappings()))
	}
	writeJSON(w, http.StatusOK, out)
}

// mappingTable puts together the values that open findings have, and those that something was chosen for. The resource counts before the
// screen, as it does for a ticket.
func mappingTable(k domain.TrackerMappingKind, sources []domain.TrackerSource, chosen, named []domain.TrackerMapping) trackerScreenKind {
	out := trackerScreenKind{TrackerMappingKind: k, Rows: []trackerScreenRow{}, More: len(sources) > maxMappingRows}
	if out.More {
		sources = sources[:maxMappingRows]
	}
	at := map[string]int{}
	row := func(source string) *trackerScreenRow {
		key := domain.MappingKey(k.Kind, source)
		i, ok := at[key]
		if !ok {
			i = len(out.Rows)
			at[key] = i
			out.Rows = append(out.Rows, trackerScreenRow{Source: key})
		}
		return &out.Rows[i]
	}
	if k.Kind == domain.MapSeverity { // all of them, in their order
		for _, s := range domain.TicketBands(domain.SeverityLow) {
			row(s)
		}
	}
	for _, s := range sources {
		key := domain.MappingKey(k.Kind, s.Value)
		if _, known := at[key]; !known && k.Kind == domain.MapSeverity {
			continue // info: no ticket is asked for
		}
		row(s.Value).Open += s.Open
	}
	for _, list := range [][]domain.TrackerMapping{chosen, named} {
		for _, m := range list {
			if m.Kind == k.Kind {
				row(m.Source).Mapping = &m
			}
		}
	}
	return out
}

// handleTrackerLookup handles GET /api/v1/ticket-trackers/{name}/lookup: what can be chosen on the platform, live.
func (a *API) handleTrackerLookup(w http.ResponseWriter, r *http.Request) {
	ctx, done, t, _, _, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	q := r.URL.Query()
	kind, search := q.Get("kind"), strings.TrimSpace(q.Get("search"))
	if !domain.ScreenID(kind) || len(search) > domain.MaxMappingValue || strings.ContainsRune(search, 0) {
		problem(w, http.StatusBadRequest, "validation", "kind is one of "+strings.Join(domain.MappingKinds, ", ")+" or a kind that an action names, and search is a short text")
		return
	}
	if t == nil {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	choices, more, err := t.Lookup(ctx, kind, search, "", 50)
	if err != nil {
		trackerProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"choices": choices, "more": more})
}

type trackerSuggestRequest struct {
	Kind   string   `json:"kind"`
	Values []string `json:"values"`
}

// handleTrackerSuggestions handles POST /api/v1/ticket-trackers/{name}/suggestions: what the platform has for some values of Rampart. It
// changes nothing. It is a POST because the values are addresses of people, which do not belong in the log of a proxy.
func (a *API) handleTrackerSuggestions(w http.ResponseWriter, r *http.Request) {
	ctx, done, t, _, _, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	var req trackerSuggestRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil || !slices.Contains(domain.MappingKinds, req.Kind) ||
		len(req.Values) == 0 || len(req.Values) > maxSuggestions {
		problem(w, http.StatusBadRequest, "validation", "The body has a kind and from 1 to 25 values")
		return
	}
	for _, v := range req.Values {
		if err := domain.CheckMapping(domain.TrackerMapping{Kind: req.Kind, Source: domain.MappingKey(req.Kind, v)}); err != nil {
			problem(w, http.StatusBadRequest, "validation", err.Error())
			return
		}
	}
	if t == nil {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	out := make([]trackerSuggestion, len(req.Values))
	slots, all := make(chan struct{}, suggestionsAtOnce), sync.WaitGroup{}
	for i, v := range req.Values {
		all.Add(1)
		go func() {
			defer all.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			out[i] = trackerSuggestion{Source: v, Choices: []domain.TrackerChoice{}}
			choices, more, err := t.Lookup(ctx, req.Kind, "", v, 50)
			if err != nil {
				out[i].Error = err.Error()
				return
			}
			out[i].Choices, out[i].More = choices, more
		}()
	}
	all.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"items": out})
}

type trackerMappingRequest struct {
	Kind       string  `json:"kind"`
	Source     string  `json:"source"`
	Target     *string `json:"target"` // null takes the decision back, and empty chooses none
	TargetName string  `json:"target_name"`
}

// handleSetTrackerMapping handles PUT /api/v1/ticket-trackers/{name}/mappings: one value gets its counterpart, or loses it.
func (a *API) handleSetTrackerMapping(w http.ResponseWriter, r *http.Request) {
	_, done, t, tenantID, user, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	st, ok := a.store.(domain.TrackerMappings)
	if !ok {
		problem(w, http.StatusNotImplemented, "unsupported", "The screen of a tracker needs PostgreSQL")
		return
	}
	var req trackerMappingRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "invalid-request", "The body must be JSON with kind, source and target")
		return
	}
	name := r.PathValue("name")
	m := domain.TrackerMapping{Kind: req.Kind, Source: domain.MappingKey(req.Kind, req.Source), TargetName: strings.TrimSpace(req.TargetName), By: actorOf(user), Origin: domain.MappingFromScreen}
	if req.Target != nil {
		m.Target = strings.TrimSpace(*req.Target)
	}
	if err := domain.CheckMapping(m); err != nil {
		problem(w, http.StatusBadRequest, "validation", err.Error())
		return
	}
	if t == nil {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	for _, n := range t.ResourceMappings() {
		if n.Kind == m.Kind && n.Source == m.Source {
			problem(w, http.StatusConflict, "conflict", "The TicketTracker resource names the counterpart of this value. Change it there")
			return
		}
	}
	var err error
	action := "tracker_mapping.set"
	if req.Target == nil {
		action = "tracker_mapping.clear"
		_, err = st.ClearTrackerMapping(r.Context(), tenantID, name, m.Kind, m.Source)
	} else {
		err = st.SetTrackerMapping(r.Context(), tenantID, name, m)
	}
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "The choice was not stored")
		return
	}
	_ = a.store.RecordAudit(r.Context(), auth.AuditEvent{TenantID: tenantID, Actor: m.By, Action: action, ResourceType: "ticket_tracker", ResourceID: name,
		Detail: map[string]any{"kind": m.Kind, "source": m.Source, "target": m.Target, "target_name": m.TargetName}})
	w.WriteHeader(http.StatusNoContent)
}

// ticketFinding reads the finding that a preview or a test ticket is about, and the name of its application.
func (a *API) ticketFinding(ctx context.Context, w http.ResponseWriter, r *http.Request, tenantID uuid.UUID) (*domain.Finding, string, bool) {
	var req struct {
		FindingID uuid.UUID `json:"finding_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil || req.FindingID == uuid.Nil {
		problem(w, http.StatusBadRequest, "invalid-request", "The body must be JSON with a finding_id")
		return nil, "", false
	}
	f, _, err := a.store.GetFinding(ctx, tenantID, req.FindingID)
	if err != nil || f == nil {
		notFound(w, err, "Finding not found")
		return nil, "", false
	}
	app := f.ApplicationID.String()
	if found, err := a.store.GetApplication(ctx, tenantID, f.ApplicationID); err == nil && found != nil && found.Name != "" {
		app = found.Name
	}
	return f, app, true
}

// handleTrackerPreview handles POST /api/v1/ticket-trackers/{name}/preview: the ticket of a finding as the platform would get it.
func (a *API) handleTrackerPreview(w http.ResponseWriter, r *http.Request) {
	ctx, done, t, tenantID, _, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	f, app, ok := a.ticketFinding(ctx, w, r, tenantID)
	if !ok {
		return
	}
	if t == nil {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	res, err := t.Preview(ctx, f, app)
	if err != nil {
		trackerProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleTestTicket handles POST /api/v1/ticket-trackers/{name}/test-ticket: a ticket is opened on the platform, marked as a test, and closed.
func (a *API) handleTestTicket(w http.ResponseWriter, r *http.Request) {
	ctx, done, t, tenantID, user, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	f, app, ok := a.ticketFinding(ctx, w, r, tenantID)
	if !ok {
		return
	}
	if t == nil {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	res, err := t.OpenTestTicket(ctx, f, app)
	if err != nil {
		trackerProblem(w, err)
		return
	}
	_ = a.store.RecordAudit(r.Context(), auth.AuditEvent{TenantID: tenantID, Actor: actorOf(user), Action: "ticket_tracker.test_ticket", ResourceType: "ticket_tracker",
		ResourceID: r.PathValue("name"), Detail: map[string]any{"ticket": res.Ref, "closed": res.Closed, "finding_id": f.ID.String()}})
	writeJSON(w, http.StatusOK, res)
}

// handleTrackerPage handles GET /api/v1/ticket-trackers/{name}/pages/{page}: what the container shows on a page of its own.
func (a *API) handleTrackerPage(w http.ResponseWriter, r *http.Request) {
	ctx, done, t, _, _, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	page := r.PathValue("page")
	if !domain.ScreenID(page) {
		problem(w, http.StatusNotFound, "not-found", "The screen of this tracker has no such page")
		return
	}
	if t == nil {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	res, err := t.Show(ctx, page)
	if err != nil {
		trackerProblem(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleTrackerAction handles POST /api/v1/ticket-trackers/{name}/pages/{page}/actions/{action}: a button of such a page. It is written to the
// audit log whatever became of it, with the names of the values and not the values: they can hold anything.
func (a *API) handleTrackerAction(w http.ResponseWriter, r *http.Request) {
	ctx, done, t, tenantID, user, ok := a.openTracker(w, r)
	if !ok {
		return
	}
	defer done()
	var req struct {
		Row    string            `json:"row"`
		Values map[string]string `json:"values"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&req); err != nil {
		problem(w, http.StatusBadRequest, "invalid-request", "The body must be JSON with values, and the row for an action of a row")
		return
	}
	call := domain.PageCall{Page: r.PathValue("page"), Action: r.PathValue("action"), Row: req.Row, Values: req.Values}
	if err := call.Check(); err != nil {
		problem(w, http.StatusBadRequest, "validation", err.Error())
		return
	}
	if t == nil {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	res, err := t.Act(ctx, call)
	if !errors.Is(err, domain.ErrTrackerCannot) {
		detail := map[string]any{"page": call.Page, "action": call.Action, "values": slices.Sorted(maps.Keys(call.Values)), "done": err == nil}
		if call.Row != "" {
			detail["row"] = call.Row
		}
		if err != nil {
			detail["error"] = err.Error()
		}
		_ = a.store.RecordAudit(r.Context(), auth.AuditEvent{TenantID: tenantID, Actor: actorOf(user), Action: "ticket_tracker.action", ResourceType: "ticket_tracker", ResourceID: r.PathValue("name"), Detail: detail})
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		problem(w, http.StatusGatewayTimeout, "tracker-failed", "The tracker gave no answer in time. It may have done it: look before you try again")
	case err != nil:
		trackerProblem(w, err)
	default:
		writeJSON(w, http.StatusOK, res)
	}
}
