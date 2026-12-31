package query

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// What a person does with tickets from Rampart (docs/58, D292): link one that is there, take a finding off it, comment on it, give it to
// somebody. Whoever may decide on a finding may do this with its ticket.

const (
	maxTicketText    = 2048 // an address of a ticket is the longest thing somebody pastes
	maxTicketComment = 5000
)

// NamedForTickets says what became of the findings that a request about tickets names.
type NamedForTickets struct {
	Matched   int           `json:"matched"`
	HasTicket int           `json:"has_ticket"` // they have one, or wait for one
	NotOpen   int           `json:"not_open"`   // fixed or decided: nobody needs a ticket for them
	Failed    []BulkFailure `json:"failed"`
}

// findingsForTickets gives the open findings of a request whose ticket the caller may decide about, and counts the others.
func (a *API) findingsForTickets(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, user *auth.ContextUser, scope auth.Scope, named []string, q string) ([]*domain.Finding, NamedForTickets, bool) {
	res := NamedForTickets{Failed: []BulkFailure{}}
	ids, ok := a.namedFindings(w, r, tenantID, user, named, q)
	if !ok {
		return nil, res, false
	}
	if len(ids) > maxTicketsAsked {
		problem(w, http.StatusUnprocessableEntity, "validation", fmt.Sprintf("%d findings match, and at most %d are taken at once. Narrow the filter.", len(ids), maxTicketsAsked))
		return nil, res, false
	}
	res.Matched = len(ids)
	allow, open := allowFor(scope, domain.PermTriage), []*domain.Finding{}
	for _, id := range ids {
		f, _, err := a.store.GetFinding(r.Context(), tenantID, id)
		switch {
		case err != nil || f == nil:
			res.Failed = append(res.Failed, BulkFailure{ID: id.String(), Error: failureText(store.ErrNotFound)})
		case !allow(f.ApplicationID):
			res.Failed = append(res.Failed, BulkFailure{ID: id.String(), Error: failureText(errForbiddenApp)})
		case !f.State.IsActive():
			res.NotOpen++
		default:
			open = append(open, f)
		}
	}
	return open, res, true
}

// LinkTicketRequest is POST /api/v1/tickets/link: a ticket by its key, number or address, and the findings by id or by a filter.
type LinkTicketRequest struct {
	Ticket string   `json:"ticket"`
	IDs    []string `json:"ids,omitempty"`
	Q      string   `json:"q,omitempty"`
}

// LinkTicketResponse is the ticket that Rampart follows now.
type LinkTicketResponse struct {
	NamedForTickets
	Linked int                   `json:"linked"`
	Title  string                `json:"title,omitempty"` // of the ticket, on its platform
	Ticket *domain.TicketSummary `json:"ticket,omitempty"`
	// NotTold: the comment that says so on the platform could not be written, and why. The ticket is linked all the same.
	NotTold string `json:"not_told,omitempty"`
}

// handleLinkTicket handles POST /api/v1/tickets/link.
func (a *API) handleLinkTicket(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermTriage)
	if !ok {
		return
	}
	var req LinkTicketRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req) != nil {
		problem(w, http.StatusBadRequest, "validation", "Invalid JSON payload")
		return
	}
	req.Ticket = strings.TrimSpace(req.Ticket)
	if req.Ticket == "" || len(req.Ticket) > maxTicketText || strings.ContainsFunc(req.Ticket, func(c rune) bool { return c < ' ' }) {
		problem(w, http.StatusBadRequest, "validation", "ticket is the key, the number or the address of a ticket")
		return
	}
	open, named, ok := a.findingsForTickets(w, r, tenantID, user, scope, req.IDs, req.Q)
	if !ok {
		return
	}
	hands, okHands := a.store.(domain.TicketsByHand)
	states, okStates := a.store.(store.TrackerStates)
	if !okHands || !okStates || a.trackerOpener == nil {
		problem(w, http.StatusNotImplemented, "unsupported", "Tickets need PostgreSQL")
		return
	}
	res := LinkTicketResponse{NamedForTickets: named}
	if len(open) == 0 { // the platform is not asked for nothing
		writeJSON(w, http.StatusOK, res)
		return
	}
	connector, err := activeTracker(r.Context(), states, tenantID)
	if err != nil {
		internalProblem(w, r, "Could not read which tracker is used", err)
		return
	}
	if connector == "" {
		problem(w, http.StatusConflict, "conflict", "This tenant uses no tracker, so there is no ticket to link. An administrator connects one.")
		return
	}
	ctx, done := context.WithTimeout(r.Context(), domain.TrackerScreenTimeout)
	defer done()
	t, err := a.trackerOpener.OpenForTickets(ctx, tenantID, connector)
	if err != nil {
		trackerProblem(w, err)
		return
	}
	finder, ok := t.(domain.TicketFinder)
	if !ok {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	found, err := finder.FindTicket(ctx, req.Ticket)
	switch {
	case errors.Is(err, domain.ErrTicketNotFound):
		msg := strings.TrimPrefix(strings.TrimPrefix(err.Error(), domain.ErrTicketNotFound.Error()), ": ")
		problem(w, http.StatusNotFound, "not-found", firstNonEmpty(msg, "The tracker has no such ticket, or this connection may not see it."))
		return
	case err != nil:
		trackerProblem(w, err)
		return
	case found.Closed:
		problem(w, http.StatusConflict, "conflict", fmt.Sprintf("%s is closed there (%s), and these findings are open. Open it again on its platform first, or link another one.", found.Ref, firstNonEmpty(found.Status, "done")))
		return
	}
	ids := make([]uuid.UUID, 0, len(open))
	for _, f := range open {
		ids = append(ids, f.ID)
	}
	ticket, linked, err := hands.LinkTicket(r.Context(), tenantID, connector, found, ids)
	if err != nil {
		internalProblem(w, r, "The ticket could not be linked", err)
		return
	}
	res.Linked, res.HasTicket, res.Ticket = len(linked), len(open)-len(linked), ticket
	if ticket == nil {
		writeJSON(w, http.StatusOK, res)
		return
	}
	res.Title = found.Title
	a.ticketEvents(r.Context(), tenantID, user, "ticket_linked", ticket, linked, "Linked to ticket "+ticket.ExternalRef)
	is := map[uuid.UUID]bool{}
	for _, id := range linked {
		is[id] = true
	}
	now := []*domain.Finding{}
	for _, f := range open {
		if is[f.ID] {
			now = append(now, f)
		}
	}
	if err := t.Comment(ctx, ticket.ExternalRef, finder.LinkNote(now)); err != nil {
		if res.NotTold = shortText(err.Error(), 300); noAnswer(err) {
			res.NotTold = "the tracker gave no answer in time, so it may be there"
		}
	}
	writeJSON(w, http.StatusOK, res)
}

// activeTracker is the name of the tracker the tenant opens its tickets in, or empty.
func activeTracker(ctx context.Context, st store.TrackerStates, tenantID uuid.UUID) (string, error) {
	list, err := st.ListTrackerStates(ctx, tenantID)
	if err != nil {
		return "", err
	}
	for _, s := range list {
		if s.Active && s.Connector != "" {
			return s.Connector, nil
		}
	}
	return "", nil
}

func shortText(s string, most int) string {
	if r := []rune(s); len(r) > most {
		return string(r[:most-1]) + "…"
	}
	return s
}

// ticketEvents writes on the timeline of the findings what a person did with their ticket. What was done stays done when it fails.
func (a *API) ticketEvents(ctx context.Context, tenantID uuid.UUID, user *auth.ContextUser, kind string, t *domain.TicketSummary, findings []uuid.UUID, note string) {
	to, _ := json.Marshal(map[string]string{"ticket_id": t.ExternalRef, "url": t.URL, "connector": t.Connector})
	events := make([]*domain.FindingEvent, 0, len(findings))
	for _, id := range findings {
		events = append(events, &domain.FindingEvent{ID: domain.NewID(), FindingID: id, At: time.Now().UTC(), Actor: actorOf(user), Type: kind, Note: note, To: to})
	}
	if err := a.store.RecordFindingEvents(ctx, tenantID, events); err != nil {
		slog.Warn("tickets: what a person did could not be written on the timeline", "tenant", tenantID, "event", kind, "error", err)
	}
}

// handOn is a ticket that somebody works on from Rampart.
type handOn struct {
	tenant   uuid.UUID
	user     *auth.ContextUser
	store    domain.TicketsByHand
	ticket   *domain.TicketSummary
	findings []uuid.UUID
	allow    func(app uuid.UUID) bool
}

// ticketOfPath reads the ticket that the path names. Somebody who may decide about none of its findings gets the answer for a ticket that is
// not theirs. A ticket without findings belongs to nobody here.
func (a *API) ticketOfPath(w http.ResponseWriter, r *http.Request) (handOn, bool) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermTriage)
	if !ok {
		return handOn{}, false
	}
	h := handOn{tenant: tenantID, user: user, allow: allowFor(scope, domain.PermTriage)}
	if h.store, ok = a.store.(domain.TicketsByHand); !ok || a.trackerOpener == nil {
		problem(w, http.StatusNotImplemented, "unsupported", "Tickets need PostgreSQL")
		return h, false
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		problem(w, http.StatusNotFound, "not-found", "No such ticket")
		return h, false
	}
	if h.ticket, h.findings, err = h.store.TicketWithFindings(r.Context(), tenantID, id); err != nil {
		internalProblem(w, r, "The ticket could not be read", err)
		return h, false
	}
	if h.ticket == nil {
		problem(w, http.StatusNotFound, "not-found", "No such ticket")
		return h, false
	}
	return h, true
}

// mayWork says whether the caller may decide on one of the findings of the ticket, and answers when not. It reads the findings again: the body
// of a request can take its time, and somebody may have taken the finding off the ticket meanwhile. So it comes after the body.
func (a *API) mayWork(w http.ResponseWriter, r *http.Request, h *handOn) bool {
	t, ids, err := h.store.TicketWithFindings(r.Context(), h.tenant, h.ticket.ID)
	if err != nil {
		internalProblem(w, r, "The ticket could not be read", err)
		return false
	}
	if t == nil {
		problem(w, http.StatusNotFound, "not-found", "No such ticket")
		return false
	}
	h.ticket, h.findings = t, ids
	for _, id := range h.findings {
		if f, _, err := a.store.GetFinding(r.Context(), h.tenant, id); err == nil && f != nil && h.allow(f.ApplicationID) {
			return true
		}
	}
	refuse(w, domain.PermTriage, "")
	return false
}

// handleUnlinkTicket handles POST /api/v1/tickets/{id}/unlink: a finding is taken off its ticket.
func (a *API) handleUnlinkTicket(w http.ResponseWriter, r *http.Request) {
	h, ok := a.ticketOfPath(w, r)
	if !ok {
		return
	}
	var req struct {
		Finding uuid.UUID `json:"finding"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req) != nil || req.Finding == uuid.Nil {
		problem(w, http.StatusBadRequest, "validation", "The body must be JSON with a finding")
		return
	}
	f, _, err := a.store.GetFinding(r.Context(), h.tenant, req.Finding)
	if err != nil || f == nil {
		notFound(w, err, "Finding not found")
		return
	}
	if !h.allow(f.ApplicationID) {
		refuse(w, domain.PermTriage, "")
		return
	}
	was, err := h.store.UnlinkTicket(r.Context(), h.tenant, h.ticket.ID, f.ID)
	if err != nil {
		internalProblem(w, r, "The finding could not be taken off the ticket", err)
		return
	}
	if !was {
		problem(w, http.StatusConflict, "conflict", "This finding is not on this ticket any more")
		return
	}
	a.ticketEvents(r.Context(), h.tenant, h.user, "ticket_unlinked", h.ticket, []uuid.UUID{f.ID}, "Taken off ticket "+h.ticket.ExternalRef)
	w.WriteHeader(http.StatusNoContent)
}

// openItsTracker opens the tracker that the ticket is in, which need not be the one that is used now.
func (a *API) openItsTracker(w http.ResponseWriter, r *http.Request, h handOn) (context.Context, context.CancelFunc, domain.Tracker, bool) {
	ctx, done := context.WithTimeout(r.Context(), domain.TrackerScreenTimeout)
	t, err := a.trackerOpener.OpenForTickets(ctx, h.tenant, h.ticket.Connector)
	if err != nil {
		done()
		trackerProblem(w, err)
		return nil, nil, nil, false
	}
	return ctx, done, t, true
}

// CommentTicketRequest is POST /api/v1/tickets/{id}/comment.
type CommentTicketRequest struct {
	Text string `json:"text"`
}

// signature names who wrote a comment, for the people of the platform. An address is not given away: the ticket can be in a public place.
func signature(u *auth.ContextUser) string {
	name := strings.Join(strings.Fields(u.Name), " ")
	if name == "" || strings.Contains(name, "@") {
		name, _, _ = strings.Cut(firstNonEmpty(u.Email, u.Subject), "@")
	}
	if name == "" {
		return "Written in Rampart"
	}
	return name + ", in Rampart"
}

// noAnswer says whether nobody knows what the platform did: the container did not answer in time, or it says so of its platform.
func noAnswer(err error) bool {
	var te *domain.TrackerError
	return errors.Is(err, context.DeadlineExceeded) || errors.As(err, &te) && (te.Status == http.StatusGatewayTimeout || te.Status == http.StatusRequestTimeout)
}

// handleCommentTicket handles POST /api/v1/tickets/{id}/comment.
func (a *API) handleCommentTicket(w http.ResponseWriter, r *http.Request) {
	h, ok := a.ticketOfPath(w, r)
	if !ok {
		return
	}
	var req CommentTicketRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req) != nil {
		problem(w, http.StatusBadRequest, "validation", "The body must be JSON with a text")
		return
	}
	req.Text = strings.TrimSpace(req.Text)
	if n := utf8.RuneCountInString(req.Text); n == 0 || n > maxTicketComment || strings.ContainsRune(req.Text, 0) {
		problem(w, http.StatusBadRequest, "validation", fmt.Sprintf("text has from 1 to %d characters", maxTicketComment))
		return
	}
	if !a.mayWork(w, r, &h) {
		return
	}
	ctx, done, t, ok := a.openItsTracker(w, r, h)
	if !ok {
		return
	}
	defer done()
	if err := t.Comment(ctx, h.ticket.ExternalRef, req.Text+"\n\n"+signature(h.user)); err != nil {
		if noAnswer(err) {
			problem(w, http.StatusGatewayTimeout, "tracker-failed", "The tracker gave no answer in time. It may have written the comment: look before you try again")
			return
		}
		trackerProblem(w, err)
		return
	}
	a.ticketEvents(r.Context(), h.tenant, h.user, "ticket_commented", h.ticket, h.findings, "On ticket "+h.ticket.ExternalRef+": "+shortText(req.Text, 500))
	w.WriteHeader(http.StatusNoContent)
}

// handleAssignTicket handles POST /api/v1/tickets/{id}/assign: an empty address takes the ticket from whoever has it. The owner of the finding in Rampart stays who it is.
func (a *API) handleAssignTicket(w http.ResponseWriter, r *http.Request) {
	h, ok := a.ticketOfPath(w, r)
	if !ok {
		return
	}
	var req struct {
		Email *string `json:"email"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req) != nil || req.Email == nil {
		problem(w, http.StatusBadRequest, "validation", "The body must be JSON with an email, which is empty for nobody")
		return
	}
	if !a.mayWork(w, r, &h) {
		return
	}
	email := strings.ToLower(strings.TrimSpace(*req.Email))
	if email != "" {
		member, err := a.isMember(r.Context(), h.tenant, email)
		if err != nil {
			internalProblem(w, r, "Could not read the members", err)
			return
		}
		if !member {
			problem(w, http.StatusUnprocessableEntity, "validation", "Nobody with this address is a member here")
			return
		}
	}
	ctx, done, t, ok := a.openItsTracker(w, r, h)
	if !ok {
		return
	}
	defer done()
	to, ok := t.(domain.TicketAssigner)
	if !ok {
		trackerProblem(w, domain.ErrTrackerCannot)
		return
	}
	res, err := to.AssignTicket(ctx, h.ticket.ExternalRef, email)
	if err != nil {
		trackerProblem(w, err)
		return
	}
	if !res.Assigned { // the platform works, and has no such person
		problem(w, http.StatusUnprocessableEntity, "not-assigned", res.Why)
		return
	}
	if err := h.store.TicketGivenTo(r.Context(), h.tenant, h.ticket.ID, res.Name); err != nil { // the next reading tells it too
		slog.Warn("tickets: who has a ticket could not be stored", "tenant", h.tenant, "ticket", h.ticket.ExternalRef, "error", err)
	}
	note := "Ticket " + h.ticket.ExternalRef + " was given to " + firstNonEmpty(res.Name, email)
	if email == "" {
		note = "Ticket " + h.ticket.ExternalRef + " was given to nobody"
	}
	a.ticketEvents(r.Context(), h.tenant, h.user, "ticket_assigned", h.ticket, h.findings, note)
	writeJSON(w, http.StatusOK, res)
}
