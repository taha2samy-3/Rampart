package query

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
	"rampart/internal/query/grammar"
	"rampart/internal/store"
)

// MaxBulk is how many findings one bulk request may change. Larger bulk operations run as jobs in docs/11;
// there is no job runner for them yet, so a bigger match is refused rather than half done.
const MaxBulk = 1000

// PatchFindingRequest is a human decision on one finding (docs/11 PATCH /findings/{id}).
type PatchFindingRequest struct {
	State           string    `json:"state,omitempty"`
	Justification   string    `json:"justification,omitempty"`
	ImpactStatement string    `json:"impactStatement,omitempty"`
	Severity        string    `json:"severity,omitempty"`
	SeverityReason  string    `json:"severityReason,omitempty"`
	Tags            *[]string `json:"tags,omitempty"`
	// AddTags and RemoveTags change tags without replacing the others, which is what a bulk change needs: "tags"
	// replaces the whole list, and in bulk would wipe each finding's own tags (D59). Not together with "tags".
	AddTags     []string `json:"addTags,omitempty"`
	RemoveTags  []string `json:"removeTags,omitempty"`
	DuplicateOf string   `json:"duplicateOf,omitempty"`
	Note        string   `json:"note,omitempty"`
	// Owner: the e-mail of a member of the tenant, or "" to clear (D59). Absent leaves it.
	Owner *string `json:"owner,omitempty"`
	// Team: the name of the team that answers for it, or "" for no team (D264). Absent leaves it.
	Team *string `json:"team,omitempty"`
	// Version is the version the caller read; the If-Match header says the same and wins. Without either,
	// the decision applies to the version read at the start of the request.
	Version *int `json:"version,omitempty"`
}

func (p PatchFindingRequest) toTriage() (domain.TriageRequest, error) {
	req := domain.TriageRequest{
		State: domain.FindingState(p.State), Justification: p.Justification, ImpactStatement: p.ImpactStatement,
		Severity: p.Severity, SeverityReason: p.SeverityReason, Tags: p.Tags, Note: p.Note, Owner: p.Owner, Team: p.Team,
	}
	if p.DuplicateOf != "" {
		id, err := uuid.Parse(p.DuplicateOf)
		if err != nil {
			return req, &domain.TriageError{Msg: "duplicateOf is not a finding id"}
		}
		req.DuplicateOf = &id
	}
	return req, nil
}

// requireRole authenticates the caller and checks it has at least min (docs/07: a viewer reads, a triager
// decides). It answers the request itself and returns false when it refuses.
func (a *API) requireRole(w http.ResponseWriter, r *http.Request, need domain.Permissions) (uuid.UUID, *auth.ContextUser, bool) {
	user, ok := auth.FromContext(r.Context())
	if !ok {
		var err error
		user, err = a.authn.AuthenticateRequest(r)
		if err != nil || user == nil || user.TenantID == domain.NilID {
			if errors.Is(err, auth.ErrCSRF) {
				problem(w, http.StatusForbidden, "forbidden", "Missing or invalid CSRF token")
				return uuid.Nil, nil, false
			}
			problem(w, http.StatusUnauthorized, "unauthorized", "Authentication required")
			return uuid.Nil, nil, false
		}
	}
	if !user.Role.Permissions().Has(need) {
		// A binding on the whole tenant adds to the tenant role, here as everywhere (D213).
		if sc := a.scopeOf(r.Context(), user.TenantID, user); sc.AllowsTenant(need) {
			raised := *user
			raised.Role = sc.Tenant.Role
			return user.TenantID, &raised, true
		}
		refuse(w, need, "")
		return uuid.Nil, nil, false
	}
	return user.TenantID, user, true
}

// errForbiddenApp is returned for a decision on an application the caller's role does not reach.
var errForbiddenApp = errors.New("your role does not allow this on that application")

// actorOf names who decided, for the timeline.
func actorOf(u *auth.ContextUser) string {
	switch {
	case u.Email != "":
		return "user:" + u.Email
	case u.Subject != "":
		return "user:" + u.Subject
	}
	return "user"
}

// ifMatch reads the version from If-Match ("3", W/"3" or "\"3\"").
func ifMatch(r *http.Request) (int, bool) {
	v := strings.TrimSpace(r.Header.Get("If-Match"))
	v = strings.TrimPrefix(v, "W/")
	v = strings.Trim(v, `"`)
	n, err := strconv.Atoi(v)
	return n, err == nil && v != ""
}

// triageOne applies a decision to one finding and stores it. The error is one the API maps to a status.
func (a *API) triageOne(ctx context.Context, tenantID uuid.UUID, id uuid.UUID, p PatchFindingRequest, expected *int, actor string, allow func(app uuid.UUID) bool) (*domain.Finding, []*domain.Occurrence, error) {
	finding, occs, err := a.store.GetFinding(ctx, tenantID, id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, nil, store.ErrNotFound
		}
		return nil, nil, err
	}
	if finding == nil {
		return nil, nil, store.ErrNotFound
	}
	if allow != nil && !allow(finding.ApplicationID) {
		return nil, nil, errForbiddenApp
	}
	req, err := p.toTriage()
	if err != nil {
		return nil, nil, err
	}
	if len(p.AddTags) > 0 || len(p.RemoveTags) > 0 {
		if p.Tags != nil {
			return nil, nil, &domain.TriageError{Msg: "give tags, or addTags and removeTags, not both"}
		}
		drop := map[string]bool{}
		for _, t := range p.RemoveTags {
			drop[strings.TrimSpace(t)] = true
		}
		next := []string{}
		for _, t := range append(append([]string{}, finding.Tags...), p.AddTags...) {
			if !drop[strings.TrimSpace(t)] {
				next = append(next, t)
			}
		}
		req.Tags = &next // ApplyTriage trims, removes duplicates, sorts and bounds them
	}
	if req.Owner != nil && strings.TrimSpace(*req.Owner) != "" { // an owner is a member of this tenant (D59)
		member, merr := a.isMember(ctx, tenantID, strings.TrimSpace(*req.Owner))
		if merr != nil {
			return nil, nil, merr
		}
		if !member {
			return nil, nil, &domain.TriageError{Msg: "the owner must be a member of this tenant: " + strings.TrimSpace(*req.Owner) + " is not"}
		}
	}
	if req.DuplicateOf != nil { // the original must be another finding of this tenant
		if orig, _, derr := a.store.GetFinding(ctx, tenantID, *req.DuplicateOf); derr != nil || orig == nil {
			return nil, nil, &domain.TriageError{Msg: "duplicateOf is not a finding of this tenant"}
		}
	}
	version := finding.Version
	if expected != nil {
		version = *expected
	}
	if version != finding.Version { // the caller read an older version: say so before doing any work
		return nil, nil, store.ErrVersionConflict
	}
	events, err := domain.ApplyTriage(finding, req, actor, time.Now().UTC())
	if err != nil {
		return nil, nil, err
	}
	// A decision can move the score (a severity override) and the SLA (a state that is active again): store both.
	if a.scorer != nil {
		if err := a.scorer.ScoreBatch(ctx, tenantID, finding.ApplicationID, []*domain.Finding{finding}); err != nil {
			return nil, nil, err
		}
	}
	if err := a.store.UpdateFindingTriage(ctx, tenantID, finding, version, events); err != nil {
		return nil, nil, err
	}
	return finding, occs, nil
}

func triageProblem(w http.ResponseWriter, err error) {
	var te *domain.TriageError
	switch {
	case errors.As(err, &te):
		problem(w, http.StatusBadRequest, "validation", te.Msg)
	case errors.Is(err, errForbiddenApp):
		problem(w, http.StatusForbidden, "forbidden", "Your role does not allow this on the application of that finding")
	case errors.Is(err, store.ErrNotFound):
		problem(w, http.StatusNotFound, "not-found", "Finding not found")
	case errors.Is(err, store.ErrVersionConflict):
		problem(w, http.StatusConflict, "conflict-version", "The finding was changed by someone else. Reload it and decide again.")
	default:
		problem(w, http.StatusInternalServerError, "internal", "Failed to save the decision")
	}
}

func (a *API) handlePatchFinding(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermTriage)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Finding not found")
		return
	}
	var p PatchFindingRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&p) != nil {
		problem(w, http.StatusBadRequest, "validation", "Invalid JSON payload")
		return
	}
	expected := p.Version
	if v, ok := ifMatch(r); ok {
		expected = &v
	}
	finding, occs, err := a.triageOne(r.Context(), tenantID, id, p, expected, actorOf(user), allowFor(scope, domain.PermTriage))
	if err != nil {
		triageProblem(w, err)
		return
	}
	var vulnIDs []string
	if finding.VulnerabilityID != nil {
		vulnIDs = []string{*finding.VulnerabilityID}
	}
	breakdown := a.breakdown(r.Context(), tenantID, finding, vulnIDs, a.feedsFor(r.Context(), vulnIDs), map[uuid.UUID]*domain.Application{})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("ETag", `"`+strconv.Itoa(finding.Version)+`"`)
	mentioned := a.notifyMentions(r.Context(), tenantID, user, finding, p.Note)
	_ = httpjson.Encode(w, FindingResponse{Finding: *finding, Risk: breakdown, SLADueDate: slaDue(finding, breakdown.Band), Occurrences: occs, Mentioned: mentioned,
		Package: a.packageVersions(r.Context(), tenantID, finding)(finding)})
}

// notifyMentions tells each member a note mentions (@<e-mail>) that they were mentioned, in their own notifications
// only (C8, D188). It runs after the note is stored: a notification that fails is logged, and the note stands. Only a
// single-finding PATCH notifies; the same note on a bulk change of hundreds of findings would flood the person named.
func (a *API) notifyMentions(ctx context.Context, tenantID uuid.UUID, user *auth.ContextUser, f *domain.Finding, note string) []string {
	mentions := domain.NoteMentions(note)
	if len(mentions) == 0 {
		return nil
	}
	st, ok := a.store.(interface {
		CreateNotification(ctx context.Context, tenantID uuid.UUID, n *domain.Notification) error
		IsTenantMemberEmail(ctx context.Context, tenantID uuid.UUID, email string) (bool, error)
	})
	if !ok {
		return nil
	}
	who := user.Email
	if who == "" {
		who = user.Subject
	}
	title := f.Title
	if r := []rune(title); len(r) > 120 {
		title = string(r[:119]) + "…"
	}
	body := note
	if r := []rune(body); len(r) > 300 {
		body = string(r[:299]) + "…"
	}
	// The caller is who the notification list reads for: the e-mail, or the subject when there is none (an API token).
	self := strings.ToLower(actorOf(user))
	var out []string
	for _, email := range mentions {
		if domain.NotificationRecipient(email) == self {
			continue // a note to yourself is not news
		}
		member, err := st.IsTenantMemberEmail(ctx, tenantID, email)
		if err != nil {
			slog.Warn("checking a mentioned member failed; not notified", "tenant", tenantID, "finding", f.ID, "error", err)
			continue
		}
		if !member {
			continue
		}
		n := &domain.Notification{
			Kind: domain.NotifyMention, Title: who + " mentioned you on " + title, Body: body,
			Link: "/findings?sel=" + f.ID.String(), Recipient: domain.NotificationRecipient(email),
		}
		if err := st.CreateNotification(ctx, tenantID, n); err != nil {
			slog.Warn("a mention notification failed; the note is stored", "tenant", tenantID, "finding", f.ID, "error", err)
			continue
		}
		out = append(out, email)
	}
	return out
}

// BulkRequest is POST /findings/bulk: the same decision for the findings named by id, or matched by a filter.
type BulkRequest struct {
	IDs   []string            `json:"ids,omitempty"`
	Q     string              `json:"q,omitempty"`
	Patch PatchFindingRequest `json:"patch"`
}

// BulkFailure is one finding a bulk decision could not be applied to.
type BulkFailure struct {
	ID    string `json:"id"`
	Error string `json:"error"`
}

// BulkResponse reports what a bulk decision did. Each finding is decided on its own: one refusal does not stop the rest.
type BulkResponse struct {
	Matched   int           `json:"matched"`
	Updated   int           `json:"updated"`
	Unchanged int           `json:"unchanged"` // already in the requested state
	Failed    []BulkFailure `json:"failed"`
}

func (a *API) handleBulkTriage(w http.ResponseWriter, r *http.Request) {
	tenantID, user, scope, ok := a.requireAny(w, r, domain.PermTriage)
	if !ok {
		return
	}
	var req BulkRequest
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req) != nil {
		problem(w, http.StatusBadRequest, "validation", "Invalid JSON payload")
		return
	}
	if req.Patch.Version != nil {
		problem(w, http.StatusBadRequest, "validation", "A bulk decision has no single version; leave version out")
		return
	}
	ids, ok := a.namedFindings(w, r, tenantID, user, req.IDs, req.Q)
	if !ok {
		return
	}
	if len(ids) > MaxBulk {
		problem(w, http.StatusUnprocessableEntity, "validation", "More than "+strconv.Itoa(MaxBulk)+" findings match. Narrow the filter; larger bulk operations are not supported yet.")
		return
	}
	// Validate the decision once, against a finding that does not exist, so a malformed request fails as a whole
	// instead of failing a thousand times.
	if _, err := req.Patch.toTriage(); err != nil {
		triageProblem(w, err)
		return
	}
	resp := BulkResponse{Matched: len(ids), Failed: []BulkFailure{}}
	actor := actorOf(user)
	for _, id := range ids {
		_, _, err := a.triageOne(r.Context(), tenantID, id, req.Patch, nil, actor, allowFor(scope, domain.PermTriage))
		switch {
		case err == nil:
			resp.Updated++
		case errors.Is(err, domain.ErrNothingToChange):
			resp.Unchanged++
		default:
			resp.Failed = append(resp.Failed, BulkFailure{ID: id.String(), Error: failureText(err)})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, resp)
}

// namedFindings gives the findings a request names, each once, by id or by a filter, and answers a request that does neither or both.
func (a *API) namedFindings(w http.ResponseWriter, r *http.Request, tenantID uuid.UUID, user *auth.ContextUser, named []string, q string) ([]uuid.UUID, bool) {
	if (len(named) == 0) == (q == "") {
		problem(w, http.StatusBadRequest, "validation", "Give either ids or q, not both and not neither")
		return nil, false
	}
	var ids []uuid.UUID
	if len(named) > 0 {
		for _, s := range named {
			id, err := uuid.Parse(s)
			if err != nil {
				problem(w, http.StatusBadRequest, "validation", "ids holds a value that is not a finding id")
				return nil, false
			}
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	} else {
		matched, err := a.matchIDs(r.Context(), tenantID, q, meOf(user))
		if err != nil {
			var ge *grammarError
			if errors.As(err, &ge) {
				problem(w, http.StatusBadRequest, "validation", ge.Error())
			} else {
				problem(w, http.StatusInternalServerError, "internal", "Failed to match findings")
			}
			return nil, false
		}
		ids = matched
	}
	return ids, true
}

func failureText(err error) string {
	var te *domain.TriageError
	switch {
	case errors.As(err, &te):
		return te.Msg
	case errors.Is(err, errForbiddenApp):
		return "your role does not allow this on its application"
	case errors.Is(err, store.ErrNotFound):
		return "finding not found"
	case errors.Is(err, store.ErrVersionConflict):
		return "changed by someone else"
	}
	return "could not be saved"
}

type grammarError struct{ msg string }

func (e *grammarError) Error() string { return e.msg }

// isMember says whether an e-mail is of a member of the tenant. The in-memory store has no members, and takes any.
func (a *API) isMember(ctx context.Context, tenantID uuid.UUID, email string) (bool, error) {
	ms, ok := a.store.(interface {
		IsTenantMemberEmail(ctx context.Context, tenantID uuid.UUID, email string) (bool, error)
	})
	if !ok {
		return true, nil
	}
	return ms.IsTenantMemberEmail(ctx, tenantID, email)
}

// matchIDs returns the ids a filter matches, at most MaxBulk+1 (one more than allowed, to know it is too many).
func (a *API) matchIDs(ctx context.Context, tenantID uuid.UUID, q, callerEmail string) ([]uuid.UUID, error) {
	pq, err := grammar.Parse(q)
	if err != nil {
		return nil, &grammarError{"Invalid query syntax: " + err.Error()}
	}
	if len(pq.Terms) == 0 {
		return nil, &grammarError{"A filter with at least one search term is required"}
	}
	expandMe(&pq, callerEmail)
	var found []*domain.Finding
	if fq, ok := a.store.(FindingQuerier); ok {
		found, err = fq.QueryFindings(ctx, tenantID, &pq, "-score", MaxBulk+1, nil)
		if err != nil {
			return nil, err
		}
	} else {
		all, err := a.store.ListFindings(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		for _, f := range all {
			if matchesQuery(f, pq) {
				found = append(found, f)
			}
		}
	}
	ids := make([]uuid.UUID, 0, len(found))
	for _, f := range found {
		ids = append(ids, f.ID)
	}
	return ids, nil
}

// EventsResponse is the timeline of a finding, oldest first.
type EventsResponse struct {
	Items []*domain.FindingEvent `json:"items"`
}

func (a *API) handleFindingEvents(w http.ResponseWriter, r *http.Request) {
	tenantID, _, ok := a.requireRole(w, r, domain.PermRead)
	if !ok {
		return
	}
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		notFound(w, err, "Finding not found")
		return
	}
	if f, _, err := a.store.GetFinding(r.Context(), tenantID, id); err != nil || f == nil {
		notFound(w, err, "Finding not found")
		return
	}
	events, err := a.store.GetFindingEvents(r.Context(), tenantID, id)
	if err != nil {
		problem(w, http.StatusInternalServerError, "internal", "Failed to read the timeline")
		return
	}
	if events == nil {
		events = []*domain.FindingEvent{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = httpjson.Encode(w, EventsResponse{Items: events})
}
