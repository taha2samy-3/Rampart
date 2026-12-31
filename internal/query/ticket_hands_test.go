package query_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

// handsStore keeps what a person does with tickets, as PostgreSQL would.
type handsStore struct {
	*ingest.MemoryStore
	store.TrackerStates
	states    []domain.TrackerState
	ticket    *domain.TicketSummary
	on        []uuid.UUID // its findings
	has       []uuid.UUID // have another ticket
	linked    domain.FoundTicket
	givenTo   []string
	failStore error
	reads     int
	meanwhile func() // what others do between the two readings of a ticket
}

func (s *handsStore) ListTrackerStates(context.Context, uuid.UUID) ([]domain.TrackerState, error) {
	return s.states, s.failStore
}

func (s *handsStore) TicketWithFindings(_ context.Context, _, id uuid.UUID) (*domain.TicketSummary, []uuid.UUID, error) {
	if s.failStore != nil || s.ticket == nil || s.ticket.ID != id {
		return nil, nil, s.failStore
	}
	if s.reads++; s.reads == 2 && s.meanwhile != nil {
		s.meanwhile()
	}
	return s.ticket, s.on, nil
}

func (s *handsStore) LinkTicket(_ context.Context, _ uuid.UUID, connector string, t domain.FoundTicket, fs []uuid.UUID) (*domain.TicketSummary, []uuid.UUID, error) {
	fs = slices.DeleteFunc(slices.Clone(fs), func(id uuid.UUID) bool { return slices.Contains(s.has, id) })
	if len(fs) == 0 {
		return nil, nil, nil
	}
	s.linked = t
	return &domain.TicketSummary{ID: domain.NewID(), Connector: connector, ExternalRef: t.Ref, URL: t.URL, State: "open", FindingCount: len(fs)}, fs, nil
}

func (s *handsStore) UnlinkTicket(_ context.Context, _, _, f uuid.UUID) (bool, error) {
	i := slices.Index(s.on, f)
	if i >= 0 {
		s.on = slices.Delete(slices.Clone(s.on), i, i+1)
	}
	return i >= 0, nil
}

func (s *handsStore) TicketGivenTo(_ context.Context, _, _ uuid.UUID, name string) error {
	s.givenTo = append(s.givenTo, name)
	return nil
}

func (s *handsStore) IsTenantMemberEmail(_ context.Context, _ uuid.UUID, email string) (bool, error) {
	return email == "robin@acme.example", nil
}

// handsTracker is a tracker with every operation, and plainHands one with comments only.
type handsTracker struct {
	domain.Tracker
	found    domain.FoundTicket
	err      error
	typed    []string
	comments []string
	assigned []string
	answer   domain.TicketAssignment
	saidErr  error
}

func (h *handsTracker) FindTicket(_ context.Context, text string) (domain.FoundTicket, error) {
	h.typed = append(h.typed, text)
	return h.found, h.err
}

func (h *handsTracker) LinkNote(fs []*domain.Finding) string {
	return fmt.Sprintf("linked %d", len(fs))
}

func (h *handsTracker) Comment(_ context.Context, ref, text string) error {
	h.comments = append(h.comments, ref+": "+text)
	return h.saidErr
}

func (h *handsTracker) AssignTicket(_ context.Context, ref, email string) (domain.TicketAssignment, error) {
	h.assigned = append(h.assigned, ref+" "+email)
	return h.answer, h.err
}

type plainHands struct{ domain.Tracker }

func (plainHands) Comment(context.Context, string, string) error { return nil }

type handsOpener struct {
	t      domain.Tracker
	err    error
	opened []string
}

func (o *handsOpener) OpenTracker(context.Context, uuid.UUID, string) (domain.ScreenTracker, error) {
	return nil, domain.ErrTrackerCannot
}

func (o *handsOpener) OpenForTickets(_ context.Context, _ uuid.UUID, name string) (domain.Tracker, error) {
	o.opened = append(o.opened, name)
	return o.t, o.err
}

type handsRig struct {
	*analyzerRig
	st                       *handsStore
	tr                       *handsTracker
	op                       *handsOpener
	viewer, triager, partly  string
	one, two, fixed, foreign uuid.UUID
}

func newHandsRig(t *testing.T) *handsRig {
	t.Helper()
	mem, ctx := ingest.NewMemoryStore(), context.Background()
	tenant, other, shop, web := domain.NewID(), domain.NewID(), domain.NewID(), domain.NewID()
	put := func(tenant, app uuid.UUID, title string, state domain.FindingState) uuid.UUID {
		id := domain.NewID()
		if err := mem.UpsertFindings(ctx, tenant, []*domain.Finding{{ID: id, TenantID: tenant, ApplicationID: app, FindingKey: id.String(), Title: title, Severity: domain.SeverityLow, State: state}}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	h := &handsRig{st: &handsStore{MemoryStore: mem, states: []domain.TrackerState{{Connector: "old"}, {Connector: "sec-jira", Active: true}}},
		tr: &handsTracker{found: domain.FoundTicket{Ref: "SEC-7", URL: "https://jira.example/browse/SEC-7", Title: "Old work", PlatformID: "10", Status: "To do"}}}
	h.one, h.two = put(tenant, shop, "one", domain.StateOpen), put(tenant, web, "two", domain.StateAffected)
	h.fixed, h.foreign = put(tenant, shop, "fixed", domain.StateFixed), put(other, shop, "foreign", domain.StateOpen)
	h.st.ticket = &domain.TicketSummary{ID: domain.NewID(), Connector: "old", ExternalRef: "OLD-1", State: "open"}
	h.st.on = []uuid.UUID{h.one, h.two}
	h.op = &handsOpener{t: h.tr}
	authn := auth.NewAuthenticatorWithStore(h.st)
	token := func(name string, role auth.Role) string {
		tok := auth.FormatToken(tenant, name+"_tok_hands_on_tickets")
		authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: name, Role: role, CreatedAt: time.Now().UTC()})
		return tok
	}
	h.viewer, h.triager, h.partly = token("vera", auth.RoleViewer), token("tess@acme.example", auth.RoleTriager), token("pam", auth.RoleViewer)
	if err := mem.UpsertAccessBinding(ctx, tenant, &domain.AccessBinding{ID: domain.NewID(), Subject: "pam", Role: "triager", ApplicationID: web}); err != nil {
		t.Fatal(err)
	}
	api := query.NewAPIWithAuth(h.st, enrich.NewFeedStore(), authn)
	api.SetTrackerOpener(h.op)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	h.analyzerRig = &analyzerRig{t: t, mux: mux, tenant: tenant}
	return h
}

func (h *handsRig) post(tok, path string, body any, want int) map[string]any {
	h.t.Helper()
	b, ok := body.(string)
	if !ok {
		j, _ := json.Marshal(body)
		b = string(j)
	}
	code, out := h.call(tok, http.MethodPost, "/api/v1/tickets/"+path, b)
	if code != want {
		h.t.Fatalf("%s %.200s: %d %v, expected %d", path, b, code, out, want)
	}
	return out
}

func (h *handsRig) on(what string) string { return h.st.ticket.ID.String() + "/" + what }

// wrote gives the notes of one kind on the timeline of a finding.
func (h *handsRig) wrote(id uuid.UUID, kind string) (notes []string) {
	h.t.Helper()
	evs, err := h.st.GetFindingEvents(context.Background(), h.tenant, id)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, e := range evs {
		if e.Type == kind {
			notes = append(notes, e.Actor+" "+e.Note)
		}
	}
	return notes
}

type m = map[string]any

func TestLinkingATicket(t *testing.T) {
	h := newHandsRig(t)
	h.st.has = []uuid.UUID{h.two}
	out := h.post(h.triager, "link", m{"ticket": "  SEC-7 ", "ids": []uuid.UUID{h.one, h.two, h.fixed, h.foreign, h.one}}, 200)
	if out["matched"] != 4.0 || out["linked"] != 1.0 || out["has_ticket"] != 1.0 || out["not_open"] != 1.0 || len(out["failed"].([]any)) != 1 || out["title"] != "Old work" || out["ticket"].(m)["external_ref"] != "SEC-7" || out["not_told"] != nil {
		t.Fatalf("%v", out)
	}
	if !slices.Equal(h.tr.typed, []string{"SEC-7"}) || !slices.Equal(h.op.opened, []string{"sec-jira"}) || h.st.linked.PlatformID != "10" || !slices.Equal(h.tr.comments, []string{"SEC-7: linked 1"}) {
		t.Fatalf("typed %q opened %q linked %+v said %q", h.tr.typed, h.op.opened, h.st.linked, h.tr.comments)
	}
	if got := h.wrote(h.one, "ticket_linked"); !slices.Equal(got, []string{"user:tess@acme.example Linked to ticket SEC-7"}) || len(h.wrote(h.two, "ticket_linked")) != 0 {
		t.Fatalf("the timeline: %q", got)
	}

	// The comment there could not be written: it is linked, and the person is told.
	h.tr.saidErr = errors.New("jira returned 403")
	if out := h.post(h.triager, "link", m{"ticket": "SEC-7", "ids": []uuid.UUID{h.one}}, 200); out["linked"] != 1.0 || out["not_told"] != "jira returned 403" {
		t.Fatalf("%v", out)
	}
	h.tr.saidErr = &domain.TrackerError{Status: 504, Message: "slow"}
	if out := h.post(h.triager, "link", m{"ticket": "SEC-7", "ids": []uuid.UUID{h.one}}, 200); !strings.Contains(fmt.Sprint(out["not_told"]), "may be there") {
		t.Fatalf("%v", out)
	}
	h.tr.saidErr = nil

	// Whoever decides in one application links the findings of that one.
	h.st.has = nil
	if out := h.post(h.partly, "link", m{"ticket": "SEC-7", "q": "severity:low"}, 200); out["linked"] != 1.0 || len(h.wrote(h.two, "ticket_linked")) != 1 || len(h.wrote(h.one, "ticket_linked")) != 3 {
		t.Fatalf("%v", out)
	}

	// All of them have one, or none is open: the platform hears nothing about it.
	h.st.has, h.tr.comments = []uuid.UUID{h.one}, nil
	if out := h.post(h.triager, "link", m{"ticket": "SEC-7", "ids": []uuid.UUID{h.one}}, 200); out["linked"] != 0.0 || out["ticket"] != nil || len(h.tr.comments) != 0 {
		t.Fatalf("%v", out)
	}
	h.tr.typed = nil
	if out := h.post(h.triager, "link", m{"ticket": "SEC-7", "ids": []uuid.UUID{h.fixed}}, 200); out["not_open"] != 1.0 || len(h.tr.typed) != 0 {
		t.Fatalf("%v", out)
	}
}

func TestLinkingATicket_Refusals(t *testing.T) {
	h := newHandsRig(t)
	one := []uuid.UUID{h.one}
	h.post(h.viewer, "link", m{"ticket": "SEC-7", "ids": one}, 403)
	for name, body := range map[string]any{
		"no JSON": "{", "no ticket": m{"ids": one}, "spaces": m{"ticket": "  ", "ids": one}, "a control character": m{"ticket": "SEC\x007", "ids": one},
		"two lines": m{"ticket": "SEC-7\nSEC-8", "ids": one}, "too long": m{"ticket": strings.Repeat("x", 2049), "ids": one},
		"no findings": m{"ticket": "SEC-7"}, "both": m{"ticket": "SEC-7", "ids": one, "q": "severity:low"}, "no filter": m{"ticket": "SEC-7", "q": "badfield:x"},
	} {
		if code := h.post(h.triager, "link", body, 400)["type"]; code == nil {
			t.Errorf("%s: no reason", name)
		}
	}
	many := make([]uuid.UUID, 201)
	for i := range many {
		many[i] = domain.NewID()
	}
	h.post(h.triager, "link", m{"ticket": "SEC-7", "ids": many}, 422)
	if len(h.tr.typed)+len(h.op.opened) != 0 {
		t.Fatalf("the platform was asked: %q", h.tr.typed)
	}

	says := func(want int, part string) {
		t.Helper()
		if b, _ := json.Marshal(h.post(h.triager, "link", m{"ticket": "SEC-7", "ids": one}, want)); !strings.Contains(string(b), part) {
			t.Errorf("%s, expected %q", b, part)
		}
	}
	h.tr.found.Closed, h.tr.found.Status = true, "Resolved"
	says(409, "closed there (Resolved)")
	h.tr.found.Closed = false
	h.tr.err = domain.ErrTicketNotFound
	says(404, "no such ticket")
	h.tr.err = fmt.Errorf("%w: OPS is not a project of this connection", domain.ErrTicketNotFound)
	says(404, `"OPS is not a project of this connection"`)
	h.tr.err = errors.New("jira returned 503")
	says(502, "jira returned 503")
	h.tr.err = context.DeadlineExceeded
	says(504, "in time")
	h.tr.err = nil
	h.op.t = plainHands{}
	says(501, "no such operation")
	h.op.err = errors.New("no secret")
	says(502, "no secret")
	h.st.states = h.st.states[:1]
	says(409, "uses no tracker")
	h.st.failStore = errors.New("password=x")
	if b, _ := json.Marshal(h.post(h.triager, "link", m{"ticket": "SEC-7", "ids": one}, 500)); strings.Contains(string(b), "password") {
		t.Errorf("the error of the database is shown: %s", b)
	}
	if h.st.linked.Ref != "" || len(h.wrote(h.one, "ticket_linked")) != 0 {
		t.Fatal("something was linked")
	}
}

func TestTakingAFindingOffItsTicket(t *testing.T) {
	h := newHandsRig(t)
	h.post(h.viewer, h.on("unlink"), m{"finding": h.one}, 403)
	h.post(h.partly, h.on("unlink"), m{"finding": h.one}, 403)
	h.post(h.triager, h.on("unlink"), "{}", 400)
	h.post(h.triager, h.on("unlink"), m{"finding": h.foreign}, 404)
	h.post(h.triager, h.on("unlink"), m{"finding": h.fixed}, 409)
	h.post(h.triager, domain.NewID().String()+"/unlink", m{"finding": h.one}, 404)
	h.post(h.triager, "SEC-7/unlink", m{"finding": h.one}, 404)
	h.post(h.partly, h.on("unlink"), m{"finding": h.two}, 204)
	if !slices.Equal(h.st.on, []uuid.UUID{h.one}) || !slices.Equal(h.wrote(h.two, "ticket_unlinked"), []string{"user:pam Taken off ticket OLD-1"}) {
		t.Fatalf("%v %q", h.st.on, h.wrote(h.two, "ticket_unlinked"))
	}
	h.post(h.partly, h.on("unlink"), m{"finding": h.two}, 409)
	h.op.err = errors.New("down")
	h.post(h.triager, h.on("unlink"), m{"finding": h.one}, 204) // the platform is not needed for it
}

func TestCommentingOnATicket(t *testing.T) {
	h := newHandsRig(t)
	h.post(h.triager, h.on("comment"), m{"text": "  Fixed in 1.2,\nplease look. "}, 204)
	if want := []string{"OLD-1: Fixed in 1.2,\nplease look.\n\ntess, in Rampart"}; !slices.Equal(h.tr.comments, want) || !slices.Equal(h.op.opened, []string{"old"}) {
		t.Fatalf("%q through %q", h.tr.comments, h.op.opened)
	}
	for _, f := range []uuid.UUID{h.one, h.two} {
		if got := h.wrote(f, "ticket_commented"); !slices.Equal(got, []string{"user:tess@acme.example On ticket OLD-1: Fixed in 1.2,\nplease look."}) {
			t.Fatalf("the timeline: %q", got)
		}
	}
	h.post(h.partly, h.on("comment"), m{"text": strings.Repeat("é", 5000)}, 204) // one of the findings is theirs
	h.op.t = plainHands{}
	h.post(h.triager, h.on("comment"), m{"text": "a package of requests comments too"}, 204)
	h.op.t, h.tr.comments = h.tr, nil

	h.post(h.viewer, h.on("comment"), m{"text": "x"}, 403)
	for _, body := range []any{"{", "{}", m{"text": " \n "}, m{"text": strings.Repeat("é", 5001)}, m{"text": "a\x00b"}} {
		h.post(h.triager, h.on("comment"), body, 400)
	}
	h.post(h.triager, domain.NewID().String()+"/comment", m{"text": "x"}, 404)
	h.st.on = []uuid.UUID{h.one}
	h.post(h.partly, h.on("comment"), m{"text": "x"}, 403)
	h.st.on = nil
	h.post(h.triager, h.on("comment"), m{"text": "a ticket without findings"}, 403)
	if len(h.tr.comments) != 0 {
		t.Fatalf("said %q", h.tr.comments)
	}
	h.st.on = []uuid.UUID{h.one}
	h.tr.saidErr = context.DeadlineExceeded
	if b, _ := json.Marshal(h.post(h.triager, h.on("comment"), m{"text": "x"}, 504)); !strings.Contains(string(b), "may have written") {
		t.Fatalf("%s", b)
	}
	for _, status := range []int{504, 408} {
		h.tr.saidErr = fmt.Errorf("comment: %w", &domain.TrackerError{Status: status, Message: "slow"})
		if b, _ := json.Marshal(h.post(h.triager, h.on("comment"), m{"text": "x"}, 504)); !strings.Contains(string(b), "may have written") {
			t.Fatalf("%s", b)
		}
	}
	h.tr.saidErr = fmt.Errorf("comment: %w", domain.ErrTrackerCannot)
	h.post(h.triager, h.on("comment"), m{"text": "x"}, 501)
	h.tr.saidErr = errors.New("jira returned 500")
	h.post(h.triager, h.on("comment"), m{"text": "x"}, 502)
	if n := len(h.wrote(h.one, "ticket_commented")); n != 3 {
		t.Fatalf("a comment that failed is on the timeline: %d", n)
	}
}

func TestGivingATicketToSomebody(t *testing.T) {
	h := newHandsRig(t)
	h.tr.answer = domain.TicketAssignment{Assigned: true, Name: "Robin A."}
	if out := h.post(h.triager, h.on("assign"), m{"email": " Robin@acme.example "}, 200); out["name"] != "Robin A." || !slices.Equal(h.tr.assigned, []string{"OLD-1 robin@acme.example"}) || !slices.Equal(h.st.givenTo, []string{"Robin A."}) {
		t.Fatalf("%v %q %q", out, h.tr.assigned, h.st.givenTo)
	}
	h.tr.answer = domain.TicketAssignment{Assigned: true}
	h.post(h.partly, h.on("assign"), m{"email": ""}, 200)
	if got := h.wrote(h.two, "ticket_assigned"); !slices.Equal(got, []string{"user:tess@acme.example Ticket OLD-1 was given to Robin A.", "user:pam Ticket OLD-1 was given to nobody"}) || h.st.givenTo[1] != "" {
		t.Fatalf("the timeline: %q", got)
	}

	h.tr.assigned, h.st.givenTo = nil, nil
	h.post(h.viewer, h.on("assign"), m{"email": "robin@acme.example"}, 403)
	h.post(h.triager, h.on("assign"), "{}", 400) // nobody is not the answer to a missing word
	h.post(h.triager, h.on("assign"), "[]", 400)
	h.post(h.triager, h.on("assign"), m{"email": "stranger@else.example"}, 422)
	h.post(h.triager, domain.NewID().String()+"/assign", m{"email": ""}, 404)
	if len(h.tr.assigned) != 0 {
		t.Fatalf("the platform was asked: %q", h.tr.assigned)
	}
	h.tr.answer = domain.TicketAssignment{Why: "Nobody there has this address."}
	if b, _ := json.Marshal(h.post(h.triager, h.on("assign"), m{"email": "robin@acme.example"}, 422)); !strings.Contains(string(b), "Nobody there has this address.") {
		t.Fatalf("%s", b)
	}
	h.tr.err = domain.ErrTrackerCannot
	h.post(h.triager, h.on("assign"), m{"email": "robin@acme.example"}, 501)
	h.op.t = plainHands{}
	h.post(h.triager, h.on("assign"), m{"email": "robin@acme.example"}, 501)
	if len(h.st.givenTo) != 0 || len(h.wrote(h.one, "ticket_assigned")) != 2 {
		t.Fatal("what failed was stored")
	}
}

// The finding that gave somebody the right is taken off the ticket while their request is on its way.
func TestARightThatEndsMeanwhile(t *testing.T) {
	for what, body := range map[string]m{"comment": {"text": "x"}, "assign": {"email": ""}} {
		h := newHandsRig(t)
		h.st.meanwhile = func() { h.st.on = []uuid.UUID{h.one} }
		h.post(h.partly, h.on(what), body, 403)
		h.st.reads, h.st.meanwhile = 0, func() { h.st.ticket = nil }
		h.post(h.triager, h.on(what), body, 404)
		if len(h.tr.comments)+len(h.tr.assigned)+len(h.op.opened) != 0 {
			t.Errorf("%s: the platform was asked", what)
		}
	}
	// What is written on the timeline is about the findings that are on it now.
	h := newHandsRig(t)
	h.st.meanwhile = func() { h.st.on = []uuid.UUID{h.one} }
	h.post(h.triager, h.on("comment"), m{"text": "x"}, 204)
	if len(h.wrote(h.one, "ticket_commented")) != 1 || len(h.wrote(h.two, "ticket_commented")) != 0 {
		t.Error("the timeline of a finding that is not on it any more")
	}
}

func TestTicketsByHand_WithoutPostgreSQL(t *testing.T) {
	mem := ingest.NewMemoryStore()
	authn, tenant := auth.NewAuthenticatorWithStore(mem), domain.NewID()
	tok := auth.FormatToken(tenant, "tess_tok_hands_no_database")
	authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "tess", Role: auth.RoleTriager, CreatedAt: time.Now().UTC()})
	mux := http.NewServeMux()
	query.NewAPIWithAuth(mem, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	rig := &analyzerRig{t: t, mux: mux}
	for path, body := range map[string]string{"link": `{"ticket":"SEC-7","ids":["` + domain.NewID().String() + `"]}`, domain.NewID().String() + "/comment": `{"text":"x"}`} {
		if code, _ := rig.call(tok, http.MethodPost, "/api/v1/tickets/"+path, body); code != http.StatusNotImplemented {
			t.Errorf("%s: %d", path, code)
		}
	}
}
