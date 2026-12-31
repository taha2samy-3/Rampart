package query_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

// screenStore keeps what was chosen on a screen.
type screenStore struct {
	*ingest.MemoryStore
	sources map[string][]domain.TrackerSource
	chosen  map[string]domain.TrackerMapping
	audit   []auth.AuditEvent
	tenant  uuid.UUID
}

func (s *screenStore) RecordAudit(_ context.Context, e auth.AuditEvent) error {
	s.audit = append(s.audit, e)
	return nil
}
func (s *screenStore) ListTrackerMappings(_ context.Context, tenant uuid.UUID, _ string) (out []domain.TrackerMapping, _ error) {
	s.tenant = tenant
	for _, m := range s.chosen {
		out = append(out, m)
	}
	return out, nil
}
func (s *screenStore) SetTrackerMapping(_ context.Context, tenant uuid.UUID, name string, m domain.TrackerMapping) error {
	s.tenant = tenant
	s.chosen[name+"|"+m.Kind+"|"+m.Source] = m
	return nil
}
func (s *screenStore) ClearTrackerMapping(_ context.Context, _ uuid.UUID, name, kind, source string) (bool, error) {
	_, was := s.chosen[name+"|"+kind+"|"+source]
	delete(s.chosen, name+"|"+kind+"|"+source)
	return was, nil
}
func (s *screenStore) TrackerSources(_ context.Context, _ uuid.UUID, kind string, limit int) ([]domain.TrackerSource, error) {
	all := s.sources[kind]
	return all[:min(limit, len(all))], nil
}

// screenTracker is a tracker with a screen that answers what the test set.
type screenTracker struct {
	domain.Tracker
	mu        sync.Mutex
	err       error
	named     []domain.TrackerMapping
	asked     []string
	busy, top int
	app       string
	opened    int
	pressed   []domain.PageCall
}

func (s *screenTracker) Describe(context.Context) (domain.TrackerScreen, error) {
	return domain.TrackerScreen{Place: "acme.example", Preview: true, Kinds: []domain.TrackerMappingKind{{Kind: "person", Title: "Assignee", Automatic: true}, {Kind: "severity", Title: "Priority"}}, Pages: []domain.ScreenPage{{ID: "sprints", Title: "Sprints"}}}, s.err
}
func (s *screenTracker) Lookup(_ context.Context, kind, search, value string, _ int) ([]domain.TrackerChoice, bool, error) {
	s.mu.Lock()
	s.busy++
	s.top = max(s.top, s.busy)
	s.asked = append(s.asked, kind+"|"+search+"|"+value)
	s.mu.Unlock()
	time.Sleep(2 * time.Millisecond)
	s.mu.Lock()
	s.busy--
	s.mu.Unlock()
	if value == "bad@acme.example" {
		return nil, false, errors.New("jira returned 500")
	}
	return []domain.TrackerChoice{{ID: "acc-" + value, Name: "Somebody", Exact: value != ""}}, true, s.err
}
func (s *screenTracker) Preview(_ context.Context, f *domain.Finding, app string) (domain.TicketPreview, error) {
	s.app = app
	return domain.TicketPreview{Title: f.Title, Fields: []domain.TicketPreviewField{}, Notes: []string{}}, s.err
}
func (s *screenTracker) OpenTestTicket(_ context.Context, _ *domain.Finding, app string) (domain.TestTicket, error) {
	s.app = app
	if s.err == nil {
		s.opened++
	}
	return domain.TestTicket{Ref: "SEC-9", Closed: true}, s.err
}
func (s *screenTracker) Show(_ context.Context, page string) (domain.PageContent, error) {
	return domain.PageContent{Blocks: []domain.PageBlock{{Title: page}}, Actions: []domain.PageAction{}}, s.err
}
func (s *screenTracker) Act(_ context.Context, c domain.PageCall) (domain.PageResult, error) {
	s.pressed = append(s.pressed, c)
	return domain.PageResult{Message: "Done."}, s.err
}
func (s *screenTracker) ResourceMappings() []domain.TrackerMapping { return s.named }

type openerFunc func(uuid.UUID, string) (domain.ScreenTracker, error)

func (f openerFunc) OpenTracker(_ context.Context, tenant uuid.UUID, name string) (domain.ScreenTracker, error) {
	return f(tenant, name)
}

func (f openerFunc) OpenForTickets(ctx context.Context, tenant uuid.UUID, name string) (domain.Tracker, error) {
	return f(tenant, name)
}

type screenAPI struct {
	*analyzerRig
	st      *screenStore
	tracker *screenTracker
	openErr error
	finding *domain.Finding
}

func newScreenAPI(t *testing.T) *screenAPI {
	t.Helper()
	st := &screenStore{MemoryStore: ingest.NewMemoryStore(), sources: map[string][]domain.TrackerSource{}, chosen: map[string]domain.TrackerMapping{}}
	tenant := domain.NewID()
	authn := auth.NewAuthenticatorWithStore(st)
	s := &screenAPI{st: st, tracker: &screenTracker{}}
	s.analyzerRig = &analyzerRig{t: t, mux: http.NewServeMux(), tenant: tenant, admin: auth.FormatToken(tenant, "admin_tok_screen"), viewer: auth.FormatToken(tenant, "viewer_tok_screen")}
	authn.RegisterToken(s.admin, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "ada", Role: auth.RoleAdmin, CreatedAt: time.Now().UTC()})
	authn.RegisterToken(s.viewer, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	api := query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn)
	api.SetTrackerOpener(openerFunc(func(tn uuid.UUID, name string) (domain.ScreenTracker, error) {
		switch {
		case s.openErr != nil:
			return nil, s.openErr
		case tn != tenant || name != "sec-jira":
			return nil, domain.ErrNoSuchTracker
		}
		return s.tracker, nil
	}))
	api.RegisterRoutes(s.mux)
	app := &domain.Application{ID: domain.NewID(), TenantID: tenant, Name: "shop"}
	if err := st.CreateApplication(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	s.finding = &domain.Finding{ID: domain.NewID(), TenantID: tenant, ApplicationID: app.ID, Title: "SQLi", Severity: domain.SeverityCritical, State: domain.StateOpen}
	if err := st.UpsertFindings(context.Background(), tenant, []*domain.Finding{s.finding}); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *screenAPI) do(tok, method, path, body string, want int) map[string]any {
	s.t.Helper()
	code, out := s.call(tok, method, "/api/v1/ticket-trackers/"+path, body)
	if code != want {
		s.t.Fatalf("%s %s %s: %d %v, expected %d", method, path, body, code, out, want)
	}
	return out
}

func TestTrackerScreen_WhatItShows(t *testing.T) {
	s := newScreenAPI(t)
	s.st.sources["person"] = []domain.TrackerSource{{Value: "sam@acme.example", Open: 9}, {Value: "ann@acme.example", Open: 2}}
	s.st.sources["severity"] = []domain.TrackerSource{{Value: "info", Open: 40}, {Value: "high", Open: 3}}
	s.st.chosen["a"] = domain.TrackerMapping{Kind: "person", Source: "ann@acme.example", Target: "wrong", Origin: "screen"}
	s.st.chosen["b"] = domain.TrackerMapping{Kind: "person", Source: "gone@acme.example", Target: "acc-gone", TargetName: "Gone", Origin: "screen", By: "user:ada"}
	s.st.chosen["c"] = domain.TrackerMapping{Kind: "team", Source: "payments", Target: "PAY", Origin: "screen"}
	s.tracker.named = []domain.TrackerMapping{{Kind: "person", Source: "ann@acme.example", Target: "acc-ann", Origin: "resource"}}
	out := s.do(s.admin, "GET", "sec-jira/screen", "", 200)
	kinds := out["kinds"].([]any)
	if out["supported"] != true || out["place"] != "acme.example" || out["preview"] != true || len(kinds) != 2 || s.st.tenant != s.tenant {
		t.Fatalf("screen: %v", out)
	}
	read := func(k any) (got []string) {
		for _, r := range k.(map[string]any)["rows"].([]any) {
			row := r.(map[string]any)
			line := fmt.Sprint(row["source"], " ", row["open"])
			if m, ok := row["mapping"].(map[string]any); ok {
				line += fmt.Sprint(" ", m["target"], " ", m["origin"])
			}
			got = append(got, line)
		}
		return got
	}
	if got := read(kinds[0]); !slices.Equal(got, []string{"sam@acme.example 9", "ann@acme.example 2 acc-ann resource", "gone@acme.example 0 acc-gone screen"}) {
		t.Fatalf("people: %q", got)
	}
	if got := read(kinds[1]); !slices.Equal(got, []string{"critical 0", "high 3", "medium 0", "low 0"}) {
		t.Fatalf("severities: %q", got)
	}
	if len(s.tracker.asked) != 0 {
		t.Fatalf("the platform is not asked to draw the page: %v", s.tracker.asked)
	}

	// More people than a page can hold are said to be more.
	s.st.sources["person"] = make([]domain.TrackerSource, 600)
	for i := range s.st.sources["person"] {
		s.st.sources["person"][i] = domain.TrackerSource{Value: fmt.Sprintf("p%d@acme.example", i), Open: 1}
	}
	k := s.do(s.admin, "GET", "sec-jira/screen", "", 200)["kinds"].([]any)[0].(map[string]any)
	if k["more"] != true || len(k["rows"].([]any)) != 502 {
		t.Fatalf("more: %v, %d rows", k["more"], len(k["rows"].([]any)))
	}

	// A container without a screen is not an error.
	s.tracker.err = domain.ErrTrackerCannot
	if out := s.do(s.admin, "GET", "sec-jira/screen", "", 200); out["supported"] != false || len(out["kinds"].([]any)) != 0 {
		t.Fatalf("no screen: %v", out)
	}
	s.tracker.err, s.openErr = nil, domain.ErrTrackerCannot
	if out := s.do(s.admin, "GET", "sec-jira/screen", "", 200); out["supported"] != false {
		t.Fatalf("a package of requests: %v", out)
	}
}

func TestTrackerScreen_WhoMayAndWhatFails(t *testing.T) {
	s := newScreenAPI(t)
	id := `{"finding_id":"` + s.finding.ID.String() + `"}`
	calls := []struct{ method, path, body string }{
		{"GET", "/screen", ""}, {"GET", "/lookup?kind=person", ""}, {"POST", "/suggestions", `{"kind":"person","values":["a@acme.example"]}`},
		{"PUT", "/mappings", `{"kind":"person","source":"a@acme.example","target":"x"}`}, {"POST", "/preview", id}, {"POST", "/test-ticket", id},
		{"GET", "/pages/sprints", ""}, {"POST", "/pages/sprints/actions/start", `{}`},
	}
	for _, c := range calls {
		s.do(s.viewer, c.method, "sec-jira"+c.path, c.body, 403)
		s.do("", c.method, "sec-jira"+c.path, c.body, 401)
		s.do(s.admin, c.method, "nobody"+c.path, c.body, 404)
	}
	if len(s.st.chosen)+len(s.tracker.asked)+s.tracker.opened+len(s.tracker.pressed)+len(s.st.audit) != 0 {
		t.Fatalf("a refused call does nothing: %v %v", s.st.chosen, s.tracker.asked)
	}
	for _, c := range []struct {
		err  error
		want int
	}{
		{&domain.TrackerError{Status: 401, Message: strings.Repeat("no ", 400)}, 502}, {context.DeadlineExceeded, 504}, {domain.ErrTrackerCannot, 501},
	} {
		s.tracker.err = c.err
		for _, p := range calls {
			if p.path == "/mappings" || p.path == "/suggestions" || p.path == "/screen" && c.want == 501 {
				continue
			}
			if out := s.do(s.admin, p.method, "sec-jira"+p.path, p.body, c.want); len(fmt.Sprint(out)) > 700 {
				t.Errorf("a long answer is cut: %d", len(fmt.Sprint(out)))
			}
		}
	}
	for _, c := range []struct{ method, path, body string }{
		{"GET", "/lookup", ""}, {"GET", "/lookup?kind=Colour+1", ""}, {"GET", "/lookup?kind=person&search=" + strings.Repeat("a", 400), ""},
		{"GET", "/lookup?kind=person&search=%00", ""},
		{"POST", "/suggestions", `{"kind":"person","values":[]}`}, {"POST", "/suggestions", `{"kind":"colour","values":["a"]}`},
		{"POST", "/suggestions", `{"kind":"person","values":["` + strings.Repeat(`a","`, 26) + `a"]}`}, {"POST", "/suggestions", `{"kind":"severity","values":["urgent"]}`},
		{"PUT", "/mappings", `nothing`}, {"PUT", "/mappings", `{"kind":"colour","source":"a","target":"b"}`}, {"PUT", "/mappings", `{"kind":"team","source":" ","target":"b"}`},
		{"PUT", "/mappings", `{"kind":"severity","source":"info","target":"b"}`}, {"PUT", "/mappings", `{"kind":"team","source":"a\u0000","target":"b"}`},
		{"PUT", "/mappings", `{"kind":"team","source":"a","target":"` + strings.Repeat("b", 400) + `"}`},
		{"POST", "/preview", `{}`}, {"POST", "/test-ticket", `{"finding_id":"x"}`},
		{"POST", "/pages/sprints/actions/start", `nothing`}, {"POST", "/pages/sprints/actions/Start", `{}`}, {"POST", "/pages/sprints/actions/start", `{"values":{"a b":"1"}}`},
	} {
		s.do(s.admin, c.method, "sec-jira"+c.path, c.body, 400)
	}
	s.do(s.admin, "POST", "sec-jira/preview", `{"finding_id":"`+uuid.NewString()+`"}`, 404)
}

func TestTrackerScreen_Choosing(t *testing.T) {
	s := newScreenAPI(t)
	s.tracker.named = []domain.TrackerMapping{{Kind: "team", Source: "payments", Target: "PAY", Origin: "resource"}}
	put := func(body string, want int) { t.Helper(); s.do(s.admin, "PUT", "sec-jira/mappings", body, want) }

	put(`{"kind":"person","source":" Sam@Acme.example ","target":"acc-sam","target_name":"Sam R."}`, 204)
	m := s.st.chosen["sec-jira|person|sam@acme.example"]
	if m.Target != "acc-sam" || m.TargetName != "Sam R." || !strings.Contains(m.By, "ada") || s.st.tenant != s.tenant {
		t.Fatalf("stored: %+v", m)
	}
	put(`{"kind":"person","source":"sam@acme.example","target":""}`, 204)
	if m, ok := s.st.chosen["sec-jira|person|sam@acme.example"]; !ok || m.Target != "" {
		t.Fatalf("nobody was chosen: %+v %v", m, ok)
	}
	put(`{"kind":"person","source":"SAM@acme.example","target":null}`, 204)
	if len(s.st.chosen) != 0 {
		t.Fatalf("taken back: %v", s.st.chosen)
	}
	for _, body := range []string{`{"kind":"team","source":"payments","target":"OPS"}`, `{"kind":"team","source":"payments","target":null}`} {
		put(body, 409) // the resource names it
	}
	if len(s.st.audit) != 3 || s.st.audit[0].Action != "tracker_mapping.set" || s.st.audit[2].Action != "tracker_mapping.clear" || s.st.audit[0].Detail["target"] != "acc-sam" || s.st.audit[0].ResourceID != "sec-jira" {
		t.Fatalf("the audit log: %+v", s.st.audit)
	}
}

func TestTrackerScreen_AskingThePlatform(t *testing.T) {
	s := newScreenAPI(t)
	out := s.do(s.admin, "GET", "sec-jira/lookup?kind=person&search=+sa+", "", 200)
	if c := out["choices"].([]any); len(c) != 1 || out["more"] != true || s.tracker.asked[0] != "person|sa|" {
		t.Fatalf("lookup: %v %v", out, s.tracker.asked)
	}
	values := []string{"bad@acme.example"}
	for i := range 24 {
		values = append(values, fmt.Sprintf("p%d@acme.example", i))
	}
	items := s.do(s.admin, "POST", "sec-jira/suggestions", `{"kind":"person","values":["`+strings.Join(values, `","`)+`"]}`, 200)["items"].([]any)
	if len(items) != 25 || s.tracker.top > 4 {
		t.Fatalf("%d answers, %d at the same time", len(items), s.tracker.top)
	}
	for i, x := range items {
		it := x.(map[string]any)
		if it["source"] != values[i] || (it["error"] != nil) != (i == 0) || len(it["choices"].([]any)) != min(i, 1) {
			t.Fatalf("%d: %v", i, it)
		}
	}

	id := `{"finding_id":"` + s.finding.ID.String() + `"}`
	if out := s.do(s.admin, "POST", "sec-jira/preview", id, 200); out["title"] != "SQLi" || s.tracker.app != "shop" || s.tracker.opened != 0 {
		t.Fatalf("preview: %v for %q", out, s.tracker.app)
	}
	if out := s.do(s.admin, "POST", "sec-jira/test-ticket", id, 200); out["ref"] != "SEC-9" || s.tracker.opened != 1 {
		t.Fatalf("test ticket: %v", out)
	}
	if n := len(s.st.audit); n != 1 || s.st.audit[0].Action != "ticket_tracker.test_ticket" || s.st.audit[0].Detail["ticket"] != "SEC-9" {
		t.Fatalf("a test ticket is in the audit log, a look is not: %+v", s.st.audit)
	}
}

// Pages of the container's own: a look leaves nothing behind, and a button is in the audit log whatever became of it, without the values.
func TestTrackerScreen_PagesOfTheContainer(t *testing.T) {
	s := newScreenAPI(t)
	if out := s.do(s.admin, "GET", "sec-jira/screen", "", 200); len(out["pages"].([]any)) != 1 {
		t.Fatalf("the pages: %v", out)
	}
	if out := s.do(s.admin, "GET", "sec-jira/pages/sprints", "", 200); out["blocks"].([]any)[0].(map[string]any)["title"] != "sprints" || len(s.st.audit) != 0 {
		t.Fatalf("a page: %v", out)
	}
	s.do(s.admin, "GET", "sec-jira/pages/Bad%20id", "", 404)
	s.do(s.admin, "GET", "sec-jira/lookup?kind=sprint", "", 200) // a kind that an action names

	const press = `{"row":"7","values":{"note":"private","at":"now"}}`
	if out := s.do(s.admin, "POST", "sec-jira/pages/sprints/actions/start", press, 200); out["message"] != "Done." {
		t.Fatalf("a button: %v", out)
	}
	if c := s.tracker.pressed[0]; c.Page != "sprints" || c.Action != "start" || c.Row != "7" || c.Values["note"] != "private" {
		t.Fatalf("pressed: %+v", c)
	}
	s.tracker.err = context.DeadlineExceeded
	if out := s.do(s.admin, "POST", "sec-jira/pages/sprints/actions/start", press, 504); !strings.Contains(fmt.Sprint(out), "may have done it") {
		t.Fatalf("no answer: %v", out)
	}
	s.tracker.err = domain.ErrTrackerCannot
	s.do(s.admin, "POST", "sec-jira/pages/sprints/actions/start", press, 501)
	if len(s.st.audit) != 2 || s.st.audit[0].Action != "ticket_tracker.action" || s.st.audit[0].Detail["done"] != true || s.st.audit[1].Detail["done"] != false || strings.Contains(fmt.Sprint(s.st.audit), "private") {
		t.Fatalf("the audit log: %+v", s.st.audit)
	}
}
