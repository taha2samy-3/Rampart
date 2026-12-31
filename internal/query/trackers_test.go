package query_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
	trackerclient "rampart/internal/tracker/client"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

type queryStoreWithTrackers struct {
	*ingest.MemoryStore
	trackers       *apply.MemoryConfigStore
	tickets        []domain.TicketSummary
	outbox         []domain.TicketOutboxItem
	ticketTrackers []domain.TicketTracker
	ticketsErr     error
	askedBy        string
	askedFor       []uuid.UUID
	hasTicket      uuid.UUID
}

func (s *queryStoreWithTrackers) ListTrackers(ctx context.Context, tenantID uuid.UUID) ([]domain.StoredTrackerObject, error) {
	return s.trackers.ListTrackers(ctx, tenantID)
}

func (s *queryStoreWithTrackers) GetTracker(ctx context.Context, tenantID uuid.UUID, scope, namespace, name string) (domain.StoredTrackerObject, bool, error) {
	return s.trackers.GetTracker(ctx, tenantID, scope, namespace, name)
}

func (s *queryStoreWithTrackers) RecordTrackerEvent(ctx context.Context, tenantID uuid.UUID, ev domain.TrackerEvent) error {
	return s.trackers.RecordTrackerEvent(ctx, tenantID, ev)
}

func (s *queryStoreWithTrackers) ListTrackerEvents(ctx context.Context, tenantID uuid.UUID, scope, namespace, name string, limit int) ([]domain.TrackerEvent, error) {
	return s.trackers.ListTrackerEvents(ctx, tenantID, scope, namespace, name, limit)
}

func (s *queryStoreWithTrackers) ListTickets(_ context.Context, _ uuid.UUID, _ int) ([]domain.TicketSummary, error) {
	return s.tickets, nil
}

func (s *queryStoreWithTrackers) ListTicketOutbox(_ context.Context, _ uuid.UUID, _ int) ([]domain.TicketOutboxItem, error) {
	return s.outbox, nil
}

func (s *queryStoreWithTrackers) FindingTicketQueue(_ context.Context, _ uuid.UUID, findingID uuid.UUID) (domain.FindingTickets, error) {
	out := domain.FindingTickets{Tickets: []domain.TicketSummary{}, Connection: "jira"}
	if s.ticketsErr != nil {
		return out, s.ticketsErr
	}
	for i := range s.outbox {
		if s.outbox[i].FindingID == findingID {
			out.Waiting = &s.outbox[i]
			return out, nil
		}
	}
	out.Tickets = append(out.Tickets, s.tickets...)
	return out, nil
}

func (s *queryStoreWithTrackers) AskForTickets(_ context.Context, _ uuid.UUID, findings []uuid.UUID, by string) ([]uuid.UUID, error) {
	if s.ticketsErr != nil {
		return nil, s.ticketsErr
	}
	s.askedBy = by
	s.askedFor = slices.Clone(findings)
	return slices.DeleteFunc(slices.Clone(findings), func(id uuid.UUID) bool { return id == s.hasTicket }), nil
}

func (s *queryStoreWithTrackers) SaveTicketTracker(_ context.Context, _ domain.TicketTracker) error {
	return nil
}

func (s *queryStoreWithTrackers) DeleteTicketTracker(_ context.Context, _ uuid.UUID, _, _ string) error {
	return nil
}

func (s *queryStoreWithTrackers) ListTicketTrackers(_ context.Context, _ uuid.UUID) ([]domain.TicketTracker, error) {
	return s.ticketTrackers, nil
}

func (s *queryStoreWithTrackers) GetTicketTracker(_ context.Context, _ uuid.UUID, _, _ string) (*domain.TicketTracker, error) {
	return nil, nil
}

func (s *queryStoreWithTrackers) RetryFailedTicket(_ context.Context, _ uuid.UUID, findingID uuid.UUID) (bool, error) {
	for i := range s.outbox {
		if s.outbox[i].FindingID == findingID && s.outbox[i].Status == "failed" {
			s.outbox[i].Status = "reserved"
			s.outbox[i].Attempts = 0
			s.outbox[i].LastError = ""
			return true, nil
		}
	}
	return false, nil
}

func TestTrackersAPI_ListTestEventsAndTickets(t *testing.T) {
	ctx := context.Background()
	mem := ingest.NewMemoryStore()
	cfgStore := apply.NewMemoryConfigStore()
	tenantID := domain.NewID()
	_ = cfgStore.SaveClusterPolicy(ctx, domain.TrackerKindExternal, apply.PolicyObject{
		Name: "jira-container",
		Spec: []byte(`{"service":{"name":"jira-tracker","namespace":"tools","port":50051}}`),
	})
	_ = mem.SaveConnector(ctx, tenantID, domain.Connector{
		Name: "jira-binding",
		Type: domain.ConnectorTypeExternalTracker,
		Spec: domain.ConnectorSpec{
			Type: domain.ConnectorTypeExternalTracker,
			ExternalTracker: &domain.ExternalTrackerConnectorConfig{
				TrackerRef:     domain.ExternalTrackerRef{Scope: "cluster", Name: "jira-container"},
				DefaultProject: "SEC",
			},
		},
	})

	wrapped := &queryStoreWithTrackers{
		MemoryStore: mem,
		trackers:    cfgStore,
		tickets: []domain.TicketSummary{{
			ID: domain.NewID(), Connector: "jira-binding", ExternalRef: "SEC-12", State: "open", FindingCount: 1,
		}},
		outbox: []domain.TicketOutboxItem{{
			FindingID: domain.NewID(), FindingTitle: "SQLi", Severity: "critical", Status: "reserved", Attempts: 1,
		}},
	}

	authn := auth.NewAuthenticatorWithStore(wrapped)
	adminTok := auth.FormatToken(tenantID, "admin_tok_trackers")
	viewerTok := auth.FormatToken(tenantID, "viewer_tok_trackers")
	authn.RegisterToken(adminTok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "ada", Role: auth.RoleAdmin, CreatedAt: time.Now().UTC()})
	authn.RegisterToken(viewerTok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})

	api := query.NewAPIWithAuth(wrapped, enrich.NewFeedStore(), authn)
	api.SetTrackerProbe(func(ctx context.Context, cfg trackerclient.DialConfig) (trackerclient.ProbeResult, error) {
		return trackerclient.ProbeResult{
			Serving:          true,
			Message:          "ready",
			Provider:         "jira",
			DisplayName:      "Jira Container",
			Version:          "1.2.0",
			Capabilities:     []string{"create_issue", "two_way_webhook"},
			ConfigSchemaJSON: `{"type":"object","properties":{"defaultProject":{"type":"string"}}}`,
			DeclaredSecrets:  []*trackerv1.SecretDeclaration{{Name: "token", Required: true}},
			ExampleYAML:      "kind: Connector",
			Latency:          5 * time.Millisecond,
		}, nil
	})
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)

	rig := &analyzerRig{t: t, mux: mux}

	// 1. Viewer lists trackers and sees bound_connectors = 1
	code, body := rig.call(viewerTok, http.MethodGet, "/api/v1/trackers", "")
	if code != http.StatusOK || body["total"].(float64) != 1 {
		t.Fatalf("GET /api/v1/trackers failed: code=%d body=%v", code, body)
	}
	items := body["items"].([]any)
	first := items[0].(map[string]any)
	if first["bound_connectors"].(float64) != 1 || first["state"] != "ready" {
		t.Fatalf("unexpected tracker item: %+v", first)
	}

	// 2. Viewer is forbidden from POST /api/v1/trackers/test
	code, _ = rig.call(viewerTok, http.MethodPost, "/api/v1/trackers/test", `{"scope":"cluster","name":"jira-container"}`)
	if code != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer test, got %d", code)
	}

	// 3. Admin tests tracker container and persists event
	code, res := rig.call(adminTok, http.MethodPost, "/api/v1/trackers/test", `{"scope":"cluster","name":"jira-container"}`)
	if code != http.StatusOK || res["ok"] != true || res["provider"] != "jira" {
		t.Fatalf("POST /api/v1/trackers/test failed: code=%d body=%v", code, res)
	}

	// 4. Events endpoint lists recorded event
	code, evBody := rig.call(viewerTok, http.MethodGet, "/api/v1/trackers/events?scope=cluster&name=jira-container", "")
	if code != http.StatusOK || evBody["total"].(float64) != 1 {
		t.Fatalf("GET /api/v1/trackers/events failed: code=%d body=%v", code, evBody)
	}

	// 5. Tickets queue endpoint returns tickets + outbox
	code, qBody := rig.call(viewerTok, http.MethodGet, "/api/v1/tickets", "")
	if code != http.StatusOK || qBody["configured"] != true {
		t.Fatalf("GET /api/v1/tickets failed: code=%d body=%v", code, qBody)
	}
	if len(qBody["tickets"].([]any)) != 1 || len(qBody["outbox"].([]any)) != 1 {
		t.Fatalf("unexpected tickets/outbox counts: %v", qBody)
	}

	// 6. Retry failed ticket: viewer forbidden, bad id 400, non-failed 409, failed 202
	failedID := domain.NewID()
	wrapped.outbox = append(wrapped.outbox, domain.TicketOutboxItem{
		FindingID: failedID, FindingTitle: "Failed ticket", Status: "failed", Attempts: 5, LastError: "502",
	})
	if code, _ := rig.call(viewerTok, http.MethodPost, "/api/v1/tickets/"+failedID.String()+"/retry", "{}"); code != http.StatusForbidden {
		t.Fatalf("viewer retry: expected 403, got %d", code)
	}
	if code, _ := rig.call(adminTok, http.MethodPost, "/api/v1/tickets/not-a-uuid/retry", "{}"); code != http.StatusBadRequest {
		t.Fatalf("bad id retry: expected 400, got %d", code)
	}
	if code, _ := rig.call(adminTok, http.MethodPost, "/api/v1/tickets/"+failedID.String()+"/retry", "{}"); code != http.StatusAccepted {
		t.Fatalf("admin retry failed ticket: expected 202, got %d", code)
	}
	if code, _ := rig.call(adminTok, http.MethodPost, "/api/v1/tickets/"+failedID.String()+"/retry", "{}"); code != http.StatusConflict {
		t.Fatalf("retry already-reserved ticket: expected 409, got %d", code)
	}

	// 7. TicketTrackers endpoint lists tenant TicketTracker bindings
	wrapped.ticketTrackers = []domain.TicketTracker{{
		ID: domain.NewID(), TenantID: tenantID, Namespace: "acme-ns", Name: "jira-tt", Enabled: true,
		Spec: domain.TicketTrackerSpec{TrackerRef: domain.ExternalTrackerRef{Scope: "cluster", Name: "jira-container"}},
	}}
	code, ttBody := rig.call(viewerTok, http.MethodGet, "/api/v1/ticket-trackers", "")
	if code != http.StatusOK || ttBody["configured"] != true || len(ttBody["items"].([]any)) != 1 {
		t.Fatalf("GET /api/v1/ticket-trackers failed: code=%d body=%v", code, ttBody)
	}
}

// queryStoreWithTrackerStates also knows how the trackers do (D281).
type queryStoreWithTrackerStates struct {
	*queryStoreWithTrackers
	states  []domain.TrackerState
	retried []string
	decided map[string]bool
	tenant  uuid.UUID
}

func (s *queryStoreWithTrackerStates) ListTrackerStates(_ context.Context, tenant uuid.UUID) ([]domain.TrackerState, error) {
	s.tenant = tenant
	return s.states, nil
}

func (s *queryStoreWithTrackerStates) RetryTracker(_ context.Context, tenant uuid.UUID, connector string, _ time.Time) (bool, error) {
	s.tenant = tenant
	for _, x := range s.states {
		if x.Connector == connector {
			s.retried = append(s.retried, connector)
			return true, nil
		}
	}
	return false, nil
}

func (s *queryStoreWithTrackerStates) DecideHeldTickets(_ context.Context, tenant uuid.UUID, connector string, follow bool) (int, error) {
	s.tenant = tenant
	s.decided[connector] = follow
	return 3, nil
}

// D281: the page shows how each tracker does, and an administrator can have it tried again and decide about the older tickets.
func TestAPI_HowTrackersDo(t *testing.T) {
	tenantID := domain.NewID()
	s := &queryStoreWithTrackerStates{queryStoreWithTrackers: &queryStoreWithTrackers{MemoryStore: ingest.NewMemoryStore(), trackers: apply.NewMemoryConfigStore()}, decided: map[string]bool{},
		states: []domain.TrackerState{
			{Connector: "jira", Active: true, Band: "critical", Health: domain.TrackerHealth{State: domain.TrackerPaused, Message: "401"}, Held: 3, Before: 12},
			{Connector: "", Health: domain.TrackerHealth{State: domain.TrackerWorking}},
		}}
	authn := auth.NewAuthenticatorWithStore(s)
	admin, viewer := auth.FormatToken(tenantID, "admin_tok_states"), auth.FormatToken(tenantID, "viewer_tok_states")
	authn.RegisterToken(admin, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "ada", Role: auth.RoleAdmin, CreatedAt: time.Now().UTC()})
	authn.RegisterToken(viewer, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	mux := http.NewServeMux()
	query.NewAPIWithAuth(s, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	rig := &analyzerRig{t: t, mux: mux}

	code, body := rig.call(viewer, http.MethodGet, "/api/v1/ticket-trackers", "")
	states, _ := body["states"].([]any)
	if code != http.StatusOK || len(states) != 1 || s.tenant != tenantID {
		t.Fatalf("a row without a name that has no trouble is left out: %d %v", code, body)
	}
	one := states[0].(map[string]any)
	if one["connector"] != "jira" || one["held"] != 3.0 || one["before"] != 12.0 || one["health"].(map[string]any)["state"] != "paused" {
		t.Fatalf("state: %v", one)
	}
	s.states[1].Health = domain.TrackerHealth{State: domain.TrackerPaused, Message: "a secret is missing"}
	if _, body = rig.call(viewer, http.MethodGet, "/api/v1/ticket-trackers", ""); len(body["states"].([]any)) != 2 {
		t.Fatalf("a tracker that cannot be set up is shown: %v", body)
	}

	for _, c := range []struct {
		tok, path, body string
		want            int
	}{
		{viewer, "retry", `{"connector":"jira"}`, http.StatusForbidden},
		{viewer, "held", `{"connector":"jira","follow":true}`, http.StatusForbidden},
		{admin, "retry", `jira`, http.StatusBadRequest},
		{admin, "retry", `{"connector":"nobody"}`, http.StatusNotFound},
		{admin, "held", `{"connector":"jira"}`, http.StatusBadRequest},
		{admin, "held", `{"follow":true}`, http.StatusBadRequest},
	} {
		if code, b := rig.call(c.tok, http.MethodPost, "/api/v1/ticket-trackers/"+c.path, c.body); code != c.want {
			t.Errorf("%s %s: %d %v, expected %d", c.path, c.body, code, b, c.want)
		}
	}
	if len(s.retried) != 0 || len(s.decided) != 0 {
		t.Fatalf("a refused request changes nothing: %v %v", s.retried, s.decided)
	}
	for _, name := range []string{"jira", ""} {
		if code, b := rig.call(admin, http.MethodPost, "/api/v1/ticket-trackers/retry", `{"connector":"`+name+`"}`); code != http.StatusAccepted {
			t.Fatalf("retry %q: %d %v", name, code, b)
		}
	}
	code, body = rig.call(admin, http.MethodPost, "/api/v1/ticket-trackers/held", `{"connector":"jira","follow":false}`)
	if follow, asked := s.decided["jira"]; code != http.StatusOK || body["tickets"] != 3.0 || !asked || follow || len(s.retried) != 2 {
		t.Fatalf("held: %d %v %v", code, body, s.decided)
	}
}

// D287: whoever sets a webhook up copies its address from here. Only a tracker that takes webhooks has one.
func TestAPI_TheAddressForWebhooks(t *testing.T) {
	tenantID := domain.NewID()
	takes, not, off := domain.TicketTracker{ID: domain.NewID(), Name: "takes", Enabled: true}, domain.TicketTracker{ID: domain.NewID(), Name: "not", Enabled: true}, domain.TicketTracker{ID: domain.NewID(), Name: "off"}
	takes.Spec.TwoWaySync = &domain.TicketTrackerTwoWaySync{Enabled: true}
	not.Spec.TwoWaySync = &domain.TicketTrackerTwoWaySync{}
	off.Spec.TwoWaySync = &domain.TicketTrackerTwoWaySync{Enabled: true}
	mem := ingest.NewMemoryStore()
	both, out := domain.NewID(), domain.NewID()
	for id, two := range map[uuid.UUID]bool{both: true, out: false} {
		c := domain.Connector{ID: id, Name: "c-" + id.String(), Type: domain.ConnectorTypeExternalTracker, Spec: domain.ConnectorSpec{Type: domain.ConnectorTypeExternalTracker,
			ExternalTracker: &domain.ExternalTrackerConnectorConfig{TrackerRef: domain.ExternalTrackerRef{Scope: "cluster", Name: "jira"}, TwoWaySync: two}}}
		if err := mem.SaveConnector(context.Background(), tenantID, c); err != nil {
			t.Fatal(err)
		}
	}
	s := &queryStoreWithTrackers{MemoryStore: mem, trackers: apply.NewMemoryConfigStore(), ticketTrackers: []domain.TicketTracker{takes, not, off}}
	authn := auth.NewAuthenticatorWithStore(s)
	viewer := auth.FormatToken(tenantID, "viewer_tok_hooks")
	authn.RegisterToken(viewer, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	mux := http.NewServeMux()
	query.NewAPIWithAuth(s, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	rig := &analyzerRig{t: t, mux: mux}

	_, body := rig.call(viewer, http.MethodGet, "/api/v1/ticket-trackers", "")
	want := map[string]any{"takes": "/hooks/tracker/" + takes.ID.String(), "not": nil, "off": nil}
	items, _ := body["items"].([]any)
	for _, x := range items {
		one := x.(map[string]any)
		status, _ := one["status"].(map[string]any)
		if got := status["webhookURL"]; got != want[one["name"].(string)] {
			t.Errorf("%v: %v", one["name"], got)
		}
	}
	if len(items) != 3 {
		t.Fatalf("%v", body)
	}
	_, body = rig.call(viewer, http.MethodGet, "/api/v1/connectors", "")
	items, _ = body["items"].([]any)
	for _, x := range items {
		one := x.(map[string]any)
		if got := one["webhook_url"]; one["name"] == "c-"+both.String() && got != "/hooks/tracker/"+both.String() || one["name"] == "c-"+out.String() && got != nil {
			t.Errorf("%v: %v", one["name"], got)
		}
	}
	if len(items) != 2 {
		t.Fatalf("%v", body)
	}
}

// D290: the page of a finding shows its ticket.
func TestTheTicketsOfAFinding(t *testing.T) {
	mem := ingest.NewMemoryStore()
	tenantID, other := domain.NewID(), domain.NewID()
	one, asked, foreign := domain.NewID(), domain.NewID(), domain.NewID()
	for id, tenant := range map[uuid.UUID]uuid.UUID{one: tenantID, asked: tenantID, foreign: other} {
		if err := mem.UpsertFindings(context.Background(), tenant, []*domain.Finding{{ID: id, TenantID: tenant, FindingKey: id.String(), Title: "x", Severity: domain.SeverityCritical, State: domain.StateOpen}}); err != nil {
			t.Fatal(err)
		}
	}
	s := &queryStoreWithTrackers{MemoryStore: mem, trackers: apply.NewMemoryConfigStore(),
		tickets: []domain.TicketSummary{{ID: domain.NewID(), Connector: "jira", ExternalRef: "SEC-4", State: "open", Seen: domain.SeenDoing}},
		outbox:  []domain.TicketOutboxItem{{FindingID: asked, Status: "failed", LastError: "502"}}}
	for name, c := range map[string]struct {
		store store.Store
		want  int
	}{"with tickets": {s, 1}, "a store without them": {mem, 0}} {
		authn := auth.NewAuthenticatorWithStore(c.store)
		tok := auth.FormatToken(tenantID, "viewer_tok_tickets")
		authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
		mux := http.NewServeMux()
		query.NewAPIWithAuth(c.store, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
		rig := &analyzerRig{t: t, mux: mux}
		get := func(id string) (int, map[string]any) {
			return rig.call(tok, http.MethodGet, "/api/v1/findings/"+id+"/tickets", "")
		}
		code, body := get(one.String())
		list, isList := body["tickets"].([]any)
		if code != http.StatusOK || !isList || len(list) != c.want || body["waiting"] != nil {
			t.Fatalf("%s: %d %v", name, code, body)
		}
		for _, id := range []string{foreign.String(), domain.NewID().String(), "no-id"} {
			if code, body := get(id); code != http.StatusNotFound {
				t.Fatalf("%s: %s answered %d %v", name, id, code, body)
			}
		}
		if code, _ := rig.call("", http.MethodGet, "/api/v1/findings/"+one.String()+"/tickets", ""); code != http.StatusUnauthorized {
			t.Fatalf("%s: nobody is signed in: %d", name, code)
		}
		if c.want == 0 {
			continue
		}
		if code, body := get(asked.String()); code != http.StatusOK || len(body["tickets"].([]any)) != 0 || body["waiting"].(map[string]any)["last_error"] != "502" {
			t.Fatalf("one that waits: %d %v", code, body)
		}
		s.ticketsErr = errors.New("password=hunter2")
		if code, body := get(one.String()); code != http.StatusInternalServerError || strings.Contains(fmt.Sprint(body), "hunter2") {
			t.Fatalf("a broken database: %d %v", code, body)
		}
	}
}

// A person asks for tickets. Whoever may decide on a finding may ask for its ticket, and hears what became of each one (D291).
func TestAskingForTickets(t *testing.T) {
	mem := ingest.NewMemoryStore()
	ctx := context.Background()
	tenantID, other := domain.NewID(), domain.NewID()
	shop, web := domain.NewID(), domain.NewID()
	put := func(tenant, app uuid.UUID, title string, state domain.FindingState) uuid.UUID {
		t.Helper()
		id := domain.NewID()
		if err := mem.UpsertFindings(ctx, tenant, []*domain.Finding{{ID: id, TenantID: tenant, ApplicationID: app, FindingKey: id.String(), Title: title, Severity: domain.SeverityLow, State: state}}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	one, two, has := put(tenantID, shop, "one", domain.StateOpen), put(tenantID, web, "two", domain.StateAffected), put(tenantID, shop, "has", domain.StateOpen)
	fixed, foreign := put(tenantID, shop, "fixed", domain.StateFixed), put(other, shop, "foreign", domain.StateOpen)

	s := &queryStoreWithTrackers{MemoryStore: mem, trackers: apply.NewMemoryConfigStore(), hasTicket: has}
	authn := auth.NewAuthenticatorWithStore(s)
	token := func(name string, role auth.Role) string {
		tok := auth.FormatToken(tenantID, name+"_tok_ask_for_tickets")
		authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenantID, Subject: name, Role: role, CreatedAt: time.Now().UTC()})
		return tok
	}
	viewer, triager := token("vera", auth.RoleViewer), token("tess", auth.RoleTriager)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(s, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	rig := &analyzerRig{t: t, mux: mux}
	ask := func(tok, body string) (int, map[string]any) {
		t.Helper()
		s.askedFor, s.askedBy = nil, ""
		return rig.call(tok, http.MethodPost, "/api/v1/tickets", body)
	}
	named := func(ids ...uuid.UUID) string {
		q := make([]string, len(ids))
		for i, id := range ids {
			q[i] = `"` + id.String() + `"`
		}
		return `{"ids":[` + strings.Join(q, ",") + `]}`
	}

	unknown := domain.NewID()
	code, body := ask(triager, named(one, one, two, has, fixed, foreign, unknown))
	if code != http.StatusAccepted || body["matched"] != 6.0 || body["asked"] != 2.0 || body["has_ticket"] != 1.0 || body["not_open"] != 1.0 || len(body["failed"].([]any)) != 2 {
		t.Fatalf("each finding is counted once: %d %v", code, body)
	}
	if !slices.Equal(s.askedFor, []uuid.UUID{one, two, has}) || s.askedBy != "user:tess" {
		t.Fatalf("asked for %v by %q", s.askedFor, s.askedBy)
	}
	told := func(id uuid.UUID) (n int) {
		t.Helper()
		evs, err := mem.GetFindingEvents(ctx, tenantID, id)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.Type == "ticket_requested" {
				if e.Actor != "user:tess" && e.Actor != "user:pam" {
					t.Fatalf("who asked: %+v", e)
				}
				n++
			}
		}
		return n
	}
	if told(one) != 1 || told(two) != 1 || told(has) != 0 || told(fixed) != 0 {
		t.Fatalf("the timeline: %d %d %d %d", told(one), told(two), told(has), told(fixed))
	}

	code, body = ask(triager, `{"q":"severity:low"}`)
	if code != http.StatusAccepted || body["matched"] != 4.0 || body["asked"] != 2.0 || body["has_ticket"] != 1.0 || body["not_open"] != 1.0 {
		t.Fatalf("by a filter: %d %v", code, body)
	}

	// Somebody who may decide in one application asks for the tickets of that one.
	partly := token("pam", auth.RoleViewer)
	if err := mem.UpsertAccessBinding(ctx, tenantID, &domain.AccessBinding{ID: domain.NewID(), Subject: "pam", Role: "triager", ApplicationID: web}); err != nil {
		t.Fatal(err)
	}
	code, body = ask(partly, named(one, two))
	if code != http.StatusAccepted || body["asked"] != 1.0 || !slices.Equal(s.askedFor, []uuid.UUID{two}) || !strings.Contains(fmt.Sprint(body["failed"]), "your role does not allow this") {
		t.Fatalf("a triager of one application: %d %v, asked for %v", code, body, s.askedFor)
	}

	many := make([]uuid.UUID, 201)
	for i := range many {
		many[i] = domain.NewID()
	}
	for name, c := range map[string]struct {
		tok, body string
		want      int
	}{
		"nobody":               {"", named(one), http.StatusUnauthorized},
		"a viewer":             {viewer, named(one), http.StatusForbidden},
		"neither ids nor q":    {triager, `{}`, http.StatusBadRequest},
		"both":                 {triager, `{"ids":["` + one.String() + `"],"q":"is:open"}`, http.StatusBadRequest},
		"no id":                {triager, `{"ids":["one"]}`, http.StatusBadRequest},
		"no JSON":              {triager, `{`, http.StatusBadRequest},
		"a filter with a typo": {triager, `{"q":"badfield:test"}`, http.StatusBadRequest},
		"more than fits":       {triager, named(many...), http.StatusUnprocessableEntity},
	} {
		if code, body := ask(c.tok, c.body); code != c.want || s.askedFor != nil {
			t.Fatalf("%s: %d %v, asked for %v", name, code, body, s.askedFor)
		}
	}

	s.ticketsErr = domain.ErrNoSuchTracker
	if code, body := ask(triager, named(one)); code != http.StatusConflict || !strings.Contains(fmt.Sprint(body), "no tracker") {
		t.Fatalf("without a tracker: %d %v", code, body)
	}
	s.ticketsErr = errors.New("password=hunter2")
	if code, body := ask(triager, named(one)); code != http.StatusInternalServerError || strings.Contains(fmt.Sprint(body), "hunter2") {
		t.Fatalf("a broken database: %d %v", code, body)
	}
	if told(one) != 2 { // the first request and the filter; the refused ones leave nothing
		t.Fatalf("a refused request is on the timeline: %d", told(one))
	}
}
