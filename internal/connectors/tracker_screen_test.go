package connectors_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	trackerclient "rampart/internal/tracker/client"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// screenService is a container with a screen.
type screenService struct {
	fakeTrackerService
	mu       sync.Mutex
	describe *trackerv1.DescribeResponse
	lookup   *trackerv1.LookupResponse
	preview  *trackerv1.PreviewResponse
	asked    *trackerv1.LookupRequest
	seen     *trackerv1.PreviewRequest
	closeErr *trackerv1.TrackerCallError
}

func (s *screenService) Describe(context.Context, *trackerv1.DescribeRequest) (*trackerv1.DescribeResponse, error) {
	return s.describe, nil
}

func (s *screenService) Lookup(_ context.Context, r *trackerv1.LookupRequest) (*trackerv1.LookupResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = r
	return s.lookup, nil
}

func (s *screenService) Preview(_ context.Context, r *trackerv1.PreviewRequest) (*trackerv1.PreviewResponse, error) {
	s.seen = r
	return s.preview, nil
}

func (s *screenService) Close(_ context.Context, r *trackerv1.CloseRequest) (*trackerv1.CloseResponse, error) {
	s.lastCloseReq = r
	return &trackerv1.CloseResponse{Error: s.closeErr}, nil
}

// mappingStore also keeps what was chosen on the screen.
type mappingStore struct {
	*stubTrackerStore
	chosen []domain.TrackerMapping
	err    error
	asked  string
}

func (s *mappingStore) ListTrackerMappings(_ context.Context, _ uuid.UUID, name string) ([]domain.TrackerMapping, error) {
	s.asked = name
	return s.chosen, s.err
}
func (s *mappingStore) SetTrackerMapping(context.Context, uuid.UUID, string, domain.TrackerMapping) error {
	return nil
}
func (s *mappingStore) ClearTrackerMapping(context.Context, uuid.UUID, string, string, string) (bool, error) {
	return false, nil
}
func (s *mappingStore) TrackerSources(context.Context, uuid.UUID, string, int) ([]domain.TrackerSource, error) {
	return nil, nil
}

func screenRig(t *testing.T, svc trackerv1.TrackerServiceServer, spec domain.TicketTrackerSpec, chosen ...domain.TrackerMapping) (*connectors.DefaultTrackerResolver, *mappingStore) {
	t.Helper()
	cli := startFakeTrackerClient(t, svc)
	spec.TrackerRef = domain.ExternalTrackerRef{Scope: "cluster", Name: "jira"}
	raw, _ := json.Marshal(map[string]any{"protocol": "grpc", "service": map[string]any{"name": "jira", "namespace": "tools", "port": 50051}})
	st := &mappingStore{chosen: chosen, stubTrackerStore: &stubTrackerStore{
		trackers: []domain.TicketTracker{{Name: "sec-jira", Enabled: true, Spec: spec}},
		ext:      map[string]domain.StoredTrackerObject{"cluster:jira": {Origin: "cluster", Name: "jira", Spec: raw}},
	}}
	r := connectors.NewDefaultTrackerResolver(st, nil, nil, "https://rampart.example")
	r.SetTrackerDialer(func(trackerclient.DialConfig) (*trackerclient.Client, error) { return cli, nil })
	return r, st
}

func chose(kind, source, target string) domain.TrackerMapping {
	return domain.TrackerMapping{Kind: kind, Source: source, Target: target}
}

// What was chosen on the screen reaches the ticket, and the resource counts before it.
func TestChoicesReachTheTicket(t *testing.T) {
	svc := &screenService{}
	r, st := screenRig(t, svc, domain.TicketTrackerSpec{
		Ticketing: &domain.ConnectorTicketingPolicy{OnCritical: true, Projects: map[string]string{"shop": "SHOP", "empty": " "}},
		Mappings:  &domain.TicketMappings{People: map[string]string{"Ann@Acme.example": "acc-ann"}, Severities: map[string]string{"CRITICAL": "1"}},
	},
		chose("person", "ann@acme.example", "wrong"), chose("person", "bob@acme.example", "acc-bob"), chose("person", "eve@acme.example", ""),
		chose("team", "payments", "PAY"), chose("application", "shop", "wrong"), chose("application", "blog", "BLOG"), chose("severity", "high", "2"))
	tr, err := r.ResolveTracker(context.Background(), uuid.New())
	if err != nil || st.asked != "sec-jira" {
		t.Fatalf("resolve: %v, asked for %q", err, st.asked)
	}
	for _, c := range []struct {
		name, owner, team, app string
		severity               domain.Severity
		want                   map[string]string
		email                  string
	}{
		{"the resource counts before the screen", "ann@acme.example", "payments", "shop", "critical", map[string]string{"person": "acc-ann", "team": "PAY", "application": "SHOP", "severity": "1"}, "ann@acme.example"},
		{"what the screen says", "Bob@acme.example", "", "blog", "high", map[string]string{"person": "acc-bob", "application": "BLOG", "severity": "2"}, "Bob@acme.example"},
		{"nobody was chosen", "eve@acme.example", "", "", "low", map[string]string{"person": ""}, "eve@acme.example"},
		{"nothing was decided", "new@acme.example", "Payments", "other", "medium", map[string]string{}, "new@acme.example"},
		{"no owner", "", "", "empty", "medium", map[string]string{}, ""},
		{"an owner that is a team", "team:appsec", "", "", "medium", map[string]string{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := critical()
			f.Owner, f.Team, f.Severity = c.owner, c.team, c.severity
			if _, _, err := tr.CreateIssue(context.Background(), f, c.app); err != nil {
				t.Fatal(err)
			}
			got := svc.lastCreateReq.GetIssue()
			if len(got.GetMapped()) != len(c.want) || got.GetOwnerEmail() != c.email || got.GetTeam() != c.team {
				t.Fatalf("mapped %v, owner %q, team %q; expected %v", got.GetMapped(), got.GetOwnerEmail(), got.GetTeam(), c.want)
			}
			for k, v := range c.want {
				if g, ok := got.GetMapped()[k]; !ok || g != v {
					t.Errorf("%s: %q %v, expected %q", k, g, ok, v)
				}
			}
		})
	}
}

// A new choice is a change of the tracker, so what it was paused for is tried again at once.
func TestAChoiceChangesTheFingerprint(t *testing.T) {
	print := func(r *connectors.DefaultTrackerResolver) string {
		t.Helper()
		tr, err := r.OpenTracker(context.Background(), uuid.New(), "sec-jira")
		if err != nil {
			t.Fatal(err)
		}
		return tr.(interface{ Fingerprint() string }).Fingerprint()
	}
	r, st := screenRig(t, &screenService{}, domain.TicketTrackerSpec{}, chose("team", "payments", "PAY"))
	before := print(r)
	if print(r) != before {
		t.Fatal("the same choices give the same print")
	}
	st.chosen[0].Target = "OPS"
	if print(r) == before {
		t.Fatal("another choice gives another print")
	}
	// Tickets could go to the wrong place while the choices cannot be read.
	st.err = errors.New("the database is away")
	if _, err := r.OpenTracker(context.Background(), uuid.New(), "sec-jira"); err == nil {
		t.Fatal("a tracker whose choices cannot be read is not used")
	}
}

// A tracker is opened by its name, also before it opens tickets by itself.
func TestOpenTracker(t *testing.T) {
	r, st := screenRig(t, &screenService{}, domain.TicketTrackerSpec{})
	ctx := context.Background()
	if tr, err := r.ResolveTracker(ctx, uuid.New()); err != nil || tr != nil {
		t.Fatalf("it opens no tickets by itself: %v %v", tr, err)
	}
	if tr, err := r.OpenTracker(ctx, uuid.New(), "sec-jira"); err != nil || tr.Name() != "sec-jira" {
		t.Fatalf("open: %v", err)
	}
	st.connectors = []domain.Connector{
		{Name: "old", Type: domain.ConnectorTypeExternalTracker, Spec: domain.ConnectorSpec{ExternalTracker: &domain.ExternalTrackerConnectorConfig{TrackerRef: domain.ExternalTrackerRef{Name: "jira"}}}},
		{Name: "chat", Type: domain.ConnectorTypeSlack},
	}
	if tr, err := r.OpenTracker(ctx, uuid.New(), "old"); err != nil || tr.Name() != "old" {
		t.Fatalf("a connection of the older kind: %v", err)
	}
	for _, name := range []string{"chat", "nobody", ""} {
		if _, err := r.OpenTracker(ctx, uuid.New(), name); !errors.Is(err, domain.ErrNoSuchTracker) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

// What a container sends is text of somebody else: it is cut, made one line, and only what Rampart knows is taken.
func TestTheScreenIsTakenWithCare(t *testing.T) {
	long := strings.Repeat("é", 5000)
	items := []*trackerv1.LookupItem{{Id: ""}, {Id: strings.Repeat("x", domain.MaxMappingValue+1)}, {Id: "7"}}
	for range 150 {
		items = append(items, &trackerv1.LookupItem{Id: "p", Name: "P\n" + long, Hint: long, Exact: true})
	}
	fields := make([]*trackerv1.PreviewField, 200)
	for i := range fields {
		fields[i] = &trackerv1.PreviewField{Name: "n", Value: long, Because: "b\tc"}
	}
	svc := &screenService{
		describe: &trackerv1.DescribeResponse{Place: "acme\n.example", Preview: true, Mappings: []*trackerv1.MappingKind{
			{Kind: "severity", Title: "Priority"}, {Kind: "colour", Title: "Colour"}, {Kind: "person", Title: long, Automatic: true}, {Kind: "person", Title: "again"}}},
		lookup:  &trackerv1.LookupResponse{Items: items},
		preview: &trackerv1.PreviewResponse{Title: "a\nb", Body: "one\ntwo" + strings.Repeat("x", 30000), Fields: fields, Notes: []string{"x\ny"}},
	}
	r, _ := screenRig(t, svc, domain.TicketTrackerSpec{})
	ctx := context.Background()
	tr, err := r.OpenTracker(ctx, uuid.New(), "sec-jira")
	if err != nil {
		t.Fatal(err)
	}
	d, err := tr.Describe(ctx)
	if err != nil || len(d.Kinds) != 2 || d.Kinds[0].Kind != "person" || d.Kinds[1].Kind != "severity" || d.Place != "acme .example" || !d.Kinds[0].Automatic || len([]rune(d.Kinds[0].Title)) > 400 {
		t.Fatalf("describe: %v %+v", err, d)
	}
	got, more, err := tr.Lookup(ctx, "person", "sa", "sam@acme.example", 20)
	if err != nil || len(got) != 100 || !more || got[0].ID != "7" || got[0].Name != "7" || !got[1].Exact || strings.Contains(got[1].Name, "\n") || len([]rune(got[1].Name)) > domain.MaxMappingName {
		t.Fatalf("lookup: %v, %d items, more %v", err, len(got), more)
	}
	if svc.asked.GetSearch() != "sa" || svc.asked.GetForValue() != "sam@acme.example" || svc.asked.GetLimit() != 20 || svc.asked.GetTarget().GetBindingName() != "sec-jira" {
		t.Fatalf("asked: %v", svc.asked)
	}
	f := critical()
	p, err := tr.Preview(ctx, f, "shop")
	if err != nil || p.Title != "a b" || !strings.HasPrefix(p.Body, "one\ntwo") || len(p.Body) > 20010 || len(p.Fields) != 60 || p.Fields[0].Because != "b c" || p.Notes[0] != "x y" {
		t.Fatalf("preview: %v, title %q, %d fields", err, p.Title, len(p.Fields))
	}
	if is := svc.seen.GetIssue(); is.GetId() != f.ID.String() || is.GetIdempotencyLabel() != connectors.FindingLabel(f.ID) || svc.lastCreateReq != nil {
		t.Fatalf("a preview is about the finding and opens nothing: %v", is)
	}
}

// A test ticket is never taken for the ticket of the finding, and it is closed.
func TestATestTicketIsClosed(t *testing.T) {
	svc := &screenService{}
	r, _ := screenRig(t, svc, domain.TicketTrackerSpec{})
	ctx := context.Background()
	tr, err := r.OpenTracker(ctx, uuid.New(), "sec-jira")
	if err != nil {
		t.Fatal(err)
	}
	f := critical()
	title := f.Title
	got, err := tr.OpenTestTicket(ctx, f, "shop")
	is := svc.lastCreateReq.GetIssue()
	if err != nil || !got.Closed || got.Ref != "SEC-101" || got.URL == "" || svc.lastCloseReq.GetTicketRef() != "SEC-101" {
		t.Fatalf("test ticket: %v %+v", err, got)
	}
	if !strings.HasPrefix(is.GetTitle(), "Test from Rampart: ") || !strings.HasPrefix(is.GetIdempotencyLabel(), "rampart-test-") || strings.Contains(is.GetIdempotencyLabel(), f.ID.String()) || f.Title != title {
		t.Fatalf("it is marked as a test, and the finding is not changed: %v %q", is, f.Title)
	}
	svc.closeErr = &trackerv1.TrackerCallError{HttpStatus: 400, Message: "no way to done"}
	if got, err = tr.OpenTestTicket(ctx, f, "shop"); err != nil || got.Closed || !strings.Contains(got.CloseError, "HTTP 400") || strings.Contains(got.CloseError, "no way to done") {
		t.Fatalf("a ticket that stays open is said without raw platform text: %v %+v", err, got)
	}
	svc.createErr = &trackerv1.TrackerCallError{HttpStatus: 401, Message: "bad token"}
	svc.lastCloseReq = nil
	if _, err = tr.OpenTestTicket(ctx, f, "shop"); err == nil || svc.lastCloseReq != nil {
		t.Fatalf("nothing was opened, so nothing is closed: %v", err)
	}
}

// A container from before the screens says that it has none, and its tickets go on as before.
func TestAContainerWithoutAScreen(t *testing.T) {
	svc := &fakeTrackerService{}
	r, _ := screenRig(t, svc, domain.TicketTrackerSpec{})
	ctx := context.Background()
	tr, err := r.OpenTracker(ctx, uuid.New(), "sec-jira")
	if err != nil {
		t.Fatal(err)
	}
	_, e1 := tr.Describe(ctx)
	_, _, e2 := tr.Lookup(ctx, "person", "", "", 5)
	_, e3 := tr.Preview(ctx, critical(), "")
	for i, err := range []error{e1, e2, e3} {
		if !errors.Is(err, domain.ErrTrackerCannot) {
			t.Errorf("%d: %v", i, err)
		}
	}
	if _, _, err := tr.CreateIssue(ctx, critical(), "shop"); err != nil {
		t.Fatalf("tickets go on: %v", err)
	}
}
