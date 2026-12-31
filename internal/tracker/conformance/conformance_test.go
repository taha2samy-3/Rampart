package conformance

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	pb "rampart/pkg/api/tracker/v1"
)

// good is a container that does everything right. Each case of the test breaks one thing in it.
type good struct {
	pb.UnimplementedTrackerServiceServer
	mu      sync.Mutex
	tickets []*ticket
	looks   int // how often the label was looked for
	dead    bool
}

type ticket struct {
	label, title string
	closed       bool
}

const token = "the-right-token"

func site(ref string) string { return "https://tickets.example.com/browse/" + ref }

func (g *good) refused(t *pb.TargetContext) *pb.TrackerCallError {
	if len(t.GetConfigJson()) == 0 {
		return &pb.TrackerCallError{HttpStatus: 400, Fatal: true, Message: "spec.config.project is required"}
	}
	if t.GetSecrets()["credentials"] != token {
		return &pb.TrackerCallError{HttpStatus: 401, Fatal: true, Scope: "tracker", Message: "the token was refused"}
	}
	return nil
}

func (g *good) of(ref string) *ticket {
	for i, t := range g.tickets {
		if ref == fmt.Sprintf("SEC-%d", i+1) {
			return t
		}
	}
	return nil
}

func (g *good) gone() *pb.TrackerCallError {
	return &pb.TrackerCallError{HttpStatus: 404, Fatal: true, Scope: "ticket", Message: "there is no such ticket"}
}

func (g *good) HealthCheck(context.Context, *pb.HealthCheckRequest) (*pb.HealthCheckResponse, error) {
	return &pb.HealthCheckResponse{Status: pb.HealthCheckResponse_SERVING}, nil
}
func (g *good) GetMetadata(context.Context, *pb.GetMetadataRequest) (*pb.GetMetadataResponse, error) {
	return &pb.GetMetadataResponse{Provider: "good", DisplayName: "Good", Version: "1", ConfigSchemaJson: `{"type":"object"}`, ExampleYaml: "kind: TicketTracker",
		Capabilities: []string{"create_issue", "find_ticket", "poll", "assign"}}, nil
}
func (g *good) Check(_ context.Context, q *pb.CheckRequest) (*pb.CheckResponse, error) {
	e := g.refused(q.GetTarget())
	return &pb.CheckResponse{Ok: e == nil, Error: e}, nil
}
func (g *good) CreateIssue(_ context.Context, q *pb.CreateIssueRequest) (*pb.CreateIssueResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.refused(q.GetTarget()); e != nil {
		return &pb.CreateIssueResponse{Error: e}, nil
	}
	g.tickets = append(g.tickets, &ticket{label: q.GetIssue().GetIdempotencyLabel(), title: q.GetIssue().GetTitle()})
	ref := fmt.Sprintf("SEC-%d", len(g.tickets))
	return &pb.CreateIssueResponse{TicketId: ref, TicketUrl: site(ref)}, nil
}
func (g *good) FindIssueByLabel(_ context.Context, q *pb.FindIssueByLabelRequest) (*pb.FindIssueByLabelResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.refused(q.GetTarget()); e != nil {
		return &pb.FindIssueByLabelResponse{Error: e}, nil
	}
	for i, t := range g.tickets {
		if t.label == q.GetLabel() {
			if g.looks++; g.looks > 1 { // a platform knows a new ticket a moment later
				return &pb.FindIssueByLabelResponse{Found: true, TicketId: fmt.Sprintf("SEC-%d", i+1)}, nil
			}
		}
	}
	return &pb.FindIssueByLabelResponse{}, nil
}
func (g *good) FindTicket(_ context.Context, q *pb.FindTicketRequest) (*pb.FindTicketResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.refused(q.GetTarget()); e != nil {
		return &pb.FindTicketResponse{Error: e}, nil
	}
	ref := strings.TrimPrefix(q.GetText(), site(""))
	if strings.Contains(ref, "://") {
		return &pb.FindTicketResponse{Reason: "This is not an address of tickets.example.com."}, nil
	}
	if t := g.of(ref); t != nil {
		return &pb.FindTicketResponse{Found: true, TicketId: ref, TicketUrl: site(ref), Title: t.title}, nil
	}
	return &pb.FindTicketResponse{}, nil
}
func (g *good) Assign(_ context.Context, q *pb.AssignRequest) (*pb.AssignResponse, error) {
	if q.GetEmail() == "" {
		return &pb.AssignResponse{Assigned: true}, nil
	}
	return &pb.AssignResponse{Reason: "No account was found."}, nil
}
func (g *good) Comment(context.Context, *pb.CommentRequest) (*pb.CommentResponse, error) {
	return &pb.CommentResponse{}, nil
}
func (g *good) set(ref string, closed bool) *pb.TrackerCallError {
	g.mu.Lock()
	defer g.mu.Unlock()
	t := g.of(ref)
	if t == nil {
		return g.gone()
	}
	t.closed = closed
	return nil
}
func (g *good) Close(_ context.Context, q *pb.CloseRequest) (*pb.CloseResponse, error) {
	return &pb.CloseResponse{Error: g.set(q.GetTicketRef(), true)}, nil
}
func (g *good) Reopen(_ context.Context, q *pb.ReopenRequest) (*pb.ReopenResponse, error) {
	return &pb.ReopenResponse{Error: g.set(q.GetTicketRef(), false)}, nil
}
func (g *good) PollStates(_ context.Context, q *pb.PollStatesRequest) (*pb.PollStatesResponse, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if e := g.refused(q.GetTarget()); e != nil {
		return &pb.PollStatesResponse{Error: e}, nil
	}
	out := &pb.PollStatesResponse{}
	for _, ref := range q.GetTicketRefs() {
		s := &pb.PolledTicketState{TicketRef: ref, Category: "todo"}
		switch t := g.of(ref); {
		case t == nil:
			s.Missing, s.Category = true, ""
		case t.closed:
			s.Closed, s.Category, s.Reason = true, "done", "fixed"
		}
		out.States = append(out.States, s)
	}
	return out, nil
}
func (g *good) ParseWebhook(_ context.Context, q *pb.ParseWebhookRequest) (*pb.ParseWebhookResponse, error) {
	if s := q.GetWebhookSecret(); s == "" || q.GetHeaders()["x-tracker-token"] != s {
		return &pb.ParseWebhookResponse{RejectReason: "the signature is wrong"}, nil
	}
	return &pb.ParseWebhookResponse{Verified: true}, nil
}
func (g *good) Describe(context.Context, *pb.DescribeRequest) (*pb.DescribeResponse, error) {
	return &pb.DescribeResponse{Preview: true, Mappings: []*pb.MappingKind{{Kind: "person", Title: "Account"}}, Pages: []*pb.ScreenPage{{Id: "tickets", Title: "Tickets"}}}, nil
}
func (g *good) Lookup(_ context.Context, q *pb.LookupRequest) (*pb.LookupResponse, error) {
	if q.GetForValue() != "" {
		return &pb.LookupResponse{}, nil
	}
	return &pb.LookupResponse{Items: []*pb.LookupItem{{Id: "robin", Name: "Robin"}}}, nil
}
func (g *good) Preview(_ context.Context, q *pb.PreviewRequest) (*pb.PreviewResponse, error) {
	return &pb.PreviewResponse{Title: q.GetIssue().GetTitle(), Body: "text"}, nil
}
func (g *good) Show(context.Context, *pb.ShowRequest) (*pb.ShowResponse, error) {
	return &pb.ShowResponse{Blocks: []*pb.PageBlock{{Table: &pb.PageTable{Columns: []string{"Ticket"}, Rows: []*pb.PageRow{{Id: "SEC-1", Actions: []string{"assign"}, Cells: []*pb.PageCell{{Text: "SEC-1", Link: site("SEC-1"), Tone: "good"}}}}}}},
		Actions: []*pb.PageAction{{Id: "assign", Title: "Assign", OnRow: true, Fields: []*pb.ActionField{{Name: "who", Title: "Who", Kind: "lookup", LookupKind: "member"}}}}}, nil
}
func (g *good) Act(context.Context, *pb.ActRequest) (*pb.ActResponse, error) {
	return &pb.ActResponse{Error: g.gone()}, nil
}

// start serves a container. change may replace the answer to a call, by the name of the method.
func start(t *testing.T, g *good, change func(method string, req, res any) (any, error)) *grpc.ClientConn {
	t.Helper()
	l := bufconn.Listen(1 << 20)
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		res, err := next(ctx, req)
		if err != nil || change == nil || !strings.HasPrefix(info.FullMethod, "/rampart.") {
			return res, err
		}
		return change(info.FullMethod[strings.LastIndexByte(info.FullMethod, '/')+1:], req, res)
	}))
	pb.RegisterTrackerServiceServer(srv, g)
	if !g.dead {
		healthpb.RegisterHealthServer(srv, health.NewServer())
	}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(srv.Stop)
	conn, err := grpc.NewClient("passthrough:///x", grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return l.Dial() }), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func options() Options {
	return Options{Config: []byte(`{"project":"SEC"}`), Secrets: map[string]string{"credentials": token}, Write: true, Patience: 30 * time.Millisecond, Pause: time.Millisecond}
}

func problems(rs []Result) (out []string) {
	for _, r := range rs {
		if r.Problem != "" {
			out = append(out, r.Name+": "+r.Problem)
		}
	}
	return out
}

func TestAContainerThatIsRight(t *testing.T) {
	g := &good{}
	rs := Run(context.Background(), start(t, g, nil), options())
	if p := problems(rs); len(p) != 0 || Failed(rs) != nil {
		t.Fatalf("%s", strings.Join(p, "\n"))
	}
	if i := slices.IndexFunc(rs, func(r Result) bool { return r.Skipped }); i >= 0 {
		t.Errorf("it left out %+v", rs[i])
	}
	if len(g.tickets) != 1 || !g.tickets[0].closed {
		t.Errorf("it leaves %+v", g.tickets)
	}
	if len(rs) < 35 {
		t.Errorf("only %d things were looked at", len(rs))
	}
}

func TestHowFarItGoes(t *testing.T) {
	g := &good{}
	conn := start(t, g, nil)
	o := options()
	o.Write = false
	if rs := Run(context.Background(), conn, o); len(problems(rs)) != 0 || len(g.tickets) != 0 {
		t.Errorf("without leave to write it opened %d tickets, and says %v", len(g.tickets), problems(rs))
	}
	if rs := Run(context.Background(), conn, Options{}); len(problems(rs)) != 0 || !rs[len(rs)-1].Skipped {
		t.Errorf("without settings: %+v", rs)
	}
	o = options()
	o.Secrets = map[string]string{"credentials": "some-other-token"}
	rs := Run(context.Background(), conn, o)
	if p := problems(rs); len(p) != 1 || !strings.HasPrefix(p[0], "Check takes these settings") || len(g.tickets) != 0 {
		t.Errorf("a connection that does not work is said once: %v", p)
	}
}

// A container that has only what it must have is told what it does not have, and passes.
func TestTheSmallestContainer(t *testing.T) {
	g := &good{}
	rs := Run(context.Background(), start(t, g, func(m string, _, res any) (any, error) {
		if slices.Contains([]string{"HealthCheck", "GetMetadata", "CreateIssue", "Check"}, m) {
			if meta, is := res.(*pb.GetMetadataResponse); is {
				meta.Capabilities = []string{"create_issue"}
			}
			return res, nil
		}
		return nil, status.Error(codes.Unimplemented, m)
	}), options())
	if p := problems(rs); len(p) != 0 {
		t.Errorf("%v", p)
	}
	n := 0
	for _, r := range rs {
		if r.Skipped {
			n++
		}
	}
	if n < 9 {
		t.Errorf("it says only %d things that are not there: %+v", n, rs)
	}
}

func TestEachFaultIsFound(t *testing.T) {
	wrongToken := func(t *pb.TargetContext) bool {
		return len(t.GetConfigJson()) > 0 && t.GetSecrets()["credentials"] != token
	}
	for name, c := range map[string]struct {
		method string
		change func(req, res any) (any, error)
		want   string
	}{
		"does not serve":  {"HealthCheck", func(_, _ any) (any, error) { return &pb.HealthCheckResponse{}, nil }, "HealthCheck says"},
		"no version":      {"GetMetadata", func(_, r any) (any, error) { r.(*pb.GetMetadataResponse).Version = ""; return r, nil }, "version is empty"},
		"a broken schema": {"GetMetadata", func(_, r any) (any, error) { r.(*pb.GetMetadataResponse).ConfigSchemaJson = "{"; return r, nil }, "config_schema_json"},
		"a call without its name": {"GetMetadata", func(_, r any) (any, error) {
			r.(*pb.GetMetadataResponse).Capabilities = []string{"find_ticket", "poll"}
			return r, nil
		}, "it has Assign and does not name assign"},
		"a name without its call":  {"Assign", func(_, _ any) (any, error) { return nil, status.Error(codes.Unimplemented, "") }, "it names assign and has no Assign"},
		"empty settings are taken": {"Check", func(_, _ any) (any, error) { return &pb.CheckResponse{Ok: true}, nil }, "Check refuses empty settings"},
		"any webhook is taken":     {"ParseWebhook", func(_, _ any) (any, error) { return &pb.ParseWebhookResponse{Verified: true}, nil }, "without a signature"},
		"a webhook with no secret": {"ParseWebhook", func(q, r any) (any, error) {
			r.(*pb.ParseWebhookResponse).Verified = q.(*pb.ParseWebhookRequest).GetWebhookSecret() == ""
			return r, nil
		}, "while Rampart has no secret"},
		"a refusal without a word": {"ParseWebhook", func(_, _ any) (any, error) { return &pb.ParseWebhookResponse{}, nil }, "does not say why"},
		"a refusal of one ticket": {"Check", func(q, r any) (any, error) {
			if wrongToken(q.(*pb.CheckRequest).GetTarget()) {
				r.(*pb.CheckResponse).Error.Scope = "ticket"
			}
			return r, nil
		}, `scope is "ticket"`},
		"the token is told": {"Check", func(q, r any) (any, error) {
			if wrongToken(q.(*pb.CheckRequest).GetTarget()) {
				r.(*pb.CheckResponse).Error.Message = "no: " + q.(*pb.CheckRequest).GetTarget().GetSecrets()["credentials"]
			}
			return r, nil
		}, "a secret is in the answer: the token is in the message: no: [secret]"},
		"a refused look is a no": {"FindIssueByLabel", func(_, r any) (any, error) { r.(*pb.FindIssueByLabelResponse).Error = nil; return r, nil }, "FindIssueByLabel with a wrong token"},
		"another site is read": {"FindTicket", func(q, r any) (any, error) {
			if strings.Contains(q.(*pb.FindTicketRequest).GetText(), "invalid") {
				return &pb.FindTicketResponse{Found: true, TicketId: "SEC-1"}, nil
			}
			return r, nil
		}, "another site"},
		"a kind nobody knows":  {"Describe", func(_, r any) (any, error) { r.(*pb.DescribeResponse).Mappings[0].Kind = "planet"; return r, nil }, `"planet" is unknown`},
		"a page without an id": {"Describe", func(_, r any) (any, error) { r.(*pb.DescribeResponse).Pages[0].Id = "My Page"; return r, nil }, "no usable id"},
		"the screen signs in": {"Describe", func(q, r any) (any, error) {
			if wrongToken(q.(*pb.DescribeRequest).GetTarget()) {
				return &pb.DescribeResponse{Error: &pb.TrackerCallError{Message: "refused"}}, nil
			}
			return r, nil
		}, "Describe does not ask the platform"},
		"an account by a guess": {"Lookup", func(_, _ any) (any, error) {
			return &pb.LookupResponse{Items: []*pb.LookupItem{{Id: "x", Name: "X", Exact: true}}}, nil
		}, "has no exact one"},
		"a choice without an id": {"Lookup", func(_, _ any) (any, error) { return &pb.LookupResponse{Items: []*pb.LookupItem{{Name: "X"}}}, nil }, "Lookup of member"},
		"a cell too many": {"Show", func(_, r any) (any, error) {
			x := r.(*pb.ShowResponse).Blocks[0].Table.Rows[0]
			x.Cells = append(x.Cells, &pb.PageCell{})
			return r, nil
		}, "2 cells for 1 columns"},
		"a link of a script": {"Show", func(_, r any) (any, error) {
			r.(*pb.ShowResponse).Blocks[0].Table.Rows[0].Cells[0].Link = "javascript:alert(1)"
			return r, nil
		}, "no link that a browser may follow"},
		"a button that is not there": {"Show", func(_, r any) (any, error) { r.(*pb.ShowResponse).Actions = nil; return r, nil }, "is not one of the rows"},
		"a field nobody can draw":    {"Show", func(_, r any) (any, error) { r.(*pb.ShowResponse).Actions[0].Fields[0].Kind = "slider"; return r, nil }, `unknown kind "slider"`},
		"a button does anything":     {"Act", func(_, _ any) (any, error) { return &pb.ActResponse{Message: "Done."}, nil }, "refuses a row that is not there: it did it"},
		"the preview opens one": {"FindIssueByLabel", func(q, r any) (any, error) {
			return &pb.FindIssueByLabelResponse{Found: true, TicketId: "SEC-1", Error: r.(*pb.FindIssueByLabelResponse).Error}, nil
		}, "Preview opens nothing"},
		"a ticket without address": {"CreateIssue", func(_, r any) (any, error) { r.(*pb.CreateIssueResponse).TicketUrl = ""; return r, nil }, "ticket_url is empty"},
		"a ticket is lost": {"FindIssueByLabel", func(_, r any) (any, error) {
			return &pb.FindIssueByLabelResponse{Error: r.(*pb.FindIssueByLabelResponse).Error}, nil
		}, "a lost answer opens no second one: it is not found"},
		"another key when linked": {"FindTicket", func(_, r any) (any, error) {
			if x := r.(*pb.FindTicketResponse); x.Found {
				x.TicketId = "sec-1"
			}
			return r, nil
		}, `it gives "sec-1"`},
		"assigned by a guess":   {"Assign", func(_, _ any) (any, error) { return &pb.AssignResponse{Assigned: true, AssigneeName: "Robin"}, nil }, "to nobody by a guess"},
		"silently not assigned": {"Assign", func(_, _ any) (any, error) { return &pb.AssignResponse{}, nil }, "it gives no reason"},
		"the ended token": {"PollStates", func(q, r any) (any, error) {
			if wrongToken(q.(*pb.PollStatesRequest).GetTarget()) {
				return &pb.PollStatesResponse{States: []*pb.PolledTicketState{{TicketRef: "SEC-1", Missing: true}}}, nil
			}
			return r, nil
		}, "looks deleted"},
		"a missing ticket is open": {"PollStates", func(_, r any) (any, error) {
			for _, s := range r.(*pb.PollStatesResponse).States {
				s.Missing = false
			}
			return r, nil
		}, "a ticket is missing which is not there"},
		"closed for another reason": {"PollStates", func(_, r any) (any, error) {
			for _, s := range r.(*pb.PollStatesResponse).States {
				if s.Closed {
					s.Reason = "wont_do"
				}
			}
			return r, nil
		}, `reason is "wont_do"`},
		"closed is not done": {"PollStates", func(_, r any) (any, error) {
			for _, s := range r.(*pb.PollStatesResponse).States {
				s.Category = "todo"
			}
			return r, nil
		}, "reads the closed ticket"},
		"a gRPC error": {"Comment", func(_, _ any) (any, error) { return nil, status.Error(codes.Internal, "boom") }, "Comment: a gRPC error"},
	} {
		t.Run(name, func(t *testing.T) {
			rs := Run(context.Background(), start(t, &good{}, func(m string, q, r any) (any, error) {
				if m != c.method {
					return r, nil
				}
				return c.change(q, r)
			}), options())
			if p := problems(rs); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) || Failed(rs) == nil {
				t.Errorf("not found, only %q", p)
			}
			for _, r := range rs {
				if strings.Contains(r.Problem, token) {
					t.Errorf("the token is in the report: %s", r.Problem)
				}
			}
		})
	}
	t.Run("a close that does nothing, and one that works once", func(t *testing.T) {
		for _, c := range []struct {
			want string
			err  func(n int) *pb.TrackerCallError
		}{
			{"Close of a closed ticket is a success", func(n int) *pb.TrackerCallError {
				if n == 2 {
					return &pb.TrackerCallError{HttpStatus: 409, Message: "it is closed already"}
				}
				return nil
			}},
			{"by hand", func(int) *pb.TrackerCallError { return &pb.TrackerCallError{HttpStatus: 403, Message: "no"} }},
		} {
			n := 0
			rs := Run(context.Background(), start(t, &good{}, func(m string, _, r any) (any, error) {
				if m == "Close" {
					n++
					r.(*pb.CloseResponse).Error = c.err(n)
				}
				return r, nil
			}), options())
			if p := problems(rs); !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, c.want) }) {
				t.Errorf("%s: %q", c.want, p)
			}
		}
	})
	t.Run("no health service of gRPC", func(t *testing.T) {
		if p := problems(Run(context.Background(), start(t, &good{dead: true}, nil), options())); len(p) != 1 || !strings.Contains(p[0], "probes of Kubernetes") {
			t.Errorf("%q", p)
		}
	})
}
