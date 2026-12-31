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

	"rampart/internal/domain"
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
		"a refused token finds nothing": {"FindTicket", func(q, r any) (any, error) {
			if wrongToken(q.(*pb.FindTicketRequest).GetTarget()) {
				return &pb.FindTicketResponse{}, nil
			}
			return r, nil
		}, "FindTicket with a wrong token is an error"},
		"a category nobody knows": {"PollStates", func(_, r any) (any, error) {
			for _, s := range r.(*pb.PollStatesResponse).States {
				if s.Category != "" {
					s.Category = "resolved"
				}
			}
			return r, nil
		}, `category "resolved" is not in the contract`},
		"a long fact": {"Show", func(_, r any) (any, error) {
			r.(*pb.ShowResponse).Blocks[0].Facts = []*pb.PreviewField{{Name: "Plan", Value: strings.Repeat("x", 401)}}
			return r, nil
		}, "the value of the fact Plan has more than 400"},
		"a long reason of a fact": {"Show", func(_, r any) (any, error) {
			r.(*pb.ShowResponse).Blocks[0].Facts = []*pb.PreviewField{{Name: "Plan", Because: strings.Repeat("x", 401)}}
			return r, nil
		}, "the reason of the fact Plan has more than 400"},
		"a long column": {"Show", func(_, r any) (any, error) {
			r.(*pb.ShowResponse).Blocks[0].Table.Columns[0] = strings.Repeat("x", 401)
			return r, nil
		}, "the name of a column has more than 400"},
		"a long cell": {"Show", func(_, r any) (any, error) {
			r.(*pb.ShowResponse).Blocks[0].Table.Rows[0].Cells[0].Text = strings.Repeat("\u00e9", 401)
			return r, nil
		}, "a cell of the row SEC-1 has more than 400"},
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

// watched looks at every call before it is sent, and may refuse it.
type watched struct {
	grpc.ClientConnInterface
	see func(ctx context.Context, method string, req any)
	// after is told when an answer came, and may take it away.
	after func(method string) error
}

func (w watched) Invoke(ctx context.Context, method string, req, res any, o ...grpc.CallOption) error {
	full := method
	if method = method[strings.LastIndexByte(method, '/')+1:]; strings.HasPrefix(full, "/grpc.health") {
		method = "health"
	}
	if w.see != nil {
		w.see(ctx, method, req)
	}
	err := w.ClientConnInterface.Invoke(ctx, full, req, res, o...)
	if err == nil && w.after != nil {
		err = w.after(method)
	}
	return err
}

func says(rs []Result, want string) bool {
	return slices.ContainsFunc(problems(rs), func(p string) bool { return strings.Contains(p, want) })
}

func TestAButtonIsPressedOnlyWithLeave(t *testing.T) {
	for _, write := range []bool{false, true} {
		var pressed []*pb.ActRequest
		o := options()
		o.Write = write
		rs := Run(context.Background(), watched{ClientConnInterface: start(t, &good{}, nil), see: func(_ context.Context, m string, q any) {
			if m == "Act" {
				pressed = append(pressed, q.(*pb.ActRequest))
			}
		}}, o)
		if !write {
			if len(pressed) != 0 || !slices.ContainsFunc(rs, func(r Result) bool { return r.Skipped && strings.Contains(r.Name, "refuses what is not there") }) {
				t.Errorf("without leave it pressed %v, and says %+v", pressed, rs)
			}
			continue
		}
		if len(pressed) != 2 || pressed[0].GetAction() == "assign" || !domain.ScreenID(pressed[0].GetAction()) || pressed[1].GetAction() != "assign" || pressed[1].GetRow() == "SEC-1" {
			t.Errorf("it pressed %v", pressed)
		}
	}
}

func TestNoSecretIsPrinted(t *testing.T) {
	const pem = "-----BEGIN KEY-----\nabcdefgh\n-----END KEY-----"
	for name, c := range map[string]struct {
		secret, where string
		accused       bool
	}{
		"a long one in an error": {"another-long-secret", "error", true}, "a short one in an error": {"k7Q", "error", false},
		"a long one as an id": {"abcdefgh-secret", "id", true}, "a short one as an id": {"k7q", "id", false},
		"one of many lines, quoted": {pem, "quoted", true},
	} {
		t.Run(name, func(t *testing.T) {
			o := options()
			o.Secrets["other"] = c.secret
			rs := Run(context.Background(), start(t, &good{}, func(m string, _, r any) (any, error) {
				switch x := r.(type) {
				case *pb.CommentResponse:
					if c.where == "error" {
						x.Error = &pb.TrackerCallError{Message: "refused " + c.secret}
					}
				case *pb.DescribeResponse:
					if c.where == "id" {
						x.Pages[0].Id = c.secret
					}
				case *pb.ShowResponse:
					if c.where == "quoted" {
						x.Blocks[0].Table.Rows[0].Cells[0].Link = c.secret
					}
				}
				return r, nil
			}), o)
			told := false
			for _, r := range rs {
				all := r.Name + "|" + r.Problem + "|" + r.Note
				if strings.Contains(all, c.secret) || strings.Contains(all, "abcdefgh") || strings.Contains(all, "\n") {
					t.Errorf("it prints %q", all)
				}
				told = told || strings.Contains(all, "[secret]")
			}
			if !told || says(rs, "a secret is in the answer") != c.accused {
				t.Errorf("told %v: %q", told, problems(rs))
			}
		})
	}
}

// What a ticket is after each step, and that the test leaves none open.
func TestTheTicketIsClosedAtTheEnd(t *testing.T) {
	closed := func(t *testing.T, g *good) {
		t.Helper()
		if len(g.tickets) != 1 || !g.tickets[0].closed {
			t.Errorf("it leaves %+v", g.tickets)
		}
	}
	t.Run("missing after it was opened again", func(t *testing.T) {
		reopened := false
		rs := Run(context.Background(), start(t, &good{}, func(m string, _, r any) (any, error) {
			if m == "Reopen" || m == "Close" {
				reopened = m == "Reopen"
			}
			if x, is := r.(*pb.PollStatesResponse); is && reopened && len(x.States) == 1 {
				x.States[0] = &pb.PolledTicketState{TicketRef: x.States[0].TicketRef, Missing: true}
			}
			return r, nil
		}), options())
		if !says(rs, "open again: it says that it is missing") {
			t.Errorf("%q", problems(rs))
		}
	})
	t.Run("a category is enough", func(t *testing.T) { // as for Rampart
		rs := Run(context.Background(), start(t, &good{}, func(_ string, _, r any) (any, error) {
			if x, is := r.(*pb.PollStatesResponse); is {
				for _, s := range x.States {
					s.Closed = false
				}
			}
			return r, nil
		}), options())
		if p := problems(rs); len(p) != 0 {
			t.Errorf("%q", p)
		}
	})
	t.Run("closed is enough", func(t *testing.T) {
		rs := Run(context.Background(), start(t, &good{}, func(_ string, _, r any) (any, error) {
			if x, is := r.(*pb.PollStatesResponse); is {
				for _, s := range x.States {
					s.Category = ""
				}
			}
			return r, nil
		}), options())
		if p := problems(rs); len(p) != 0 {
			t.Errorf("%q", p)
		}
	})
	t.Run("no usable address", func(t *testing.T) {
		for _, address := range []string{"", "javascript:alert(1)"} {
			g := &good{}
			rs := Run(context.Background(), start(t, g, func(_ string, _, r any) (any, error) {
				if x, is := r.(*pb.CreateIssueResponse); is {
					x.TicketUrl = address
				}
				return r, nil
			}), options())
			if !says(rs, "ticket_url is") {
				t.Errorf("%q", problems(rs))
			}
			closed(t, g)
		}
	})
	t.Run("interrupted", func(t *testing.T) {
		for _, at := range []string{"CreateIssue", "Comment", "Reopen"} {
			ctx, stop := context.WithCancel(context.Background())
			g := &good{}
			rs := Run(ctx, watched{ClientConnInterface: start(t, g, nil), after: func(m string) error {
				if m == at {
					stop()
				}
				return nil
			}}, options())
			stop()
			if Failed(rs) == nil {
				t.Errorf("%s: an interrupted test passes", at)
			}
			closed(t, g)
		}
	})
	t.Run("the answer was lost", func(t *testing.T) {
		lose := func(m string) error {
			if m == "CreateIssue" {
				return status.Error(codes.Unavailable, "gone")
			}
			return nil
		}
		g := &good{}
		rs := Run(context.Background(), watched{ClientConnInterface: start(t, g, nil), after: lose}, options())
		if p := problems(rs); !says(rs, "CreateIssue opens a ticket") || says(rs, "by hand") {
			t.Errorf("%q", p)
		}
		closed(t, g)
		rs = Run(context.Background(), watched{ClientConnInterface: start(t, &good{}, func(m string, _, r any) (any, error) {
			if m == "FindIssueByLabel" {
				return nil, status.Error(codes.Unimplemented, "")
			}
			return r, nil
		}), after: lose}, options())
		if !says(rs, "Look for a ticket with the label rampart-test-") {
			t.Errorf("nobody is told about it: %q", problems(rs))
		}
	})
	t.Run("the last close does nothing", func(t *testing.T) {
		n := 0
		g := &good{}
		rs := Run(context.Background(), start(t, g, func(m string, q, r any) (any, error) {
			if m == "Close" {
				if n++; n == 3 { // it says that it is closed, and it is not
					g.set(q.(*pb.CloseRequest).GetTicketRef(), false)
				}
			}
			return r, nil
		}), options())
		if !says(rs, "the ticket is closed when the test is over: it is \"todo\"") {
			t.Errorf("%q", problems(rs))
		}
		closed(t, g) // by the last try
	})
	t.Run("no reading and no opening again", func(t *testing.T) {
		g := &good{}
		rs := Run(context.Background(), start(t, g, func(m string, q, r any) (any, error) {
			if x, is := r.(*pb.GetMetadataResponse); is {
				x.Capabilities = []string{"find_ticket", "assign"}
			}
			if x, is := q.(*pb.ReopenRequest); is { // the model has done it already
				g.set(x.GetTicketRef(), true)
			}
			if m == "PollStates" || m == "Reopen" {
				return nil, status.Error(codes.Unimplemented, "")
			}
			return r, nil
		}), options())
		if p := problems(rs); len(p) != 0 {
			t.Errorf("%q", p)
		}
		closed(t, g)
	})
}

func TestTheSignInWithoutCheck(t *testing.T) {
	without := func(g *good, gone ...string) *grpc.ClientConn {
		return start(t, g, func(m string, _, r any) (any, error) {
			if slices.Contains(gone, m) {
				return nil, status.Error(codes.Unimplemented, "")
			}
			return r, nil
		})
	}
	bad := options()
	bad.Secrets = map[string]string{"credentials": "some-other-token"}
	g := &good{}
	if rs := Run(context.Background(), without(g, "Check"), bad); len(problems(rs)) != 1 || !says(rs, "the sign-in works") || len(g.tickets) != 0 {
		t.Errorf("a token that is refused: %q", problems(rs))
	}
	if rs := Run(context.Background(), without(&good{}, "Check"), options()); len(problems(rs)) != 0 {
		t.Errorf("%q", problems(rs))
	}
	rs := Run(context.Background(), without(&good{}, "Check", "FindIssueByLabel"), options())
	if len(problems(rs)) != 0 || !slices.ContainsFunc(rs, func(r Result) bool { return r.Skipped && strings.HasPrefix(r.Name, "the sign-in works") }) {
		t.Errorf("neither call: %+v", rs)
	}
}

func TestEachCallHasTheTimeThatRampartGives(t *testing.T) {
	seen := map[string]bool{}
	wrong := 0
	Run(context.Background(), watched{ClientConnInterface: start(t, &good{}, nil), see: func(ctx context.Context, m string, q any) {
		end, _ := ctx.Deadline()
		most := 30 * time.Second
		if slices.Contains([]string{"Describe", "Lookup", "Preview", "Show", "Act", "FindTicket", "Assign"}, m) {
			most = domain.TrackerScreenTimeout
		}
		if left := time.Until(end); left > most || left < most-5*time.Second {
			t.Errorf("%s has %s", m, left)
		}
		if r, is := q.(*pb.CheckRequest); is && r.GetTarget().GetSecrets()["credentials"] != token && len(r.GetTarget().GetConfigJson()) > 0 {
			wrong++
		}
		seen[m] = true
	}}, options())
	if len(seen) < 14 || wrong != 1 { // a platform may lock an account after a few wrong tokens
		t.Errorf("only %v, and %d times Check with a wrong token", seen, wrong)
	}
}
