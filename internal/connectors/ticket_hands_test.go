package connectors_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// handyTracker is a container with both operations of D292. A nil function is an operation that it does not have.
type handyTracker struct {
	readingTracker
	find    func(*trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error)
	assign  func(*trackerv1.AssignRequest) (*trackerv1.AssignResponse, error)
	texts   []string
	assigns []*trackerv1.AssignRequest
}

func (h *handyTracker) FindTicket(ctx context.Context, r *trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error) {
	h.texts = append(h.texts, r.GetText())
	if h.find == nil {
		return h.UnimplementedTrackerServiceServer.FindTicket(ctx, r)
	}
	return h.find(r)
}

func (h *handyTracker) Assign(ctx context.Context, r *trackerv1.AssignRequest) (*trackerv1.AssignResponse, error) {
	h.assigns = append(h.assigns, r)
	if h.assign == nil {
		return h.UnimplementedTrackerServiceServer.Assign(ctx, r)
	}
	return h.assign(r)
}

func finds(r *trackerv1.FindTicketResponse) func(*trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error) {
	return func(*trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error) { return r, nil }
}

func shows(s *trackerv1.PolledTicketState) func(*trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
	return func(r *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
		s.TicketRef = r.GetTicketRefs()[0]
		return &trackerv1.PollStatesResponse{States: []*trackerv1.PolledTicketState{s}}, nil
	}
}

func noPoll(*trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
	return nil, status.Error(codes.Unimplemented, "")
}

func TestFindingATicketThatIsThere(t *testing.T) {
	const pasted = "https://jira.example.com/browse/SEC-7"
	open := shows(&trackerv1.PolledTicketState{Category: "doing", ExternalStatus: "In Review", PlatformId: "10"})
	there := finds(&trackerv1.FindTicketResponse{Found: true, TicketId: " SEC-7 ", TicketUrl: pasted, Title: "Old work"})
	for name, c := range map[string]struct {
		find func(*trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error)
		poll func(*trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error)
		want domain.FoundTicket
		err  error
		says string
	}{
		"open":   {find: there, poll: open, want: domain.FoundTicket{Ref: "SEC-7", URL: pasted, Title: "Old work", PlatformID: "10", Status: "In Review"}},
		"closed": {find: there, poll: shows(&trackerv1.PolledTicketState{Category: "done", ExternalStatus: "Done"}), want: domain.FoundTicket{Ref: "SEC-7", URL: pasted, Title: "Old work", Closed: true, Status: "Done"}},
		"a trap": {find: finds(&trackerv1.FindTicketResponse{Found: true, TicketId: "SEC-7", TicketUrl: "javascript:alert(1)"}), poll: open, want: domain.FoundTicket{Ref: "SEC-7", PlatformID: "10", Status: "In Review"}},

		"not there":                  {find: finds(&trackerv1.FindTicketResponse{}), poll: open, err: domain.ErrTicketNotFound},
		"another project":            {find: finds(&trackerv1.FindTicketResponse{Reason: "OPS is not a project of this connection"}), poll: open, err: domain.ErrTicketNotFound, says: "OPS is not a project"},
		"found without a key":        {find: finds(&trackerv1.FindTicketResponse{Found: true}), poll: open, err: domain.ErrTicketNotFound},
		"a key too long to keep":     {find: finds(&trackerv1.FindTicketResponse{Found: true, TicketId: strings.Repeat("x", domain.MaxMappingValue+1)}), poll: open, err: domain.ErrTicketNotFound},
		"gone between the two calls": {find: there, poll: shows(&trackerv1.PolledTicketState{Missing: true}), err: domain.ErrTicketNotFound},
		"the platform said no":       {find: finds(&trackerv1.FindTicketResponse{Error: &trackerv1.TrackerCallError{HttpStatus: 401, Message: "bad token"}}), poll: open, says: "bad token"},

		"nobody can say whether it is open": {find: there, poll: noPoll, err: domain.ErrTrackerCannot},

		"an older container, which would read any key": {poll: open, err: domain.ErrTrackerCannot},
	} {
		svc := &handyTracker{find: c.find}
		svc.poll = c.poll
		got, err := reader(t, svc).FindTicket(context.Background(), pasted)
		switch {
		case c.err == nil && c.says == "":
			if err != nil || got != c.want {
				t.Errorf("%s: %+v %v", name, got, err)
			}
		case err == nil || c.err != nil && !errors.Is(err, c.err) || !strings.Contains(err.Error(), c.says) || got != (domain.FoundTicket{}):
			t.Errorf("%s: %+v %v, expected %v %q", name, got, err, c.err, c.says)
		}
		if c.find == nil && len(svc.asked) != 0 {
			t.Errorf("%s: it was read all the same", name)
		}
		if len(svc.texts) != 1 || svc.texts[0] != pasted {
			t.Errorf("%s: asked for %q", name, svc.texts)
		}
	}
}

// A ticket that was moved is linked only where the connection works. PollStates follows it anywhere.
func TestFindingATicketThatWasMoved(t *testing.T) {
	const at = "https://jira.example.com/browse/"
	for name, c := range map[string]struct {
		uses  string            // the projects of the connection
		moves map[string]string // where each key leads
		want  domain.FoundTicket
		asked []string
	}{
		"to another project of this connection": {"SEC PAY", map[string]string{"SEC-7": "PAY-9"}, domain.FoundTicket{Ref: "PAY-9", URL: at + "PAY-9", Title: "PAY-9", PlatformID: "10"}, []string{"SEC-7", "PAY-9"}},
		"to a project that it does not use":     {"SEC", map[string]string{"SEC-7": "OPS-1"}, domain.FoundTicket{}, []string{"SEC-7", "OPS-1"}},
		"again while it is looked for":          {"SEC PAY", map[string]string{"SEC-7": "PAY-9", "PAY-9": "OPS-1"}, domain.FoundTicket{}, []string{"SEC-7", "PAY-9"}},
	} {
		svc := &handyTracker{find: func(r *trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error) {
			if project, _, _ := strings.Cut(r.GetText(), "-"); !strings.Contains(c.uses, project) {
				return &trackerv1.FindTicketResponse{Reason: project + " is not a project of this connection"}, nil
			}
			return &trackerv1.FindTicketResponse{Found: true, TicketId: r.GetText(), TicketUrl: at + r.GetText(), Title: r.GetText()}, nil
		}}
		svc.poll = func(r *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
			ref := r.GetTicketRefs()[0]
			return &trackerv1.PollStatesResponse{States: []*trackerv1.PolledTicketState{{TicketRef: ref, CurrentRef: c.moves[ref], PlatformId: "10"}}}, nil
		}
		got, err := reader(t, svc).FindTicket(context.Background(), "SEC-7")
		if got != c.want || (c.want.Ref == "") != errors.Is(err, domain.ErrTicketNotFound) || !slices.Equal(svc.texts, c.asked) {
			t.Errorf("%s: %+v %v, asked for %q", name, got, err, svc.texts)
		}
	}
}

// The container is told every project that a ticket of Rampart can be in, or it refuses to link one that is where Rampart opens its own.
func TestWhereATicketIsLookedFor(t *testing.T) {
	var got []string
	svc := &handyTracker{find: func(r *trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error) {
		got = r.GetPlaces()
		return &trackerv1.FindTicketResponse{}, nil
	}}
	tr, err := connectors.NewGrpcTracker(domain.ExternalTrackerConnectorConfig{TrackerRef: domain.ExternalTrackerRef{Scope: "cluster", Name: "jira"},
		DefaultProject: "SEC", Config: []byte(`{"site":"x"}`)}, startFakeTrackerClient(t, svc), nil, "https://rampart.example.com")
	if err != nil {
		t.Fatal(err)
	}
	ask := func() []string {
		_, _ = tr.FindTicket(context.Background(), "SEC-7")
		return got
	}
	if p := ask(); !slices.Equal(p, []string{"SEC"}) {
		t.Errorf("the default: %q", p)
	}
	tr.SetTicketingPolicy(domain.ConnectorTicketingPolicy{Project: " GEN ", Projects: map[string]string{"shop": "PAY", "web": "OPS", "old": " "}})
	if p := ask(); !slices.Equal(p, []string{"GEN", "OPS", "PAY", "SEC"}) {
		t.Errorf("with a policy: %q", p)
	}
}

// telling is a container that says what it can do.
type telling struct {
	fakeTrackerService
	can []string
	err error
}

func (s *telling) GetMetadata(context.Context, *trackerv1.GetMetadataRequest) (*trackerv1.GetMetadataResponse, error) {
	return &trackerv1.GetMetadataResponse{Capabilities: s.can}, s.err
}

func TestWhatAContainerSaysItCanDo(t *testing.T) {
	for _, c := range []struct {
		can  []string
		want domain.TrackerHands
	}{
		{[]string{"comment", "find_ticket", "assign", "poll"}, domain.TrackerHands{Find: true, Assign: true}},
		{[]string{"find_ticket"}, domain.TrackerHands{}}, // it cannot say whether the ticket is open, so none is linked
		{[]string{"poll", "assign"}, domain.TrackerHands{Assign: true}},
		{nil, domain.TrackerHands{}},
	} {
		if got, err := reader(t, &telling{can: c.can}).Hands(context.Background()); err != nil || got != c.want {
			t.Errorf("%q: %+v %v", c.can, got, err)
		}
	}
	if _, err := reader(t, &telling{err: status.Error(codes.Unavailable, "")}).Hands(context.Background()); err == nil {
		t.Error("no answer is not an answer")
	}
}

// saying is a container whose comments fail.
type saying struct {
	fakeTrackerService
	err  error
	said *trackerv1.TrackerCallError
}

func (s *saying) Comment(context.Context, *trackerv1.CommentRequest) (*trackerv1.CommentResponse, error) {
	return &trackerv1.CommentResponse{Error: s.said}, s.err
}

func TestACommentThatFails(t *testing.T) {
	say := func(s *saying) error { return reader(t, s).Comment(context.Background(), "SEC-7", "x") }
	if err := say(&saying{}); err != nil {
		t.Error(err)
	}
	if err := say(&saying{err: status.Error(codes.DeadlineExceeded, "")}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("no answer: %v", err)
	}
	if err := say(&saying{err: status.Error(codes.Unimplemented, "")}); !errors.Is(err, domain.ErrTrackerCannot) {
		t.Errorf("no such call: %v", err)
	}
	var te *domain.TrackerError
	if err := say(&saying{said: &trackerv1.TrackerCallError{HttpStatus: 504, Message: "slow"}}); !errors.As(err, &te) || te.Status != 504 {
		t.Errorf("the platform did not answer: %v", err)
	}
}

func TestTheNoteOfALinkedTicket(t *testing.T) {
	tr := reader(t, &handyTracker{})
	var fs []*domain.Finding
	for range 23 {
		fs = append(fs, &domain.Finding{ID: domain.NewID(), Title: "SQL injection in\nlogin", Severity: domain.SeverityHigh})
	}
	one, many := tr.LinkNote(fs[:1]), tr.LinkNote(fs)
	if !strings.Contains(one, "linked in Rampart") || !strings.Contains(one, "\n- SQL injection in login") || strings.Contains(one, "more") {
		t.Errorf("one: %q", one)
	}
	if n := strings.Count(many, "\n- SQL"); n != 20 || !strings.HasSuffix(many, "\n- and 3 more") {
		t.Errorf("many: %d %q", n, many[len(many)-40:])
	}
}

func TestGivingATicketToAMember(t *testing.T) {
	ok := func(r *trackerv1.AssignRequest) (*trackerv1.AssignResponse, error) {
		return &trackerv1.AssignResponse{Assigned: true, AssigneeName: "Robin\nA."}, nil
	}
	svc := &handyTracker{assign: ok}
	tr := reader(t, svc)
	got, err := tr.AssignTicket(context.Background(), "SEC-7", "robin@acme.example")
	if err != nil || got != (domain.TicketAssignment{Assigned: true, Name: "Robin A."}) {
		t.Fatalf("%+v %v", got, err)
	}
	if r := svc.assigns[0]; r.GetTicketRef() != "SEC-7" || r.GetEmail() != "robin@acme.example" || r.GetAccount() != "" || r.GetTarget() == nil {
		t.Fatalf("asked %+v", r)
	}
	for name, c := range map[string]struct {
		res  *trackerv1.AssignResponse
		want domain.TicketAssignment
	}{
		"with a reason": {&trackerv1.AssignResponse{Reason: "nobody has this address"}, domain.TicketAssignment{Why: "nobody has this address"}},
		"without one":   {&trackerv1.AssignResponse{}, domain.TicketAssignment{Why: "The tracker did not say why."}},
	} {
		svc.assign = func(*trackerv1.AssignRequest) (*trackerv1.AssignResponse, error) { return c.res, nil }
		if got, err := tr.AssignTicket(context.Background(), "SEC-7", "robin@acme.example"); err != nil || got != c.want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
	svc.assign = func(*trackerv1.AssignRequest) (*trackerv1.AssignResponse, error) {
		return &trackerv1.AssignResponse{Assigned: true, Error: &trackerv1.TrackerCallError{HttpStatus: 403, Message: "not allowed"}}, nil
	}
	if got, err := tr.AssignTicket(context.Background(), "SEC-7", ""); err == nil || got.Assigned {
		t.Errorf("the platform said no: %+v %v", got, err)
	}
	svc.assign = nil
	if _, err := tr.AssignTicket(context.Background(), "SEC-7", ""); !errors.Is(err, domain.ErrTrackerCannot) {
		t.Errorf("an older container: %v", err)
	}
}
