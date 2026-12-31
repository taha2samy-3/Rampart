package connectors_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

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
		"open":      {find: there, poll: open, want: domain.FoundTicket{Ref: "SEC-7", URL: pasted, Title: "Old work", PlatformID: "10", Status: "In Review"}},
		"closed":    {find: there, poll: shows(&trackerv1.PolledTicketState{Category: "done", ExternalStatus: "Done"}), want: domain.FoundTicket{Ref: "SEC-7", URL: pasted, Title: "Old work", Closed: true, Status: "Done"}},
		"moved":     {find: there, poll: shows(&trackerv1.PolledTicketState{CurrentRef: "PAY-9", TicketUrl: "https://jira.example.com/browse/PAY-9"}), want: domain.FoundTicket{Ref: "PAY-9", URL: "https://jira.example.com/browse/PAY-9", Title: "Old work"}},
		"no states": {find: there, poll: noPoll, want: domain.FoundTicket{Ref: "SEC-7", URL: pasted, Title: "Old work"}},
		"a trap":    {find: finds(&trackerv1.FindTicketResponse{Found: true, TicketId: "SEC-7", TicketUrl: "javascript:alert(1)"}), poll: open, want: domain.FoundTicket{Ref: "SEC-7", PlatformID: "10", Status: "In Review"}},

		"not there":                  {find: finds(&trackerv1.FindTicketResponse{}), poll: open, err: domain.ErrTicketNotFound},
		"another project":            {find: finds(&trackerv1.FindTicketResponse{Reason: "OPS is not a project of this connection"}), poll: open, err: domain.ErrTicketNotFound, says: "OPS is not a project"},
		"found without a key":        {find: finds(&trackerv1.FindTicketResponse{Found: true}), poll: open, err: domain.ErrTicketNotFound},
		"a key too long to keep":     {find: finds(&trackerv1.FindTicketResponse{Found: true, TicketId: strings.Repeat("x", domain.MaxMappingValue+1)}), poll: open, err: domain.ErrTicketNotFound},
		"gone between the two calls": {find: there, poll: shows(&trackerv1.PolledTicketState{Missing: true}), err: domain.ErrTicketNotFound},
		"the platform said no":       {find: finds(&trackerv1.FindTicketResponse{Error: &trackerv1.TrackerCallError{HttpStatus: 401, Message: "bad token"}}), poll: open, says: "bad token"},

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
