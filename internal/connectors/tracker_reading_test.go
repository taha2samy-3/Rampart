package connectors_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

type readingTracker struct {
	fakeTrackerService
	asked []*trackerv1.PollStatesRequest
	poll  func(*trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error)
}

func (r *readingTracker) PollStates(_ context.Context, req *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
	r.asked = append(r.asked, req)
	return r.poll(req)
}

func reader(t *testing.T, svc trackerv1.TrackerServiceServer) *connectors.GrpcTracker {
	t.Helper()
	tr, err := connectors.NewGrpcTracker(domain.ExternalTrackerConnectorConfig{TrackerRef: domain.ExternalTrackerRef{Scope: "cluster", Name: "jira"}},
		startFakeTrackerClient(t, svc), map[string]string{"token": "t"}, "https://rampart.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func TestATicketAsTheContainerDescribesIt(t *testing.T) {
	long := strings.Repeat("x", domain.MaxMappingValue+1)
	for name, c := range map[string]struct {
		in   *trackerv1.PolledTicketState
		want domain.TicketSeen
	}{
		"in work": {&trackerv1.PolledTicketState{Category: "doing", ExternalStatus: "In Review", AssigneeName: "Robin", PlatformId: "10", Reason: "fixed"},
			domain.TicketSeen{Phase: domain.SeenDoing, Status: "In Review", Assignee: "Robin", PlatformID: "10"}},
		"not begun":                    {&trackerv1.PolledTicketState{Category: "todo", Closed: true}, domain.TicketSeen{Phase: domain.SeenTodo}},
		"done":                         {&trackerv1.PolledTicketState{Category: "done", Closed: true, Reason: "wont_do", ClosedByName: "Sam"}, domain.TicketSeen{Phase: domain.SeenDone, Reason: domain.DoneWontDo, ClosedBy: "Sam"}},
		"a reason that we do not know": {&trackerv1.PolledTicketState{Category: "done", Reason: "because"}, domain.TicketSeen{Phase: domain.SeenDone, Reason: domain.DoneOther}},
		"only closed":                  {&trackerv1.PolledTicketState{Closed: true}, domain.TicketSeen{Phase: domain.SeenDone, Reason: domain.DoneOther}},
		"only open":                    {&trackerv1.PolledTicketState{}, domain.TicketSeen{Phase: domain.SeenTodo}},
		"a category we do not know":    {&trackerv1.PolledTicketState{Category: "archived", Closed: true}, domain.TicketSeen{Phase: domain.SeenDone, Reason: domain.DoneOther}},
		"not there":                    {&trackerv1.PolledTicketState{Missing: true}, domain.TicketSeen{Phase: domain.SeenTodo, Missing: true}},
		"moved": {&trackerv1.PolledTicketState{CurrentRef: " PAY-9 ", TicketUrl: "https://jira.example.com/browse/PAY-9"},
			domain.TicketSeen{Phase: domain.SeenTodo, NewRef: "PAY-9", URL: "https://jira.example.com/browse/PAY-9"}},
		"the same key again":        {&trackerv1.PolledTicketState{CurrentRef: "SEC-1"}, domain.TicketSeen{Phase: domain.SeenTodo}},
		"an address that is a trap": {&trackerv1.PolledTicketState{TicketUrl: "javascript:alert(1)"}, domain.TicketSeen{Phase: domain.SeenTodo}},
		"too long to keep":          {&trackerv1.PolledTicketState{CurrentRef: long, PlatformId: long}, domain.TicketSeen{Phase: domain.SeenTodo}},
	} {
		c.in.TicketRef, c.want.Ref = "SEC-1", "SEC-1"
		svc := &readingTracker{poll: func(*trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
			return &trackerv1.PollStatesResponse{States: []*trackerv1.PolledTicketState{c.in, {TicketRef: "NOT-ASKED"}}}, nil
		}}
		got, err := reader(t, svc).ReadTickets(context.Background(), []domain.TicketKey{{Ref: "SEC-1", PlatformID: "10"}})
		if err != nil || len(got) != 1 || got[0] != c.want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if ids := svc.asked[0].GetPlatformIds(); len(ids) != 1 || ids["SEC-1"] != "10" {
			t.Errorf("%s: ids %v", name, ids)
		}
	}
}

func TestManyTicketsAreReadInParts(t *testing.T) {
	var keys []domain.TicketKey
	for i := range 250 {
		keys = append(keys, domain.TicketKey{Ref: fmt.Sprintf("SEC-%d", i)})
	}
	answer := func(req *trackerv1.PollStatesRequest) *trackerv1.PollStatesResponse {
		r := &trackerv1.PollStatesResponse{}
		for _, ref := range req.GetTicketRefs() {
			r.States = append(r.States, &trackerv1.PolledTicketState{TicketRef: ref})
		}
		return r
	}
	svc := &readingTracker{poll: func(req *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) { return answer(req), nil }}
	got, err := reader(t, svc).ReadTickets(context.Background(), keys)
	if err != nil || len(got) != 250 || got[249].Ref != "SEC-249" {
		t.Fatalf("%d %v", len(got), err)
	}
	var sizes []int
	for _, a := range svc.asked {
		sizes = append(sizes, len(a.GetTicketRefs()))
		if len(a.GetPlatformIds()) != 0 {
			t.Errorf("ids that nobody knows: %v", a.GetPlatformIds())
		}
	}
	if !slices.Equal(sizes, []int{100, 100, 50}) {
		t.Errorf("parts %v", sizes)
	}

	// The second part fails: the first is kept, and so is what came with the failure.
	for name, fail := range map[string]func(*trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error){
		"the container stopped": func(*trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
			return nil, status.Error(codes.Unavailable, "gone")
		},
		"the platform said no": func(req *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
			r := answer(req)
			r.States, r.Error = r.States[:7], &trackerv1.TrackerCallError{HttpStatus: 429, Message: "slow down", RetryAfterSeconds: 30}
			return r, nil
		},
	} {
		svc := &readingTracker{}
		svc.poll = func(req *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
			if len(svc.asked) == 2 {
				return fail(req)
			}
			return answer(req), nil
		}
		got, err := reader(t, svc).ReadTickets(context.Background(), keys)
		if want := map[string]int{"the container stopped": 100, "the platform said no": 107}[name]; err == nil || len(got) != want || len(svc.asked) != 2 {
			t.Errorf("%s: %d tickets, %d calls, %v", name, len(got), len(svc.asked), err)
		}
		var te *domain.TrackerError
		if name == "the platform said no" && (!errors.As(err, &te) || te.Status != 429 || te.RetryAfter == 0) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAContainerThatDoesNotReadTickets(t *testing.T) {
	_, err := reader(t, &fakeTrackerService{}).ReadTickets(context.Background(), []domain.TicketKey{{Ref: "SEC-1"}})
	if !errors.Is(err, domain.ErrTrackerCannot) {
		t.Errorf("%v", err)
	}
}
