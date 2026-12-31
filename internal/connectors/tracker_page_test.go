package connectors_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"rampart/internal/domain"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// pageService is a container with pages of its own.
type pageService struct {
	screenService
	show    *trackerv1.ShowResponse
	act     *trackerv1.ActResponse
	err     error
	showReq *trackerv1.ShowRequest
	actReq  *trackerv1.ActRequest
	findReq *trackerv1.FindIssueByLabelRequest
}

func (s *pageService) Show(_ context.Context, r *trackerv1.ShowRequest) (*trackerv1.ShowResponse, error) {
	s.showReq = r
	return s.show, s.err
}

func (s *pageService) FindIssueByLabel(_ context.Context, r *trackerv1.FindIssueByLabelRequest) (*trackerv1.FindIssueByLabelResponse, error) {
	s.findReq = r
	return &trackerv1.FindIssueByLabelResponse{}, nil
}

func (s *pageService) Act(_ context.Context, r *trackerv1.ActRequest) (*trackerv1.ActResponse, error) {
	s.actReq = r
	return s.act, s.err
}

func field(name, kind string) *trackerv1.ActionField {
	return &trackerv1.ActionField{Name: name, Title: "T", Kind: kind}
}

// A container adds pages, and Rampart takes from them only what it can draw.
func TestPagesOfAContainer(t *testing.T) {
	ctx, long := context.Background(), strings.Repeat("é", 9000)
	pages := []*trackerv1.ScreenPage{{Id: "Bad Id", Title: "x"}, {Id: "empty"}, {Id: "sprints", Title: "Sprints\n", Help: "h"}, {Id: "sprints", Title: "again"}}
	for i := range 20 {
		pages = append(pages, &trackerv1.ScreenPage{Id: fmt.Sprint("p", i), Title: "P"})
	}
	rows := []*trackerv1.PageRow{{Id: "7", Actions: []string{"start", "start", "refresh", "nobody"}, Cells: []*trackerv1.PageCell{
		{Text: "a\nb", Link: "https://acme.example/7", Tone: "good"}, {Text: "x", Link: "javascript://acme.example/%0aalert(1)", Tone: "pink"}, {Text: "too many"}}}, {Id: "8"}}
	for range 250 {
		rows = append(rows, &trackerv1.PageRow{})
	}
	lookup, choice := field("who", "lookup"), field("size", "choice")
	lookup.LookupKind = "person"
	choice.Choices = []*trackerv1.LookupItem{{Id: "s"}, {Id: ""}}
	svc := &pageService{
		screenService: screenService{describe: &trackerv1.DescribeResponse{Pages: pages}},
		show: &trackerv1.ShowResponse{
			Blocks: []*trackerv1.PageBlock{
				{Title: "Now", Text: "one\ntwo" + long, Facts: []*trackerv1.PreviewField{{Name: "n", Value: "v\n", Because: "b"}}},
				{Table: &trackerv1.PageTable{Columns: []string{"A", "B"}, Rows: rows, Empty: "none"}},
			},
			Actions: []*trackerv1.PageAction{
				{Id: "refresh", Title: "Refresh"}, {Id: "refresh", Title: "again"}, {Id: "No", Title: "x"}, {Id: "untitled"},
				{Id: "start", Title: "Start", OnRow: true, Confirm: "Sure?", Fields: []*trackerv1.ActionField{field("a", "text"), field("b", "long_text"), field("c", "number"), field("d", "yes_no"), lookup, choice}},
				{Id: "f1", Title: "x", Fields: []*trackerv1.ActionField{field("a", "colour")}},
				{Id: "f2", Title: "x", Fields: []*trackerv1.ActionField{field("a", "text"), field("a", "text")}},
				{Id: "f3", Title: "x", Fields: []*trackerv1.ActionField{field("a", "choice")}},
				{Id: "f4", Title: "x", Fields: []*trackerv1.ActionField{field("a", "lookup")}},
				{Id: "f5", Title: "x", Fields: []*trackerv1.ActionField{{Name: "a", Kind: "text"}}},
				{Id: "f6", Title: "x", Fields: slices.Repeat([]*trackerv1.ActionField{field("a", "text")}, 21)},
			},
		},
		act: &trackerv1.ActResponse{Message: "done\nnow", Link: "javascript://acme.example/%0aalert(1)"},
	}
	r, _ := screenRig(t, svc, domain.TicketTrackerSpec{Ticketing: &domain.ConnectorTicketingPolicy{Projects: map[string]string{"shop": "SHOP"}}},
		chose("team", "a", "PAY"), chose("team", "b", "PAY"), chose("team", "c", ""), chose("person", "x@acme.example", "acc"))
	tr, err := r.OpenTracker(ctx, uuid.New(), "sec-jira")
	if err != nil {
		t.Fatal(err)
	}
	d, err := tr.Describe(ctx)
	if err != nil || len(d.Pages) != 8 || d.Pages[0] != (domain.ScreenPage{ID: "sprints", Title: "Sprints", Help: "h"}) || d.Pages[1].ID != "p0" {
		t.Fatalf("pages: %v %+v", err, d.Pages)
	}

	got, err := tr.Show(ctx, "sprints")
	if err != nil || len(got.Blocks) != 2 || len(got.Actions) != 2 || got.Actions[0].Title != "Refresh" {
		t.Fatalf("show: %v, %d blocks, %+v", err, len(got.Blocks), got.Actions)
	}
	if a := got.Actions[1]; !a.OnRow || a.Confirm != "Sure?" || len(a.Fields) != 6 || a.Fields[4].Lookup != "person" || len(a.Fields[5].Choices) != 1 || a.Fields[5].Choices[0].Name != "s" {
		t.Fatalf("the form: %+v", a)
	}
	if b := got.Blocks[0]; !strings.HasPrefix(b.Text, "one\ntwo") || len([]rune(b.Text)) > 4000 || b.Facts[0].Value != "v" || b.Table != nil {
		t.Fatalf("the text: %d characters, %+v", len([]rune(b.Text)), b.Facts)
	}
	tb := got.Blocks[1].Table
	if len(tb.Rows) != 200 || !tb.More || tb.Empty != "none" || len(tb.Rows[0].Cells) != 2 || len(tb.Rows[1].Cells) != 2 || !slices.Equal(tb.Rows[0].Actions, []string{"start"}) {
		t.Fatalf("the table: %d rows, first %+v", len(tb.Rows), tb.Rows[0])
	}
	if c := tb.Rows[0].Cells; c[0] != (domain.PageCell{Text: "a b", Link: "https://acme.example/7", Tone: "good"}) || c[1] != (domain.PageCell{Text: "x"}) {
		t.Fatalf("cells: %+v", c)
	}
	if svc.showReq.GetPage() != "sprints" || !slices.Equal(svc.showReq.GetPlaces(), []string{"PAY", "SHOP"}) || svc.showReq.GetTarget().GetBindingName() != "sec-jira" {
		t.Fatalf("asked: %v", svc.showReq)
	}

	if _, _, err := tr.FindIssueByLabel(ctx, "rampart-1"); err != nil || !slices.Equal(svc.findReq.GetPlaces(), []string{"PAY", "SHOP"}) {
		t.Fatalf("a ticket is looked for where it can be: %v %v", err, svc.findReq)
	}

	res, err := tr.Act(ctx, domain.PageCall{Page: "sprints", Action: "start", Row: "7", Values: map[string]string{"a": "1"}})
	if err != nil || res != (domain.PageResult{Message: "done now"}) {
		t.Fatalf("act: %v %+v", err, res)
	}
	if q := svc.actReq; q.GetPage() != "sprints" || q.GetAction() != "start" || q.GetRow() != "7" || q.GetValues()["a"] != "1" || len(q.GetPlaces()) != 2 {
		t.Fatalf("sent: %v", q)
	}

	svc.act = &trackerv1.ActResponse{Error: &trackerv1.TrackerCallError{HttpStatus: 409, Message: "another sprint runs"}}
	if _, err := tr.Act(ctx, domain.PageCall{Page: "sprints", Action: "start"}); err == nil || !strings.Contains(err.Error(), "another sprint runs") {
		t.Fatalf("why it was not done: %v", err)
	}
	svc.err = status.Error(codes.DeadlineExceeded, "slow")
	if _, err := tr.Act(ctx, domain.PageCall{Page: "sprints", Action: "start"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("no answer in time: %v", err)
	}
}

func TestAContainerWithoutPages(t *testing.T) {
	r, _ := screenRig(t, &screenService{describe: &trackerv1.DescribeResponse{}}, domain.TicketTrackerSpec{})
	tr, err := r.OpenTracker(context.Background(), uuid.New(), "sec-jira")
	if err != nil {
		t.Fatal(err)
	}
	if d, err := tr.Describe(context.Background()); err != nil || d.Pages == nil || len(d.Pages) != 0 {
		t.Fatalf("no pages: %v %v", err, d.Pages)
	}
	_, e1 := tr.Show(context.Background(), "x")
	_, e2 := tr.Act(context.Background(), domain.PageCall{Page: "x", Action: "y"})
	if !errors.Is(e1, domain.ErrTrackerCannot) || !errors.Is(e2, domain.ErrTrackerCannot) {
		t.Fatalf("%v, %v", e1, e2)
	}
}

// A project that is refused is about its own tickets only when there is more than one, whatever it was chosen for.
func TestManyPlaces(t *testing.T) {
	for name, c := range map[string]struct {
		chosen []domain.TrackerMapping
		want   bool
	}{
		"nothing": {nil, false}, "a person": {[]domain.TrackerMapping{chose("person", "a@acme.example", "x")}, false},
		"a team": {[]domain.TrackerMapping{chose("team", "a", "PAY")}, true}, "an application": {[]domain.TrackerMapping{chose("application", "a", "PAY")}, true},
	} {
		r, _ := screenRig(t, &screenService{}, domain.TicketTrackerSpec{}, c.chosen...)
		tr, err := r.OpenTracker(context.Background(), uuid.New(), "sec-jira")
		if err != nil {
			t.Fatal(err)
		}
		if got := tr.(interface{ ManyPlaces() bool }).ManyPlaces(); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
