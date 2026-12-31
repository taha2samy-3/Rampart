package ticketsim_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/connectors/ticketsim"
	"rampart/internal/domain"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// bench is one tenant with one tracker. Its time moves only when a test says so.
type bench struct {
	t   *testing.T
	m   *memory
	p   *ticketsim.Platform
	tr  domain.Tracker
	k   *connectors.Ticketing
	now time.Time
}

func newBench(t *testing.T, kind ticketsim.Kind) *bench {
	b := &bench{t: t, m: newMemory(start), p: ticketsim.NewPlatform(kind, 1), now: start}
	b.tr = b.p
	b.restart()
	return b
}

func (b *bench) restart() {
	b.k = connectors.NewTicketing(b.m, ticketsim.Resolver{Tenant: b.m.tenant, Tracker: b.tr}, quiet).SetAcceptances(b.m)
}

func (b *bench) after(d time.Duration) connectors.PassResult {
	b.now = b.now.Add(d)
	return b.k.Pass(context.Background(), b.now)
}

func (b *bench) save(fs ...*domain.Finding) {
	b.t.Helper()
	for _, f := range fs {
		if err := b.m.Save(context.Background(), f); err != nil {
			b.t.Fatal(err)
		}
	}
}

func (b *bench) state(f *domain.Finding, s domain.FindingState) {
	b.t.Helper()
	f.State = s
	b.save(f)
}

func (b *bench) openIssues() (n int) {
	for _, i := range b.p.Issues {
		if i.Open {
			n++
		}
	}
	return n
}

func (b *bench) noted(kind string) (n int) {
	for _, x := range b.m.notes {
		if x.Kind == kind {
			n++
		}
	}
	return n
}

func (b *bench) eq(what string, got, want any) {
	b.t.Helper()
	if got != want {
		b.t.Fatalf("%s: got %v, want %v", what, got, want)
	}
}

func crit(title string) *domain.Finding { return finding(title, domain.SeverityCritical) }

func TestATicketIsClosedAndOpenedAgainWithItsFinding(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.eq("open tickets", b.openIssues(), 1)
	issue := b.p.Issues["SIM-1"]

	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.eq("open after the fix", issue.Open, false)
	b.eq("comments", strings.Join(issue.Comments, "|"), "The finding is fixed: a scan no longer reports it.")
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketClosed)

	calls := b.p.Calls
	b.after(time.Minute)
	b.eq("calls when nothing is to do", b.p.Calls, calls)

	b.state(f, domain.StateOpen)
	b.after(time.Minute)
	b.eq("open after it came back", issue.Open, true)
	b.eq("tickets", len(b.p.Issues), 1)
	b.eq("last comment", issue.Comments[1], "The finding is open again in Rampart.")
}

func TestATicketThatCannotBeOpenedAgainIsReplaced(t *testing.T) {
	b := newBench(t, ticketsim.Kind{NoReopen: true})
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.state(f, domain.StateOpen)
	b.after(time.Minute)
	b.eq("old", b.p.Issues["SIM-1"].Open, false)
	b.eq("new", b.p.Issues["SIM-2"].Open, true)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketReplaced)
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.eq("open tickets", b.openIssues(), 0)
}

// Fault 4 of docs/58: one refused token failed every waiting ticket for good.
func TestARefusedTokenPausesTheTrackerAndLosesNoTicket(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	b.p.TokenDead = true
	fs := []*domain.Finding{crit("A"), crit("B"), crit("C")}
	b.save(fs...)
	for range 48 {
		b.after(time.Hour)
	}
	b.eq("tickets", len(b.p.Issues), 0)
	b.eq("told", b.noted("tracker_paused"), 1)
	b.eq("given up", b.noted("ticket_failed"), 0)
	for _, f := range fs {
		b.eq("attempts of "+f.Title, b.m.ledger[f.ID].attempts, 0)
	}
	b.eq("state", b.m.health["sim"].State, domain.TrackerPaused)
	calls := b.p.Calls
	b.after(time.Minute)
	b.eq("calls while it is paused", b.p.Calls, calls)

	b.p.TokenDead = false
	b.after(time.Hour)
	b.eq("open tickets", b.openIssues(), 3)
	b.eq("told that it works", b.noted("tracker_works"), 1)
	b.eq("works", b.m.health["sim"].Works(), true)
}

// A token that can read and not write passes the check. It is still the tracker's trouble, and one message is enough.
func TestATokenThatMayNotOpenTicketsPausesTheTracker(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	b.p.NoCreate = true
	fs := []*domain.Finding{crit("A"), crit("B")}
	b.save(fs...)
	for range 30 {
		b.after(time.Hour)
	}
	b.eq("told", b.noted("tracker_paused"), 1)
	b.eq("told that it works", b.noted("tracker_works"), 0)
	b.eq("given up", b.noted("ticket_failed"), 0)
	b.eq("attempts", b.m.ledger[fs[0].ID].attempts+b.m.ledger[fs[1].ID].attempts, 0)
	b.p.NoCreate = false
	b.after(time.Hour)
	b.eq("open tickets", b.openIssues(), 2)
	b.eq("told that it works", b.noted("tracker_works"), 1)
}

func TestAPlatformThatGivesNoAnswerIsToldOfAfterAWhile(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	b.p.Down = true
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.after(5 * time.Minute)
	b.eq("told after 6 minutes", b.noted("tracker_paused"), 0)
	b.after(20 * time.Minute)
	b.eq("told after 26 minutes", b.noted("tracker_paused"), 1)
	b.eq("state", b.m.health["sim"].State, domain.TrackerUnreachable)
	b.p.Down = false
	b.after(31 * time.Minute)
	b.eq("open tickets", b.openIssues(), 1)
	b.eq("attempts", b.m.ledger[f.ID].attempts, 0)
}

func TestTheTimeThePlatformAsksForIsKept(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	b.p.Fail = func(string, string, *domain.Finding) error {
		return &domain.TrackerError{Status: 429, Message: "slow down", RetryAfter: 10 * time.Minute}
	}
	b.save(crit("A"), crit("B"))
	b.after(time.Minute)
	calls := b.p.Calls
	b.eq("calls", calls, 1)
	b.after(9 * time.Minute)
	b.eq("calls before the time", b.p.Calls, calls)
	b.p.Fail = nil
	b.after(time.Minute)
	b.eq("open tickets", b.openIssues(), 2)
	b.eq("messages", len(b.m.notes), 0)
}

func TestATicketThePlatformRefusesDoesNotStopTheOthers(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	b.p.Fail = func(op, _ string, f *domain.Finding) error {
		if op == "create" && f.Title == "B" {
			return &domain.TrackerError{Status: 400, Message: "the field 'Team' is required"}
		}
		return nil
	}
	fs := []*domain.Finding{crit("A"), crit("B"), crit("C")}
	b.save(fs...)
	b.after(time.Minute)
	b.eq("open tickets", b.openIssues(), 2)
	b.eq("status", b.m.ledger[fs[1].ID].status, "failed")
	b.eq("told", b.noted("ticket_failed"), 1)
	if n := b.m.notes[0]; !strings.Contains(n.Body, "the field 'Team' is required") || n.Link != "/findings?sel="+fs[1].ID.String() {
		t.Fatalf("the message does not say which and why: %+v", n)
	}
	b.eq("works", b.m.health["sim"].Works(), true)
	b.after(time.Hour)
	b.eq("told once", b.noted("ticket_failed"), 1)
}

func TestManyRefusedTicketsAreOneMessage(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	b.p.Fail = func(string, string, *domain.Finding) error { return &domain.TrackerError{Status: 422, Message: "no"} }
	b.save(crit("A"), crit("B"), crit("C"))
	b.after(time.Minute)
	b.eq("messages", len(b.m.notes), 1)
	b.eq("title", b.m.notes[0].Title, "3 tickets could not be opened")
}

// tuned is a platform with settings.
type tuned struct {
	*ticketsim.Platform
	policy domain.ConnectorTicketingPolicy
	print  string
}

func (t *tuned) TicketingPolicy() domain.ConnectorTicketingPolicy { return t.policy }
func (t *tuned) Fingerprint() string                              { return t.print }
func (t *tuned) MaxPerHour() int                                  { return t.policy.MaxPerHour }

func TestNewSettingsTryAgainWhatWasGivenUp(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	tr := &tuned{Platform: b.p, print: "1"}
	b.tr = tr
	b.restart()
	b.after(0)
	b.p.Fail = func(string, string, *domain.Finding) error {
		return &domain.TrackerError{Status: 422, Message: "unknown issue type"}
	}
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.eq("status", b.m.ledger[f.ID].status, "failed")
	b.p.Fail = nil
	b.after(time.Hour)
	b.eq("without a change", b.openIssues(), 0)
	tr.print = "2"
	b.after(time.Minute)
	b.eq("after a change", b.openIssues(), 1)
}

func TestAPausedTrackerIsTriedAtOnceWhenItsSettingsChange(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	tr := &tuned{Platform: b.p, print: "1"}
	b.tr = tr
	b.restart()
	b.after(0)
	b.p.TokenDead = true
	b.save(crit("A"))
	b.after(time.Minute)
	b.p.TokenDead, tr.print = false, "2"
	b.after(time.Minute) // the next try by itself is in four minutes
	b.eq("open tickets", b.openIssues(), 1)
}

// Where each application has a project, one wrong project is about one application.
func TestAWrongProjectOfOneApplicationDoesNotPauseTheTracker(t *testing.T) {
	refuse := func(op, _ string, f *domain.Finding) error {
		if op == "create" && f.Title == "A" {
			return &domain.TrackerError{Status: 404, Scope: "tracker", Message: "no project PAY"}
		}
		return nil
	}
	for name, projects := range map[string]map[string]string{"one project": nil, "a project each": {"a": "PAY", "b": "WEB"}} {
		b := newBench(t, ticketsim.Kind{})
		b.tr = &tuned{Platform: b.p, policy: domain.ConnectorTicketingPolicy{Projects: projects}}
		b.restart()
		b.after(0)
		b.p.Fail = refuse
		b.save(crit("A"), crit("B"))
		b.after(time.Minute)
		b.after(2 * time.Hour)
		if projects == nil {
			b.eq(name, b.m.health["sim"].State, domain.TrackerPaused)
			continue
		}
		b.eq(name, b.openIssues(), 1)
		b.eq(name, b.m.health["sim"].Works(), true)
	}
}

func TestWhatWasThereBeforeGetsNoTicket(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	old := []*domain.Finding{crit("old 1"), crit("old 2")}
	b.save(old...) // reserved, while there was no tracker yet
	b.after(0)
	b.eq("tickets", len(b.p.Issues), 0)
	b.save(append(old, crit("new"))...)
	b.after(time.Minute)
	b.eq("tickets", len(b.p.Issues), 1)
	b.eq("whose", b.p.Issues["SIM-1"].Title, "new")
	b.state(old[0], domain.StateFixed)
	b.after(time.Minute)
	b.state(old[0], domain.StateOpen)
	b.after(time.Minute)
	b.eq("one that came back", len(b.p.Issues), 2)
}

func TestTheBandOfThePolicyDecides(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	tr := &tuned{Platform: b.p}
	b.tr = tr
	b.restart()
	b.after(0)
	high, crt := finding("high", domain.SeverityHigh), crit("critical")
	risky := finding("risky", domain.SeverityLow)
	risky.RiskBand = domain.SeverityCritical
	b.save(high, crt, risky)
	b.after(time.Minute)
	b.eq("tickets from critical on", len(b.p.Issues), 2)

	tr.policy.MinBand = "high"
	b.after(time.Minute)
	b.save(high, crt, risky)
	b.after(time.Minute)
	b.eq("the high one that was there before", len(b.p.Issues), 2)
	b.save(finding("new high", domain.SeverityHigh), finding("new medium", domain.SeverityMedium))
	b.after(time.Minute)
	b.eq("tickets from high on", len(b.p.Issues), 3)
}

// An upgrade: tickets of findings that were closed long ago are not all closed at once without a question.
func TestTicketsFromBeforeWaitForAPerson(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	fixed, open := crit("fixed"), crit("open")
	fixed.State = domain.StateFixed
	b.save(fixed, open)
	for i, f := range []*domain.Finding{fixed, open} {
		ref, url, _ := b.p.CreateIssue(context.Background(), f, "")
		b.m.ledger[f.ID] = &reservation{status: "done"}
		b.m.add("sim", ref, url).findings = append(b.m.tickets[i].findings, f.ID)
	}
	for range 3 {
		b.after(time.Hour)
	}
	b.eq("open tickets", b.openIssues(), 2)
	b.eq("asked", b.noted("tickets_held"), 1)
	b.eq("how many", b.m.notes[0].Title, "1 older tickets wait for your decision")
	b.m.ticket("SIM-1").held = false // "yes, close them"
	b.after(time.Hour)
	b.eq("open tickets after the decision", b.openIssues(), 1)
	b.state(open, domain.StateFixed) // one that was as it should be is followed from the start
	b.after(time.Hour)
	b.eq("open tickets at the end", b.openIssues(), 0)
}

func TestTheCommentIsWrittenOnceHoweverOftenClosingFails(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.p.Fail = func(op, _ string, _ *domain.Finding) error {
		if op == "close" {
			return &domain.TrackerError{Status: 409, Message: "locked"}
		}
		return nil
	}
	b.state(f, domain.StateFixed)
	for range 4 {
		b.after(time.Hour)
	}
	b.eq("comments", len(b.p.Issues["SIM-1"].Comments), 1)
	b.p.Fail = nil
	b.after(7 * time.Hour)
	b.eq("open", b.p.Issues["SIM-1"].Open, false)
	b.eq("comments", len(b.p.Issues["SIM-1"].Comments), 1)
}

func TestAPlatformThatCannotCloseSaysSo(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.p.Fail = func(op, _ string, _ *domain.Finding) error {
		if op == "close" {
			return domain.ErrTrackerCannot
		}
		return nil
	}
	b.state(f, domain.StateFixed)
	b.after(time.Hour)
	calls := b.p.Calls
	b.after(24 * time.Hour)
	b.eq("calls after it was given up", b.p.Calls, calls)
	y := b.m.ticket("SIM-1").sync
	if !y.GivenUp || !strings.Contains(y.Error, "close it there") {
		t.Fatalf("nobody is told to close it: %+v", y)
	}
	b.eq("the comment", len(b.p.Issues["SIM-1"].Comments), 1)
	b.state(f, domain.StateOpen) // it is open again, as its ticket is
	b.after(time.Hour)
	b.eq("what was tried", b.m.ticket("SIM-1").sync, domain.TicketSync{})
}

func TestADeletedTicketIsNotMadeAgain(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	delete(b.p.Issues, "SIM-1")
	b.state(f, domain.StateFixed)
	b.after(time.Hour)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketMissing)
	b.state(f, domain.StateOpen)
	b.after(time.Hour)
	b.eq("tickets", len(b.p.Issues), 0)
	b.eq("works", b.m.health["sim"].Works(), true)
}

func TestALostAnswerDoesNotLeadToTwoTickets(t *testing.T) {
	for name, state := range map[string]domain.FindingState{"still open": domain.StateOpen, "fixed since": domain.StateFixed} {
		b := newBench(t, ticketsim.Kind{})
		b.after(0)
		b.m.failComplete = true // the ticket is made, and nobody can write it down
		f := crit("A")
		b.save(f)
		b.after(time.Minute)
		b.eq(name+", tickets", len(b.p.Issues), 1)
		b.m.failComplete = false
		b.state(f, state)
		b.after(time.Hour)
		b.eq(name+", tickets", len(b.p.Issues), 1)
		b.after(time.Hour)
		b.eq(name+", open", b.p.Issues["SIM-1"].Open, state == domain.StateOpen)
	}
}

func TestTheHourlyLimitDefersAndLosesNothing(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.tr = &tuned{Platform: b.p, policy: domain.ConnectorTicketingPolicy{MaxPerHour: 2}}
	b.restart()
	b.after(0)
	b.save(crit("A"), crit("B"), crit("C"), crit("D"), crit("E"))
	for want, i := 2, 0; i < 3; i++ {
		b.after(61 * time.Minute)
		b.eq("tickets", len(b.p.Issues), min(want, 5))
		want += 2
	}
}

func TestATrackerThatCannotBeSetUpIsToldOfOnce(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.k = connectors.NewTicketing(b.m, ticketsim.Resolver{Tenant: b.m.tenant, Err: errors.New("the secret jira-token is not there")}, quiet)
	f := crit("A")
	b.save(f)
	for range 30 {
		b.after(time.Hour)
	}
	b.eq("told", b.noted("tracker_paused"), 1)
	b.eq("status", b.m.ledger[f.ID].status, "reserved")
	b.eq("attempts", b.m.ledger[f.ID].attempts, 0)
}

// The ticket of a duplicate stays while the finding it is a duplicate of is open and has none.
func TestTheTicketOfADuplicate(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	a := crit("A")
	b.save(a)
	b.after(time.Minute)
	orig := finding("original", domain.SeverityMedium)
	b.save(orig)
	a.DuplicateOfID = &orig.ID
	b.state(a, domain.StateDuplicate)
	b.after(time.Minute)
	b.eq("open while the original is", b.openIssues(), 1)
	b.state(orig, domain.StateFixed)
	b.after(time.Minute)
	b.eq("open after the original is fixed", b.openIssues(), 0)
}

// Closing tickets works all the while, and says nothing about opening them.
func TestClosingATicketDoesNotEndThePauseOfOneThatMayNotOpenAny(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	old := crit("old")
	b.save(old)
	b.after(time.Minute)
	b.p.NoCreate = true
	b.save(crit("A"))
	b.after(time.Minute)
	for id := range b.m.ledger { // nothing waits to be opened in the next pass
		if r := b.m.ledger[id]; r.status == "reserved" {
			r.next = b.now.Add(100 * time.Hour)
		}
	}
	b.state(old, domain.StateFixed)
	b.m.ledger[old.ID].next = b.now
	b.after(6 * time.Minute)
	b.eq("open", b.p.Issues["SIM-1"].Open, false)
	b.eq("told that it works", b.noted("tracker_works"), 0)
	b.eq("state", b.m.health["sim"].State, domain.TrackerPaused)
}

func TestADeletedTicketIsNoticedWhereThereAreNoComments(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.p.Fail = func(op, _ string, _ *domain.Finding) error {
		if op == "comment" {
			return domain.ErrTrackerCannot
		}
		return nil
	}
	delete(b.p.Issues, "SIM-1")
	b.state(f, domain.StateFixed)
	b.after(time.Hour)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketMissing)
}

func TestTicketsGoOnAtOnceWhenTheTrackerCanBeSetUpAgain(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	res := ticketsim.Resolver{Tenant: b.m.tenant, Err: errors.New("the secret jira-token is not there")}
	good := b.k
	b.k = connectors.NewTicketing(b.m, res, quiet)
	b.save(crit("A"))
	for range 10 {
		b.after(time.Hour)
	}
	b.k = good
	b.after(time.Minute) // the next try of the ticket was to be in an hour
	b.eq("open tickets", b.openIssues(), 1)
	b.eq("told that it works", b.noted("tracker_works"), 1)
}

// A platform that has neither a check nor a search: nothing tells its own trouble from that of a ticket.
func TestWithoutAnyCheck(t *testing.T) {
	blind := func(status int) ticketsim.Fail {
		return func(op, _ string, _ *domain.Finding) error {
			if op == "find" {
				return domain.ErrTrackerCannot
			}
			if status != 0 && op == "close" {
				return &domain.TrackerError{Status: status, Message: "no"}
			}
			return nil
		}
	}
	for status, attempts := range map[int]int{401: 0, 403: 0, 500: 8} {
		b := newBench(t, ticketsim.Kind{NoCheck: true, NoRead: true})
		b.after(0)
		f := crit("A")
		b.save(f)
		b.after(time.Minute)
		b.p.Fail = blind(status)
		b.state(f, domain.StateFixed)
		for range 20 {
			b.after(7 * time.Hour)
		}
		y := b.m.ticket("SIM-1").sync
		b.eq("attempts", y.Attempts, attempts)
		b.eq("given up", y.GivenUp, attempts > 0)
		if attempts > 0 {
			continue
		}
		b.p.Fail = blind(0)
		b.after(7 * time.Hour)
		b.eq("open after the token was renewed", b.p.Issues["SIM-1"].Open, false)
	}
}

// Where nothing can be asked, a reading that worked says that the address and the token are right. So a refusal is about the ticket.
func TestAReadingCountsAsACheck(t *testing.T) {
	b := newBench(t, ticketsim.Kind{NoCheck: true})
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.save(crit("B"))
	b.after(time.Minute)
	b.p.Fail = func(op, what string, _ *domain.Finding) error {
		if op == "find" {
			return domain.ErrTrackerCannot
		}
		if op == "close" && what == "SIM-1" {
			return &domain.TrackerError{Status: 403, Message: "this one is locked"}
		}
		return nil
	}
	b.state(f, domain.StateFixed)
	for range 20 {
		b.after(7 * time.Hour)
	}
	b.eq("given up", b.m.ticket("SIM-1").sync.GivenUp, true)
	b.eq("the tracker works", b.m.health["sim"].Works(), true)
}

// The connection is taken away and made again. Nobody is told that tickets wait, and what waited is opened when it is back.
func TestATrackerThatIsTakenAwayComesBack(t *testing.T) {
	b := newBench(t, ticketsim.Kinds[0])
	b.after(0)
	a := finding("a", domain.SeverityCritical)
	b.save(a)
	b.after(time.Minute)
	b.tr = nil
	b.k = connectors.NewTicketing(b.m, noTracker{}, quiet)
	c := finding("c", domain.SeverityCritical)
	b.save(c)
	b.state(a, domain.StateFixed)
	b.after(time.Hour)
	if b.m.active != "" || b.openIssues() != 1 || len(b.m.notes) != 0 {
		t.Fatalf("active %q, %d open, notes %v", b.m.active, b.openIssues(), b.m.notes)
	}
	b.tr = b.p
	b.restart()
	b.after(time.Hour)
	if b.m.active != "sim" || b.m.held() != 0 || len(b.p.Issues) != 2 || b.openIssues() != 1 {
		t.Fatalf("active %q, held %d, %d tickets, %d open", b.m.active, b.m.held(), len(b.p.Issues), b.openIssues())
	}
}

type noTracker struct{}

func (noTracker) ResolveTracker(context.Context, uuid.UUID) (domain.Tracker, error) { return nil, nil }

func (m *memory) held() (n int) {
	for _, t := range m.tickets {
		if t.held {
			n++
		}
	}
	return n
}

// handy is a tracker that says what a person can do with its tickets.
type handy struct {
	*ticketsim.Platform
	can domain.TrackerHands
	err error
}

func (h *handy) Hands(context.Context) (domain.TrackerHands, error) { return h.can, h.err }

func TestWhatAPersonCanDoIsReadFromTheTracker(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	tr := &handy{Platform: b.p, can: domain.TrackerHands{Find: true, Assign: true}}
	b.tr = tr
	b.restart()
	b.after(0)
	b.eq("both", b.m.hands, domain.TrackerHands{Find: true, Assign: true})
	tr.can, tr.err = domain.TrackerHands{}, errors.New("no answer")
	b.after(time.Minute)
	b.eq("kept while it does not answer", b.m.hands, domain.TrackerHands{Find: true, Assign: true})
	tr.can, tr.err = domain.TrackerHands{Find: true}, nil
	b.after(time.Minute)
	b.eq("an older version of it", b.m.hands, domain.TrackerHands{Find: true})
	b.tr = b.p // a tracker that does not say, such as a package of requests
	b.restart()
	b.after(time.Minute)
	b.eq("one that does not say", b.m.hands, domain.TrackerHands{})
}

// interrupted lets somebody do something right after the comment that says why a ticket is changed.
type interrupted struct {
	*ticketsim.Platform
	then func(ref string)
}

func (i *interrupted) Comment(ctx context.Context, ref, text string) error {
	err := i.Platform.Comment(ctx, ref, text)
	if i.then != nil {
		i.then(ref)
	}
	return err
}

// D292: a pass takes many tickets up at once. One whose finding a person took off meanwhile is left as it is.
func TestATicketThatAPersonTookOverDuringThePass(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	tr := &interrupted{Platform: b.p}
	b.tr = tr
	b.restart()
	b.after(0)
	one, two := crit("A"), crit("B")
	b.save(one, two)
	b.after(time.Minute)
	b.state(one, domain.StateFixed)
	b.state(two, domain.StateFixed)
	b.after(time.Minute)
	b.eq("open after the fix", b.openIssues(), 0)
	said := len(b.p.Issues["SIM-1"].Comments) + len(b.p.Issues["SIM-2"].Comments)

	// Both came back. While the first is told, both are taken over: that one is not opened, and the other one hears nothing.
	b.state(one, domain.StateOpen)
	b.state(two, domain.StateOpen)
	leave := func(string) {
		for _, x := range b.m.tickets {
			x.State, x.findings = domain.TicketKept, nil
		}
	}
	tr.then = leave
	r := b.after(time.Minute)
	b.eq("opened again", r.Reopened, 0)
	b.eq("open there", b.openIssues(), 0)
	b.eq("comments", len(b.p.Issues["SIM-1"].Comments)+len(b.p.Issues["SIM-2"].Comments), said+1)

	// The other way: a fixed ticket gets an open finding while it is being closed.
	tr.then = nil
	f, open := crit("C"), crit("D")
	b.save(f)
	b.after(time.Minute)
	b.state(f, domain.StateFixed)
	tr.then = func(ref string) {
		b.m.findings[open.ID] = open
		b.m.ticket(ref).findings = append(b.m.ticket(ref).findings, open.ID)
	}
	b.eq("closed", b.after(time.Minute).Closed, 0)
	b.eq("still open there", b.openIssues(), 1)
}
