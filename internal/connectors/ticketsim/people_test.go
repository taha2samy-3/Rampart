package ticketsim_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/connectors/ticketsim"
	"rampart/internal/domain"
)

// What people do on the platform, and what Rampart answers (docs/58 section 3, D287).

const readAgain = domain.ReadOpenEvery

// opened gives a bench with one open finding and its ticket SIM-1, read once.
func opened(t *testing.T, kind ticketsim.Kind) (*bench, *domain.Finding, *ticketsim.Issue) {
	t.Helper()
	b := newBench(t, kind)
	b.after(0)
	f := crit("A")
	b.save(f)
	b.after(time.Minute)
	b.after(time.Minute)
	b.eq("tickets", len(b.p.Issues), 1)
	return b, f, b.p.Issues["SIM-1"]
}

// scan is a scan that reports the finding.
func (b *bench) scan(f *domain.Finding) {
	b.t.Helper()
	f.LastSeen = b.now
	b.save(f)
}

func (b *bench) answer(ref string) string { return b.m.ticket(ref).read.Answer }

func (b *bench) happened(kind string) (n int) {
	for _, e := range b.m.events {
		if e.Type == kind {
			n++
		}
	}
	return n
}

func (b *bench) lastNote(kind string) string {
	b.t.Helper()
	for i := len(b.m.notes) - 1; i >= 0; i-- {
		if b.m.notes[i].Kind == kind {
			return b.m.notes[i].Title + ". " + b.m.notes[i].Body
		}
	}
	b.t.Fatalf("nobody was told %s: %+v", kind, b.m.notes)
	return ""
}

func TestAPersonFixedItAndTheScanAgrees(t *testing.T) {
	for _, reason := range []string{domain.DoneFixed, domain.DoneOther, domain.DoneDuplicate} {
		b, f, issue := opened(t, ticketsim.Kind{})
		b.p.PersonCloses("SIM-1", reason)
		b.after(readAgain)
		b.eq("answer", b.answer("SIM-1"), domain.AnswerWaiting)
		b.eq("the finding stays as it is", b.m.findings[f.ID].State, domain.StateOpen)
		b.eq("on the timeline", b.happened("ticket_closed_there"), 1)
		calls := b.p.Calls
		for range 5 {
			b.after(readAgain)
		}
		b.eq("nothing is done before a scan", b.p.Calls, calls)
		b.eq("said once", b.happened("ticket_closed_there"), 1)

		b.state(f, domain.StateFixed)
		b.after(time.Minute)
		b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketClosed)
		b.eq("nobody closes it again", b.p.Calls, calls)
		b.eq("comments", len(issue.Comments), 0)
		b.eq("notes", len(b.m.notes), 0)
	}
}

func TestAPersonFixedItAndTheScanDoesNotAgree(t *testing.T) {
	b, f, issue := opened(t, ticketsim.Kind{})
	for n := 1; n <= domain.MaxSentBack; n++ {
		b.p.PersonCloses("SIM-1", domain.DoneFixed)
		b.after(readAgain)
		b.eq("closed there", issue.Open, false)
		b.scan(f) // at the same moment as the reading: it may have been made before the ticket was closed
		b.after(time.Minute)
		b.eq("a scan that is not newer proves nothing", issue.Open, false)
		b.scan(f)
		b.after(time.Minute)
		b.eq("opened again", issue.Open, true)
		b.eq("comments", len(issue.Comments), n)
		b.eq("why", issue.Comments[n-1], "A scan that was made after this ticket was closed still reports the finding.")
		b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketOpen)
		b.eq("counted", b.m.ticket("SIM-1").read.SentBack, n)
		b.after(readAgain)
		b.eq("no answer is left over", b.answer("SIM-1"), "")
	}
	b.eq("told so far", b.noted("ticket_question"), 0)

	b.p.PersonCloses("SIM-1", domain.DoneFixed)
	b.after(readAgain)
	b.after(time.Minute)
	b.scan(f)
	for range 4 {
		b.after(time.Hour)
		b.scan(f)
	}
	b.eq("it is left closed", issue.Open, false)
	b.eq("answer", b.answer("SIM-1"), domain.AnswerStopped)
	b.eq("told once", b.noted("ticket_question"), 1)
	if s := b.lastNote("ticket_question"); !strings.Contains(s, "SIM-1 is closed again and again") {
		t.Errorf("%s", s)
	}

	b.p.PersonReopens("SIM-1") // they agreed
	b.after(readAgain)
	b.eq("answer", b.answer("SIM-1"), "")
	b.eq("it counts from the start", b.m.ticket("SIM-1").read.SentBack, 0)
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.eq("and is closed as any other", issue.Open, false)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketClosed)
}

func TestSentBackWhereATicketCannotBeOpenedAgain(t *testing.T) {
	b, f, _ := opened(t, ticketsim.Kind{NoReopen: true})
	refs := []string{"SIM-1", "SIM-2", "SIM-3"}
	for _, ref := range refs {
		b.eq("open "+ref, b.p.Issues[ref].Open, true)
		b.p.PersonCloses(ref, domain.DoneFixed)
		b.after(readAgain)
		b.after(time.Minute)
		b.scan(f)
		b.after(time.Minute)
		b.after(time.Minute)
	}
	b.eq("no fourth one", len(b.p.Issues), len(refs))
	b.eq("answer", b.answer("SIM-3"), domain.AnswerStopped)
	b.eq("told once", b.noted("ticket_question"), 1)
}

func TestWontDoAsksForAnAcceptance(t *testing.T) {
	b, f, issue := opened(t, ticketsim.Kind{})
	b.m.approval = true
	b.p.PersonCloses("SIM-1", domain.DoneWontDo)
	b.after(readAgain)
	b.eq("asked for", len(b.m.asked), 1)
	ra := b.m.asked[0]
	b.eq("who asks", ra.Requester, "tracker:sim")
	b.eq("why", ra.Justification, `Ticket SIM-1 was closed as "Done" by Robin.`)
	b.eq("answer", b.answer("SIM-1"), domain.AnswerRequested)
	b.eq("the finding waits", b.m.findings[f.ID].State, domain.StateOpen)
	for range 5 {
		b.after(readAgain)
		b.scan(f)
	}
	b.eq("asked once", len(b.m.asked), 1)
	b.eq("no scan opens it meanwhile", issue.Open, false)

	b.m.decide(ra, domain.AcceptanceApproved, "")
	calls := b.p.Calls
	b.after(time.Minute)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketClosed)
	b.eq("nobody closes it again", b.p.Calls, calls)
	b.eq("notes", len(b.m.notes), 0)
}

func TestWontDoThatIsNotAccepted(t *testing.T) {
	for status, why := range map[domain.RiskAcceptanceStatus]string{
		domain.AcceptanceRejected: "The risk was not accepted in Rampart: fix it. The finding is still open.",
		domain.AcceptanceRevoked:  "The risk was not accepted in Rampart: fix it. The finding is still open.",
		domain.AcceptanceExpired:  "The acceptance of the risk that was asked for has ended in Rampart: fix it. The finding is still open.",
		domain.AcceptanceApproved: "The risk was accepted in Rampart, and a finding of this ticket is open again.",
	} {
		b, f, issue := opened(t, ticketsim.Kind{})
		b.m.approval = true
		for n := range domain.MaxSentBack + 2 { // a decision in Rampart may send it back as often as it is made
			b.p.PersonCloses("SIM-1", domain.DoneWontDo)
			b.after(readAgain)
			b.eq("asked for", len(b.m.asked), n+1)
			b.m.asked[n].Status, b.m.asked[n].DecisionNote = status, "fix it."
			b.after(time.Minute)
			b.eq("opened again", issue.Open, true)
			b.eq("why", issue.Comments[n], why)
			b.eq("not counted", b.m.ticket("SIM-1").read.SentBack, 0)
			b.after(readAgain)
		}
		b.eq("the finding", b.m.findings[f.ID].State, domain.StateOpen)
	}
}

func TestWontDoThatCannotBeAskedFor(t *testing.T) {
	b, f, _ := opened(t, ticketsim.Kind{})
	b.m.asked = []*domain.RiskAcceptance{{Requester: "user:a", FindingIDs: b.m.ticket("SIM-1").findings, Status: domain.AcceptancePending}}
	b.p.PersonCloses("SIM-1", domain.DoneWontDo)
	b.after(readAgain)
	b.after(readAgain)
	b.eq("answer", b.answer("SIM-1"), domain.AnswerAsked)
	b.eq("told once", b.noted("ticket_question"), 1)
	if s := b.lastNote("ticket_question"); !strings.Contains(s, "A ticket was closed without a fix") || !strings.Contains(s, "it is covered already") {
		t.Errorf("%s", s)
	}
	b.eq("the finding", b.m.findings[f.ID].State, domain.StateOpen)

	// Nobody to ask: a person is told what they can do.
	b, _, _ = opened(t, ticketsim.Kind{})
	b.k = connectors.NewTicketing(b.m, ticketsim.Resolver{Tenant: b.m.tenant, Tracker: b.p}, quiet)
	b.p.PersonCloses("SIM-1", domain.DoneWontDo)
	b.after(readAgain)
	if s := b.lastNote("ticket_question"); !strings.Contains(s, "Fix the finding or accept its risk") {
		t.Errorf("%s", s)
	}
}

// The acceptance was asked for, and then the server stopped before it wrote that down.
func TestAnAcceptanceIsAskedForOnce(t *testing.T) {
	b, _, _ := opened(t, ticketsim.Kind{})
	b.m.approval, b.m.failAnswer = true, true
	b.p.PersonCloses("SIM-1", domain.DoneWontDo)
	b.after(readAgain)
	b.after(time.Minute)
	b.m.failAnswer = false
	b.restart()
	b.after(time.Minute)
	b.eq("asked for", len(b.m.asked), 1)
	b.eq("answer", b.answer("SIM-1"), domain.AnswerRequested)
	b.eq("notes", len(b.m.notes), 0)
}

// A ticket can stand for several findings. The risk of one that is fixed needs nobody's word.
func TestAnAcceptanceIsAskedForWhatIsOpen(t *testing.T) {
	b, f, _ := opened(t, ticketsim.Kind{})
	fixed := crit("B")
	fixed.State = domain.StateFixed
	b.save(fixed)
	b.m.tickets[0].findings = append(b.m.tickets[0].findings, fixed.ID)
	b.m.approval = true
	b.p.PersonCloses("SIM-1", domain.DoneWontDo)
	b.after(readAgain)
	b.eq("asked for", len(b.m.asked), 1)
	b.eq("findings", fmt.Sprint(b.m.asked[0].FindingIDs), fmt.Sprint([]uuid.UUID{f.ID}))
}

func TestHowLongAnAcceptanceOfATicketRuns(t *testing.T) {
	for most, want := range map[int]int{0: 90, 30: 30, 365: 90} {
		b, _, _ := opened(t, ticketsim.Kind{})
		b.m.approval, b.m.maxDays = true, most
		b.p.PersonCloses("SIM-1", domain.DoneWontDo)
		b.after(readAgain)
		b.eq("asked for", len(b.m.asked), 1)
		// In the clock of the server, which the check of a request uses too.
		if left := time.Until(b.m.asked[0].ExpiresAt); left > time.Duration(want)*24*time.Hour || left < time.Duration(want)*24*time.Hour-2*time.Minute {
			t.Errorf("the tenant allows %d days: it runs for %s", most, left)
		}
	}
}

func TestAFalsePositiveIsForAPersonToDecide(t *testing.T) {
	for reason, title := range map[string]string{
		domain.DoneFalsePositive: "A ticket says a finding is a false positive", domain.DoneNotAffected: "A ticket says a finding does not affect you",
	} {
		b, f, issue := opened(t, ticketsim.Kind{})
		b.p.PersonCloses("SIM-1", reason)
		b.after(readAgain)
		for range 5 {
			b.after(readAgain)
			b.scan(f)
		}
		b.eq("answer", b.answer("SIM-1"), domain.AnswerAsked)
		b.eq("told once", b.noted("ticket_question"), 1)
		if s := b.lastNote("ticket_question"); !strings.HasPrefix(s, title) || !strings.Contains(s, "by Robin") {
			t.Errorf("%s", s)
		}
		b.eq("the finding stays open", b.m.findings[f.ID].State, domain.StateOpen)
		b.eq("no scan opens the ticket", issue.Open, false)
		b.eq("no acceptance", len(b.m.asked), 0)

		// Another reason is another question.
		issue.Reason = domain.DoneFixed
		b.after(readAgain)
		b.eq("answer", b.answer("SIM-1"), domain.AnswerWaiting)
		b.after(time.Minute)
		b.scan(f)
		b.after(time.Minute)
		b.eq("open", issue.Open, true)
	}
}

func TestATicketOpenedAgainOfAClosedFindingIsLeft(t *testing.T) {
	b, f, issue := opened(t, ticketsim.Kind{})
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.after(time.Minute)
	b.eq("closed", issue.Open, false)
	b.p.PersonReopens("SIM-1")
	b.after(domain.ReadClosedEvery)
	calls := b.p.Calls
	for range 3 {
		b.after(domain.ReadClosedEvery)
	}
	b.eq("answer", b.answer("SIM-1"), domain.AnswerLeft)
	b.eq("Rampart does not argue", issue.Open, true)
	b.eq("calls", b.p.Calls, calls)
	b.eq("told once", b.noted("ticket_question"), 1)
	b.eq("the finding", b.m.findings[f.ID].State, domain.StateFixed)

	b.state(f, domain.StateOpen) // the person was right
	b.after(time.Minute)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketOpen)
	b.eq("nobody opens it again", b.p.Calls, calls)
	b.eq("tickets", len(b.p.Issues), 1)
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.eq("closed again with its finding", issue.Open, false)
}

func TestADeletedTicket(t *testing.T) {
	b, f, issue := opened(t, ticketsim.Kind{})
	delete(b.p.Issues, "SIM-1")
	b.after(readAgain)
	b.eq("once is not enough", b.m.ticket("SIM-1").State, domain.TicketOpen)
	b.eq("events", b.happened("ticket_missing"), 0)
	b.after(time.Hour)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketMissing)
	b.eq("events", b.happened("ticket_missing"), 1)
	b.scan(f)
	b.after(time.Hour)
	b.eq("no other one is opened by itself", len(b.p.Issues), 0)

	b.p.Issues["SIM-1"] = issue // it was the token that could not see it
	b.after(domain.ReadClosedEvery)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketOpen)
	b.eq("events", b.happened("ticket_found"), 1)
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.eq("open", issue.Open, false)
}

func TestATicketThatIsAwayForAMoment(t *testing.T) {
	b, _, issue := opened(t, ticketsim.Kind{})
	delete(b.p.Issues, "SIM-1")
	b.after(readAgain)
	b.p.Issues["SIM-1"] = issue
	b.after(time.Hour)
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketOpen)
	b.eq("events", b.happened("ticket_missing")+b.happened("ticket_found"), 0)
	if b.m.ticket("SIM-1").read.MissingAt != nil {
		t.Error("it counts from the first time")
	}
}

func TestAMovedTicketIsFollowed(t *testing.T) {
	b, f, issue := opened(t, ticketsim.Kind{})
	b.p.PersonMoves("SIM-1", "PAY-9")
	issue.Assignee = "Robin"
	b.after(readAgain)
	b.eq("assignee", b.m.ticket("PAY-9").read.Assignee, "Robin")
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.eq("open", issue.Open, false)
	b.eq("tickets", len(b.m.tickets), 1)
}

func TestAPlatformThatCannotSayHowItsTicketsAre(t *testing.T) {
	b, f, issue := opened(t, ticketsim.Kind{NoRead: true})
	b.p.PersonCloses("SIM-1", domain.DoneFalsePositive)
	b.after(time.Hour)
	if b.m.canRead == nil || *b.m.canRead {
		t.Error("the page does not know it")
	}
	b.eq("answer", b.answer("SIM-1"), "")
	b.eq("health", b.m.health["sim"].Works(), true)
	b.state(f, domain.StateFixed)
	b.after(time.Minute)
	b.eq("open", issue.Open, false)
}

// The tickets are read at their own pace, and a tracker that does not work is left alone.
func TestThePaceOfTheReadings(t *testing.T) {
	b, _, _ := opened(t, ticketsim.Kind{})
	reads := b.p.Reads
	for range 60 {
		b.after(time.Minute)
	}
	b.eq("readings in an hour", b.p.Reads-reads, 4)

	b.p.TokenDead = true
	b.after(readAgain)
	reads = b.p.Reads
	b.after(time.Minute)
	b.eq("a refused token is not tried each minute", b.p.Reads, reads)
	b.eq("state", b.m.health["sim"].State, domain.TrackerPaused)
	b.eq("the ticket is not called missing", b.m.ticket("SIM-1").State, domain.TicketOpen)
	b.p.TokenDead = false
	b.after(time.Hour)
	b.eq("read again", b.p.Reads > reads, true)
	b.eq("works", b.m.health["sim"].Works(), true)
}

// One of many calls is refused. What was read counts, and the rest is read later.
func TestAReadingThatStopsHalfWay(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	x, y, z := crit("A"), crit("B"), crit("C")
	b.save(x, y, z)
	b.after(time.Minute)
	b.after(time.Minute)
	b.eq("tickets", len(b.p.Issues), 3)
	var refused string
	b.p.Fail = func(op, what string, _ *domain.Finding) error {
		if op == "read" && what == "SIM-2" {
			refused = what
			return &domain.TrackerError{Status: 500, Message: "this one chokes it"}
		}
		return nil
	}
	for ref := range b.p.Issues {
		b.p.PersonCloses(ref, domain.DoneFixed)
	}
	b.after(readAgain)
	b.eq("refused", refused, "SIM-2")
	b.eq("the tracker works", b.m.health["sim"].Works(), true)
	b.p.Fail = nil
	b.after(readAgain)
	for _, ref := range []string{"SIM-1", "SIM-2", "SIM-3"} {
		b.eq(ref, b.answer(ref), domain.AnswerWaiting)
	}
}

// The token ends in the middle of a reading. The tickets that were not read keep their turn: they are read as soon as it works again.
func TestATokenThatEndsInTheMiddleOfAReading(t *testing.T) {
	b := newBench(t, ticketsim.Kind{})
	b.after(0)
	b.save(crit("A"), crit("B"), crit("C"))
	b.after(time.Minute)
	b.after(time.Minute)
	b.eq("tickets", len(b.p.Issues), 3)
	for ref := range b.p.Issues {
		b.p.PersonCloses(ref, domain.DoneFixed)
	}
	read := 0
	b.p.Fail = func(op, _ string, _ *domain.Finding) error {
		if op != "read" {
			return nil
		}
		if read++; read == 2 {
			b.p.TokenDead = true
			return &domain.TrackerError{Status: 401, Message: "the token has ended"}
		}
		return nil
	}
	answered := func() (n int) {
		for ref := range b.p.Issues {
			if b.answer(ref) == domain.AnswerWaiting {
				n++
			}
		}
		return n
	}
	b.after(readAgain)
	b.eq("read before it ended", answered(), 1)
	b.eq("the tracker works", b.m.health["sim"].Works(), false)
	b.p.Fail, b.p.TokenDead = nil, false
	b.after(6 * time.Minute) // the pause is over, and the next turn of a ticket that was read is not
	b.eq("the tracker works again", b.m.health["sim"].Works(), true)
	b.after(time.Minute)
	b.eq("read after it", answered(), 3)
}

// Rampart closed a ticket, and a reading that is older says it is open. The next one tells the truth, and nobody is asked anything.
func TestWhatRampartDidIsNotTakenForAPerson(t *testing.T) {
	b, f, _ := opened(t, ticketsim.Kind{})
	for range 3 {
		b.state(f, domain.StateFixed)
		b.after(time.Minute)
		b.after(readAgain)
		b.state(f, domain.StateOpen)
		b.after(time.Minute)
		b.after(readAgain)
	}
	b.eq("closed there", b.happened("ticket_closed_there"), 0)
	b.eq("opened there", b.happened("ticket_reopened_there"), 0)
	b.eq("notes", len(b.m.notes), 0)
}

func TestATrackerWithoutTheOperation(t *testing.T) {
	b, _, _ := opened(t, ticketsim.Kind{})
	b.tr = onlyTracker{b.p}
	b.restart()
	b.after(readAgain)
	if b.m.canRead == nil || *b.m.canRead {
		t.Error("it is not known that it cannot read")
	}
}

type onlyTracker struct{ domain.Tracker }

var errAway = errors.New("dial tcp: connection refused")

// The platform is away for a week. What people did meanwhile is seen when it is back.
func TestThePlatformIsAwayForAWeek(t *testing.T) {
	b, _, _ := opened(t, ticketsim.Kind{})
	b.p.Fail = func(string, string, *domain.Finding) error { return errAway }
	b.p.Down = true
	for range 7 {
		b.after(24 * time.Hour)
	}
	b.eq("recorded", b.m.ticket("SIM-1").State, domain.TicketOpen)
	b.p.PersonCloses("SIM-1", domain.DoneFalsePositive)
	b.p.Fail, b.p.Down = nil, false
	b.after(time.Hour)
	b.eq("answer", b.answer("SIM-1"), domain.AnswerAsked)
}
