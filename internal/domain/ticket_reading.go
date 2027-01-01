package domain

import (
	"context"
	"slices"
	"time"

	"github.com/google/uuid"
)

// How far a ticket is on its platform, whatever the platform calls it.
const (
	SeenTodo  = "todo"
	SeenDoing = "doing"
	SeenDone  = "done"
)

// Why a ticket is done, in the words of Rampart. The container translates.
const (
	DoneFixed         = "fixed"
	DoneWontDo        = "wont_do"
	DoneFalsePositive = "false_positive"
	DoneNotAffected   = "not_affected"
	DoneDuplicate     = "duplicate"
	DoneOther         = "other"
)

// What Rampart answered to a person who changed a ticket (docs/58 section 3).
const (
	AnswerWaiting   = "waiting"   // closed as done while the finding is open: the next scan decides
	AnswerRequested = "requested" // an acceptance of the risk was asked for
	AnswerAsked     = "asked"     // a person was asked to look at the finding
	AnswerBack      = "back"      // it is being opened again
	AnswerStopped   = "stopped"   // it was opened again often enough. The team was told
	AnswerLeft      = "left"      // opened again on the platform although its finding is closed. It is left as it is
)

// MaxSentBack is how often Rampart opens a ticket again that people close while scans still find the fault. After that it tells the team.
const MaxSentBack = 2

// Pace of the readings. A platform with one call for each ticket and 5000 calls an hour is the narrowest that is known (GitHub).
const (
	ReadOpenEvery   = 15 * time.Minute
	ReadClosedEvery = 24 * time.Hour
	ReadsPerHour    = 1800 // of open tickets. With more of them each is read less often
	readClosedFor   = 90 * 24 * time.Hour
	readMissingFor  = 30 * 24 * time.Hour
	missingAgain    = time.Hour // a ticket counts as deleted when it is not there twice, this far apart
)

// TicketKey names a ticket on its platform.
type TicketKey struct {
	Ref        string
	PlatformID string // empty until it was read once
}

// TicketSeen is a ticket as its platform shows it.
type TicketSeen struct {
	Ref        string // as it was asked for
	NewRef     string // its key now, when it moved
	PlatformID string
	URL        string
	Phase      string // SeenTodo, SeenDoing or SeenDone
	Status     string // the name of its status there
	Reason     string // why it is done
	ClosedBy   string
	Assignee   string
	Missing    bool
}

// TicketReader is a Tracker that can say how its tickets are. A ticket that it says nothing about is left out of the answer. Tickets that were
// read come back together with an error, when it failed on the way.
type TicketReader interface {
	ReadTickets(ctx context.Context, tickets []TicketKey) ([]TicketSeen, error)
}

// TicketReading is a ticket whose turn to be read it is, with what is known about it.
type TicketReading struct {
	ID         uuid.UUID
	Ref        string
	URL        string
	PlatformID string
	State      string // TicketOpen, TicketClosed or TicketMissing
	Held       bool
	Off        bool // its findings want it to be in the other state
	Phase      string
	Status     string
	Reason     string
	ClosedBy   string
	Assignee   string
	MissingAt  *time.Time
	DoneAt     *time.Time
	Answer     string
	Note       string
	SentBack   int
	Updated    time.Time
	Due        *time.Time // as it was when it was taken up. A webhook that comes meanwhile changes it, and is not lost
	Findings   []TicketFinding
}

// What a reading found out. It is written on the timeline of the findings.
const (
	SawClosed   = "closed"
	SawReopened = "reopened"
	SawLeft     = "left" // reopened although its finding is closed
	SawMissing  = "missing"
	SawFound    = "found" // it was missing
)

// See compares a ticket with what the platform shows, and gives the ticket as it is now and what happened to it. It decides nothing about the
// finding: a scan or a person does that.
func (r TicketReading) See(x TicketSeen, now time.Time) (TicketReading, []string) {
	n, saw := r.see(x, now)
	if n.State != r.State || n.Phase != r.Phase || n.Answer != r.Answer || n.MissingAt != nil && r.MissingAt == nil {
		n.Updated = now // so that an old ticket that was closed just now is still read
	}
	return n, saw
}

func (r TicketReading) see(x TicketSeen, now time.Time) (TicketReading, []string) {
	n := r
	if x.Missing {
		switch {
		case r.State == TicketMissing:
		case r.MissingAt == nil:
			n.MissingAt = &now
		case now.Sub(*r.MissingAt) >= missingAgain:
			n = n.become(TicketMissing)
			n.Phase, n.MissingAt = "", r.MissingAt
			return n, []string{SawMissing}
		}
		return n, nil
	}
	var saw []string
	n.MissingAt = nil
	n.Phase, n.Status, n.Assignee = x.Phase, x.Status, x.Assignee
	n.Reason, n.ClosedBy = "", ""
	if x.Phase == SeenDone {
		n.Reason, n.ClosedBy = x.Reason, x.ClosedBy
	}
	if x.NewRef != "" {
		n.Ref = x.NewRef
	}
	if x.PlatformID != "" {
		n.PlatformID = x.PlatformID
	}
	if x.URL != "" {
		n.URL = x.URL
	}
	if r.State == TicketMissing { // it is there again, and the rules for an open ticket hold
		n = n.become(TicketOpen)
		r = r.become(TicketOpen)
		r.Off = !slices.ContainsFunc(r.Findings, func(f TicketFinding) bool { return f.State.IsActive() })
		saw = append(saw, SawFound)
	}
	done := x.Phase == SeenDone
	switch {
	case r.Off && done == (r.State == TicketOpen): // somebody was faster than Rampart
		if done {
			return n.become(TicketClosed), append(saw, SawClosed)
		}
		return n.become(TicketOpen), append(saw, SawReopened)
	case r.Held:
	case r.State == TicketOpen && done:
		if r.DoneAt != nil && r.Reason == x.Reason {
			break
		}
		n.DoneAt = &now // another reason is another closing: a scan before it says nothing about it
		if r.DoneAt == nil {
			saw = append(saw, SawClosed)
		}
		n.Answer, n.Note = "", ""
		switch x.Reason {
		case DoneWontDo, DoneFalsePositive, DoneNotAffected:
		default:
			n.Answer = AnswerWaiting
		}
	case r.State == TicketOpen:
		if r.DoneAt != nil { // the person who closed it, or another, thought again
			n.DoneAt, n.Answer, n.Note, n.SentBack = nil, "", "", 0
			saw = append(saw, SawReopened)
		}
	case r.State == TicketClosed && !done:
		if r.Answer != AnswerLeft {
			n.Answer = AnswerLeft
			saw = append(saw, SawLeft)
		}
	case r.State == TicketClosed && r.Answer == AnswerLeft:
		n.Answer = ""
	}
	return n, saw
}

// become gives the ticket in a state that both sides agree on. Nothing is pending about it any more.
func (r TicketReading) become(state string) TicketReading {
	r.State, r.Held, r.Off = state, false, false
	r.DoneAt, r.MissingAt, r.Answer, r.Note, r.SentBack = nil, nil, "", "", 0
	return r
}

// NextRead says when the ticket is read again. open is how many open tickets its tracker has.
func (r TicketReading) NextRead(open int, now time.Time) time.Time {
	quiet := now.Sub(r.Updated)
	switch {
	case r.MissingAt != nil && r.State != TicketMissing:
		return r.MissingAt.Add(missingAgain)
	case r.State == TicketOpen:
		return now.Add(max(ReadOpenEvery, time.Duration(open)*time.Hour/ReadsPerHour))
	case r.State == TicketMissing && quiet > readMissingFor, r.State == TicketClosed && quiet > readClosedFor:
		return now.AddDate(100, 0, 0) // a webhook still has it read
	}
	return now.Add(ReadClosedEvery)
}

// TicketAnswer is a ticket that a person closed while its finding is open, and that something is to be done about.
type TicketAnswer struct {
	TicketReading
	// Still: a scan that was made after the ticket was closed reports the finding.
	Still bool
	// Decision is the last acceptance that was asked for because of this closing, or nil. One that is decided while the finding is open does
	// not hold for it: it was refused, it has ended, or somebody opened the finding again.
	Decision *RiskAcceptance
}

// TicketRequester is who asks for an acceptance because of a ticket of this tracker.
func TicketRequester(connector string) string { return "tracker:" + connector }

// TrackerHookPath is where the platform of a tracker sends its webhooks. The tenant is not in it: it is read from the tracker (D78).
func TrackerHookPath(id string) string { return "/hooks/tracker/" + id }

// TrackerHook is a tracker that a webhook names.
type TrackerHook struct {
	TenantID uuid.UUID
	Kind     string // "ticket_tracker" or "connector"
	ID       uuid.UUID
	Name     string
	Enabled  bool // the resource is on, and takes webhooks
}
