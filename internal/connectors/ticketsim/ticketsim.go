// Package ticketsim runs the ticket loop against a made-up platform on which everything goes wrong, and looks at the end whether tickets and
// findings agree (docs/58 section 7, D281). The tests run it over a store in memory, and in CI over PostgreSQL with the real queries.
package ticketsim

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/domain"
)

// Platform is a ticket system that fails in the ways real ones do.
type Platform struct {
	Kind   Kind
	rnd    *rand.Rand
	seq    int
	Issues map[string]*Issue
	Calls  int // without the readings
	Reads  int // calls that read tickets
	Fail   Fail

	Down      bool // no answer at all
	TokenDead bool // 401 for everything
	NoCreate  bool // it answers, and refuses to open tickets
	Faults    bool // now and then a call fails, or a created ticket loses its answer
}

// Fail, when set, may refuse a call: create, find, comment, close or reopen, on a ticket or under a label.
type Fail func(op, what string, f *domain.Finding) error

// Kind is what a platform can do.
type Kind struct {
	Name     string
	NoReopen bool // a closed ticket stays closed
	NoCheck  bool // it cannot say whether it works
	NoRead   bool // it cannot say how its tickets are
}

// Kinds are the platforms a run is made for.
var Kinds = []Kind{
	{Name: "full"}, {Name: "no reopen", NoReopen: true}, {Name: "no check", NoCheck: true}, {Name: "neither", NoReopen: true, NoCheck: true},
	{Name: "no reading", NoRead: true},
}

// Issue is a ticket on the platform.
type Issue struct {
	Ref, Label string
	Title      string
	Open       bool
	Comments   []string
	ID         string // stays when the ticket gets another key
	Reason     string // why it is done, when a person closed it
	Assignee   string
	known      bool     // it was read, so its ID is known
	was        []string // its keys before
}

var (
	_ domain.Tracker        = (*Platform)(nil)
	_ domain.TicketReopener = (*Platform)(nil)
	_ domain.TicketIssuer   = (*Platform)(nil)
	_ domain.TicketReader   = (*Platform)(nil)
)

// NewPlatform makes a platform whose faults follow from the seed.
func NewPlatform(k Kind, seed uint64) *Platform {
	return &Platform{Kind: k, rnd: rand.New(rand.NewPCG(seed, 7)), Issues: map[string]*Issue{}}
}

// Name is the name of the tracker.
func (p *Platform) Name() string { return "sim" }

func (p *Platform) trouble(op, what string, f *domain.Finding) error {
	if op == "read" {
		p.Reads++
	} else {
		p.Calls++
	}
	if p.Fail != nil {
		if err := p.Fail(op, what, f); err != nil {
			return err
		}
	}
	switch {
	case p.Down:
		return errors.New("dial tcp: connection refused")
	case p.TokenDead:
		return &domain.TrackerError{Status: 401, Message: "the token has ended"}
	case p.NoCreate && op == "create":
		return &domain.TrackerError{Status: 403, Message: "you may not create issues"}
	case p.Faults && p.rnd.IntN(20) == 0:
		return &domain.TrackerError{Status: 502, Message: "bad gateway"}
	case p.Faults && p.rnd.IntN(40) == 0:
		return &domain.TrackerError{Status: 429, Message: "slow down", RetryAfter: 90 * time.Second}
	}
	return nil
}

// Check says whether the platform works.
func (p *Platform) Check(context.Context) error {
	if p.Kind.NoCheck {
		return domain.ErrTrackerCannot
	}
	switch {
	case p.Down:
		return errors.New("dial tcp: connection refused")
	case p.TokenDead:
		return &domain.TrackerError{Status: 401, Message: "the token has ended"}
	}
	return nil
}

// CreateIssue opens a ticket under the label of the finding.
func (p *Platform) CreateIssue(ctx context.Context, f *domain.Finding, app string) (string, string, error) {
	return p.CreateIssueAs(ctx, f, app, connectors.FindingLabel(f.ID))
}

// CreateIssueAs opens a ticket. Now and then the ticket is made and the answer is lost.
func (p *Platform) CreateIssueAs(_ context.Context, f *domain.Finding, _, label string) (string, string, error) {
	if err := p.trouble("create", label, f); err != nil {
		return "", "", err
	}
	p.seq++
	ref := fmt.Sprintf("SIM-%d", p.seq)
	p.Issues[ref] = &Issue{Ref: ref, Label: label, Title: f.Title, Open: true, ID: fmt.Sprint(1000 + p.seq)}
	if p.Faults && p.rnd.IntN(8) == 0 {
		return "", "", errors.New("read: connection reset by peer")
	}
	return ref, "https://sim.example/" + ref, nil
}

// FindIssueByLabel finds a ticket, open or closed.
func (p *Platform) FindIssueByLabel(_ context.Context, label string) (string, string, error) {
	if err := p.trouble("find", label, nil); err != nil {
		return "", "", err
	}
	for n := 1; n <= p.seq; n++ {
		if i := p.byID(fmt.Sprint(1000 + n)); i != nil && i.Label == label {
			return i.Ref, "https://sim.example/" + i.Ref, nil
		}
	}
	return "", "", nil
}

func (p *Platform) whichWas(ref string) *Issue {
	for _, i := range p.Issues {
		if slices.Contains(i.was, ref) {
			return i
		}
	}
	return nil
}

func (p *Platform) byID(id string) *Issue {
	for _, i := range p.Issues {
		if i.ID == id {
			return i
		}
	}
	return nil
}

// ReadTickets says how tickets are. When it fails, those before the fault come back all the same.
func (p *Platform) ReadTickets(_ context.Context, tickets []domain.TicketKey) (out []domain.TicketSeen, err error) {
	if p.Kind.NoRead {
		return nil, domain.ErrTrackerCannot
	}
	for _, t := range tickets {
		if err := p.trouble("read", t.Ref, nil); err != nil {
			return out, err
		}
		i := p.Issues[t.Ref]
		if i == nil && t.PlatformID != "" {
			i = p.byID(t.PlatformID)
		}
		if i == nil {
			out = append(out, domain.TicketSeen{Ref: t.Ref, Missing: true})
			continue
		}
		i.known = true
		x := domain.TicketSeen{Ref: t.Ref, NewRef: i.Ref, PlatformID: i.ID, Phase: domain.SeenDoing, Status: "In progress", Assignee: i.Assignee}
		if !i.Open {
			x.Phase, x.Status, x.Reason, x.ClosedBy = domain.SeenDone, "Done", domain.DoneOther, "Robin"
			if i.Reason != "" {
				x.Reason = i.Reason
			}
		}
		out = append(out, x)
	}
	return out, nil
}

// PersonCloses is what somebody does on the platform.
func (p *Platform) PersonCloses(ref, reason string) {
	p.Issues[ref].Open, p.Issues[ref].Reason = false, reason
}

// PersonReopens is what somebody does on the platform.
func (p *Platform) PersonReopens(ref string) { p.Issues[ref].Open, p.Issues[ref].Reason = true, "" }

// PersonMoves gives a ticket another key, as when it goes to another project.
func (p *Platform) PersonMoves(ref, to string) {
	i := p.Issues[ref]
	delete(p.Issues, ref)
	i.was = append(i.was, ref)
	i.Ref = to
	p.Issues[to] = i
}

func (p *Platform) on(op, ref string, do func(*Issue)) error {
	if err := p.trouble(op, ref, nil); err != nil {
		return err
	}
	i := p.Issues[ref]
	if i == nil {
		return &domain.TrackerError{Status: 404, Message: "no such ticket"}
	}
	do(i)
	return nil
}

// Comment writes a comment.
func (p *Platform) Comment(_ context.Context, ref, text string) error {
	return p.on("comment", ref, func(i *Issue) { i.Comments = append(i.Comments, text) })
}

// Close closes a ticket.
func (p *Platform) Close(_ context.Context, ref string) error {
	return p.on("close", ref, func(i *Issue) { i.Open, i.Reason = false, "" })
}

// Reopen opens a closed ticket again, where the platform can.
func (p *Platform) Reopen(_ context.Context, ref string) error {
	if p.Kind.NoReopen {
		return domain.ErrTrackerCannot
	}
	return p.on("reopen", ref, func(i *Issue) { i.Open, i.Reason = true, "" })
}

// Resolver gives the platform to one tenant.
type Resolver struct {
	Tenant  uuid.UUID
	Tracker domain.Tracker
	Err     error
}

// ResolveTracker implements domain.TrackerResolver.
func (r Resolver) ResolveTracker(_ context.Context, tenant uuid.UUID) (domain.Tracker, error) {
	if tenant != r.Tenant {
		return nil, nil
	}
	return r.Tracker, r.Err
}

// Backend is where the findings and the tickets are kept.
type Backend interface {
	// Clock says what time it is in the simulation. A database has a clock of its own.
	Clock(now time.Time)
	// Store is what connectors.NewTicketing gets.
	Store() any
	// Save stores a finding as a scan or a person left it, and asks for tickets as a scan does.
	Save(ctx context.Context, f *domain.Finding) error
	// Tickets gives the tickets of a finding.
	Tickets(ctx context.Context, finding uuid.UUID) ([]*domain.Ticket, error)
	// State gives where a finding stands: an acceptance changes it too.
	State(ctx context.Context, finding uuid.UUID) (domain.FindingState, error)
	// Acceptances is who is asked for an acceptance.
	Acceptances() connectors.AcceptanceRequester
}

// Run lets findings and platform change at random, then lets everything work for a while, and gives what does not agree.
func Run(ctx context.Context, b Backend, p *Platform, tenant uuid.UUID, findings []*domain.Finding, seed uint64, start time.Time) (problems []string, err error) {
	rnd := rand.New(rand.NewPCG(seed, 1))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	restart := func() *connectors.Ticketing {
		return connectors.NewTicketing(b.Store(), Resolver{Tenant: tenant, Tracker: p}, quiet).SetAcceptances(b.Acceptances())
	}
	k := restart()
	now := start
	scan := func(f *domain.Finding) error {
		if f.State.IsActive() {
			f.LastSeen = now
		}
		return b.Save(ctx, f)
	}
	b.Clock(now)
	k.Pass(ctx, now) // the tracker starts before there is anything
	for _, f := range findings {
		if err := b.Save(ctx, f); err != nil {
			return nil, err
		}
	}
	p.Faults = true
	closed := []domain.FindingState{domain.StateFixed, domain.StateFixed, domain.StateRiskAccepted, domain.StateNotAffected}
	for range 50 {
		now = now.Add(time.Duration(1+rnd.IntN(20)) * time.Minute)
		b.Clock(now)
		if rnd.IntN(12) == 0 {
			p.Down = !p.Down
		}
		if rnd.IntN(15) == 0 {
			p.TokenDead = !p.TokenDead
		}
		if rnd.IntN(20) == 0 {
			p.NoCreate = !p.NoCreate
		}
		if rnd.IntN(30) == 0 { // a new process, which knows nothing of before
			k = restart()
		}
		for range rnd.IntN(3) {
			f := findings[rnd.IntN(len(findings))]
			if f.State, err = b.State(ctx, f.ID); err != nil {
				return nil, err
			}
			if f.State.IsActive() {
				f.State = closed[rnd.IntN(len(closed))]
			} else {
				f.State = domain.StateOpen
			}
			if err := scan(f); err != nil {
				return nil, err
			}
		}
		people(p, rnd)
		k.Pass(ctx, now)
	}
	p.Down, p.TokenDead, p.NoCreate, p.Faults = false, false, false, false
	for range 12 { // longer than any wait
		now = now.Add(7 * time.Hour)
		b.Clock(now)
		for _, f := range findings { // the next scan
			if f.State, err = b.State(ctx, f.ID); err != nil {
				return nil, err
			}
			if err := scan(f); err != nil {
				return nil, err
			}
		}
		k.Pass(ctx, now)
	}
	for _, f := range findings {
		if f.State, err = b.State(ctx, f.ID); err != nil {
			return nil, err
		}
	}
	return Disagree(ctx, b, p, findings)
}

// people do something on the platform now and then: they close a ticket for one reason or another, open one again, take one, or move it.
func people(p *Platform, rnd *rand.Rand) {
	if rnd.IntN(4) != 0 || p.seq == 0 {
		return
	}
	i := p.byID(fmt.Sprint(1001 + rnd.IntN(p.seq)))
	reasons := []string{domain.DoneFixed, domain.DoneFixed, domain.DoneOther, domain.DoneWontDo, domain.DoneFalsePositive, domain.DoneDuplicate}
	switch rnd.IntN(8) {
	case 0:
		if !i.known { // the platforms we know lead from the old key to the new one, and this one does not
			return
		}
		p.PersonMoves(i.Ref, fmt.Sprintf("MOVED-%s-%d", i.ID, rnd.IntN(1000)))
	case 1:
		i.Assignee = "Robin"
	default:
		if i.Open {
			p.PersonCloses(i.Ref, reasons[rnd.IntN(len(reasons))])
		} else {
			p.PersonReopens(i.Ref)
		}
	}
}

// Disagree gives what is not as it should be: an open finding without exactly one ticket that goes on, a closed finding with one, or an open
// ticket on the platform that nobody knows of. A ticket that people closed or opened again may differ from its finding, when they got an answer.
func Disagree(ctx context.Context, b Backend, p *Platform, findings []*domain.Finding) (problems []string, err error) {
	needed := map[string]bool{}
	for _, f := range findings {
		ts, err := b.Tickets(ctx, f.ID)
		if err != nil {
			return nil, err
		}
		var open []string
		for _, t := range ts {
			i := p.Issues[t.ExternalRef]
			if i == nil && t.State == domain.TicketReplaced { // it is not read any more, so its new key is not known
				i = p.whichWas(t.ExternalRef)
			}
			if i == nil {
				problems = append(problems, fmt.Sprintf("finding %s: ticket %s is recorded and not on the platform", f.Title, t.ExternalRef))
				continue
			}
			switch {
			case i.Open && (t.State == domain.TicketClosed && t.Answer == domain.AnswerLeft || t.State == domain.TicketReplaced): // a person wants it open
				needed[i.Ref] = true
			case !i.Open && t.State == domain.TicketOpen && (t.Answer == domain.AnswerAsked || t.Answer == domain.AnswerStopped): // people were told
				open = append(open, i.Ref)
			case i.Open != (t.State == domain.TicketOpen):
				if !p.Kind.NoRead { // nobody can know what people did there
					problems = append(problems, fmt.Sprintf("ticket %s: recorded as %s (answer %q), on the platform open is %v", t.ExternalRef, t.State, t.Answer, i.Open))
				}
				needed[i.Ref] = true
				if t.State == domain.TicketOpen {
					open = append(open, i.Ref)
				}
			case i.Open:
				open = append(open, i.Ref)
			}
		}
		if f.State.IsActive() {
			if len(open) != 1 {
				problems = append(problems, fmt.Sprintf("finding %s is %s and has %d tickets that go on %v", f.Title, f.State, len(open), open))
			}
			for _, r := range open {
				needed[r] = true
			}
		}
	}
	for ref, i := range p.Issues {
		if i.Open && !needed[ref] {
			problems = append(problems, fmt.Sprintf("ticket %s (%s) is open on the platform and no open finding needs it", ref, i.Label))
		}
	}
	return problems, nil
}
