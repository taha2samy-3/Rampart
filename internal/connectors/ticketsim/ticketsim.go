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
	Calls  int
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
}

// Kinds are the platforms a run is made for.
var Kinds = []Kind{{Name: "full"}, {Name: "no reopen", NoReopen: true}, {Name: "no check", NoCheck: true}, {Name: "neither", NoReopen: true, NoCheck: true}}

// Issue is a ticket on the platform.
type Issue struct {
	Ref, Label string
	Title      string
	Open       bool
	Comments   []string
}

var (
	_ domain.Tracker        = (*Platform)(nil)
	_ domain.TicketReopener = (*Platform)(nil)
	_ domain.TicketIssuer   = (*Platform)(nil)
)

// NewPlatform makes a platform whose faults follow from the seed.
func NewPlatform(k Kind, seed uint64) *Platform {
	return &Platform{Kind: k, rnd: rand.New(rand.NewPCG(seed, 7)), Issues: map[string]*Issue{}}
}

// Name is the name of the tracker.
func (p *Platform) Name() string { return "sim" }

func (p *Platform) trouble(op, what string, f *domain.Finding) error {
	p.Calls++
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
	p.Issues[ref] = &Issue{Ref: ref, Label: label, Title: f.Title, Open: true}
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
		if i := p.Issues[fmt.Sprintf("SIM-%d", n)]; i != nil && i.Label == label {
			return i.Ref, "https://sim.example/" + i.Ref, nil
		}
	}
	return "", "", nil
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
	return p.on("close", ref, func(i *Issue) { i.Open = false })
}

// Reopen opens a closed ticket again, where the platform can.
func (p *Platform) Reopen(_ context.Context, ref string) error {
	if p.Kind.NoReopen {
		return domain.ErrTrackerCannot
	}
	return p.on("reopen", ref, func(i *Issue) { i.Open = true })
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
	// Store is what connectors.NewTicketing gets.
	Store() any
	// Save stores a finding as a scan or a person left it, and asks for tickets as a scan does.
	Save(ctx context.Context, f *domain.Finding) error
	// Tickets gives the tickets of a finding.
	Tickets(ctx context.Context, finding uuid.UUID) ([]*domain.Ticket, error)
}

// Run lets findings and platform change at random, then lets everything work for a while, and gives what does not agree.
func Run(ctx context.Context, b Backend, p *Platform, tenant uuid.UUID, findings []*domain.Finding, seed uint64, start time.Time) (problems []string, err error) {
	rnd := rand.New(rand.NewPCG(seed, 1))
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	k := connectors.NewTicketing(b.Store(), Resolver{Tenant: tenant, Tracker: p}, quiet)
	now := start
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
			k = connectors.NewTicketing(b.Store(), Resolver{Tenant: tenant, Tracker: p}, quiet)
		}
		for range rnd.IntN(3) {
			f := findings[rnd.IntN(len(findings))]
			if f.State.IsActive() {
				f.State = closed[rnd.IntN(len(closed))]
			} else {
				f.State = domain.StateOpen
			}
			if err := b.Save(ctx, f); err != nil {
				return nil, err
			}
		}
		k.Pass(ctx, now)
	}
	p.Down, p.TokenDead, p.NoCreate, p.Faults = false, false, false, false
	for range 8 { // longer than any wait
		now = now.Add(7 * time.Hour)
		for _, f := range findings { // the next scan
			if err := b.Save(ctx, f); err != nil {
				return nil, err
			}
		}
		k.Pass(ctx, now)
	}
	return Disagree(ctx, b, p, findings)
}

// Disagree gives what is not as it should be: an open finding without exactly one open ticket, a closed finding with one, or an open ticket on
// the platform that no open finding needs.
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
			if i == nil {
				problems = append(problems, fmt.Sprintf("finding %s: ticket %s is recorded and not on the platform", f.Title, t.ExternalRef))
				continue
			}
			if i.Open != (t.State == domain.TicketOpen) {
				problems = append(problems, fmt.Sprintf("ticket %s: recorded as %s, on the platform open is %v", t.ExternalRef, t.State, i.Open))
			}
			if i.Open {
				open = append(open, i.Ref)
			}
		}
		if f.State.IsActive() {
			if len(open) != 1 {
				problems = append(problems, fmt.Sprintf("finding %s is %s and has %d open tickets %v", f.Title, f.State, len(open), open))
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
