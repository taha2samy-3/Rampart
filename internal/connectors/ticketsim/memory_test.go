package ticketsim_test

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// memory keeps findings and tickets as the PostgreSQL store does (internal/store/ticket_loop.go). Each method says in Go what the query says in
// SQL. The same runs go over the real queries in internal/store, so the two cannot drift apart unseen.
type memory struct {
	hands    domain.TrackerHands
	tenant   uuid.UUID
	now      time.Time
	findings map[uuid.UUID]*domain.Finding
	ledger   map[uuid.UUID]*reservation
	tickets  []*memTicket
	health   map[string]domain.TrackerHealth
	bands    map[string]domain.Severity
	active   string
	events   []*domain.FindingEvent
	notes    []*domain.Notification

	scanned  map[uuid.UUID]time.Time // when a scan last reported a finding
	asked    []*domain.RiskAcceptance
	approval bool // an acceptance waits for a person of the tenant
	maxDays  int  // how long the tenant lets one run at most
	canRead  *bool
	lastRead time.Time

	failComplete bool // the ticket is there and its record cannot be written
	failAnswer   bool // an answer cannot be written
}

type reservation struct {
	status, err string
	attempts    int
	created     time.Time
	next        time.Time
	called      bool
}

type memTicket struct {
	domain.Ticket
	seq      int
	findings []uuid.UUID
	sync     domain.TicketSync
	held     bool
	read     domain.TicketReading // what was seen of it. Its state and its findings are those above
	due      *time.Time
}

var (
	_ store.TicketLoop     = (*memory)(nil)
	_ store.TicketPolicies = (*memory)(nil)
	_ store.TicketReadings = (*memory)(nil)
)

func newMemory(start time.Time) *memory {
	return &memory{tenant: uuid.NewSHA1(uuid.Nil, []byte("tenant")), now: start, findings: map[uuid.UUID]*domain.Finding{}, ledger: map[uuid.UUID]*reservation{},
		health: map[string]domain.TrackerHealth{}, bands: map[string]domain.Severity{}, scanned: map[uuid.UUID]time.Time{}}
}

// The backend of ticketsim.

func (m *memory) Store() any { return m }

func (m *memory) Save(ctx context.Context, f *domain.Finding) error {
	c := *f
	m.findings[f.ID] = &c
	if f.State.IsActive() {
		m.scanned[f.ID] = f.LastSeen
	}
	_, err := workflow.RequestTickets(ctx, m, m.tenant, []*domain.Finding{&c}, m.now)
	return err
}

func (m *memory) Tickets(_ context.Context, finding uuid.UUID) (out []*domain.Ticket, err error) {
	for _, t := range m.tickets {
		if slices.Contains(t.findings, finding) {
			c := t.Ticket
			c.Seen, c.Answer = t.read.Phase, t.read.Answer
			out = append(out, &c)
		}
	}
	return out, nil
}

func (m *memory) ticket(ref string) *memTicket {
	for _, t := range m.tickets {
		if t.ExternalRef == ref {
			return t
		}
	}
	return nil
}

// The outbox.

func (m *memory) ListPendingTickets(_ context.Context, now time.Time, limit int) (out []store.PendingTicket, err error) {
	m.now = now
	for id, r := range m.ledger {
		if r.status == "reserved" && !r.next.After(now) {
			out = append(out, store.PendingTicket{TenantID: m.tenant, FindingID: id, Attempts: r.attempts, Reserved: r.created, Called: r.called || r.attempts > 0})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := m.ledger[out[i].FindingID], m.ledger[out[j].FindingID]
		if !a.next.Equal(b.next) {
			return a.next.Before(b.next)
		}
		return out[i].FindingID.String() < out[j].FindingID.String()
	})
	return out[:min(limit, len(out))], nil
}

func (m *memory) MarkTicketCalled(_ context.Context, _, f uuid.UUID, _ time.Time) error {
	m.ledger[f].called = true
	return nil
}

func (m *memory) CompleteTicket(_ context.Context, _, f uuid.UUID, connector, ref, url string) error {
	if m.failComplete {
		return fmt.Errorf("the database is away")
	}
	t := m.ticket(ref)
	if t == nil {
		t = m.add(connector, ref, url)
	}
	if !slices.Contains(t.findings, f) {
		t.findings = append(t.findings, f)
	}
	m.ledger[f].status, m.ledger[f].err = "done", ""
	return nil
}

func (m *memory) add(connector, ref, url string) *memTicket {
	t := &memTicket{Ticket: domain.Ticket{ID: uuid.NewSHA1(m.tenant, []byte(ref)), TenantID: m.tenant, Connector: connector, ExternalRef: ref, URL: url, State: domain.TicketOpen, CreatedAt: m.now}, seq: len(m.tickets)}
	m.tickets = append(m.tickets, t)
	return t
}

func (m *memory) RetryTicket(_ context.Context, _, f uuid.UUID, msg string, next time.Time, giveUp bool) error {
	r := m.ledger[f]
	r.attempts++
	r.next, r.err = next, msg
	if giveUp {
		r.status = "failed"
	}
	return nil
}

func (m *memory) DeferTicket(_ context.Context, _, f uuid.UUID, next time.Time) error {
	m.ledger[f].next = next
	return nil
}

func (m *memory) SkipTicket(_ context.Context, _, f uuid.UUID, reason string) error {
	if r := m.ledger[f]; r.status == "reserved" {
		r.status, r.err = "skipped", reason
	}
	return nil
}

func (m *memory) FindingHasTicket(context.Context, uuid.UUID, uuid.UUID, string, string) (bool, error) {
	return false, nil
}

func (m *memory) GetFinding(_ context.Context, _, id uuid.UUID) (*domain.Finding, []*domain.Occurrence, error) {
	f := m.findings[id]
	if f == nil {
		return nil, nil, store.ErrNotFound
	}
	c := *f
	return &c, nil, nil
}

func (m *memory) GetApplication(context.Context, uuid.UUID, uuid.UUID) (*domain.Application, error) {
	return &domain.Application{Name: "Shop"}, nil
}

func (m *memory) RecordFindingEvents(_ context.Context, _ uuid.UUID, e []*domain.FindingEvent) error {
	m.events = append(m.events, e...)
	return nil
}

func (m *memory) CreateNotification(_ context.Context, _ uuid.UUID, n *domain.Notification) error {
	m.notes = append(m.notes, n)
	return nil
}

func (m *memory) CountTicketsCreatedSince(_ context.Context, _ uuid.UUID, _ string, since time.Time) (n int, err error) {
	for _, t := range m.tickets {
		if !t.CreatedAt.Before(since) {
			n++
		}
	}
	return n, nil
}

// The policy.

func (m *memory) TicketBand(context.Context, uuid.UUID) (domain.Severity, error) {
	return domain.TicketBandOf(string(m.bands[m.active])), nil
}

func (m *memory) ReserveAction(ctx context.Context, tenant, _, f uuid.UUID, _ string) (bool, error) {
	got, err := m.ReserveTickets(ctx, tenant, []uuid.UUID{f})
	return len(got) == 1, err
}

func (m *memory) ReserveTickets(_ context.Context, _ uuid.UUID, ids []uuid.UUID) (out []uuid.UUID, err error) {
	for _, id := range ids {
		if r := m.ledger[id]; r == nil || r.status == "skipped" && r.err == domain.TicketSkipNotOpen {
			m.ledger[id] = &reservation{status: "reserved", created: m.now, next: m.now}
			out = append(out, id)
		}
	}
	return out, nil
}

// The loop.

func (m *memory) isOpen(id uuid.UUID) bool {
	f := m.findings[id]
	return f != nil && f.State.IsActive()
}

func (m *memory) hasOpenTicket(id uuid.UUID, but *memTicket) bool {
	return slices.ContainsFunc(m.tickets, func(o *memTicket) bool {
		return o != but && o.State == domain.TicketOpen && slices.Contains(o.findings, id)
	})
}

func (m *memory) needed(t *memTicket) bool {
	return slices.ContainsFunc(t.findings, func(id uuid.UUID) bool {
		f := m.findings[id]
		if f == nil {
			return false
		}
		return f.State.IsActive() || f.State == domain.StateDuplicate && f.DuplicateOfID != nil && m.isOpen(*f.DuplicateOfID) && !m.hasOpenTicket(*f.DuplicateOfID, t)
	})
}

func (m *memory) missed(t *memTicket) bool {
	return slices.ContainsFunc(t.findings, func(id uuid.UUID) bool {
		return m.isOpen(id) && !slices.ContainsFunc(m.tickets, func(o *memTicket) bool {
			return o != t && slices.Contains(o.findings, id) && (o.State == domain.TicketOpen || o.State == domain.TicketClosed && o.Connector == t.Connector && o.seq > t.seq)
		})
	})
}

func (m *memory) off(t *memTicket) bool {
	return t.State == domain.TicketOpen && !m.needed(t) || t.State == domain.TicketClosed && m.missed(t)
}

func (m *memory) lost(t *memTicket) bool {
	return t.State == domain.TicketClosed && t.sync.Called && !m.missed(t)
}

func (m *memory) TicketTenants(context.Context) ([]uuid.UUID, error) {
	return []uuid.UUID{m.tenant}, nil
}

func (m *memory) TrackerHealths(context.Context, uuid.UUID) (map[string]domain.TrackerHealth, error) {
	out := map[string]domain.TrackerHealth{}
	for k, v := range m.health {
		out[k] = v
	}
	return out, nil
}

func (m *memory) SaveTrackerHealth(_ context.Context, _ uuid.UUID, c string, h domain.TrackerHealth) error {
	m.health[c] = h
	return nil
}

func (m *memory) StartTracker(_ context.Context, _ uuid.UUID, c string, band domain.Severity, now time.Time) (held int, err error) {
	m.now = now
	was, started := m.bands[c]
	if started && m.active == c && was == band {
		return 0, nil
	}
	if !started {
		if slices.ContainsFunc(m.tickets, func(t *memTicket) bool { return t.Connector == c }) {
			for _, t := range m.tickets {
				if t.Connector == c && m.off(t) {
					t.held = true
					held++
				}
			}
		} else {
			for _, r := range m.ledger {
				if r.status == "reserved" && r.attempts == 0 && !r.called {
					r.status, r.err = "skipped", domain.TicketSkipBefore
				}
			}
		}
	}
	if !started || band.Rank() < was.Rank() {
		for id, f := range m.findings {
			if f.WantsTicket(band) && m.ledger[id] == nil {
				m.ledger[id] = &reservation{status: "skipped", err: domain.TicketSkipBefore, created: now}
			}
		}
	} else if band.Rank() > was.Rank() {
		for id, r := range m.ledger {
			if f := m.findings[id]; r.status == "reserved" && r.attempts == 0 && !r.called && max(f.Severity.Rank(), f.RiskBand.Rank()) < band.Rank() {
				delete(m.ledger, id)
			}
		}
	}
	m.bands[c], m.active = band, c
	if _, ok := m.health[c]; !ok { // the row of the tracker is there from its start
		m.health[c] = domain.TrackerHealth{State: domain.TrackerWorking}
	}
	return held, nil
}

func (m *memory) StopTrackers(context.Context, uuid.UUID) error {
	m.active = ""
	return nil
}

func (m *memory) TidyTickets(_ context.Context, _ uuid.UUID, c string, now time.Time) error {
	for _, t := range m.tickets {
		if t.Connector == c && !m.off(t) && !m.lost(t) {
			t.held, t.sync = false, domain.TicketSync{}
			if t.read.Answer == domain.AnswerBack {
				t.read.Answer, t.read.Note, t.read.SentBack = "", "", 0
			}
		}
	}
	for id, r := range m.ledger {
		if m.isOpen(id) || r.status != "failed" && (r.status != "skipped" || r.err == domain.TicketSkipNotOpen) {
			continue
		}
		if r.status == "failed" && r.called {
			r.status = "reserved"
		} else {
			r.status = "skipped"
		}
		r.err, r.next = domain.TicketSkipNotOpen, now
	}
	return nil
}

func (m *memory) ListTicketWork(_ context.Context, _ uuid.UUID, c string, now time.Time, limit int) (out []domain.TicketWork, err error) {
	for _, t := range m.tickets {
		if t.Connector != c || t.held || m.seenRight(t) || !m.off(t) && !m.lost(t) || t.sync.For != t.State && (t.sync.GivenUp || t.sync.NextAt != nil && t.sync.NextAt.After(now)) {
			continue
		}
		w := domain.TicketWork{TenantID: m.tenant, ID: t.ID, Connector: c, Ref: t.ExternalRef, URL: t.URL, Want: domain.TicketOpen, Lost: m.lost(t), Sync: t.sync}
		if t.State == domain.TicketOpen {
			w.Want = domain.TicketClosed
		}
		if w.Sync.For != w.Want {
			w.Sync = domain.TicketSync{For: w.Want}
		}
		if t.read.Answer == domain.AnswerBack {
			w.Why = t.read.Note
		}
		w.Findings = m.findingsOf(t)
		if out = append(out, w); len(out) == limit {
			break
		}
	}
	return out, nil
}

func (m *memory) byID(id uuid.UUID) *memTicket {
	for _, t := range m.tickets {
		if t.ID == id {
			return t
		}
	}
	return nil
}

func (m *memory) SaveTrackerHands(_ context.Context, _ uuid.UUID, _ string, can domain.TrackerHands) error {
	m.hands = can
	return nil
}

func (m *memory) TicketWorkStands(_ context.Context, _, id uuid.UUID, want string) (bool, error) {
	t := m.byID(id)
	return t != nil && t.State != want && !t.held && !m.seenRight(t) && m.off(t), nil
}

func (m *memory) SaveTicketSync(_ context.Context, _, id uuid.UUID, y domain.TicketSync) error {
	m.byID(id).sync = y
	return nil
}

func (m *memory) SetTicketState(_ context.Context, _, id uuid.UUID, state string) error {
	t := m.byID(id)
	t.State, t.held, t.sync, t.due = state, false, domain.TicketSync{}, nil
	sentBack := t.read.SentBack
	t.read = domain.TicketReading{PlatformID: t.read.PlatformID, Assignee: t.read.Assignee, Updated: m.now}
	if state == domain.TicketOpen {
		t.read.SentBack = sentBack
	}
	return nil
}

func (m *memory) ReplaceTicket(_ context.Context, _, old uuid.UUID, c, ref, url string, fs []uuid.UUID) error {
	t := m.ticket(ref)
	if t == nil {
		t = m.add(c, ref, url)
	}
	t.State = domain.TicketOpen
	t.findings = append(t.findings, fs...)
	o := m.byID(old)
	t.read.SentBack = o.read.SentBack
	o.State, o.sync = domain.TicketReplaced, domain.TicketSync{}
	return nil
}

func (m *memory) DeferTenantTickets(_ context.Context, _ uuid.UUID, until time.Time) error {
	for _, r := range m.ledger {
		if r.status == "reserved" && r.next.Before(until) {
			r.next = until
		}
	}
	return nil
}

func (m *memory) RequeueTickets(_ context.Context, _ uuid.UUID, now time.Time, failed bool) (n int, err error) {
	for _, r := range m.ledger {
		switch {
		case r.status == "reserved" && r.next.After(now):
			r.next = now
			n++
		case failed && r.status == "failed":
			r.status, r.attempts, r.err, r.next, r.called = "reserved", 0, "", now, true
			n++
		}
	}
	for _, t := range m.tickets {
		if failed && t.sync.For != "" && (t.sync.GivenUp || t.sync.NextAt != nil && t.sync.NextAt.After(now)) {
			t.sync.GivenUp, t.sync.Attempts, t.sync.NextAt = false, 0, nil
			n++
		}
	}
	return n, nil
}

// The way back.

func (m *memory) State(_ context.Context, id uuid.UUID) (domain.FindingState, error) {
	if f := m.findings[id]; f != nil {
		return f.State, nil
	}
	return domain.StateOpen, nil
}

func (m *memory) Clock(now time.Time) { m.now = now }

func (m *memory) Acceptances() connectors.AcceptanceRequester { return m }

func (m *memory) Request(_ context.Context, _ uuid.UUID, requester string, req domain.RiskAcceptanceRequest) (*workflow.Outcome, error) {
	ra := &domain.RiskAcceptance{ID: uuid.NewSHA1(m.tenant, fmt.Append(nil, len(m.asked))), Requester: requester, Justification: req.Justification, FindingIDs: req.FindingIDs,
		ExpiresAt: req.ExpiresAt, Status: domain.AcceptancePending, CreatedAt: m.now}
	for _, id := range req.FindingIDs {
		if slices.ContainsFunc(m.asked, func(o *domain.RiskAcceptance) bool {
			return o.Status == domain.AcceptancePending && slices.Contains(o.FindingIDs, id)
		}) {
			return nil, &domain.TriageError{Msg: "it is covered already"}
		}
	}
	m.asked = append(m.asked, ra)
	if !m.approval {
		m.decide(ra, domain.AcceptanceApproved, "")
	}
	return &workflow.Outcome{Acceptance: *ra}, nil
}

func (m *memory) GetTenantSettings(context.Context, uuid.UUID) (domain.TenantSettings, error) {
	return domain.TenantSettings{RiskAcceptanceMaxDays: m.maxDays}, nil
}

func (m *memory) decide(ra *domain.RiskAcceptance, s domain.RiskAcceptanceStatus, note string) {
	ra.Status, ra.DecisionNote = s, note
	if s == domain.AcceptanceApproved {
		for _, id := range ra.FindingIDs {
			m.findings[id].State = domain.StateRiskAccepted
		}
	}
}

func (m *memory) findingsOf(t *memTicket) (out []domain.TicketFinding) {
	for _, id := range t.findings {
		if f := m.findings[id]; f != nil {
			out = append(out, domain.TicketFinding{ID: id, State: f.State})
		}
	}
	return out
}

func (m *memory) seenRight(t *memTicket) bool {
	done := t.read.Phase == domain.SeenDone
	return t.read.MissingAt == nil && t.read.Phase != "" && (t.State == domain.TicketOpen && done || t.State == domain.TicketClosed && !done)
}

func (m *memory) TicketsToRead(_ context.Context, _ uuid.UUID, c string, now time.Time, limit int) (out []domain.TicketReading, open int, err error) {
	m.now = now
	var due []*memTicket
	for _, t := range m.tickets {
		if t.Connector != c {
			continue
		}
		if t.State == domain.TicketOpen {
			open++
		}
		if slices.Contains([]string{domain.TicketOpen, domain.TicketClosed, domain.TicketMissing}, t.State) && (!t.sync.Called || t.sync.GivenUp) && (t.due == nil || !t.due.After(now) || m.seenRight(t) && m.off(t)) {
			due = append(due, t)
		}
	}
	sort.SliceStable(due, func(i, j int) bool {
		a, b := due[i].due, due[j].due
		return a != nil && (b == nil || a.Before(*b))
	})
	for _, t := range due[:min(limit, len(due))] {
		r := t.read
		r.ID, r.Ref, r.URL, r.State, r.Held, r.Off, r.Due, r.Findings = t.ID, t.ExternalRef, t.URL, t.State, t.held, m.off(t), t.due, m.findingsOf(t)
		out = append(out, r)
	}
	return out, open, nil
}

func (m *memory) SaveTicketReadings(_ context.Context, _ uuid.UUID, _ string, at time.Time, seen []store.SeenTicket) error {
	m.lastRead = at
	for _, r := range seen {
		t := m.byID(r.ID)
		if t.State != r.Was {
			continue
		}
		if t.State != r.State {
			t.sync = domain.TicketSync{}
		}
		if m.ticket(r.Ref) == nil {
			t.ExternalRef = r.Ref
		}
		if t.due == r.Due {
			next := r.Next
			t.due = &next
		}
		t.URL, t.State, t.held, t.read = r.URL, r.State, r.Held, r.TicketReading
	}
	return nil
}

func (m *memory) TrackerCannotRead(_ context.Context, _ uuid.UUID, c string) error {
	no := false
	m.canRead = &no
	for _, t := range m.tickets {
		if t.Connector == c {
			t.read, t.due = domain.TicketReading{SentBack: t.read.SentBack}, nil
		}
	}
	return nil
}

func (m *memory) TicketsToAnswer(_ context.Context, _ uuid.UUID, c string, limit int) (out []domain.TicketAnswer, err error) {
	for _, t := range m.tickets {
		if t.Connector != c || t.State != domain.TicketOpen || t.held || t.read.DoneAt == nil || t.read.MissingAt != nil || !m.needed(t) || len(out) == limit {
			continue
		}
		a := domain.TicketAnswer{TicketReading: t.read}
		a.ID, a.Ref, a.URL, a.State, a.Findings = t.ID, t.ExternalRef, t.URL, t.State, m.findingsOf(t)
		a.Still = slices.ContainsFunc(t.findings, func(id uuid.UUID) bool { return m.isOpen(id) && m.scanned[id].After(*t.read.DoneAt) })
		if a.Answer == "" || a.Answer == domain.AnswerRequested {
			for _, ra := range m.asked {
				if ra.Requester == domain.TicketRequester(c) && !ra.CreatedAt.Before(*t.read.DoneAt) && slices.ContainsFunc(ra.FindingIDs, func(id uuid.UUID) bool { return slices.Contains(t.findings, id) }) {
					a.Decision = ra
				}
			}
		}
		decided := a.Decision != nil && a.Decision.Status != domain.AcceptancePending
		if a.Answer == "" || a.Answer == domain.AnswerRequested && decided || a.Answer == domain.AnswerWaiting && a.Still {
			out = append(out, a)
		}
	}
	return out, nil
}

func (m *memory) AnswerTicket(_ context.Context, _, id uuid.UUID, answer, note string) error {
	if m.failAnswer {
		return fmt.Errorf("the database is away")
	}
	if t := m.byID(id); t.read.DoneAt != nil {
		t.read.Answer, t.read.Note = answer, note
	}
	return nil
}

func (m *memory) SendTicketBack(_ context.Context, _, id uuid.UUID, note string, count bool) error {
	t := m.byID(id)
	if t.State != domain.TicketOpen || t.read.DoneAt == nil {
		return nil
	}
	t.State, t.sync = domain.TicketClosed, domain.TicketSync{}
	t.read.Answer, t.read.Note, t.read.DoneAt = domain.AnswerBack, note, nil
	if count {
		t.read.SentBack++
	}
	return nil
}
