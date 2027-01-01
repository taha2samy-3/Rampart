package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/schedule"
	"rampart/internal/store"
	"rampart/internal/telemetry"
	"rampart/internal/workflow"
)

// trackerQuiet is how long a tracker may give no answer before the tenant is told. A restart of the platform is not worth a message.
const trackerQuiet = 15 * time.Minute

// Ticketing keeps the tickets of every tenant as they should be (docs/58, D281). Each pass compares what a ticket should be with what it is,
// and does the one thing that makes them equal. It remembers no event, so nothing that is missed, lost or refused leaves the two apart.
type Ticketing struct {
	st    any // what each part needs is asked of it
	loop  store.TicketLoop
	reads store.TicketReadings
	ask   AcceptanceRequester
	tr    domain.TrackerResolver
	log   *slog.Logger
	print map[uuid.UUID]string // the settings of each tenant's tracker, as last seen
}

// NewTicketing makes a Ticketing over a store. One without store.TicketLoop opens tickets and does nothing more to them.
func NewTicketing(st any, tr domain.TrackerResolver, log *slog.Logger) *Ticketing {
	k := &Ticketing{st: st, tr: tr, log: log, print: map[uuid.UUID]string{}}
	k.loop, _ = st.(store.TicketLoop)
	k.reads, _ = st.(store.TicketReadings)
	return k
}

// AcceptanceRequester asks for an acceptance of a risk, as a person would (D27).
type AcceptanceRequester interface {
	Request(ctx context.Context, tenantID uuid.UUID, requester string, req domain.RiskAcceptanceRequest) (*workflow.Outcome, error)
}

// SetAcceptances says who is asked when a ticket is closed as "won't do". Without it a person of the tenant is told instead.
func (k *Ticketing) SetAcceptances(a AcceptanceRequester) *Ticketing {
	k.ask = a
	return k
}

// PassResult counts what one pass did.
type PassResult struct{ Opened, Closed, Reopened, Failed, Read int }

// Pass looks at every tenant once.
func (k *Ticketing) Pass(ctx context.Context, now time.Time) PassResult {
	var r PassResult
	p := k.newPass(now)
	defer p.finish(ctx)

	var tenants []uuid.UUID
	if k.loop != nil {
		var err error
		if tenants, err = k.loop.TicketTenants(ctx); err != nil {
			k.log.Warn("tickets: listing the tenants failed", "error", err)
			schedule.Fail(ctx, err)
		}
		for _, t := range tenants {
			if ctx.Err() != nil {
				return r
			}
			p.session(ctx, t).start(ctx)
		}
	}
	if st, ok := k.st.(TicketStore); ok {
		o, f := p.openTickets(ctx, st)
		r.Opened, r.Failed = r.Opened+o, r.Failed+f
	}
	if st, ok := k.st.(GroupTicketStore); ok {
		o, f := p.groupTickets(ctx, st)
		r.Opened, r.Failed = r.Opened+o, r.Failed+f
	}
	if st, ok := k.st.(AttestationTicketStore); ok {
		o, c, f := p.attestationTickets(ctx, st)
		r.Opened, r.Closed, r.Failed = r.Opened+o, r.Closed+c, r.Failed+f
	}
	for _, t := range tenants {
		if ctx.Err() != nil {
			return r
		}
		s := p.session(ctx, t)
		r.Read += s.read(ctx) // before the others: what a person did meanwhile counts
		s.answer(ctx)
		c, o, f := s.follow(ctx)
		r.Closed, r.Reopened, r.Failed = r.Closed+c, r.Reopened+o, r.Failed+f
	}
	return r
}

// ticketPass is one look at everything. The tracker of a tenant is set up once in it.
type ticketPass struct {
	*Ticketing
	now      time.Time
	sessions map[uuid.UUID]*ticketSession
	order    []*ticketSession
	apps     map[uuid.UUID]string
}

func (k *Ticketing) newPass(now time.Time) *ticketPass {
	return &ticketPass{Ticketing: k, now: now, sessions: map[uuid.UUID]*ticketSession{}, apps: map[uuid.UUID]string{}}
}

func (p *ticketPass) session(ctx context.Context, tenant uuid.UUID) *ticketSession {
	if s := p.sessions[tenant]; s != nil {
		return s
	}
	s := &ticketSession{p: p, tenant: tenant}
	p.sessions[tenant] = s
	p.order = append(p.order, s)
	s.open(ctx)
	return s
}

// finish tells each tenant once about the tickets that were given up.
func (p *ticketPass) finish(ctx context.Context) {
	for _, s := range p.order {
		switch n := len(s.gaveUp); n {
		case 0:
		case 1:
			s.notify(ctx, "ticket_failed", "A ticket could not be opened", s.gaveUp[0].title+": "+s.gaveUp[0].why, s.gaveUp[0].link)
		default:
			s.notify(ctx, "ticket_failed", fmt.Sprintf("%d tickets could not be opened", n), "The first of them: "+s.gaveUp[0].why, "/ticketing?tab=queue")
		}
	}
}

func (p *ticketPass) appName(ctx context.Context, tenant, id uuid.UUID) string {
	if n, ok := p.apps[id]; ok {
		return n
	}
	name := id.String()
	if st, ok := p.st.(TicketStore); ok {
		if app, err := st.GetApplication(ctx, tenant, id); err == nil && app != nil && app.Name != "" {
			name = app.Name
		}
	}
	p.apps[id] = name
	return name
}

type gaveUpTicket struct{ title, link, why string }

// ticketSession is the tracker of one tenant during a pass.
type ticketSession struct {
	p       *ticketPass
	tenant  uuid.UUID
	tracker domain.Tracker // nil when the tenant has none
	name    string
	health  domain.TrackerHealth
	stopped bool // the tracker is not to be called in this pass
	trying  bool // it did not work, a check does not settle it, and the next call shows whether it does now

	checked    bool
	checkErr   error
	created    int
	unrecorded int
	gaveUp     []gaveUpTicket
}

// open sets the tracker up and decides whether it is to be used in this pass.
func (s *ticketSession) open(ctx context.Context) {
	k := s.p.Ticketing
	healths := map[string]domain.TrackerHealth{}
	if k.loop != nil {
		var err error
		if healths, err = k.loop.TrackerHealths(ctx, s.tenant); err != nil {
			k.log.Warn("tickets: reading how the tracker does failed; the tenant waits", "tenant", s.tenant, "error", err)
			s.stopped = true
			return
		}
	}
	tracker, err := k.tr.ResolveTracker(ctx, s.tenant)
	if err != nil { // a missing secret, a refused resource, two trackers at once: somebody has to look
		s.health = healths[""]
		if !s.health.Works() && s.health.NextTryAt != nil && s.p.now.Before(*s.health.NextTryAt) && s.health.Message == s.sanitizeErr(err) {
			s.stopped = true
			return
		}
		s.stop(ctx, domain.TrackerPaused, err, 0)
		return
	}
	if h := healths[""]; !h.Works() {
		s.health = h
		s.recovered(ctx)
	}
	s.health = domain.TrackerHealth{}
	if tracker == nil {
		if k.loop != nil && len(healths) > 0 {
			if err := k.loop.StopTrackers(ctx, s.tenant); err != nil {
				k.log.Warn("tickets: noting that the tenant has no tracker failed", "tenant", s.tenant, "error", err)
			}
		}
		return
	}
	s.tracker, s.name = tracker, "tracker"
	if n := tracker.Name(); n != "" {
		s.name = n
	}
	s.health = healths[s.name]

	changed := false
	if fp, ok := tracker.(interface{ Fingerprint() string }); ok {
		cur := fp.Fingerprint()
		was, known := k.print[s.tenant]
		k.print[s.tenant] = cur
		if changed = known && was != cur; changed && k.loop != nil {
			// Somebody changed the settings or a secret. What was refused before may be accepted now.
			if n, err := k.loop.RequeueTickets(ctx, s.tenant, s.p.now, true); err != nil {
				k.log.Warn("tickets: trying the failed ones again after a change failed", "tenant", s.tenant, "error", err)
			} else if n > 0 {
				k.log.Info("tickets: the tracker changed, so its failed tickets are tried again", "tenant", s.tenant, "tracker", s.name, "tickets", n)
			}
		}
	}
	if s.health.Works() {
		return
	}
	if !changed && s.health.NextTryAt != nil && s.p.now.Before(*s.health.NextTryAt) {
		s.stopped = true
		return
	}
	switch err := s.check(ctx); {
	case err == nil && (changed || !s.health.NeedsCreate):
		s.recovered(ctx)
	case err == nil, errors.Is(err, domain.ErrTrackerCannot):
		s.trying = true
	default:
		kind, wait := trackerTrouble(err)
		s.stop(ctx, kind, err, wait)
	}
}

// check asks the tracker once in a pass whether it can be used. One that has no such operation is asked for a ticket that is not there: the
// answer needs the address and the token to be right too.
func (s *ticketSession) check(ctx context.Context) error {
	if !s.checked {
		s.checkErr, s.checked = s.tracker.Check(ctx), true
		if errors.Is(s.checkErr, domain.ErrTrackerCannot) {
			_, _, s.checkErr = s.tracker.FindIssueByLabel(ctx, "rampart-connection-check")
		}
	}
	return s.checkErr
}

// trackerTrouble says what kind of trouble the answer to a check means.
func trackerTrouble(err error) (kind string, wait time.Duration) {
	var te *domain.TrackerError
	if errors.As(err, &te) {
		switch {
		case te.Status == 429 || te.RetryAfter > 0:
			return domain.TrackerBusy, te.RetryAfter
		case te.Scope == "tracker", te.Status >= 400 && te.Status < 500 && te.Status != 408:
			return domain.TrackerPaused, 0
		}
	}
	return domain.TrackerUnreachable, 0
}

// blame says whether a failure belongs to the ticket. When it does not, the tracker is stopped until it is tried again, and the ticket loses
// no attempt. A platform answers 401, 404 or 500 for one ticket as for all, so the answer alone does not tell: the check does.
func (s *ticketSession) blame(ctx context.Context, err error) (ticket bool) {
	return s.blameFor(ctx, err, false)
}

// blameCreate is blame for a ticket that could not be opened. A token that may not open tickets may read all the same, so the check does not
// tell. Where each application has a project of its own, only a refused token is about all of them.
func (s *ticketSession) blameCreate(ctx context.Context, err error) (ticket bool) {
	var te *domain.TrackerError
	if errors.As(err, &te) {
		many := false
		if t, ok := s.tracker.(interface {
			TicketingPolicy() domain.ConnectorTicketingPolicy
		}); ok {
			many = len(t.TicketingPolicy().Projects) > 0
		}
		if t, ok := s.tracker.(interface{ ManyPlaces() bool }); ok {
			many = many || t.ManyPlaces()
		}
		c := *te
		switch {
		case te.Status == 401, te.Status == 403 && te.Scope == "" && !many:
			c.Scope = "tracker"
		case te.Scope == "tracker" && many && te.Status >= 400 && te.Status < 500 && te.Status != 429:
			c.Scope = "ticket"
		}
		err = &c
	}
	return s.blameFor(ctx, err, true)
}

func (s *ticketSession) blameFor(ctx context.Context, err error, create bool) (ticket bool) {
	if ctx.Err() != nil { // the server stops
		s.stopped = true
		return false
	}
	var te *domain.TrackerError
	if errors.As(err, &te) {
		switch {
		case te.Status == 429 || te.RetryAfter > 0:
			s.stop(ctx, domain.TrackerBusy, err, te.RetryAfter)
			return false
		case te.Scope == "tracker":
			// When the tracker answers a check all the same, only a ticket that is opened shows that it works again.
			s.health.NeedsCreate = create && s.check(ctx) == nil
			s.stop(ctx, domain.TrackerPaused, err, 0)
			return false
		case te.Scope == "ticket", te.Status == 400, te.Status == 422:
			return true
		}
	}
	cerr := s.check(ctx)
	if cerr == nil {
		return true
	}
	kind, wait := trackerTrouble(cerr)
	if errors.Is(cerr, domain.ErrTrackerCannot) {
		if te != nil && (te.Status == 404 || te.Status == 410) {
			return true
		}
		kind, wait = trackerTrouble(err)
		cerr = err
	}
	// Without a check nobody can tell a tracker that does not work from a ticket that it chokes on. The one that was tried counts an attempt,
	// so that it cannot stand in the way of the others for ever. A refused token is never the fault of a ticket.
	tried := s.trying
	s.stop(ctx, kind, cerr, wait)
	return tried && kind != domain.TrackerPaused
}

// final says whether trying again cannot help.
func final(err error) bool {
	fatal, _ := domain.IsFatalTrackerError(err)
	return fatal
}

// stop leaves the tracker alone until it is tried again.
func (s *ticketSession) stop(ctx context.Context, kind string, err error, wait time.Duration) {
	s.stopped = true
	now, h := s.p.now, s.health
	if h.Works() {
		h = domain.TrackerHealth{Since: &now, NeedsCreate: h.NeedsCreate}
	}
	h.NeedsCreate = h.NeedsCreate && kind == domain.TrackerPaused
	h.State, h.Message = kind, s.sanitizeErr(err)
	if wait <= 0 {
		first, most := time.Minute, 30*time.Minute
		if kind == domain.TrackerPaused {
			first, most = 5*time.Minute, time.Hour
		}
		wait = min(first<<min(h.Tries, 10), most)
	}
	h.Tries++
	next := now.Add(min(wait, 24*time.Hour))
	h.NextTryAt = &next
	if !h.Told && (kind == domain.TrackerPaused || kind == domain.TrackerUnreachable && now.Sub(*h.Since) >= trackerQuiet) {
		title := "Tickets are paused: the tracker refuses Rampart"
		if kind == domain.TrackerUnreachable {
			title = "Tickets are waiting: the tracker gives no answer"
		}
		h.Told = s.notify(ctx, "tracker_paused", title, s.describe()+h.Message+". No ticket is lost: they are opened when it works again.", "/ticketing?tab=bindings")
	}
	s.p.log.Warn("tickets: the tracker is left alone for now", "tenant", s.tenant, "tracker", s.name, "state", kind, "until", next, "error", h.Message)
	s.health = h
	if s.p.loop == nil {
		return
	}
	if err := s.p.loop.SaveTrackerHealth(ctx, s.tenant, s.name, h); err != nil {
		s.p.log.Warn("tickets: recording how the tracker does failed", "tenant", s.tenant, "error", err)
	}
	if err := s.p.loop.DeferTenantTickets(ctx, s.tenant, next); err != nil {
		s.p.log.Warn("tickets: letting the tickets of the tracker wait failed", "tenant", s.tenant, "error", err)
	}
}

// worked notes that the tracker did what it was asked. created: it opened a ticket.
func (s *ticketSession) worked(ctx context.Context, created bool) {
	if s.trying && (created || !s.health.NeedsCreate) {
		s.recovered(ctx)
	}
}

func (s *ticketSession) recovered(ctx context.Context) {
	s.trying = false
	if s.health.Told {
		s.notify(ctx, "tracker_works", "Tickets go on: the tracker works again", s.describe()+"The tickets that waited are opened now.", "/ticketing?tab=queue")
	}
	s.health = domain.TrackerHealth{State: domain.TrackerWorking}
	s.p.log.Info("tickets: the tracker works again", "tenant", s.tenant, "tracker", s.name)
	if s.p.loop == nil {
		return
	}
	if err := s.p.loop.SaveTrackerHealth(ctx, s.tenant, s.name, s.health); err != nil {
		s.p.log.Warn("tickets: recording how the tracker does failed", "tenant", s.tenant, "error", err)
	}
	if _, err := s.p.loop.RequeueTickets(ctx, s.tenant, s.p.now, false); err != nil {
		s.p.log.Warn("tickets: making the waiting ones due failed", "tenant", s.tenant, "error", err)
	}
}

func (s *ticketSession) describe() string {
	if s.name == "" {
		return ""
	}
	return s.name + ": "
}

func (s *ticketSession) notify(ctx context.Context, kind, title, body, link string) bool {
	n, ok := s.p.st.(notificationCreator)
	if !ok {
		return false
	}
	if err := n.CreateNotification(ctx, s.tenant, &domain.Notification{Kind: kind, Title: title, Body: truncateRunes(body, 300), Link: link, CreatedAt: s.p.now}); err != nil {
		s.p.log.Warn("tickets: the notification was not written", "tenant", s.tenant, "error", err)
		return false
	}
	return true
}

// capReached says whether the tracker opened as many tickets in the last hour as its policy allows (D70 B3).
func (s *ticketSession) capReached(ctx context.Context) bool {
	c, ok := s.p.st.(interface {
		CountTicketsCreatedSince(ctx context.Context, tenantID uuid.UUID, connector string, since time.Time) (int, error)
	})
	if !ok {
		return false
	}
	most := 100
	if m, ok := s.tracker.(interface{ MaxPerHour() int }); ok && m.MaxPerHour() > 0 {
		most = m.MaxPerHour()
	}
	n, err := c.CountTicketsCreatedSince(ctx, s.tenant, s.name, s.p.now.Add(-time.Hour))
	if err != nil {
		s.p.log.Warn("tickets: counting hourly ticket budget failed; deferring create", "tenant", s.tenant, "tracker", s.name, "error", err)
		return true
	}
	return n+s.unrecorded >= most || s.created >= most
}

// start applies the policy of the tracker, and takes over the tickets that are there.
func (s *ticketSession) start(ctx context.Context) {
	if s.tracker == nil || s.p.loop == nil {
		return
	}
	band := domain.SeverityCritical
	if t, ok := s.tracker.(interface {
		TicketingPolicy() domain.ConnectorTicketingPolicy
	}); ok {
		band = t.TicketingPolicy().TicketBand()
	}
	held, err := s.p.loop.StartTracker(ctx, s.tenant, s.name, band, s.p.now)
	if err != nil {
		s.p.log.Warn("tickets: applying the policy of the tracker failed", "tenant", s.tenant, "tracker", s.name, "error", err)
		schedule.FailFor(ctx, s.tenant, err)
		s.stopped = true // without it, old findings could get tickets nobody asked for
		return
	}
	if held > 0 {
		s.notify(ctx, "tickets_held", fmt.Sprintf("%d older tickets wait for your decision", held),
			"Rampart now closes a ticket when its finding is closed. These were left behind before. Decide on the Ticketing page whether Rampart closes them.", "/ticketing?tab=bindings")
	}
	s.learnHands(ctx)
	if err := s.p.loop.TidyTickets(ctx, s.tenant, s.name, s.p.now); err != nil {
		s.p.log.Warn("tickets: tidying up failed", "tenant", s.tenant, "error", err)
		schedule.FailFor(ctx, s.tenant, err)
	}
}

// learnHands keeps what a person can do with the tickets of this tracker, so that the web app offers nothing else. A container that does not
// answer keeps what it said before: whether it works is another question.
func (s *ticketSession) learnHands(ctx context.Context) {
	if s.stopped {
		return
	}
	var can domain.TrackerHands
	if h, ok := s.tracker.(domain.HandyTracker); ok {
		var err error
		if can, err = h.Hands(ctx); err != nil {
			s.p.log.Warn("tickets: the container did not say what it can do", "tenant", s.tenant, "tracker", s.name, "error", err)
			return
		}
	}
	if err := s.p.loop.SaveTrackerHands(ctx, s.tenant, s.name, can); err != nil {
		s.p.log.Warn("tickets: recording what the tracker can do failed", "tenant", s.tenant, "tracker", s.name, "error", err)
	}
}

// follow closes the tickets nobody needs any more, and opens those again whose finding came back.
func (s *ticketSession) follow(ctx context.Context) (closed, reopened, failed int) {
	if s.tracker == nil || s.stopped || s.p.loop == nil {
		return
	}
	work, err := s.p.loop.ListTicketWork(ctx, s.tenant, s.name, s.p.now, ticketBatch)
	if err != nil {
		s.p.log.Warn("tickets: comparing tickets with their findings failed", "tenant", s.tenant, "error", err)
		schedule.FailFor(ctx, s.tenant, err)
		return
	}
	for _, w := range work {
		if ctx.Err() != nil || s.stopped {
			return
		}
		if !w.Lost && !s.stands(ctx, w) {
			continue
		}
		w.Sync.For = w.Want
		var done bool
		if w.Lost {
			s.findLost(ctx, w)
			continue
		}
		if w.Want == domain.TicketClosed {
			if done = s.closeTicket(ctx, w); done {
				closed++
			}
		} else if done = s.reopenTicket(ctx, w); done {
			reopened++
		}
		if !done && !s.stopped {
			failed++
		}
	}
	return
}

// stands says whether the ticket is still to be changed. A pass takes many tickets up at once, and a person may link or unlink a finding before
// the turn of one comes.
func (s *ticketSession) stands(ctx context.Context, w domain.TicketWork) bool {
	ok, err := s.p.loop.TicketWorkStands(ctx, s.tenant, w.ID, w.Want)
	if err != nil {
		s.p.log.Warn("tickets: reading a ticket again failed; it waits", "tenant", s.tenant, "ticket", w.Ref, "error", err)
	}
	return ok && err == nil
}

func (s *ticketSession) closeTicket(ctx context.Context, w domain.TicketWork) bool {
	why := closedBecause(w.Findings)
	if gone, stop := s.tell(ctx, &w, why); gone || stop || !s.stands(ctx, w) {
		return false
	}
	if err := s.tracker.Close(ctx, w.Ref); err != nil {
		if errors.Is(err, domain.ErrTrackerCannot) {
			err = &domain.TrackerError{Scope: "ticket", Status: 422, Message: "this tracker cannot close a ticket from here; close it there"}
		}
		s.syncFailed(ctx, w, err)
		return false
	}
	s.worked(ctx, false)
	if !s.setState(ctx, w, domain.TicketClosed) {
		return false
	}
	telemetry.RecordTicketDispatch(ctx, s.name, "closed")
	s.record(ctx, w, "ticket_closed", "close_ticket", fmt.Sprintf("Ticket %s closed. %s", w.Ref, why))
	return true
}

func (s *ticketSession) reopenTicket(ctx context.Context, w domain.TicketWork) bool {
	r, ok := s.tracker.(domain.TicketReopener)
	if !ok || w.Sync.Called {
		return s.replaceTicket(ctx, w)
	}
	why := reopenBecause(w)
	if gone, stop := s.tell(ctx, &w, why); gone || stop || !s.stands(ctx, w) {
		return false
	}
	if err := r.Reopen(ctx, w.Ref); err != nil {
		if errors.Is(err, domain.ErrTrackerCannot) {
			return s.replaceTicket(ctx, w)
		}
		s.syncFailed(ctx, w, err)
		return false
	}
	s.worked(ctx, false)
	if !s.setState(ctx, w, domain.TicketOpen) {
		return false
	}
	telemetry.RecordTicketDispatch(ctx, s.name, "reopened")
	s.record(ctx, w, "ticket_reopened", "reopen_ticket", fmt.Sprintf("Ticket %s opened again. %s", w.Ref, why))
	return true
}

// replaceTicket opens a new ticket for one that cannot be opened again. Its label is made of the old ticket, so that a lost answer does not
// lead to two of them.
func (s *ticketSession) replaceTicket(ctx context.Context, w domain.TicketWork) bool {
	st, ok := s.p.st.(TicketStore)
	issuer, can := s.tracker.(domain.TicketIssuer)
	if !ok || !can {
		s.syncFailed(ctx, w, &domain.TrackerError{Scope: "ticket", Status: 422, Message: "this tracker cannot open a closed ticket again"})
		return false
	}
	var open []*domain.Finding
	var ids []uuid.UUID
	for _, tf := range w.Findings {
		if !tf.State.IsActive() {
			continue
		}
		f, _, err := st.GetFinding(ctx, s.tenant, tf.ID)
		if err != nil {
			s.p.log.Warn("tickets: reading a finding failed; the ticket waits", "finding", tf.ID, "error", err)
			return false
		}
		if f != nil && f.State.IsActive() {
			open, ids = append(open, f), append(ids, f.ID)
		}
	}
	if len(open) == 0 {
		return false // closed again since the comparison: the next pass sees it
	}
	label := FindingLabel(w.ID)
	var ref, url string
	var err error
	if w.Sync.Called {
		if ref, url, err = s.tracker.FindIssueByLabel(ctx, label); err != nil {
			if errors.Is(err, domain.ErrTrackerCannot) {
				s.syncManual(ctx, w, "manual reconciliation required: tracker does not support label lookup")
				return false
			}
			if s.blame(ctx, err) {
				s.syncRetryNoMissing(ctx, w, err)
			}
			return false
		}
	}
	if ref == "" {
		if s.capReached(ctx) {
			next := s.p.now.Add(time.Hour)
			w.Sync.NextAt = &next
			s.save(ctx, w)
			return false
		}
		issue := *open[0]
		if len(open) > 1 {
			issue = *GroupIssue(&domain.FindingGroup{Name: "Open again"}, open)
		}
		issue.Description = strings.TrimSpace(fmt.Sprintf("This goes on from %s, which was closed and cannot be opened again from Rampart. %s\n\n%s", strings.TrimSpace(w.Ref+" "+w.URL), reopenBecause(w), issue.Description))
		w.Sync.Called = true
		if !s.save(ctx, w) {
			return false
		}
		if ref, url, err = issuer.CreateIssueAs(ctx, &issue, s.p.appName(ctx, s.tenant, open[0].ApplicationID), label); err != nil {
			if s.blameCreate(ctx, err) {
				s.syncRetryNoMissing(ctx, w, err)
			}
			return false
		}
		s.created++
		s.worked(ctx, true)
	}
	s.worked(ctx, false)
	if err := s.p.loop.ReplaceTicket(ctx, s.tenant, w.ID, s.name, ref, url, ids); err != nil {
		s.unrecorded++
		s.p.log.Error("tickets: the new ticket is there but could not be recorded", "tenant", s.tenant, "ticket", ref, "error", err)
		return false
	}
	telemetry.RecordTicketDispatch(ctx, s.name, "opened")
	s.record(ctx, w, "ticket_created", "create_ticket", fmt.Sprintf("Ticket %s opened. It goes on from %s, which cannot be opened again", ref, w.Ref))
	return true
}

// findLost looks for a ticket that was to go on for w. Its answer was lost, and then its findings were closed. It is recorded without them, and
// closed as one that nobody needs.
func (s *ticketSession) findLost(ctx context.Context, w domain.TicketWork) {
	ref, url, err := s.tracker.FindIssueByLabel(ctx, FindingLabel(w.ID))
	switch {
	case errors.Is(err, domain.ErrTrackerCannot):
		s.syncManual(ctx, w, "manual reconciliation required: tracker does not support label lookup")
	case err != nil:
		if s.blame(ctx, err) {
			s.syncRetryNoMissing(ctx, w, err)
		}
	case ref == "":
		s.setState(ctx, w, domain.TicketClosed) // it was never opened
	default:
		var closed []uuid.UUID
		for _, f := range w.Findings {
			if !f.State.IsActive() {
				closed = append(closed, f.ID)
			}
		}
		if err := s.p.loop.ReplaceTicket(ctx, s.tenant, w.ID, s.name, ref, url, closed); err != nil {
			s.p.log.Error("tickets: a ticket was found but could not be recorded", "tenant", s.tenant, "ticket", ref, "error", err)
		}
	}
}

// tell writes the comment that says why, once. gone: the ticket is not there any more. stop: the tracker does not work.
func (s *ticketSession) tell(ctx context.Context, w *domain.TicketWork, why string) (gone, stop bool) {
	if w.Sync.Told {
		return false, false
	}
	err := s.tracker.Comment(ctx, w.Ref, why)
	switch {
	case err == nil:
		s.worked(ctx, false)
		w.Sync.Told = true
		s.save(ctx, *w)
	case errors.Is(err, domain.ErrTrackerCannot):
	default:
		if !s.blame(ctx, err) {
			return false, true
		}
		if isGone(err) {
			s.missing(ctx, *w)
			return true, false
		}
		// The state is what counts. A ticket nobody may comment on can still be closed.
		s.p.log.Warn("tickets: the comment was not written", "tenant", s.tenant, "ticket", w.Ref, "error", s.sanitizeErr(err))
	}
	return false, false
}

func isGone(err error) bool {
	var te *domain.TrackerError
	return errors.As(err, &te) && (te.Status == 404 || te.Status == 410)
}

// syncFailed schedules another attempt on a ticket whose failure is its own, or gives it up.
func (s *ticketSession) syncFailed(ctx context.Context, w domain.TicketWork, err error) {
	if s.blame(ctx, err) {
		s.syncRetry(ctx, w, err)
	}
}

func (s *ticketSession) syncManual(ctx context.Context, w domain.TicketWork, msg string) {
	w.Sync.Attempts++
	w.Sync.Error = msg
	w.Sync.NextAt = nil
	w.Sync.GivenUp = true
	telemetry.RecordTicketDispatch(ctx, s.name, "failed")
	s.p.log.Warn("tickets: manual reconciliation required", "tenant", s.tenant, "ticket", w.Ref, "want", w.Want, "error", msg)
	s.save(ctx, w)
	s.record(ctx, w, "ticket_failed", w.Want+"_ticket", fmt.Sprintf("Ticket %s should be %s and could not be changed: %s", w.Ref, w.Want, msg))
}

func (s *ticketSession) syncRetryNoMissing(ctx context.Context, w domain.TicketWork, err error) {
	w.Sync.Attempts++
	w.Sync.Error = s.sanitizeErr(err)
	next := s.p.now.Add(ticketBackoff(w.Sync.Attempts))
	w.Sync.NextAt = &next
	w.Sync.GivenUp = final(err) || w.Sync.Attempts >= MaxTicketAttempts
	telemetry.RecordTicketDispatch(ctx, s.name, "failed")
	s.p.log.Warn("tickets: a ticket is not as it should be yet", "tenant", s.tenant, "ticket", w.Ref, "want", w.Want, "given_up", w.Sync.GivenUp, "error", w.Sync.Error)
	s.save(ctx, w)
	if w.Sync.GivenUp {
		s.record(ctx, w, "ticket_failed", w.Want+"_ticket", fmt.Sprintf("Ticket %s should be %s and could not be changed: %s", w.Ref, w.Want, w.Sync.Error))
	}
}

func (s *ticketSession) syncRetry(ctx context.Context, w domain.TicketWork, err error) {
	if isGone(err) {
		s.missing(ctx, w)
		return
	}
	s.syncRetryNoMissing(ctx, w, err)
}

func (s *ticketSession) missing(ctx context.Context, w domain.TicketWork) {
	if s.setState(ctx, w, domain.TicketMissing) {
		s.missingNoted(ctx, w)
	}
}

func (s *ticketSession) missingNoted(ctx context.Context, w domain.TicketWork) {
	s.record(ctx, w, "ticket_missing", "find_ticket", fmt.Sprintf("Ticket %s is not there any more, or the token cannot see it. No other one is opened by itself", w.Ref))
}

func (s *ticketSession) save(ctx context.Context, w domain.TicketWork) bool {
	if err := s.p.loop.SaveTicketSync(ctx, s.tenant, w.ID, w.Sync); err != nil {
		s.p.log.Warn("tickets: recording what was tried failed", "tenant", s.tenant, "ticket", w.Ref, "error", err)
		return false
	}
	return true
}

func (s *ticketSession) setState(ctx context.Context, w domain.TicketWork, state string) bool {
	if err := s.p.loop.SetTicketState(ctx, s.tenant, w.ID, state); err != nil {
		s.p.log.Error("tickets: the state of a ticket could not be recorded; it is set again in the next pass", "tenant", s.tenant, "ticket", w.Ref, "state", state, "error", err)
		return false
	}
	return true
}

// record writes what happened to the ticket on the timeline of each of its findings.
func (s *ticketSession) record(ctx context.Context, w domain.TicketWork, kind, action, note string) {
	st, ok := s.p.st.(TicketStore)
	if !ok || len(w.Findings) == 0 {
		return
	}
	to, _ := json.Marshal(map[string]string{"action": action, "ticket_id": w.Ref, "url": w.URL, "connector": s.name})
	events := make([]*domain.FindingEvent, 0, len(w.Findings))
	for _, f := range w.Findings {
		events = append(events, &domain.FindingEvent{ID: domain.NewID(), FindingID: f.ID, At: s.p.now, Actor: "system:policy", Type: kind, Note: note, To: to})
	}
	if err := st.RecordFindingEvents(ctx, s.tenant, events); err != nil {
		s.p.log.Warn("tickets: the timeline was not written", "tenant", s.tenant, "ticket", w.Ref, "error", err)
	}
}

// closedWords says how a finding was closed.
var closedWords = map[domain.FindingState]string{
	domain.StateFixed: "fixed", domain.StateRiskAccepted: "risk accepted", domain.StateNotAffected: "not affected",
	domain.StateOutOfScope: "out of scope", domain.StateDuplicate: "duplicate",
}

// closedBecause is the comment on a ticket that is closed.
func closedBecause(fs []domain.TicketFinding) string {
	switch len(fs) {
	case 0:
		return "Rampart no longer keeps the finding of this ticket."
	case 1:
		switch fs[0].State {
		case domain.StateFixed:
			return "The finding is fixed: a scan no longer reports it."
		case domain.StateRiskAccepted:
			return "The risk of the finding was accepted in Rampart."
		case domain.StateDuplicate:
			return "The finding is a duplicate of another one in Rampart."
		}
		return fmt.Sprintf("The finding was closed in Rampart: %s.", closedWords[fs[0].State])
	}
	n := map[string]int{}
	for _, f := range fs {
		n[closedWords[f.State]]++
	}
	var parts []string
	for _, st := range []domain.FindingState{domain.StateFixed, domain.StateRiskAccepted, domain.StateNotAffected, domain.StateOutOfScope, domain.StateDuplicate} {
		if c := n[closedWords[st]]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c, closedWords[st]))
		}
	}
	return fmt.Sprintf("All %d findings of this ticket are closed in Rampart: %s.", len(fs), strings.Join(parts, ", "))
}

// reopenBecause is openBecause, unless the ticket is sent back to the person who closed it.
func reopenBecause(w domain.TicketWork) string {
	if w.Why != "" {
		return w.Why
	}
	return openBecause(w.Findings)
}

// openBecause is the comment on a ticket whose finding came back.
func openBecause(fs []domain.TicketFinding) string {
	open := len(slices.DeleteFunc(slices.Clone(fs), func(f domain.TicketFinding) bool { return !f.State.IsActive() }))
	if len(fs) <= 1 {
		return "The finding is open again in Rampart."
	}
	return fmt.Sprintf("%d of the %d findings of this ticket are open again in Rampart.", open, len(fs))
}
