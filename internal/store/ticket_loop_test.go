package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/connectors"
	"rampart/internal/connectors/ticketsim"
	"rampart/internal/domain"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// loopTenant is a tenant with a tracker, and what the tests of the ticket loop do to it.
type loopTenant struct {
	t        *testing.T
	ctx      context.Context
	app, sys *store.PostgresStore
	id       uuid.UUID
	shop     uuid.UUID
	asset    uuid.UUID
	now      time.Time
	owner    *pgx.Conn
}

func newLoopTenant(t *testing.T, ctx context.Context, app, sys *store.PostgresStore) *loopTenant {
	t.Helper()
	l := &loopTenant{t: t, ctx: ctx, app: app, sys: sys, now: time.Now().UTC().Truncate(time.Microsecond)}
	tn := &domain.Tenant{ID: uuid.New(), Slug: "loop-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: l.now}
	l.must(sys.CreateTenant(ctx, tn))
	l.id = tn.ID
	seedFindings(t, ctx, app, tn.ID, 0)
	a, err := app.LookupApplication(ctx, tn.ID, "shop")
	l.must(err)
	as, err := app.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")
	l.must(err)
	l.shop, l.asset = a.ID, as.ID
	l.must(sys.SaveConnector(ctx, tn.ID, domain.Connector{Name: "sim", TenantID: tn.ID, Type: domain.ConnectorTypeExternalTracker,
		Spec: domain.ConnectorSpec{Type: domain.ConnectorTypeExternalTracker, Ticketing: &domain.ConnectorTicketingPolicy{OnCritical: true}}}))
	return l
}

func (l *loopTenant) must(err error) {
	l.t.Helper()
	if err != nil {
		l.t.Fatal(err)
	}
}

func (l *loopTenant) finding(title string, sev domain.Severity) *domain.Finding {
	return &domain.Finding{ID: uuid.New(), TenantID: l.id, FindingKey: uuid.NewString(), DedupScope: "shop:main", AssetID: l.asset, ApplicationID: l.shop, Track: "main",
		RuleScannerFamily: "semgrep", RuleID: "r", Title: title, Category: domain.CategorySAST, Severity: sev, ToolSeverity: string(sev),
		State: domain.StateOpen, FirstSeen: l.now, LastSeen: l.now, OccurrenceCount: 1, Version: 1, CreatedAt: l.now, UpdatedAt: l.now}
}

// put stores findings as they are, without asking for tickets.
func (l *loopTenant) put(fs ...*domain.Finding) {
	l.t.Helper()
	l.must(l.app.UpsertFindings(l.ctx, l.id, fs))
}

func (l *loopTenant) set(f *domain.Finding, s domain.FindingState) {
	l.t.Helper()
	f.State = s
	l.put(f)
}

// ask asks for the tickets of findings as a scan does, and gives those that had none reserved.
func (l *loopTenant) ask(fs ...*domain.Finding) (titles []string) {
	l.t.Helper()
	ev, err := workflow.RequestTickets(l.ctx, l.app, l.id, fs, l.now)
	l.must(err)
	for _, e := range ev {
		for _, f := range fs {
			if f.ID == e.FindingID {
				titles = append(titles, f.Title)
			}
		}
	}
	slices.Sort(titles)
	return titles
}

func (l *loopTenant) start(connector string, band domain.Severity) (held int) {
	l.t.Helper()
	held, err := l.app.StartTracker(l.ctx, l.id, connector, band, l.now)
	l.must(err)
	return held
}

func (l *loopTenant) tracker(name string) domain.TrackerState {
	l.t.Helper()
	all, err := l.app.ListTrackerStates(l.ctx, l.id)
	l.must(err)
	for _, s := range all {
		if s.Connector == name {
			return s
		}
	}
	l.t.Fatalf("tracker %q is not there: %+v", name, all)
	return domain.TrackerState{}
}

// ticket records a ticket of findings.
func (l *loopTenant) ticket(ref string, fs ...*domain.Finding) *domain.Ticket {
	l.t.Helper()
	tk, err := l.app.CreateTicket(l.ctx, l.id, &domain.Ticket{Connector: "sim", ExternalRef: ref, URL: "https://sim.example/" + ref, State: domain.TicketOpen})
	l.must(err)
	for _, f := range fs {
		l.must(l.app.LinkFinding(l.ctx, l.id, tk.ID, f.ID))
	}
	return tk
}

func (l *loopTenant) state(tk *domain.Ticket, s string) {
	l.t.Helper()
	l.must(l.app.SetTicketState(l.ctx, l.id, tk.ID, s))
}

// work gives what is to be done, as "SEC-1 closed".
func (l *loopTenant) work() (out []string) {
	l.t.Helper()
	for _, w := range l.workItems() {
		s := w.Ref + " " + w.Want
		if w.Lost {
			s = w.Ref + " lost"
		}
		out = append(out, s)
	}
	slices.Sort(out)
	return out
}

func (l *loopTenant) workItems() []domain.TicketWork {
	l.t.Helper()
	ws, err := l.app.ListTicketWork(l.ctx, l.id, "sim", l.now, 50)
	l.must(err)
	return ws
}

func (l *loopTenant) wantWork(when string, want ...string) {
	l.t.Helper()
	if got := l.work(); !slices.Equal(got, want) {
		l.t.Fatalf("%s: to do %q, expected %q", when, got, want)
	}
}

// ledger gives the reservation of a finding, whatever became of it.
func (l *loopTenant) ledger(f *domain.Finding) (status, lastError string) {
	l.t.Helper()
	direct, _ := getTestPostgresURLs(l.t)
	c, err := pgx.Connect(l.ctx, direct)
	l.must(err)
	defer func() { _ = c.Close(l.ctx) }()
	err = c.QueryRow(l.ctx, `SELECT status, COALESCE(last_error, '') FROM action_ledger WHERE tenant_id = $1 AND finding_id = $2 AND action = $3`,
		l.id, f.ID, domain.ActionCreateTicket).Scan(&status, &lastError)
	if !errors.Is(err, pgx.ErrNoRows) {
		l.must(err)
	}
	return status, lastError
}

// pgBackend runs the simulation over the real store: scans write as the application role, the loop runs as the system role.
type pgBackend struct{ *loopTenant }

func (b pgBackend) Store() any { return b.sys }

func (b pgBackend) Save(ctx context.Context, f *domain.Finding) error {
	if err := b.app.UpsertFindings(ctx, b.id, []*domain.Finding{f}); err != nil {
		return err
	}
	if f.State.IsActive() {
		b.scanned(f, f.LastSeen, "sarif")
	}
	_, err := workflow.RequestTickets(ctx, b.app, b.id, []*domain.Finding{f}, b.now)
	return err
}

func (b pgBackend) Tickets(ctx context.Context, finding uuid.UUID) ([]*domain.Ticket, error) {
	return b.app.TicketsOfFinding(ctx, b.id, finding)
}

func (b pgBackend) State(ctx context.Context, finding uuid.UUID) (domain.FindingState, error) {
	f, _, err := b.app.GetFinding(ctx, b.id, finding)
	if err != nil {
		return "", err
	}
	return f.State, nil
}

func (b pgBackend) Clock(now time.Time) { b.now = now }

func (b pgBackend) Acceptances() connectors.AcceptanceRequester { return b }

// Request is what the server does. The acceptance gets the time of the simulation, which goes on faster than that of the database.
func (b pgBackend) Request(ctx context.Context, tenant uuid.UUID, requester string, req domain.RiskAcceptanceRequest) (*workflow.Outcome, error) {
	out, err := workflow.New(b.sys).Request(ctx, tenant, requester, req)
	if err == nil {
		b.exec(`UPDATE risk_acceptance SET created_at = $2 WHERE id = $1`, out.Acceptance.ID, b.now)
	}
	return out, err
}

// exec changes the database as its owner.
func (l *loopTenant) exec(q string, args ...any) {
	l.t.Helper()
	if l.owner == nil {
		direct, _ := getTestPostgresURLs(l.t)
		c, err := pgx.Connect(l.ctx, direct)
		l.must(err)
		l.owner = c
		l.t.Cleanup(func() { _ = c.Close(context.Background()) })
	}
	_, err := l.owner.Exec(l.ctx, q, args...)
	l.must(err)
}

// scanned is a report of this format that has the finding.
func (l *loopTenant) scanned(f *domain.Finding, at time.Time, format string) {
	l.t.Helper()
	run := uuid.New()
	l.exec(`INSERT INTO ingest_run (id, tenant_id, application_id, asset_id, track, scanner_family, format, status, created_at) VALUES ($1, $2, $3, $4, 'main', 's', $5, 'completed', $6)`,
		run, l.id, l.shop, l.asset, format, at)
	l.exec(`INSERT INTO occurrence (id, tenant_id, finding_id, ingest_run_id, occurrence_key, asset_id, track, scanner_family, scanner_name, tool_severity, location, last_seen)
		VALUES (gen_random_uuid(), $1, $2, $3, 'k', $4, 'main', 's', 's', 'high', '{}', $5)
		ON CONFLICT (tenant_id, finding_id, scan_source_id, occurrence_key) DO UPDATE SET last_seen = EXCLUDED.last_seen, ingest_run_id = EXCLUDED.ingest_run_id, present = TRUE`,
		l.id, f.ID, run, l.asset, at)
}

// The simulation of docs/58 section 7 with the real queries: tokens end, the platform goes down, answers are lost, findings are fixed and come
// back. In the end each open finding has one open ticket, and no other ticket is open. The unit tests run many more seeds over a store in memory.
// A seed does not give the same run each time here: the ids are new, and the database gives what is due in an order of its own. So the test
// asks for nothing that depends on the order. A finding that was closed before its turn came, for example, never gets a ticket.
func TestTicketsFollowTheirFindings_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	app, sys := setupStores(t, ctx)
	for _, kind := range ticketsim.Kinds {
		for _, seed := range []uint64{4, 8} {
			t.Run(fmt.Sprintf("%s %d", kind.Name, seed), func(t *testing.T) {
				l := newLoopTenant(t, ctx, app, sys)
				var fs []*domain.Finding
				for i := range 8 {
					fs = append(fs, l.finding(fmt.Sprintf("F%d", i), domain.SeverityCritical))
				}
				p := ticketsim.NewPlatform(kind, seed)
				problems, err := ticketsim.Run(ctx, pgBackend{l}, p, l.id, fs, seed, l.now.Add(time.Second))
				l.must(err)
				for _, x := range problems {
					t.Error(x)
				}
				if p.Calls == 0 || len(p.Issues) == 0 {
					t.Fatalf("%d calls and %d tickets: the loop did not run", p.Calls, len(p.Issues))
				}
			})
		}
	}
}

// Findings that are open when a tracker starts get no ticket by themselves. The same goes for those that a wider policy reaches later.
func TestTrackerStartsWithoutAFlood_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l := newLoopTenant(t, ctx, app, sys)

	old, oldHigh := l.finding("old critical", domain.SeverityCritical), l.finding("old high", domain.SeverityHigh)
	waiting := l.finding("asked before the tracker was there", domain.SeverityCritical)
	l.put(old, oldHigh, waiting)
	if got := l.ask(waiting); len(got) != 1 {
		t.Fatalf("without a tracker critical findings ask: %v", got)
	}
	if held := l.start("sim", domain.SeverityCritical); held != 0 {
		t.Fatalf("a new tracker holds nothing: %d", held)
	}
	for _, f := range []*domain.Finding{old, waiting} {
		if s, why := l.ledger(f); s != "skipped" || why != domain.TicketSkipBefore {
			t.Fatalf("%s: %q %q", f.Title, s, why)
		}
	}
	if s := l.tracker("sim"); !s.Active || s.Band != "critical" || s.Before != 2 || s.StartedAt == nil || !s.Health.Works() {
		t.Fatalf("after the start: %+v", s)
	}
	fresh := l.finding("new critical", domain.SeverityCritical)
	risky := l.finding("medium with a critical risk", domain.SeverityMedium)
	risky.RiskBand = domain.SeverityCritical
	newHigh := l.finding("new high", domain.SeverityHigh)
	l.put(fresh, risky, newHigh)
	if got := l.ask(old, oldHigh, waiting, fresh, risky, newHigh); !slices.Equal(got, []string{"medium with a critical risk", "new critical"}) {
		t.Fatalf("only what is new and critical asks: %v", got)
	}
	if got := l.ask(fresh); len(got) != 0 {
		t.Fatalf("a finding asks once: %v", got)
	}

	// From high on: the high ones that are open already stay without a ticket.
	l.start("sim", domain.SeverityHigh)
	if s := l.tracker("sim"); s.Band != "high" || s.Before != 4 {
		t.Fatalf("after widening: %+v", s)
	}
	later := l.finding("later high", domain.SeverityHigh)
	l.put(later)
	if got := l.ask(oldHigh, newHigh, later); !slices.Equal(got, []string{"later high"}) {
		t.Fatalf("after widening: %v", got)
	}

	// Critical only again: what nobody asked the tracker for yet is dropped, and may ask when it gets worse.
	l.start("sim", domain.SeverityCritical)
	if s, _ := l.ledger(later); s != "" {
		t.Fatalf("the reservation of a high finding is dropped: %q", s)
	}
	if s, _ := l.ledger(fresh); s != "reserved" {
		t.Fatalf("a critical one keeps its reservation: %q", s)
	}
	if got := l.ask(later); len(got) != 0 {
		t.Fatalf("high is not asked for any more: %v", got)
	}
	later.Severity = domain.SeverityCritical
	l.put(later)
	if got := l.ask(later); len(got) != 1 {
		t.Fatalf("it got worse, so it asks: %v", got)
	}

	// Another tracker takes over: only one opens tickets.
	l.start("other", domain.SeverityCritical)
	if a, b := l.tracker("sim"), l.tracker("other"); a.Active || a.Before != 0 || !b.Active {
		t.Fatalf("one tracker opens tickets: %+v %+v", a, b)
	}
}

// An upgrade: tickets that were left behind before Rampart followed them wait for a person.
func TestHeldTicketsWaitForAPerson_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	for _, follow := range []bool{true, false} {
		t.Run(fmt.Sprintf("follow %v", follow), func(t *testing.T) {
			l := newLoopTenant(t, ctx, app, sys)
			fixed, open, waits := l.finding("fixed long ago", domain.SeverityCritical), l.finding("open", domain.SeverityCritical), l.finding("waits", domain.SeverityCritical)
			fixed.State = domain.StateFixed
			l.put(fixed, open, waits)
			l.ticket("SEC-1", fixed)
			l.ticket("SEC-2", open)
			l.ask(waits)

			if held := l.start("sim", domain.SeverityCritical); held != 1 {
				t.Fatalf("held %d", held)
			}
			if s, _ := l.ledger(waits); s != "reserved" {
				t.Fatalf("a tracker that opened tickets before goes on with what waits: %q", s)
			}
			l.must(l.app.TidyTickets(ctx, l.id, "sim", l.now))
			l.wantWork("a held ticket is left alone")
			if s := l.tracker("sim"); s.Held != 1 {
				t.Fatalf("the page says how many: %+v", s)
			}
			if held := l.start("sim", domain.SeverityCritical); held != 0 {
				t.Fatalf("it is asked once: %d", held)
			}

			n, err := l.app.DecideHeldTickets(ctx, l.id, "sim", follow)
			l.must(err)
			if n != 1 || l.tracker("sim").Held != 0 {
				t.Fatalf("decided about %d", n)
			}
			if follow {
				l.wantWork("followed", "SEC-1 closed")
				return
			}
			l.wantWork("left as it is")
			l.set(fixed, domain.StateOpen)
			l.wantWork("and stays left when the finding comes back")
		})
	}
}

// What a ticket should be follows from all its findings.
func TestWhatATicketShouldBe_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l := newLoopTenant(t, ctx, app, sys)
	l.start("sim", domain.SeverityCritical)

	a, b := l.finding("a", domain.SeverityCritical), l.finding("b", domain.SeverityCritical)
	l.put(a, b)
	one := l.ticket("SEC-1", a, b)
	l.wantWork("both open")
	l.set(a, domain.StateFixed)
	l.wantWork("one of two is closed")
	l.set(b, domain.StateRiskAccepted)
	l.wantWork("both closed", "SEC-1 closed")
	if w := l.workItems()[0]; len(w.Findings) != 2 || w.URL == "" || w.TenantID != l.id || w.Findings[0].State.IsActive() || w.Findings[1].State.IsActive() {
		t.Fatalf("the work says why: %+v", w)
	}

	// A failed attempt waits, one that was given up is left, and both are about this state only.
	soon := l.now.Add(time.Minute)
	l.must(l.app.SaveTicketSync(ctx, l.id, one.ID, domain.TicketSync{For: domain.TicketClosed, Attempts: 3, NextAt: &soon, Error: "bad gateway", Told: true}))
	l.wantWork("it waits for its turn")
	l.now = soon
	if w := l.workItems(); len(w) != 1 || w[0].Sync.Attempts != 3 || !w[0].Sync.Told || w[0].Sync.Error != "bad gateway" {
		t.Fatalf("what was tried is kept: %+v", w)
	}
	l.must(l.app.SaveTicketSync(ctx, l.id, one.ID, domain.TicketSync{For: domain.TicketClosed, Attempts: 8, NextAt: &soon, GivenUp: true}))
	l.wantWork("given up")
	l.state(one, domain.TicketClosed)
	l.wantWork("closed")
	l.set(a, domain.StateOpen)
	l.wantWork("one came back", "SEC-1 open")
	l.set(a, domain.StateFixed)

	// A closed ticket does not come back when a newer one is there for the finding, open or closed.
	c := l.finding("c", domain.SeverityCritical)
	l.put(c)
	first := l.ticket("SEC-2", c)
	l.state(first, domain.TicketClosed)
	second := l.ticket("SEC-3", c)
	l.wantWork("the newer one is open")
	l.state(second, domain.TicketClosed)
	l.wantWork("the last one is opened again", "SEC-3 open")
	for _, s := range []string{domain.TicketMissing, domain.TicketReplaced, domain.TicketKept} {
		l.state(first, domain.TicketReplaced)
		l.state(second, s)
		l.wantWork("a ticket that is " + s)
	}

	// A duplicate keeps its ticket while the one it repeats is open and has none.
	orig, dup := l.finding("original", domain.SeverityCritical), l.finding("duplicate", domain.SeverityCritical)
	l.put(orig, dup)
	l.ticket("SEC-4", dup)
	dup.State, dup.DuplicateOfID = domain.StateDuplicate, &orig.ID
	l.must(l.app.SaveCrossTool(ctx, l.id, []*domain.Finding{dup})) // a scan does not write which finding it repeats
	l.wantWork("the original has no ticket of its own")
	own := l.ticket("SEC-5", orig)
	l.wantWork("now it has", "SEC-4 closed")
	l.state(own, domain.TicketClosed)
	l.set(orig, domain.StateFixed)
	l.wantWork("the original is closed too", "SEC-4 closed")

	// The tickets of another tracker are not this one's.
	other := l.finding("of another tracker", domain.SeverityCritical)
	other.State = domain.StateFixed
	l.put(other)
	tk, err := l.app.CreateTicket(ctx, l.id, &domain.Ticket{Connector: "old-jira", ExternalRef: "OLD-1", State: domain.TicketOpen})
	l.must(err)
	l.must(l.app.LinkFinding(ctx, l.id, tk.ID, other.ID))
	l.wantWork("another tracker", "SEC-4 closed")
}

// What was tried is forgotten when it no longer matters.
func TestTidyTickets_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l := newLoopTenant(t, ctx, app, sys)
	l.start("sim", domain.SeverityCritical)
	tidy := func() {
		t.Helper()
		l.must(l.app.TidyTickets(ctx, l.id, "sim", l.now))
	}

	// Given up while closing, and then the finding comes back: when it is closed the next time, it is tried anew.
	a := l.finding("a", domain.SeverityCritical)
	a.State = domain.StateFixed
	l.put(a)
	tk := l.ticket("SEC-1", a)
	l.must(l.app.SaveTicketSync(ctx, l.id, tk.ID, domain.TicketSync{For: domain.TicketClosed, Attempts: 8, GivenUp: true, Error: "no such transition"}))
	tidy()
	l.wantWork("given up is not forgotten while it is still wrong")
	l.set(a, domain.StateOpen)
	tidy()
	l.set(a, domain.StateFixed)
	l.wantWork("tried anew", "SEC-1 closed")
	if w := l.workItems()[0]; w.Sync.Attempts != 0 || w.Sync.Error != "" {
		t.Fatalf("it starts from nothing: %+v", w.Sync)
	}

	// Reservations of closed findings may ask again. One that the tracker was asked for is looked up once more first.
	refused, asked, before := l.finding("refused", domain.SeverityCritical), l.finding("asked", domain.SeverityCritical), l.finding("before", domain.SeverityCritical)
	l.put(refused, asked, before)
	if got := l.ask(refused, asked, before); len(got) != 3 {
		t.Fatalf("three ask: %v", got)
	}
	l.must(l.app.SkipTicket(ctx, l.id, before.ID, domain.TicketSkipBefore))
	l.must(l.app.MarkTicketCalled(ctx, l.id, asked.ID, l.now))
	for _, f := range []*domain.Finding{refused, asked} {
		l.must(l.app.RetryTicket(ctx, l.id, f.ID, "refused", l.now, true))
	}
	tidy()
	if s, _ := l.ledger(refused); s != "failed" {
		t.Fatalf("while the finding is open the failure is shown: %q", s)
	}
	for _, f := range []*domain.Finding{refused, asked, before} {
		l.set(f, domain.StateFixed)
	}
	tidy()
	for f, want := range map[*domain.Finding]string{refused: "skipped", before: "skipped", asked: "reserved"} {
		if s, why := l.ledger(f); s != want || why != domain.TicketSkipNotOpen {
			t.Fatalf("%s: %q %q", f.Title, s, why)
		}
	}
	for _, f := range []*domain.Finding{refused, before} {
		l.set(f, domain.StateOpen)
	}
	if got := l.ask(refused, before); !slices.Equal(got, []string{"before", "refused"}) {
		t.Fatalf("what came back asks again: %v", got)
	}
}

// A ticket that cannot be opened again is replaced by another one, for the findings that are open and for the group.
func TestReplaceTicket_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l := newLoopTenant(t, ctx, app, sys)
	l.start("sim", domain.SeverityCritical)

	a, b := l.finding("a", domain.SeverityCritical), l.finding("b", domain.SeverityCritical)
	l.put(a, b)
	grp := &domain.FindingGroup{TenantID: l.id, Name: "Sprint", ApplicationID: &l.shop}
	l.must(l.app.CreateFindingGroup(ctx, grp))
	l.must(l.app.AddGroupMembers(ctx, l.id, grp.ID, []uuid.UUID{a.ID, b.ID}))
	if ok, err := l.app.RequestGroupTicket(ctx, l.id, grp.ID, "user:alice"); err != nil || !ok {
		t.Fatalf("request: %v %v", ok, err)
	}
	l.must(l.app.CompleteGroupTicket(ctx, l.id, grp.ID, "sim", "SEC-1", "https://sim.example/SEC-1"))
	ts, err := l.app.TicketsOfFinding(ctx, l.id, a.ID)
	l.must(err)
	if len(ts) != 1 {
		t.Fatalf("tickets of a: %+v", ts)
	}
	l.state(ts[0], domain.TicketClosed)
	l.set(b, domain.StateFixed)
	l.wantWork("a is open", "SEC-1 open")
	l.must(l.app.ReplaceTicket(ctx, l.id, ts[0].ID, "sim", "SEC-2", "https://sim.example/SEC-2", []uuid.UUID{a.ID}))
	l.wantWork("replaced")
	got, err := l.app.GetFindingGroup(ctx, l.id, grp.ID)
	l.must(err)
	if got.Ticket == nil || got.Ticket.ExternalRef != "SEC-2" {
		t.Fatalf("the group follows its ticket: %+v", got.Ticket)
	}
	if ts, _ := l.app.TicketsOfFinding(ctx, l.id, b.ID); len(ts) != 1 || ts[0].State != domain.TicketReplaced {
		t.Fatalf("b was fixed and is not in the new ticket: %+v", ts)
	}
	l.set(a, domain.StateFixed)
	l.wantWork("a is fixed too", "SEC-2 closed")

	// Another ticket was asked for, the answer was lost, and then the finding was closed: somebody has to look for it.
	c := l.finding("c", domain.SeverityCritical)
	l.put(c)
	tk := l.ticket("SEC-3", c)
	l.state(tk, domain.TicketClosed)
	l.must(l.app.SaveTicketSync(ctx, l.id, tk.ID, domain.TicketSync{For: domain.TicketOpen, Attempts: 1, Called: true}))
	l.set(c, domain.StateFixed)
	l.must(l.app.TidyTickets(ctx, l.id, "sim", l.now))
	l.wantWork("a lost ticket", "SEC-2 closed", "SEC-3 lost")
	l.state(tk, domain.TicketClosed)
	l.wantWork("it was looked for", "SEC-2 closed")
}

// How a tracker does is kept, its tickets wait for it, and a person can have it tried at once. None of it is seen by another tenant.
func TestTrackerHealthIsKept_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l, other := newLoopTenant(t, ctx, app, sys), newLoopTenant(t, ctx, app, sys)
	l.start("sim", domain.SeverityCritical)
	other.start("sim", domain.SeverityCritical)
	f := l.finding("waits", domain.SeverityCritical)
	l.put(f)
	l.ask(f)
	grp := &domain.FindingGroup{TenantID: l.id, Name: "Sprint", ApplicationID: &l.shop}
	l.must(l.app.CreateFindingGroup(ctx, grp))
	l.must(l.app.AddGroupMembers(ctx, l.id, grp.ID, []uuid.UUID{f.ID}))
	if ok, err := l.app.RequestGroupTicket(ctx, l.id, grp.ID, "user:alice"); err != nil || !ok {
		t.Fatalf("request: %v %v", ok, err)
	}

	since, next := l.now.Truncate(time.Millisecond), l.now.Add(time.Hour).Truncate(time.Millisecond)
	h := domain.TrackerHealth{State: domain.TrackerPaused, Message: "401", Since: &since, Tries: 2, NextTryAt: &next, Told: true, NeedsCreate: true}
	l.must(l.app.SaveTrackerHealth(ctx, l.id, "sim", h))
	l.must(l.app.SaveTrackerHealth(ctx, l.id, "", domain.TrackerHealth{State: domain.TrackerPaused, Message: "a secret is missing"}))
	got, err := l.app.TrackerHealths(ctx, l.id)
	l.must(err)
	if g := got["sim"]; g.State != h.State || g.Message != "401" || !g.Since.Equal(since) || g.Tries != 2 || !g.NextTryAt.Equal(next) || !g.Told || !g.NeedsCreate || got[""].Message != "a secret is missing" || got[""].NextTryAt != nil {
		t.Fatalf("health: %+v", got)
	}
	if s := l.tracker("sim"); !s.Active || s.Health.State != domain.TrackerPaused {
		t.Fatalf("the health does not touch the policy: %+v", s)
	}

	due := func(at time.Time) (n int) {
		t.Helper()
		ps, err := l.sys.ListPendingTickets(ctx, at, 500)
		l.must(err)
		for _, p := range ps {
			if p.TenantID == l.id {
				n++
			}
		}
		gs, err := l.sys.ListPendingGroupTickets(ctx, at, 500)
		l.must(err)
		for _, g := range gs {
			if g.TenantID == l.id {
				n++
			}
		}
		return n
	}
	at := l.now.Add(time.Minute)
	if n := due(at); n != 2 {
		t.Fatalf("both are due: %d", n)
	}
	l.must(l.app.DeferTenantTickets(ctx, l.id, next))
	if n := due(at); n != 0 || due(next.Add(time.Second)) != 2 {
		t.Fatalf("they wait for the tracker: %d", n)
	}
	waiting, oldest, err := l.sys.TicketBacklog(ctx)
	l.must(err)
	if waiting != 2 || oldest == nil || oldest.Before(l.now.Add(-time.Minute)) {
		t.Fatalf("backlog %d %v", waiting, oldest)
	}

	// Without a tracker nobody is late, and nothing is lost: the band and the start are kept for when it comes back.
	l.must(l.app.SaveTrackerHealth(ctx, l.id, "", domain.TrackerHealth{State: domain.TrackerWorking}))
	l.must(l.app.StopTrackers(ctx, l.id))
	if n, at, err := l.sys.TicketBacklog(ctx); err != nil || n != 0 || at != nil {
		t.Fatalf("without a tracker: %d %v %v", n, at, err)
	}
	if s := l.tracker("sim"); s.Active || s.StartedAt == nil || !other.tracker("sim").Active {
		t.Fatalf("stopped: %+v", s)
	}
	l.must(l.app.SaveTrackerHealth(ctx, l.id, "", domain.TrackerHealth{State: domain.TrackerPaused, Message: "a secret is missing"}))
	if n, _, err := l.sys.TicketBacklog(ctx); err != nil || n != 2 {
		t.Fatalf("a tracker that cannot be set up is late: %d %v", n, err)
	}
	l.start("sim", domain.SeverityCritical)

	// Another tenant sees none of it and changes none of it.
	if s := other.tracker("sim"); s.Health.State != domain.TrackerWorking {
		t.Fatalf("another tenant: %+v", s)
	}
	if ok, err := other.app.RetryTracker(ctx, other.id, "nobody", at); err != nil || ok {
		t.Fatalf("a tracker that is not there: %v %v", ok, err)
	}
	if ok, err := other.app.RetryTracker(ctx, other.id, "sim", at); err != nil || !ok || due(at) != 0 {
		t.Fatalf("trying the tracker of another tenant: %v %v", ok, err)
	}
	if ids, err := l.app.TicketTenants(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("the application role does not read across tenants: %v %v", ids, err)
	}
	if ids, err := l.sys.TicketTenants(ctx); err != nil || !slices.Contains(ids, l.id) || !slices.Contains(ids, other.id) {
		t.Fatalf("the system role does: %v %v", ids, err)
	}

	// Try again: the tracker and everything that waits are due, what was given up too.
	bad := l.finding("given up", domain.SeverityCritical)
	l.put(bad)
	l.ask(bad)
	l.must(l.app.RetryTicket(ctx, l.id, bad.ID, "refused", at, true))
	closing := l.finding("closing", domain.SeverityCritical)
	closing.State = domain.StateFixed
	l.put(closing)
	tk := l.ticket("SEC-1", closing)
	l.must(l.app.SaveTicketSync(ctx, l.id, tk.ID, domain.TicketSync{For: domain.TicketClosed, Attempts: 8, GivenUp: true}))
	if ok, err := l.app.RetryTracker(ctx, l.id, "sim", at); err != nil || !ok {
		t.Fatalf("try again: %v %v", ok, err)
	}
	if n := due(at); n != 3 {
		t.Fatalf("due after trying again: %d", n)
	}
	l.now = at
	l.wantWork("tried again", "SEC-1 closed")
	if s := l.tracker("sim"); s.Health.State != domain.TrackerPaused || s.Health.NextTryAt == nil || s.Health.NextTryAt.After(at) {
		t.Fatalf("it is tried in the next pass, and not called working before: %+v", s)
	}
}

// A refused token is the tracker's fault: no ticket loses an attempt. A refused ticket is its own.
func TestProcessTickets_WhoseFaultItIs_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	for _, c := range []struct {
		status, failed int
		ledger, health string
	}{
		{401, 0, "reserved", domain.TrackerPaused},
		{403, 0, "reserved", domain.TrackerPaused},
		{429, 0, "reserved", domain.TrackerBusy},
		{400, 1, "failed", domain.TrackerWorking},
		{422, 1, "failed", domain.TrackerWorking},
		{500, 1, "reserved", domain.TrackerWorking},
	} {
		t.Run(fmt.Sprint(c.status), func(t *testing.T) {
			l := newLoopTenant(t, ctx, app, sys)
			l.start("sim", domain.SeverityCritical)
			f := l.finding("critical", domain.SeverityCritical)
			l.put(f)
			l.ask(f)
			p := ticketsim.NewPlatform(ticketsim.Kinds[0], 1)
			p.Fail = func(op, _ string, _ *domain.Finding) error {
				if op == "create" {
					return &domain.TrackerError{Status: c.status, Message: "no"}
				}
				return nil
			}
			r := connectors.NewTicketing(sys, ticketsim.Resolver{Tenant: l.id, Tracker: p}, quietLog()).Pass(ctx, l.now.Add(time.Minute))
			if r.Opened != 0 || r.Failed != c.failed {
				t.Fatalf("%+v", r)
			}
			if s, _ := l.ledger(f); s != c.ledger {
				t.Fatalf("the reservation is %q", s)
			}
			if s := l.tracker("sim"); s.Health.State != c.health {
				t.Fatalf("the tracker is %+v", s.Health)
			}
			// The next pass after it works again opens the ticket, unless the ticket itself was refused.
			p.Fail = nil
			r = connectors.NewTicketing(sys, ticketsim.Resolver{Tenant: l.id, Tracker: p}, quietLog()).Pass(ctx, l.now.Add(25*time.Hour))
			if want := map[bool]int{true: 1}[c.ledger == "reserved"]; r.Opened != want {
				t.Fatalf("after it works again: %+v", r)
			}
		})
	}
}
