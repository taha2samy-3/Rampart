package store_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// due gives the tickets that are to be read, by ref.
func (l *loopTenant) due() map[string]domain.TicketReading {
	l.t.Helper()
	rs, _, err := l.app.TicketsToRead(l.ctx, l.id, "sim", l.now, 100)
	l.must(err)
	out := map[string]domain.TicketReading{}
	for _, r := range rs {
		out[r.Ref] = r
	}
	return out
}

func (l *loopTenant) wantDue(when string, want ...string) {
	l.t.Helper()
	var got []string
	for ref := range l.due() {
		got = append(got, ref)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		l.t.Fatalf("%s: to be read %q, expected %q", when, got, want)
	}
}

// see is what the loop does when the platform shows a ticket so.
func (l *loopTenant) see(ref string, x domain.TicketSeen) domain.TicketReading {
	l.t.Helper()
	r, ok := l.due()[ref]
	if !ok {
		l.t.Fatalf("%s is not to be read", ref)
	}
	n, _ := r.See(x, l.now)
	l.must(l.app.SaveTicketReadings(l.ctx, l.id, "sim", l.now, []store.SeenTicket{{TicketReading: n, Was: r.State, Next: n.NextRead(1, l.now)}}))
	return n
}

func (l *loopTenant) toAnswer() (out []string) {
	l.t.Helper()
	as, err := l.app.TicketsToAnswer(l.ctx, l.id, "sim", 20)
	l.must(err)
	for _, a := range as {
		s := fmt.Sprintf("%s %q", a.Ref, a.Answer)
		if a.Still {
			s += " still there"
		}
		if a.Decision != nil {
			s += " " + string(a.Decision.Status)
		}
		out = append(out, s)
	}
	return out
}

func (l *loopTenant) wantAnswers(when string, want ...string) {
	l.t.Helper()
	if got := l.toAnswer(); !slices.Equal(got, want) {
		l.t.Fatalf("%s: to answer %q, expected %q", when, got, want)
	}
}

func (l *loopTenant) shown(f *domain.Finding) *domain.Ticket {
	l.t.Helper()
	ts, err := l.app.TicketsOfFinding(l.ctx, l.id, f.ID)
	l.must(err)
	if len(ts) != 1 {
		l.t.Fatalf("tickets of %s: %+v", f.Title, ts)
	}
	return ts[0]
}

func readingTenant(t *testing.T) *loopTenant {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	t.Cleanup(cancel)
	app, sys := setupStores(t, ctx)
	l := newLoopTenant(t, ctx, app, sys)
	l.start("sim", domain.SeverityCritical)
	return l
}

func done(reason string) domain.TicketSeen {
	return domain.TicketSeen{Phase: domain.SeenDone, Status: "Done", Reason: reason, ClosedBy: "Robin", PlatformID: "10"}
}

// A ticket is read, kept as it was seen, and read again at its time.
func TestTicketReadings_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	a := l.finding("a", domain.SeverityCritical)
	l.put(a)
	tk := l.ticket("SEC-1", a)
	other, err := l.app.CreateTicket(l.ctx, l.id, &domain.Ticket{Connector: "other", ExternalRef: "SEC-1", State: domain.TicketOpen})
	l.must(err)
	l.wantDue("never read", "SEC-1")
	if _, open, err := l.app.TicketsToRead(l.ctx, l.id, "sim", l.now, 1); err != nil || open != 1 {
		t.Fatalf("%d open, %v", open, err)
	}
	l.see("SEC-1", domain.TicketSeen{Phase: domain.SeenDoing, Status: "In review", Assignee: "Robin", PlatformID: "10", URL: "https://sim.example/x"})
	l.wantDue("just read")
	if s := l.shown(a); s.Seen != domain.SeenDoing || s.URL != "https://sim.example/x" {
		t.Fatalf("shown %+v", s)
	}
	if s := l.tracker("sim"); s.LastReadAt == nil || !s.LastReadAt.Equal(l.now) || s.CannotRead {
		t.Fatalf("the page: %+v", s)
	}
	l.now = l.now.Add(domain.ReadOpenEvery)
	r := l.due()["SEC-1"]
	if r.PlatformID != "10" || r.Status != "In review" || r.Assignee != "Robin" || r.Phase != domain.SeenDoing || r.Due == nil || len(r.Findings) != 1 || r.Findings[0].ID != a.ID {
		t.Fatalf("what is known about it: %+v", r)
	}

	// It got another key. One that another ticket has already is not taken.
	l.see("SEC-1", domain.TicketSeen{Phase: domain.SeenDoing, NewRef: "PAY-7"})
	b := l.finding("b", domain.SeverityCritical)
	l.put(b)
	l.ticket("PAY-8", b)
	l.see("PAY-8", domain.TicketSeen{Phase: domain.SeenTodo, NewRef: "PAY-7", Assignee: "Sam"})
	if x, y := l.shown(a), l.shown(b); x.ExternalRef != "PAY-7" || y.ExternalRef != "PAY-8" || y.Seen != domain.SeenTodo {
		t.Fatalf("keys %+v %+v", x, y)
	}

	// Rampart changes it: what was seen before says nothing any more, and it is read at once.
	l.state(tk, domain.TicketClosed)
	l.wantDue("Rampart changed it", "PAY-7")
	if s := l.shown(a); s.Seen != "" || s.Answer != "" {
		t.Fatalf("after a change %+v", s)
	}

	// A ticket that was changed in Rampart during the reading keeps what Rampart did.
	r = l.due()["PAY-7"]
	n, _ := r.See(done(domain.DoneFixed), l.now)
	l.state(tk, domain.TicketKept)
	l.must(l.app.SaveTicketReadings(l.ctx, l.id, "sim", l.now, []store.SeenTicket{{TicketReading: n, Was: r.State, Next: l.now}}))
	if s := l.shown(a); s.State != domain.TicketKept || s.Seen != "" {
		t.Fatalf("an old reading was written: %+v", s)
	}
	l.wantDue("a ticket that is left alone is not read")

	// The container lost the operation: nothing old is shown.
	l.must(l.app.TrackerCannotRead(l.ctx, l.id, "sim"))
	if s := l.shown(b); s.Seen != "" || !l.tracker("sim").CannotRead {
		t.Fatalf("%+v", s)
	}
	l.see("PAY-8", domain.TicketSeen{Phase: domain.SeenTodo})
	if l.tracker("sim").CannotRead {
		t.Fatal("it can read again")
	}
	ts, err := l.app.ListTickets(l.ctx, l.id, 50)
	l.must(err)
	i := slices.IndexFunc(ts, func(x domain.TicketSummary) bool { return x.ID == other.ID })
	j := slices.IndexFunc(ts, func(x domain.TicketSummary) bool { return x.ExternalRef == "PAY-8" })
	if i < 0 || ts[i].Seen != "" || j < 0 || ts[j].Seen != domain.SeenTodo || ts[j].SeenAt == nil {
		t.Fatalf("the list of tickets: %+v", ts)
	}
}

// Somebody closed it, and only a scan that came after that opens it again.
func TestWhichScanCounts_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	a := l.finding("a", domain.SeverityCritical)
	l.put(a)
	l.ticket("SEC-1", a)
	l.scanned(a, l.now.Add(-time.Hour), "sarif")
	l.see("SEC-1", done(domain.DoneFixed))
	at := l.now
	l.wantAnswers("an old scan")
	l.wantWork("nothing is to be changed meanwhile")
	l.scanned(a, at, "sarif")
	l.wantAnswers("one of the same moment")

	l.scanned(a, at.Add(time.Hour), "sbom-analysis")
	l.wantAnswers("the same list of packages was looked at again")
	l.exec(`INSERT INTO sbom (id, tenant_id, asset_id, track, format, spec_version, created_at) VALUES ($1, $2, $3, 'other', 'cyclonedx', '1.6', $4)`, uuid.New(), l.id, l.asset, at.Add(time.Minute))
	l.wantAnswers("a new list of another track")
	l.exec(`INSERT INTO sbom (id, tenant_id, asset_id, track, format, spec_version, created_at) VALUES ($1, $2, $3, 'main', 'cyclonedx', '1.6', $4)`, uuid.New(), l.id, l.asset, at.Add(time.Minute))
	l.wantAnswers("a new list", `SEC-1 "waiting" still there`)
	l.exec(`UPDATE occurrence SET present = FALSE WHERE finding_id = $1`, a.ID)
	l.wantAnswers("the scan does not report it any more")
	l.scanned(a, at.Add(2*time.Hour), "sarif")
	l.wantAnswers("a scan that was made after it", `SEC-1 "waiting" still there`)

	tk := l.shown(a)
	l.must(l.app.SendTicketBack(l.ctx, l.id, tk.ID, "A scan still reports it.", true))
	l.wantAnswers("answered")
	l.wantWork("it is to be opened again", "SEC-1 open")
	if w := l.workItems()[0]; w.Why != "A scan still reports it." {
		t.Fatalf("why: %+v", w)
	}
	l.must(l.app.TidyTickets(l.ctx, l.id, "sim", l.now))
	l.wantWork("tidying keeps it", "SEC-1 open")
	l.must(l.app.SendTicketBack(l.ctx, l.id, tk.ID, "again", true))
	l.state(tk, domain.TicketOpen)
	if r := l.due()["SEC-1"]; r.SentBack != 1 || r.Answer != "" || r.DoneAt != nil {
		t.Fatalf("it is counted once, and kept when it is open: %+v", r)
	}

	// The finding was fixed before the ticket was opened again: nobody opens it.
	l.see("SEC-1", done(domain.DoneFixed))
	l.must(l.app.SendTicketBack(l.ctx, l.id, tk.ID, "again", true))
	l.set(a, domain.StateFixed)
	l.must(l.app.TidyTickets(l.ctx, l.id, "sim", l.now))
	l.wantWork("fixed meanwhile")
	if s := l.shown(a); s.Answer != "" {
		t.Fatalf("a stale answer is shown: %+v", s)
	}
}

// Closed as "won't do": what becomes of the acceptance decides.
func TestTicketsWaitForADecision_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	l.must(l.app.SaveTenantSettings(l.ctx, l.id, domain.TenantSettings{RiskAcceptanceApproval: true, RiskAcceptanceMaxDays: 30}))
	wf := workflow.New(l.sys)
	request := func(who string, f *domain.Finding) uuid.UUID {
		t.Helper()
		out, err := wf.Request(l.ctx, l.id, who, domain.RiskAcceptanceRequest{FindingIDs: []uuid.UUID{f.ID}, Justification: "it is a test host", ExpiresAt: time.Now().Add(24 * time.Hour)})
		l.must(err)
		return out.Acceptance.ID
	}
	a := l.finding("a", domain.SeverityCritical)
	l.put(a)
	tk := l.ticket("SEC-1", a)
	if id := request("user:alice@example.com", a); id != uuid.Nil { // somebody else asked, and withdrew it
		_, err := wf.Revoke(l.ctx, l.id, id, "alice@example.com", "no")
		l.must(err)
	}
	old := request(domain.TicketRequester("sim"), a) // of an earlier closing
	l.exec(`UPDATE risk_acceptance SET created_at = $2 WHERE id = $1`, old, l.now.Add(-time.Hour))
	_, err := wf.Reject(l.ctx, l.id, old, "boss@example.com", "no")
	l.must(err)

	l.see("SEC-1", done(domain.DoneWontDo))
	l.wantAnswers("an acceptance is to be asked for", `SEC-1 ""`)
	id := request(domain.TicketRequester("sim"), a)
	l.wantAnswers("the answer was not written down", `SEC-1 "" pending`)
	l.must(l.app.AnswerTicket(l.ctx, l.id, tk.ID, domain.AnswerRequested, ""))
	l.wantAnswers("it waits")
	_, err = wf.Reject(l.ctx, l.id, id, "boss@example.com", "fix it")
	l.must(err)
	l.wantAnswers("refused", `SEC-1 "requested" rejected`)
	as, err := l.app.TicketsToAnswer(l.ctx, l.id, "sim", 20)
	l.must(err)
	if as[0].Decision.DecisionNote != "fix it" || as[0].ClosedBy != "Robin" || as[0].Status != "Done" || as[0].Reason != domain.DoneWontDo || len(as[0].Findings) != 1 {
		t.Fatalf("what the answer says: %+v", as[0])
	}
	l.must(l.app.SendTicketBack(l.ctx, l.id, tk.ID, "no", false))
	l.state(tk, domain.TicketOpen)
	if r := l.due()["SEC-1"]; r.SentBack != 0 {
		t.Fatalf("a decision is not counted: %+v", r)
	}

	// Accepted: the finding is closed, and so is the ticket, on both sides.
	l.see("SEC-1", done(domain.DoneWontDo))
	id = request(domain.TicketRequester("sim"), a)
	l.must(l.app.AnswerTicket(l.ctx, l.id, tk.ID, domain.AnswerRequested, ""))
	_, err = wf.Approve(l.ctx, l.id, id, "boss@example.com")
	l.must(err)
	l.wantAnswers("accepted")
	l.wantWork("it is closed there already")
	l.wantDue("so it is read, and recorded", "SEC-1")
	l.see("SEC-1", done(domain.DoneWontDo))
	if s := l.shown(a); s.State != domain.TicketClosed || s.Answer != "" {
		t.Fatalf("accepted: %+v", s)
	}

	// The acceptance ends: the finding is open again, and its ticket with it.
	_, err = wf.Revoke(l.ctx, l.id, id, "boss@example.com", "the host is in production now")
	l.must(err)
	l.wantWork("it ended", "SEC-1 open")

	// It was accepted and somebody opened the finding again before the ticket was read.
	l.state(tk, domain.TicketOpen)
	l.see("SEC-1", done(domain.DoneWontDo))
	id = request(domain.TicketRequester("sim"), a)
	l.must(l.app.AnswerTicket(l.ctx, l.id, tk.ID, domain.AnswerRequested, ""))
	_, err = wf.Approve(l.ctx, l.id, id, "boss@example.com")
	l.must(err)
	l.set(a, domain.StateOpen)
	l.wantAnswers("accepted and open", `SEC-1 "requested" approved`)
}

// Held, missing and closed tickets get no answer, and the answer of a ticket that is not closed there is not written.
func TestWhoGetsNoAnswer_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	a := l.finding("a", domain.SeverityCritical)
	l.put(a)
	tk := l.ticket("SEC-1", a)
	l.must(l.app.AnswerTicket(l.ctx, l.id, tk.ID, domain.AnswerAsked, "x"))
	l.must(l.app.SendTicketBack(l.ctx, l.id, tk.ID, "x", true))
	if s := l.shown(a); s.State != domain.TicketOpen || s.Answer != "" {
		t.Fatalf("an answer to nothing: %+v", s)
	}
	l.see("SEC-1", done(domain.DoneFalsePositive))
	l.wantAnswers("a person is to be asked", `SEC-1 ""`)
	for _, set := range []string{"held = TRUE", "missing_at = NOW()", "state = 'missing'"} {
		l.exec(`UPDATE ticket SET `+set+` WHERE id = $1`, tk.ID)
		l.wantAnswers(set)
		l.exec(`UPDATE ticket SET held = FALSE, missing_at = NULL, state = 'open' WHERE id = $1`, tk.ID)
	}
	l.set(a, domain.StateNotAffected)
	l.wantAnswers("somebody decided")
	l.wantWork("it is closed there already")

	// One for which another ticket is being opened is not read: the other one would be forgotten.
	b := l.finding("b", domain.SeverityCritical)
	l.put(b)
	two := l.ticket("SEC-2", b)
	l.state(two, domain.TicketClosed)
	l.must(l.app.SaveTicketSync(l.ctx, l.id, two.ID, domain.TicketSync{For: domain.TicketOpen, Called: true, Attempts: 1}))
	if _, ok := l.due()["SEC-2"]; ok {
		t.Fatal("it is read while another one is opened for it")
	}
	l.must(l.app.SaveTicketSync(l.ctx, l.id, two.ID, domain.TicketSync{For: domain.TicketOpen, Called: true, Attempts: 8, GivenUp: true}))
	if _, ok := l.due()["SEC-2"]; !ok {
		t.Fatal("given up: it is read again")
	}

	// A new ticket goes on counting where the old one stopped.
	l.exec(`UPDATE ticket SET sent_back = 2 WHERE id = $1`, two.ID)
	l.must(l.app.ReplaceTicket(l.ctx, l.id, two.ID, "sim", "SEC-3", "", []uuid.UUID{b.ID}))
	if r := l.due()["SEC-3"]; r.SentBack != 2 {
		t.Fatalf("the count was lost: %+v", r)
	}
}

// A webhook names its tracker by an id and has no tenant. The application role finds exactly that row (D78, D287).
func TestTrackerByHook_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	other := newLoopTenant(t, l.ctx, l.app, l.sys)
	on, off := true, false
	save := func(name string, enabled *bool, two *domain.TicketTrackerTwoWaySync) uuid.UUID {
		t.Helper()
		id := uuid.New()
		l.must(l.sys.SaveTicketTracker(l.ctx, domain.TicketTracker{ID: id, TenantID: l.id, Namespace: "team-a", Name: name, Enabled: true, Spec: domain.TicketTrackerSpec{Enabled: enabled, TwoWaySync: two}}))
		return id
	}
	both := &domain.TicketTrackerTwoWaySync{Enabled: true}
	trackers := map[string]struct {
		id      uuid.UUID
		enabled bool
	}{
		"both-ways": {save("both-ways", nil, both), true},
		"on":        {save("on", &on, both), true},
		"one-way":   {save("one-way", nil, nil), false},
		"way-off":   {save("way-off", nil, &domain.TicketTrackerTwoWaySync{}), false},
		"off":       {save("off", &off, both), false},
	}
	for name, two := range map[string]bool{"conn-both": true, "conn-one": false} {
		id := uuid.New()
		l.must(l.sys.SaveConnector(l.ctx, l.id, domain.Connector{ID: id, Name: name, TenantID: l.id, Type: domain.ConnectorTypeExternalTracker, Spec: domain.ConnectorSpec{
			Type: domain.ConnectorTypeExternalTracker, ExternalTracker: &domain.ExternalTrackerConnectorConfig{TwoWaySync: two}}}))
		trackers[name] = struct {
			id      uuid.UUID
			enabled bool
		}{id, two}
	}
	for name, c := range trackers {
		h, err := l.app.TrackerByHook(l.ctx, c.id)
		if err != nil || h == nil || h.TenantID != l.id || h.Name != name || h.Enabled != c.enabled {
			t.Errorf("%s: %+v %v", name, h, err)
		}
	}
	slack := uuid.New()
	l.must(l.sys.SaveConnector(l.ctx, l.id, domain.Connector{ID: slack, Name: "slack", TenantID: l.id, Type: domain.ConnectorTypeSlack, Spec: domain.ConnectorSpec{Type: domain.ConnectorTypeSlack}}))
	for what, id := range map[string]uuid.UUID{"nobody": uuid.New(), "nil": uuid.Nil, "a connector that is no tracker": slack} {
		if h, err := l.app.TrackerByHook(l.ctx, id); err != nil || h != nil {
			t.Errorf("%s: %+v %v", what, h, err)
		}
	}
	// A TicketTracker and legacy externalTracker Connector sharing a name must fail closed (CWE-863).
	sharedTT := save("shared", &on, both)
	sharedConn := uuid.New()
	l.must(l.sys.SaveConnector(l.ctx, l.id, domain.Connector{ID: sharedConn, Name: "shared", TenantID: l.id, Type: domain.ConnectorTypeExternalTracker, Spec: domain.ConnectorSpec{
		Type: domain.ConnectorTypeExternalTracker, ExternalTracker: &domain.ExternalTrackerConnectorConfig{TwoWaySync: true}}}))
	for _, id := range []uuid.UUID{sharedTT, sharedConn} {
		if h, err := l.app.TrackerByHook(l.ctx, id); !errors.Is(err, store.ErrAmbiguousTrackerHook) || h != nil {
			t.Errorf("ambiguous %s: got %+v, %v", id, h, err)
		}
	}
	if ok, err := l.app.HookTicket(l.ctx, l.id, "shared", "SEC-1"); !errors.Is(err, store.ErrAmbiguousTrackerHook) || ok {
		t.Errorf("ambiguous HookTicket: got %v, %v", ok, err)
	}
	if err := l.app.NoteHook(l.ctx, l.id, "shared", "", l.now); !errors.Is(err, store.ErrAmbiguousTrackerHook) {
		t.Errorf("ambiguous NoteHook: got %v", err)
	}
	// The lookup does not outlive its transaction: another tenant still sees nothing.
	for range 5 {
		if ts, err := other.app.ListTicketTrackers(l.ctx, other.id); err != nil || len(ts) != 0 {
			t.Fatalf("another tenant sees %+v %v", ts, err)
		}
	}
}

// A webhook has its ticket read again, also when it comes during a reading, and the page tells how it went.
func TestHookTicket_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	other := newLoopTenant(t, l.ctx, l.app, l.sys)
	other.start("sim", domain.SeverityCritical)
	a, theirs := l.finding("a", domain.SeverityCritical), other.finding("theirs", domain.SeverityCritical)
	l.put(a)
	other.put(theirs)
	l.ticket("SEC-1", a)
	other.ticket("SEC-1", theirs)
	doing := domain.TicketSeen{Phase: domain.SeenDoing}
	l.see("SEC-1", doing)
	other.see("SEC-1", doing)
	l.wantDue("read")
	if ok, err := l.app.HookTicket(l.ctx, l.id, "sim", "SEC-1"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	l.wantDue("a webhook came", "SEC-1")
	other.wantDue("not the ticket of another tenant")
	for _, x := range [][2]string{{"sim", "SEC-2"}, {"another", "SEC-1"}} {
		if ok, err := l.app.HookTicket(l.ctx, l.id, x[0], x[1]); err != nil || ok {
			t.Fatalf("%v: %v %v", x, ok, err)
		}
	}

	r := l.due()["SEC-1"]
	if _, err := l.app.HookTicket(l.ctx, l.id, "sim", "SEC-1"); err != nil { // while it is being read
		t.Fatal(err)
	}
	n, _ := r.See(doing, l.now)
	l.must(l.app.SaveTicketReadings(l.ctx, l.id, "sim", l.now, []store.SeenTicket{{TicketReading: n, Was: r.State, Next: n.NextRead(1, l.now)}}))
	l.wantDue("what came during a reading is not lost", "SEC-1")
	l.see("SEC-1", doing)
	l.wantDue("and is read once")

	at := l.now.Truncate(time.Millisecond)
	l.must(l.app.NoteHook(l.ctx, l.id, "sim", "the signature is missing or wrong", at))
	if s := l.tracker("sim"); s.HookError != "the signature is missing or wrong" || s.HookErrorAt == nil || !s.HookErrorAt.Equal(at) || s.LastHookAt != nil || !s.Active {
		t.Fatalf("refused: %+v", s)
	}
	l.must(l.app.NoteHook(l.ctx, l.id, "sim", "", at.Add(time.Second)))
	if s := l.tracker("sim"); s.HookError != "" || s.HookErrorAt != nil || s.LastHookAt == nil || !s.LastHookAt.Equal(at.Add(time.Second)) {
		t.Fatalf("taken: %+v", s)
	}
	l.must(l.app.NoteHook(l.ctx, l.id, "sim", "", at.Add(2*time.Second))) // many come at once: the page needs no more than a minute
	if s := l.tracker("sim"); !s.LastHookAt.Equal(at.Add(time.Second)) {
		t.Fatalf("each one is written: %+v", s)
	}
	if s := other.tracker("sim"); s.LastHookAt != nil || s.HookError != "" {
		t.Fatalf("another tenant: %+v", s)
	}
}

// D290: the page of a finding shows its own tickets and no others.
func TestTheTicketsOfAFinding_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	a, b, c := l.finding("a", domain.SeverityCritical), l.finding("b", domain.SeverityCritical), l.finding("c", domain.SeverityCritical)
	l.put(a, b, c)
	of := func(f *domain.Finding) (refs []string, waiting string) {
		t.Helper()
		all, err := l.app.FindingTicketQueue(l.ctx, l.id, f.ID)
		l.must(err)
		w := all.Waiting
		if all.Connection != "sim" || all.Before {
			t.Fatalf("the connection: %+v", all)
		}
		for _, x := range all.Tickets {
			refs = append(refs, fmt.Sprintf("%s %s %d", x.ExternalRef, x.State, x.FindingCount))
		}
		if w != nil {
			if w.FindingID != f.ID {
				t.Fatalf("the ticket of another finding: %+v", w)
			}
			waiting = w.Status
		}
		return refs, waiting
	}
	want := func(when string, f *domain.Finding, waiting string, refs ...string) {
		t.Helper()
		if got, w := of(f); !slices.Equal(got, refs) || w != waiting {
			t.Fatalf("%s: %q %q, expected %q %q", when, got, w, refs, waiting)
		}
	}
	want("nothing yet", a, "")

	l.state(l.ticket("SEC-1", a), domain.TicketReplaced)
	l.exec(`UPDATE ticket SET created_at = created_at - interval '1 day' WHERE external_ref = 'SEC-1'`)
	l.ticket("SEC-2", a, b) // one ticket for two findings
	want("two tickets, the newest first", a, "", "SEC-2 open 2", "SEC-1 replaced 1")
	want("the other finding of the same ticket", b, "", "SEC-2 open 2")
	want("one without", c, "")

	if got := l.ask(c); !slices.Equal(got, []string{"c"}) {
		t.Fatalf("asked for %q", got)
	}
	want("asked for", c, "reserved")
	want("not for this one", a, "", "SEC-2 open 2", "SEC-1 replaced 1")

	seen, err := l.app.FindingTicketQueue(l.ctx, uuid.New(), a.ID)
	if err != nil || len(seen.Tickets) != 0 || seen.Waiting != nil || seen.Connection != "" {
		t.Fatalf("another tenant sees %+v, %v", seen, err)
	}
}

// A person asks for tickets that the policy leaves out: of older findings, of small ones, and again for what was given up (D291).
func TestAskingForTickets_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l := newLoopTenant(t, ctx, app, sys)
	old, small, fixed := l.finding("old", domain.SeverityCritical), l.finding("small", domain.SeverityLow), l.finding("fixed", domain.SeverityCritical)
	fixed.State = domain.StateFixed
	l.put(old, small, fixed)

	by := func(fs ...*domain.Finding) (titles []string) {
		t.Helper()
		ids := make([]uuid.UUID, len(fs))
		for i, f := range fs {
			ids[i] = f.ID
		}
		got, err := l.app.AskForTickets(ctx, l.id, ids, "user:ada")
		l.must(err)
		for _, f := range fs {
			if slices.Contains(got, f.ID) {
				titles = append(titles, f.Title)
			}
		}
		return titles
	}
	want := func(when string, got []string, titles ...string) {
		t.Helper()
		if !slices.Equal(got, titles) {
			t.Fatalf("%s: %q, expected %q", when, got, titles)
		}
	}
	status := func(when string, f *domain.Finding, want string) {
		t.Helper()
		if s, why := l.ledger(f); s != want {
			t.Fatalf("%s: %s is %q (%s), expected %q", when, f.Title, s, why, want)
		}
	}
	before := func(f *domain.Finding) bool {
		t.Helper()
		x, err := l.app.FindingTicketQueue(ctx, l.id, f.ID)
		l.must(err)
		return x.Before
	}

	if _, err := l.app.AskForTickets(ctx, l.id, []uuid.UUID{old.ID}, "user:ada"); !errors.Is(err, domain.ErrNoSuchTracker) {
		t.Fatalf("without a tracker: %v", err)
	}
	l.start("sim", domain.SeverityCritical)
	if !before(old) || before(small) {
		t.Fatal("the page says which finding was open before the tracker was there")
	}
	want("the policy leaves both out", l.ask(old, small))
	want("a person asks", by(old, small, fixed), "old", "small")
	if before(old) {
		t.Fatal("it waits for its ticket now")
	}
	status("asked for", small, "reserved")
	status("not open", fixed, "")
	want("they wait already", by(old, small))
	l.start("sim", domain.SeverityCritical)
	status("the tracker is read again", small, "reserved")

	// A policy that wants fewer tickets lets go of its own, and not of those a person asked for.
	l.start("sim", domain.SeverityHigh)
	auto := l.finding("auto", domain.SeverityHigh)
	l.put(auto)
	want("the policy asks", l.ask(auto), "auto")
	l.start("sim", domain.SeverityCritical)
	status("of the policy", auto, "")
	status("of a person", small, "reserved")

	// Another tracker that begins takes what a person asked for, and what is older stays out.
	l.start("other", domain.SeverityCritical)
	status("another tracker", small, "reserved")
	l.start("sim", domain.SeverityCritical)

	// One that has its ticket gets no second one, until a person finds the first one gone.
	l.must(l.app.CompleteTicket(ctx, l.id, old.ID, "sim", "SEC-1", "https://sim.example/SEC-1"))
	want("it has a ticket", by(old))
	ts, err := l.app.TicketsOfFinding(ctx, l.id, old.ID)
	l.must(err)
	if len(ts) != 1 {
		t.Fatalf("tickets: %+v", ts)
	}
	l.state(ts[0], domain.TicketMissing)
	want("its ticket is gone", by(old), "old")
	status("its ticket is gone", old, "reserved")

	// What was given up is asked for again, and the tracker is searched first: the ticket may be there.
	l.must(l.app.MarkTicketCalled(ctx, l.id, small.ID, l.now))
	l.must(l.app.RetryTicket(ctx, l.id, small.ID, "refused", l.now, true))
	status("given up", small, "failed")
	want("again", by(small), "small")
	ps, err := l.sys.ListPendingTickets(ctx, l.now.Add(time.Minute), 500)
	l.must(err)
	i := slices.IndexFunc(ps, func(p store.PendingTicket) bool { return p.FindingID == small.ID })
	if i < 0 || !ps[i].Called || ps[i].Attempts != 0 {
		t.Fatalf("tried again: %d %+v", i, ps)
	}

	// Two people press at the same moment: one ticket.
	both := l.finding("both", domain.SeverityLow)
	l.put(both)
	var wg sync.WaitGroup
	got := make([][]uuid.UUID, 8)
	errs := make([]error, len(got))
	for i := range got {
		wg.Go(func() {
			got[i], errs[i] = l.app.AskForTickets(ctx, l.id, []uuid.UUID{both.ID}, fmt.Sprintf("user:%d", i))
		})
	}
	wg.Wait()
	l.must(errors.Join(errs...))
	if n := len(slices.Concat(got...)); n != 1 {
		t.Fatalf("%d of them asked", n)
	}

	// A finding of another tenant is not there.
	other := newLoopTenant(t, ctx, app, sys)
	other.start("sim", domain.SeverityCritical)
	theirs := other.finding("theirs", domain.SeverityCritical)
	other.put(theirs)
	want("of another tenant", by(theirs))
	if s, _ := other.ledger(theirs); s != "" {
		t.Fatalf("another tenant: %q", s)
	}
}

// A person links a ticket that is there to findings, and takes one off again (D292).
func TestLinkingTickets_OnPostgreSQL(t *testing.T) {
	l := readingTenant(t)
	sev := domain.SeverityCritical
	a, b, has, waits, fixed := l.finding("a", sev), l.finding("b", sev), l.finding("has", sev), l.finding("waits", sev), l.finding("fixed", sev)
	fixed.State = domain.StateFixed
	l.put(a, b, has, waits, fixed)
	l.ticket("SEC-1", has)
	l.ask(waits)
	link := func(ref string, fs ...*domain.Finding) (*domain.TicketSummary, []string) {
		t.Helper()
		ids := make([]uuid.UUID, len(fs))
		for i, f := range fs {
			ids[i] = f.ID
		}
		tk, got, err := l.app.LinkTicket(l.ctx, l.id, "sim", domain.FoundTicket{Ref: ref, URL: "https://sim.example/" + ref, PlatformID: "id-" + ref}, ids)
		l.must(err)
		var titles []string
		for _, f := range fs {
			if slices.Contains(got, f.ID) {
				titles = append(titles, f.Title)
			}
		}
		return tk, titles
	}
	status := func(when string, f *domain.Finding, want, why string) {
		t.Helper()
		if s, w := l.ledger(f); s != want || w != why {
			t.Fatalf("%s: %s is %q (%s), expected %q (%s)", when, f.Title, s, w, want, why)
		}
	}
	unlink := func(tk *domain.TicketSummary, f *domain.Finding, want bool) {
		t.Helper()
		was, err := l.app.UnlinkTicket(l.ctx, l.id, tk.ID, f.ID)
		l.must(err)
		if was != want {
			t.Fatalf("%s off %s: %v", f.Title, tk.ExternalRef, was)
		}
	}

	tk, got := link("OPS-7", a, b, has, waits, fixed)
	if !slices.Equal(got, []string{"a", "b"}) || tk == nil || tk.ExternalRef != "OPS-7" || tk.FindingCount != 2 || tk.State != domain.TicketOpen || tk.URL == "" {
		t.Fatalf("linked %q to %+v", got, tk)
	}
	status("linked", a, "done", "")
	status("it keeps waiting", waits, "reserved", "")
	if again := l.ask(a, b); len(again) != 0 {
		t.Fatalf("the policy opens a second one: %q", again)
	}
	if r, ok := l.due()["OPS-7"]; !ok || r.PlatformID != "id-OPS-7" {
		t.Fatalf("it is read at once: %+v", r)
	}
	if none, got := link("OPS-8", a, has); none != nil || got != nil {
		t.Fatalf("they have theirs: %+v %q", none, got)
	}
	if ts, err := l.app.ListTickets(l.ctx, l.id, 50); err != nil || slices.ContainsFunc(ts, func(x domain.TicketSummary) bool { return x.ExternalRef == "OPS-8" }) {
		t.Fatalf("a ticket nobody linked was stored: %+v %v", ts, err)
	}
	l.wantWork("both are open")

	// It is followed like one that Rampart opened: closed when everything is fixed.
	l.set(a, domain.StateFixed)
	l.wantWork("one is left")
	l.set(b, domain.StateFixed)
	l.wantWork("all is fixed", "OPS-7 closed")
	l.set(a, domain.StateOpen)
	l.set(b, domain.StateOpen)

	// Off the ticket. The policy asks for no other one, and the page does not count it with those that were there before.
	unlink(tk, a, true)
	unlink(tk, a, false)
	status("off", a, "skipped", domain.TicketSkipUnlinked)
	if again := l.ask(a); len(again) != 0 || l.tracker("sim").Before != 0 {
		t.Fatalf("asked %q, before %d", again, l.tracker("sim").Before)
	}
	l.set(b, domain.StateFixed)
	l.wantWork("b was the last one on it", "OPS-7 closed")
	l.set(b, domain.StateOpen)
	unlink(tk, b, true)
	l.wantWork("nobody is left on it")
	l.wantDue("it is left alone", "SEC-1")
	if s, ids, err := l.app.TicketWithFindings(l.ctx, l.id, tk.ID); err != nil || s == nil || s.State != domain.TicketKept || len(ids) != 0 {
		t.Fatalf("%+v %v %v", s, ids, err)
	}

	// A person asks for a new one after that, or links it again. The ticket is followed again.
	back, got := link("OPS-7", a)
	if back == nil || back.ID != tk.ID || back.State != domain.TicketOpen || !slices.Equal(got, []string{"a"}) {
		t.Fatalf("again: %+v %q", back, got)
	}
	if asked, err := l.app.AskForTickets(l.ctx, l.id, []uuid.UUID{a.ID, b.ID}, "user:ada"); err != nil || !slices.Equal(asked, []uuid.UUID{b.ID}) {
		t.Fatalf("asked for %v %v", asked, err)
	}
	unlink(back, a, true)

	// A finding that has its ticket without a reservation of its own, as through a group.
	c := l.finding("c", sev)
	l.put(c)
	unlink(&domain.TicketSummary{ID: l.ticket("SEC-2", c).ID}, c, true)
	status("of a group", c, "skipped", domain.TicketSkipUnlinked)

	// Its ticket is gone on the platform: another one may be linked.
	l.state(l.ticket("SEC-3", c), domain.TicketMissing)
	if _, got := link("OPS-9", c); !slices.Equal(got, []string{"c"}) {
		t.Fatalf("after a missing one: %q", got)
	}

	// Two people link one finding to two tickets at the same moment.
	d := l.finding("d", sev)
	l.put(d)
	var wg sync.WaitGroup
	won := make([]int, 6)
	for i := range won {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, got, err := l.app.LinkTicket(l.ctx, l.id, "sim", domain.FoundTicket{Ref: fmt.Sprintf("RACE-%d", i)}, []uuid.UUID{d.ID})
			if err != nil {
				t.Error(err)
			}
			won[i] = len(got)
		}()
	}
	wg.Wait()
	if ts, err := l.app.TicketsOfFinding(l.ctx, l.id, d.ID); err != nil || len(ts) != 1 {
		t.Fatalf("%d tickets, won %v, %v", len(ts), won, err)
	}

	// Who has it, until it is read again.
	x := l.shown(d)
	l.must(l.app.TicketGivenTo(l.ctx, l.id, x.ID, "Robin A."))
	if s, ids, err := l.app.TicketWithFindings(l.ctx, l.id, x.ID); err != nil || s.Assignee != "Robin A." || !slices.Equal(ids, []uuid.UUID{d.ID}) {
		t.Fatalf("%+v %v %v", s, ids, err)
	}
	if _, ok := l.due()[x.ExternalRef]; !ok {
		t.Fatal("it is to be read")
	}

	// Another tenant sees and changes nothing of this.
	other := newLoopTenant(t, l.ctx, l.app, l.sys)
	if s, _, err := l.app.TicketWithFindings(l.ctx, other.id, x.ID); err != nil || s != nil {
		t.Fatalf("another tenant reads it: %+v %v", s, err)
	}
	if was, err := l.app.UnlinkTicket(l.ctx, other.id, x.ID, d.ID); err != nil || was {
		t.Fatalf("another tenant takes it off: %v %v", was, err)
	}
	if n, got, err := l.app.LinkTicket(l.ctx, other.id, "sim", domain.FoundTicket{Ref: "X-1"}, []uuid.UUID{b.ID}); err != nil || n != nil || len(got) != 0 {
		t.Fatalf("another tenant links it: %+v %v %v", n, got, err)
	}
}

// What people do to the links of a ticket while other things go on.
func TestLinksThatChangeMeanwhile_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l := newLoopTenant(t, ctx, app, sys)
	l.start("sim", domain.SeverityCritical)
	fresh := func(title string) *domain.Finding {
		f := l.finding(title, domain.SeverityCritical)
		l.put(f)
		return f
	}
	stateOf := func(id uuid.UUID) string {
		t.Helper()
		s, _, err := app.TicketWithFindings(ctx, l.id, id)
		l.must(err)
		return s.State
	}
	stands := func(id uuid.UUID, want string) bool {
		t.Helper()
		ok, err := app.TicketWorkStands(ctx, l.id, id, want)
		l.must(err)
		return ok
	}
	off := func(tk uuid.UUID, f *domain.Finding) {
		t.Helper()
		was, err := app.UnlinkTicket(ctx, l.id, tk, f.ID)
		l.must(err)
		if !was {
			t.Fatalf("%s was not on it", f.Title)
		}
	}

	// The last two findings are taken off at the same moment: the ticket is empty, and somebody has to see it.
	for i := range 8 {
		a, b := fresh("a"), fresh("b")
		tk := l.ticket(fmt.Sprintf("TWO-%d", i), a, b)
		var wg sync.WaitGroup
		for _, f := range []*domain.Finding{a, b} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if was, err := app.UnlinkTicket(ctx, l.id, tk.ID, f.ID); err != nil || !was {
					t.Errorf("%v %v", was, err)
				}
			}()
		}
		wg.Wait()
		if s := stateOf(tk.ID); s != domain.TicketKept {
			t.Fatalf("round %d: an empty ticket is %q", i, s)
		}
	}
	l.wantWork("nobody closes them")

	// A pass took the ticket up, and then its finding was taken off. What the pass learns later changes nothing.
	c := fresh("c")
	tk := l.ticket("SEC-1", c)
	l.state(tk, domain.TicketClosed)
	l.wantWork("it came back", "SEC-1 open")
	if !stands(tk.ID, domain.TicketOpen) || stands(tk.ID, domain.TicketClosed) {
		t.Fatal("it is to be opened again, and not to be closed")
	}
	off(tk.ID, c)
	if stands(tk.ID, domain.TicketOpen) {
		t.Fatal("nobody needs it any more")
	}
	l.must(app.SetTicketState(ctx, l.id, tk.ID, domain.TicketOpen))
	l.must(app.SaveTicketSync(ctx, l.id, tk.ID, domain.TicketSync{For: domain.TicketOpen, Attempts: 1, Error: "late"}))
	l.must(app.ReplaceTicket(ctx, l.id, tk.ID, "sim", "SEC-2", "", []uuid.UUID{c.ID}))
	if s, _, _ := app.TicketWithFindings(ctx, l.id, tk.ID); s.State != domain.TicketKept || s.Wanted != "" || s.Error != "" {
		t.Fatalf("%+v", s)
	}
	if ts, err := app.TicketsOfFinding(ctx, l.id, c.ID); err != nil || len(ts) != 0 {
		t.Fatalf("it is on a ticket again: %+v %v", ts, err)
	}
	l.wantWork("the one that nobody needs", "SEC-2 closed")
	other := newLoopTenant(t, ctx, app, sys)
	if ok, err := app.TicketWorkStands(ctx, other.id, l.ticket("SEC-2").ID, domain.TicketClosed); err != nil || ok {
		t.Fatalf("another tenant sees it: %v %v", ok, err)
	}

	// Fixed and back before the loop looked: it is a new occurrence, and the policy asks. One that only stayed open does not ask.
	back, stays := fresh("back"), fresh("stays")
	for i, f := range []*domain.Finding{back, stays} {
		off(l.ticket(fmt.Sprintf("BACK-%d", i), f).ID, f)
	}
	event := func(f *domain.Finding, at time.Time, kind, to string) {
		l.must(app.RecordFindingEvents(ctx, l.id, []*domain.FindingEvent{{ID: domain.NewID(), FindingID: f.ID, At: at, Actor: "system", Type: kind, To: []byte(to)}}))
	}
	now := time.Now()
	event(back, now.Add(-time.Hour), "closed_by_rescan", `null`) // before it was taken off
	event(back, now.Add(time.Second), "state_changed", `"affected"`)
	if got := l.ask(back, stays); len(got) != 0 {
		t.Fatalf("they were open all the time: %q", got)
	}
	event(back, now.Add(2*time.Second), "closed_by_rescan", `null`)
	event(back, now.Add(3*time.Second), "reactivated", `null`)
	if got := l.ask(back, stays); !slices.Equal(got, []string{"back"}) {
		t.Fatalf("what came back asks: %q", got)
	}
	decided := fresh("decided")
	off(l.ticket("BACK-2", decided).ID, decided)
	event(decided, time.Now().Add(time.Minute), "state_changed", `"not_affected"`)
	if ok, err := app.ReserveAction(ctx, l.id, domain.PolicyTicketOnCriticalID, decided.ID, domain.ActionCreateTicket); err != nil || !ok {
		t.Fatalf("decided and open again: %v %v", ok, err)
	}

	// Taken off while it is fixed: it asks when it comes back.
	d := fresh("d")
	onIt := l.ticket("SEC-3", d)
	l.set(d, domain.StateFixed)
	off(onIt.ID, d)
	if s, why := l.ledger(d); s != "skipped" || why != domain.TicketSkipNotOpen {
		t.Fatalf("%q %q", s, why)
	}

	// Its first ticket is gone on the platform, and it is taken off the second one.
	e := fresh("e")
	l.state(l.ticket("GONE-1", e), domain.TicketMissing)
	second, got, err := app.LinkTicket(ctx, l.id, "sim", domain.FoundTicket{Ref: "SEC-4"}, []uuid.UUID{e.ID})
	l.must(err)
	if len(got) != 1 {
		t.Fatalf("linked %v", got)
	}
	off(second.ID, e)
	if s, why := l.ledger(e); s != "skipped" || why != domain.TicketSkipUnlinked {
		t.Fatalf("%q %q", s, why)
	}

	// A finding that waits for the ticket of its group has a ticket.
	f := fresh("f")
	grp := &domain.FindingGroup{TenantID: l.id, Name: "Sprint", ApplicationID: &l.shop}
	l.must(app.CreateFindingGroup(ctx, grp))
	l.must(app.AddGroupMembers(ctx, l.id, grp.ID, []uuid.UUID{f.ID}))
	if ok, err := app.RequestGroupTicket(ctx, l.id, grp.ID, "user:ada"); err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	if n, got, err := app.LinkTicket(ctx, l.id, "sim", domain.FoundTicket{Ref: "SEC-5"}, []uuid.UUID{f.ID}); err != nil || n != nil || len(got) != 0 {
		t.Fatalf("a second ticket: %+v %v %v", n, got, err)
	}
	l.must(app.RetryGroupTicket(ctx, l.id, grp.ID, "refused", l.now, true))
	if _, got, err := app.LinkTicket(ctx, l.id, "sim", domain.FoundTicket{Ref: "SEC-5"}, []uuid.UUID{f.ID}); err != nil || len(got) != 1 {
		t.Fatalf("that one was given up: %v %v", got, err)
	}
}

// The web app offers what the tracker of a ticket can do.
func TestWhatAPersonCanDoWithTickets_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l, other := newLoopTenant(t, ctx, app, sys), newLoopTenant(t, ctx, app, sys)
	l.start("sim", domain.SeverityCritical)
	other.start("sim", domain.SeverityCritical)
	a := l.finding("a", domain.SeverityCritical)
	l.put(a)
	l.ticket("SEC-1", a)
	is := func(when string, tn *loopTenant, find, assign bool) {
		t.Helper()
		if s := tn.tracker("sim"); s.CanFind != find || s.CanAssign != assign {
			t.Fatalf("%s: the tracker: %+v", when, s)
		}
		if tn != l {
			return
		}
		q, err := app.FindingTicketQueue(ctx, l.id, a.ID)
		l.must(err)
		if len(q.Tickets) != 1 || q.CanLink != find || q.Tickets[0].CanAssign != assign {
			t.Fatalf("%s: the finding: %+v", when, q)
		}
	}
	is("nobody asked it yet", l, false, false)
	l.must(app.SaveTrackerHands(ctx, l.id, "sim", domain.TrackerHands{Find: true, Assign: true}))
	is("both", l, true, true)
	is("another tenant", other, false, false)
	l.must(app.SaveTrackerHands(ctx, l.id, "sim", domain.TrackerHands{Assign: true}))
	is("one", l, false, true)

	// Another tracker is used now. The old ticket is still assigned through its own.
	l.start("new", domain.SeverityCritical)
	l.must(app.SaveTrackerHands(ctx, l.id, "new", domain.TrackerHands{Find: true}))
	q, err := app.FindingTicketQueue(ctx, l.id, a.ID)
	l.must(err)
	if q.Connection != "new" || !q.CanLink || !q.Tickets[0].CanAssign {
		t.Fatalf("%+v", q)
	}
}
