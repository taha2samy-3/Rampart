// Package conformance holds the test that every tracker container has to pass, whatever its platform is (docs/59, D293). It talks to the
// container as Rampart does and looks at what is there afterwards. A container runs it in its own CI with hack/tracker-check.
package conformance

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/status"

	"rampart/internal/domain"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// Options says how far the test goes.
type Options struct {
	// Config and Secrets are those of a TicketTracker: spec.config as JSON, and the secrets by their name. Without a Config only what needs no
	// platform is tested.
	Config  []byte
	Secrets map[string]string
	// SignIn is the secret that signs in, "credentials" when it is empty. The test replaces it with a wrong one.
	SignIn string
	// Places are the projects that were chosen for teams and applications.
	Places []string
	// Write opens one ticket on the platform, works with it, and closes it.
	Write bool
	// Note is put into the text of that ticket: which run opened it.
	Note string
	// Patience is how long a platform may take to know a new ticket. Rampart asks again after one minute at the soonest.
	Patience time.Duration
	// Pause is the time between two looks.
	Pause time.Duration
}

// Result is one thing that was looked at.
type Result struct {
	Name    string
	Skipped bool   // the container does not have it, or it needs something that was not given
	Problem string // empty: it is as it should be
	Note    string
}

const callTimeout = 30 * time.Second

// Run tests a container. It goes on after a problem, so that one run tells all of them.
func Run(ctx context.Context, conn grpc.ClientConnInterface, o Options) []Result {
	if o.SignIn == "" {
		o.SignIn = "credentials"
	}
	if o.Patience == 0 {
		o.Patience = time.Minute
	}
	if o.Pause == 0 {
		o.Pause = 3 * time.Second
	}
	t := &run{ctx: ctx, c: trackerv1.NewTrackerServiceClient(conn), health: healthpb.NewHealthClient(conn), o: o, wrong: "rampart-check-" + uuid.NewString()}
	t.container()
	if len(o.Config) == 0 {
		t.skip("the platform", "no settings were given")
		return t.results
	}
	if !t.connection() {
		return t.results // everything else would fail for the same reason
	}
	t.screen()
	if !o.Write {
		t.skip("a ticket, from open to closed", "it was not allowed to open one")
		return t.results
	}
	t.ticket()
	return t.results
}

type run struct {
	ctx     context.Context
	c       trackerv1.TrackerServiceClient
	health  healthpb.HealthClient
	o       Options
	wrong   string // a token that is none
	results []Result
}

func (t *run) skip(name, why string) {
	t.add(Result{Name: name, Skipped: true, Note: why})
}

// add keeps every secret out of what is printed, also a short one, and also where a container put it into the name of a page.
func (t *run) add(r Result) {
	secrets := []string{}
	for _, s := range append(slices.Collect(maps.Values(t.o.Secrets)), t.wrong) {
		quoted := strconv.Quote(s) // as %q writes it: a key has more than one line
		for _, form := range []string{s, strings.TrimSpace(s), quoted[1 : len(quoted)-1]} {
			if form != "" {
				secrets = append(secrets, form)
			}
		}
	}
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) }) // one may hold another
	pairs := []string{}
	for _, s := range secrets {
		pairs = append(pairs, s, "[secret]")
		// Rampart shows these texts to people. A short secret may be a part of any word, so it accuses nobody.
		if len(s) >= 8 && strings.Contains(r.Name+"\n"+r.Problem, s) && !strings.HasPrefix(r.Problem, secretTold) {
			r.Problem = secretTold + orElse(r.Problem, "in the name of this check")
		}
	}
	clean := strings.NewReplacer(pairs...)
	r.Name, r.Note = domain.OneLine(clean.Replace(r.Name)), domain.OneLine(clean.Replace(r.Note))
	if told, is := strings.CutPrefix(r.Problem, secretTold); is {
		r.Problem = secretTold + domain.OneLine(clean.Replace(told))
	} else {
		r.Problem = domain.OneLine(clean.Replace(r.Problem))
	}
	t.results = append(t.results, r)
}

const secretTold = "a secret is in the answer: "

// check notes one thing. problem is empty when all is well.
func (t *run) check(name, problem string) bool {
	t.add(Result{Name: name, Problem: problem})
	return t.results[len(t.results)-1].Problem == ""
}

// soon gives a call the time that Rampart gives it. A person waits for some of them.
func (t *run) soon(req any) (context.Context, context.CancelFunc) {
	switch req.(type) {
	case *trackerv1.DescribeRequest, *trackerv1.LookupRequest, *trackerv1.PreviewRequest, *trackerv1.ShowRequest, *trackerv1.ActRequest,
		*trackerv1.FindTicketRequest, *trackerv1.AssignRequest:
		return context.WithTimeout(t.ctx, domain.TrackerScreenTimeout)
	}
	return context.WithTimeout(t.ctx, callTimeout)
}

func (t *run) target() *trackerv1.TargetContext {
	return &trackerv1.TargetContext{BindingName: "check", ConfigJson: t.o.Config, Secrets: t.o.Secrets, TenantSlug: "check", PublicUrl: "https://rampart.example.com"}
}

func (t *run) targetWithWrongToken() *trackerv1.TargetContext {
	out := t.target()
	out.Secrets = maps.Clone(t.o.Secrets)
	if out.Secrets == nil {
		out.Secrets = map[string]string{}
	}
	out.Secrets[t.o.SignIn] = t.wrong
	return out
}

// failure is what an answer has that holds an error.
type failure interface {
	GetError() *trackerv1.TrackerCallError
}

// call makes one call. missing: the container does not have it. problem: it failed in one of the two ways.
func call[Q, A any](t *run, f func(context.Context, Q, ...grpc.CallOption) (A, error), req Q) (res A, missing bool, problem string) {
	ctx, done := t.soon(req)
	defer done()
	res, err := f(ctx, req)
	if status.Code(err) == codes.Unimplemented {
		return res, true, ""
	}
	if err != nil {
		return res, false, "a gRPC error, and not an answer: " + err.Error()
	}
	if f, is := any(res).(failure); is && f.GetError() != nil {
		return res, false, told(f.GetError())
	}
	return res, false, ""
}

func told(e *trackerv1.TrackerCallError) string {
	return fmt.Sprintf("%s (status %d, scope %q)", orElse(e.GetMessage(), "an error without a message"), e.GetHttpStatus(), e.GetScope())
}

func orElse(s, other string) string {
	if strings.TrimSpace(s) == "" {
		return other
	}
	return s
}

// all joins what is wrong, and leaves out what is not.
func all(problems ...string) string {
	return strings.Join(slices.DeleteFunc(problems, func(s string) bool { return s == "" }), "; ")
}

func when(wrong bool, format string, args ...any) string {
	if !wrong {
		return ""
	}
	return fmt.Sprintf(format, args...)
}

// container looks at what needs no platform.
func (t *run) container() {
	h, missing, problem := call(t, t.c.HealthCheck, &trackerv1.HealthCheckRequest{})
	t.check("HealthCheck says that it serves", all(problem, when(missing, "it is not there"), when(problem == "" && !missing && h.GetStatus() != trackerv1.HealthCheckResponse_SERVING, "it says %s", h.GetStatus())))

	ctx, done := t.soon(nil)
	g, err := t.health.Check(ctx, &healthpb.HealthCheckRequest{})
	done()
	t.check("the health service of gRPC serves, for the probes of Kubernetes", all(when(err != nil, "%v", err), when(err == nil && g.GetStatus() != healthpb.HealthCheckResponse_SERVING, "it says %s", g.GetStatus())))

	m, missing, problem := call(t, t.c.GetMetadata, &trackerv1.GetMetadataRequest{})
	var schema struct{ Type string }
	bad := ""
	if problem == "" && !missing {
		bad = all(when(!domain.ScreenID(m.GetProvider()), "provider %q is not a short name in small letters", m.GetProvider()), when(m.GetDisplayName() == "", "display_name is empty"),
			when(m.GetVersion() == "", "version is empty"), when(json.Unmarshal([]byte(m.GetConfigSchemaJson()), &schema) != nil || schema.Type != "object", "config_schema_json is no JSON Schema of an object"),
			when(m.GetExampleYaml() == "", "example_yaml is empty"))
	}
	t.check("GetMetadata says what it is", all(problem, when(missing, "it is not there"), bad))

	// Rampart offers a person what the container names, so the names and the calls have to agree. A call without settings shows whether it is there.
	if problem == "" && !missing {
		nowhere := &trackerv1.TargetContext{BindingName: "check"}
		_, noFind, _ := call(t, t.c.FindTicket, &trackerv1.FindTicketRequest{Target: nowhere})
		_, noPoll, _ := call(t, t.c.PollStates, &trackerv1.PollStatesRequest{Target: nowhere})
		_, noAssign, _ := call(t, t.c.Assign, &trackerv1.AssignRequest{Target: nowhere})
		agree := func(name, method string, gone bool) string {
			named := slices.Contains(m.GetCapabilities(), name)
			return all(when(named && gone, "it names %s and has no %s", name, method), when(!named && !gone, "it has %s and does not name %s, so Rampart does not offer it", method, name))
		}
		t.check("GetMetadata names what a person can do", all(agree("find_ticket", "FindTicket", noFind), agree("poll", "PollStates", noPoll), agree("assign", "Assign", noAssign)))
	}

	// Settings that are not there.
	res, missing, problem := call(t, t.c.Check, &trackerv1.CheckRequest{Target: &trackerv1.TargetContext{BindingName: "check"}})
	switch {
	case missing:
		t.skip("Check refuses empty settings", "it has no Check")
	case problem == "" || res.GetOk():
		t.check("Check refuses empty settings", "it says that all is well")
	default:
		t.check("Check refuses empty settings", all(when(res.GetError() == nil, "%s", problem), when(res.GetError() != nil && strings.TrimSpace(res.GetError().GetMessage()) == "", "it does not say what is missing"),
			when(res.GetError() != nil && !res.GetError().GetFatal() && res.GetError().GetHttpStatus()/100 != 4, "it does not say that trying again cannot help")))
	}

	// Messages of a stranger. A container that has settings gets them, so that this is about the signature.
	target := t.target()
	for _, w := range []struct {
		name, secret string
		headers      map[string]string
	}{
		{"a webhook without a signature is refused", "a secret", map[string]string{"content-type": "application/json"}},
		{"a webhook with the signature of another key is refused", "a secret", signatures("another secret")},
		{"a webhook is refused while Rampart has no secret", "", signatures("")},
	} {
		name := w.name
		res, missing, problem := call(t, t.c.ParseWebhook, &trackerv1.ParseWebhookRequest{Target: target, Headers: w.headers, Body: []byte(`{}`), WebhookSecret: w.secret})
		if missing {
			t.skip(name, "it takes no webhooks, so a change is seen at the next reading")
			continue
		}
		t.check(name, all(problem, when(res.GetVerified(), "it was taken"), when(problem == "" && !res.GetVerified() && res.GetRejectReason() == "", "it does not say why")))
	}
}

// signatures are the ways in which platforms prove who sends a message, made with a key that is not the one of Rampart.
func signatures(key string) map[string]string {
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(`{}`))
	sum := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	return map[string]string{"content-type": "application/json", "x-hub-signature": sum, "x-hub-signature-256": sum, "x-tracker-signature": sum, "x-tracker-token": key}
}

// connection looks at the sign-in. False: it does not work.
func (t *run) connection() bool {
	nobodys := func(target *trackerv1.TargetContext) *trackerv1.FindIssueByLabelRequest {
		return &trackerv1.FindIssueByLabelRequest{Target: target, Label: "rampart-test-" + uuid.NewString(), Places: t.o.Places}
	}
	res, noCheck, problem := call(t, t.c.Check, &trackerv1.CheckRequest{Target: t.target()})
	if !noCheck {
		if !t.check("Check takes these settings", all(problem, when(problem == "" && !res.GetOk(), "it is not ok, and gives no error"))) {
			return false
		}
	} else {
		t.skip("Check takes these settings", "it has no Check, so Rampart looks for a ticket that does not exist instead")
		name := "the sign-in works, by a look for a ticket that does not exist"
		if res, missing, problem := call(t, t.c.FindIssueByLabel, nobodys(t.target())); missing {
			t.skip(name, "it has no FindIssueByLabel either, so nobody knows before the first ticket whether the settings work")
		} else if !t.check(name, all(problem, when(res.GetFound(), "it found %s", res.GetTicketId()))) {
			return false
		}
	}

	// A token that ended is about every ticket, and must never look like tickets that are gone.
	bad := t.targetWithWrongToken()
	if res, missing, problem := call(t, t.c.Check, &trackerv1.CheckRequest{Target: bad}); !missing {
		t.check("Check refuses a wrong token, for the whole tracker", refusal(res.GetError(), problem))
	}
	if res, missing, problem := call(t, t.c.FindIssueByLabel, nobodys(bad)); !missing {
		t.check("FindIssueByLabel with a wrong token is an error, and not \"there is none\"", refusal(res.GetError(), problem))
	}
	if res, missing, problem := call(t, t.c.FindTicket, &trackerv1.FindTicketRequest{Target: t.target(), Text: "https://tracker.invalid/browse/SEC-1", Places: t.o.Places}); !missing {
		t.check("FindTicket refuses an address of another site, and says so", all(problem, when(res.GetFound(), "it found %s", res.GetTicketId()), when(problem == "" && !res.GetFound() && res.GetReason() == "", "it gives no reason")))
	}
	return true
}

// refusal says what is wrong with the answer to a token that is none.
func refusal(e *trackerv1.TrackerCallError, problem string) string {
	switch {
	case problem == "":
		return "it gives no error"
	case e == nil:
		return problem // a gRPC error
	}
	return all(when(e.GetScope() != "tracker", "scope is %q and not \"tracker\"", e.GetScope()), when(e.GetHttpStatus() != 401 && e.GetHttpStatus() != 403, "http_status is %d", e.GetHttpStatus()), leaked(e.GetMessage()))
}

func leaked(msg string) string {
	return when(strings.Contains(msg, "rampart-check-"), "the token is in the message: %s", msg)
}

var tones = []string{"", "good", "warning", "bad"}

// screen looks at what the container shows in Rampart. Rampart leaves out what it cannot draw, without a word, so it is said here.
func (t *run) screen() {
	d, missing, problem := call(t, t.c.Describe, &trackerv1.DescribeRequest{Target: t.target()})
	if missing {
		t.skip("Describe", "it has no screen")
		return
	}
	bad := []string{problem, when(len(d.GetPages()) > domain.MaxPages, "%d pages, and %d are shown", len(d.GetPages()), domain.MaxPages)}
	seen := map[string]bool{}
	for _, m := range d.GetMappings() {
		bad = append(bad, when(!slices.Contains(domain.MappingKinds, m.GetKind()) || seen["kind "+m.GetKind()], "the mapping %q is unknown or there twice", m.GetKind()), text("the title of the mapping "+m.GetKind(), m.GetTitle(), true),
			text("the help of the mapping "+m.GetKind(), m.GetHelp(), false), text("when_empty of the mapping "+m.GetKind(), m.GetWhenEmpty(), false))
		seen["kind "+m.GetKind()] = true
	}
	for _, p := range d.GetPages() {
		bad = append(bad, when(!domain.ScreenID(p.GetId()) || seen["page "+p.GetId()], "the page %q has no usable id, or is there twice", p.GetId()), text("the title of the page "+p.GetId(), p.GetTitle(), true), text("the help of the page "+p.GetId(), p.GetHelp(), false))
		seen["page "+p.GetId()] = true
	}
	t.check("Describe can be drawn", all(bad...))
	if problem != "" {
		return
	}
	_, _, problem = call(t, t.c.Describe, &trackerv1.DescribeRequest{Target: t.targetWithWrongToken()})
	t.check("Describe does not ask the platform", problem)

	kinds := map[string]bool{}
	for _, m := range d.GetMappings() {
		kinds[m.GetKind()] = true
	}
	for _, p := range d.GetPages() {
		for _, k := range t.page(p.GetId()) {
			kinds[k] = true
		}
	}
	for _, kind := range slices.Sorted(maps.Keys(kinds)) {
		res, missing, problem := call(t, t.c.Lookup, &trackerv1.LookupRequest{Target: t.target(), Kind: kind, Limit: 20})
		t.check("Lookup of "+kind, all(problem, when(missing, "it is not there, and the screen names this kind"), choices(res.GetItems())))
	}
	if kinds[domain.MapPerson] {
		email := "nobody-" + uuid.NewString()[:8] + "@example.com"
		res, _, problem := call(t, t.c.Lookup, &trackerv1.LookupRequest{Target: t.target(), Kind: domain.MapPerson, ForValue: email, Limit: 20})
		t.check("an address without an account has no exact one", all(problem, when(slices.ContainsFunc(res.GetItems(), (*trackerv1.LookupItem).GetExact), "somebody would get tickets by mistake: %v", res.GetItems())))
	}
}

func text(what, s string, needed bool) string {
	s = domain.OneLine(s)
	return all(when(needed && s == "", "%s is empty", what), when(utf8.RuneCountInString(s) > domain.MaxScreenText, "%s has more than %d characters", what, domain.MaxScreenText))
}

func choices(items []*trackerv1.LookupItem) string {
	bad := []string{when(len(items) > domain.MaxLookupChoices, "%d items, and %d are shown", len(items), domain.MaxLookupChoices)}
	seen := map[string]bool{}
	for _, i := range items {
		bad = append(bad, when(i.GetId() == "" || len(i.GetId()) > domain.MaxMappingValue, "the item %q has no usable id", i.GetName()), when(seen[i.GetId()], "the item %q is there twice", i.GetId()), when(i.GetName() == "", "the item %q has no name", i.GetId()))
		seen[i.GetId()] = true
	}
	return all(bad...)
}

func link(what, s string) string {
	u, err := url.Parse(s)
	return when(s != "" && (err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http"), "%s is no link that a browser may follow: %q", what, s)
}

// page looks at one page and its buttons, and gives the kinds of lookup that they need. With leave to write it presses what has to be refused.
func (t *run) page(id string) (lookups []string) {
	res, missing, problem := call(t, t.c.Show, &trackerv1.ShowRequest{Target: t.target(), Page: id, Places: t.o.Places})
	if missing || problem != "" {
		t.check("the page "+id, all(problem, when(missing, "it is not there, and Describe names it")))
		return nil
	}
	bad := []string{when(len(res.GetBlocks()) == 0, "it is empty"), when(len(res.GetBlocks()) > domain.MaxPageBlocks, "%d blocks, and %d are shown", len(res.GetBlocks()), domain.MaxPageBlocks),
		when(len(res.GetActions()) > domain.MaxPageActions, "%d buttons, and %d are shown", len(res.GetActions()), domain.MaxPageActions)}
	onRow := map[string]bool{}
	for _, a := range res.GetActions() {
		_, twice := onRow[a.GetId()]
		what := "the button " + a.GetId()
		bad = append(bad, when(!domain.ScreenID(a.GetId()) || twice, "%s has no usable id, or is there twice", what), text("the title of "+what, a.GetTitle(), true), text("the help of "+what, a.GetHelp(), false), text("the question of "+what, a.GetConfirm(), false),
			when(len(a.GetFields()) > domain.MaxActionFields, "%s has %d fields, and is left out", what, len(a.GetFields())))
		onRow[a.GetId()] = a.GetOnRow()
		names := map[string]bool{}
		for _, f := range a.GetFields() {
			field := fmt.Sprintf("the field %q of %s", f.GetName(), what)
			bad = append(bad, when(!domain.ScreenID(f.GetName()) || names[f.GetName()], "%s has no usable name, or is there twice", field), text("the title of "+field, f.GetTitle(), true), text("the help of "+field, f.GetHelp(), false))
			names[f.GetName()] = true
			switch f.GetKind() {
			case domain.FieldText, domain.FieldLongText, domain.FieldNumber, domain.FieldYesNo:
			case domain.FieldChoice:
				bad = append(bad, when(len(f.GetChoices()) == 0, "%s has nothing to choose from", field), choices(f.GetChoices()))
			case domain.FieldLookup:
				bad = append(bad, when(!domain.ScreenID(f.GetLookupKind()), "%s has no usable lookup_kind", field))
				lookups = append(lookups, f.GetLookupKind())
			default:
				bad = append(bad, fmt.Sprintf("%s has the unknown kind %q", field, f.GetKind()))
			}
		}
	}
	for _, b := range res.GetBlocks() {
		table := b.GetTable()
		bad = append(bad, text("the title of a block", b.GetTitle(), false), text("what an empty table says", table.GetEmpty(), false),
			when(utf8.RuneCountInString(strings.TrimSpace(b.GetText())) > domain.MaxPageText, "a text has more than %d characters", domain.MaxPageText), when(len(b.GetFacts()) > domain.MaxPageFacts, "%d facts, and %d are shown", len(b.GetFacts()), domain.MaxPageFacts),
			when(len(table.GetColumns()) > domain.MaxPageColumns, "%d columns, and %d are shown", len(table.GetColumns()), domain.MaxPageColumns), when(len(table.GetRows()) > 0 && len(table.GetColumns()) == 0, "a table has rows and no columns"),
			when(b.GetText() == "" && len(b.GetFacts()) == 0 && len(table.GetColumns()) == 0, "a block is empty"))
		for _, f := range b.GetFacts() {
			bad = append(bad, text("the name of a fact", f.GetName(), true), text("the value of the fact "+f.GetName(), f.GetValue(), false), text("the reason of the fact "+f.GetName(), f.GetBecause(), false))
		}
		for _, c := range table.GetColumns() {
			bad = append(bad, text("the name of a column", c, false))
		}
		for _, r := range table.GetRows() {
			bad = append(bad, when(len(r.GetCells()) != len(table.GetColumns()), "the row %q has %d cells for %d columns", r.GetId(), len(r.GetCells()), len(table.GetColumns())),
				when(len(r.GetActions()) > 0 && (r.GetId() == "" || len(r.GetId()) > domain.MaxMappingValue), "a row with buttons has no usable id"))
			for _, a := range r.GetActions() {
				bad = append(bad, when(!onRow[a], "the row %q names the button %q, which is not one of the rows", r.GetId(), a))
			}
			for _, c := range r.GetCells() {
				bad = append(bad, text("a cell of the row "+r.GetId(), c.GetText(), false), link("the link of a cell of the row "+r.GetId(), c.GetLink()), when(!slices.Contains(tones, c.GetTone()), "the tone %q is unknown", c.GetTone()))
			}
		}
	}
	slices.Sort(bad)
	t.check("the page "+id, all(slices.Compact(bad)...))

	if len(res.GetActions()) == 0 {
		return lookups
	}
	if !t.o.Write {
		t.skip("the page "+id+" refuses what is not there", "a button may change something, and it was not allowed to write")
		return lookups
	}
	// What comes from a browser need not come from this page.
	press := func(name string, req *trackerv1.ActRequest) {
		req.Target, req.Page, req.Places = t.target(), id, t.o.Places
		res, missing, problem := call(t, t.c.Act, req)
		t.check(name, all(when(missing, "it has no Act, and the page has buttons"), when(!missing && problem == "", "it did it: %s", res.GetMessage()), when(problem != "" && res.GetError() == nil, "%s", problem)))
	}
	none := "none-" + uuid.NewString()[:8]
	for _, named := onRow[none]; named; _, named = onRow[none] {
		none = "none-" + uuid.NewString()[:8]
	}
	press("the page "+id+" refuses a button that is not there", &trackerv1.ActRequest{Action: none})
	for _, a := range res.GetActions() {
		if a.GetOnRow() {
			press(fmt.Sprintf("the button %s of the page %s refuses a row that is not there", a.GetId(), id), &trackerv1.ActRequest{Action: a.GetId(), Row: "no-such-row-" + uuid.NewString()})
		}
	}
	return lookups
}

var reasons = []string{"", "fixed", "duplicate", "other"}

// lastNumber is what tells a ticket from the others in its place, on every platform that is known.
var lastNumber = regexp.MustCompile(`[0-9]+$`)

// ticket opens one ticket, does with it what Rampart does in its life, and closes it.
func (t *run) ticket() {
	label := "rampart-test-" + uuid.NewString()
	issue := &trackerv1.IssuePayload{Id: uuid.NewString(), Kind: "finding", Severity: "low", RiskScore: 1, RiskBand: "low", AppName: "check", FindingUrl: "https://rampart.example.com/findings?sel=1",
		Title:            "Test of the connection. " + strings.TrimSpace(strings.Repeat("A long title that no platform should trip over. ", 7)),
		Description:      "This ticket was opened by the common test of Rampart's tracker containers, which also closes it. Nobody has to do anything.\n\n" + t.o.Note + "\n\nA control character: \u0007. Marks: *a* _b_ `c` {d} [e](f) <g> &amp; | \\ \u00e9\u0639\u4e2d.",
		IdempotencyLabel: label, OccurrenceCount: 1}

	find := func(l string) (*trackerv1.FindIssueByLabelResponse, bool, string) {
		return call(t, t.c.FindIssueByLabel, &trackerv1.FindIssueByLabelRequest{Target: t.target(), Label: l, Places: t.o.Places})
	}
	res, noFind, problem := find(label)
	if noFind {
		t.skip("FindIssueByLabel", "it is not there, so a second ticket can be opened after a lost answer")
	} else {
		t.check("a label that no ticket has is not found", all(problem, when(res.GetFound(), "it found %s", res.GetTicketId())))
	}
	if d, missing, _ := call(t, t.c.Describe, &trackerv1.DescribeRequest{Target: t.target()}); !missing && d.GetPreview() {
		res, missing, problem := call(t, t.c.Preview, &trackerv1.PreviewRequest{Target: t.target(), Issue: issue})
		t.check("Preview shows the ticket", all(problem, when(missing, "it is not there, and Describe says that it works"), when(problem == "" && !missing && (res.GetTitle() == "" || res.GetBody() == ""), "the title or the text is empty")))
		if found, _, fprob := find(label); !noFind {
			if !t.check("Preview opens nothing", all(fprob, when(found.GetFound(), "it opened %s", found.GetTicketId()))) && found.GetFound() {
				ref := found.GetTicketId()
				ctx, done := context.WithTimeout(context.WithoutCancel(t.ctx), 2*callTimeout+2*t.o.Patience)
				defer done()
				t.ctx = ctx
				if ref == "" {
					t.check("the ticket opened by Preview is closed at the end", "Preview opened a ticket with an empty id. Look for a ticket with the label "+label+", and close it by hand")
					return
				}
				state, reads := t.stateOf(ref)
				_, cmissing, cprob := call(t, t.c.Close, &trackerv1.CloseRequest{Target: t.target(), TicketRef: ref, Reason: "The test is over."})
				_ = cmissing
				if cprob == "" && reads {
					cprob = t.until(func() string {
						s, p := state()
						return all(p, phaseIs(s, domain.SeenDone))
					})
				}
				if cprob != "" {
					t.check("the ticket opened by Preview is closed at the end", all(cprob, "close "+orElse(found.GetTicketUrl(), ref)+" by hand"))
				}
				return
			}
		}
	}

	made, missing, problem := call(t, t.c.CreateIssue, &trackerv1.CreateIssueRequest{Target: t.target(), Issue: issue})
	ref, lost := made.GetTicketId(), !missing && made.GetTicketId() == ""
	state, reads := t.stateOf(ref)
	shut := func() (bool, string) {
		_, missing, problem := call(t, t.c.Close, &trackerv1.CloseRequest{Target: t.target(), TicketRef: ref, Reason: "The test is over."})
		return missing, problem
	}
	isClosed := func() string {
		if !reads {
			return "" // Close said so, and there is nobody else to ask
		}
		s, problem := state()
		return all(problem, phaseIs(s, domain.SeenDone))
	}
	closed := false // and seen to be
	defer func() {
		if closed || ref == "" && !lost {
			return
		}
		// Also after an interrupt: the ticket is there all the same.
		ctx, done := context.WithTimeout(context.WithoutCancel(t.ctx), 2*callTimeout+2*t.o.Patience)
		defer done()
		t.ctx = ctx
		name := "the ticket of the test is closed at the end"
		if ref == "" { // no answer came, and it may be open
			if noFind || t.until(func() string {
				res, _, problem := find(label)
				ref = res.GetTicketId()
				return all(problem, when(ref == "", "it is not found"))
			}) != "" {
				t.check(name, "no answer came to CreateIssue. Look for a ticket with the label "+label+", and close it by hand")
				return
			}
		}
		state, reads = t.stateOf(ref)
		missing, problem := shut()
		if problem = all(problem, when(missing, "it has no Close")); problem == "" {
			problem = t.until(isClosed)
		}
		if problem != "" {
			t.check(name, all(problem, "close "+orElse(made.GetTicketUrl(), ref)+" by hand"))
		}
	}()
	if !t.check("CreateIssue opens a ticket", all(problem, when(missing, "it is not there"), when(problem == "" && !missing && ref == "", "ticket_id is empty"), when(problem == "" && !missing && made.GetTicketUrl() == "", "ticket_url is empty"), link("ticket_url", made.GetTicketUrl()))) || ref == "" {
		return
	}

	if !noFind {
		problem := t.until(func() string {
			res, _, problem := find(label)
			return all(problem, when(problem == "" && !res.GetFound(), "it is not found"), when(res.GetFound() && res.GetTicketId() != ref, "it found %s and not %s", res.GetTicketId(), ref))
		})
		t.check("the ticket is found again by its label, so that a lost answer opens no second one", problem)
	}

	if !reads {
		t.skip("PollStates", "it is not there, so nothing that people do on the platform comes back")
	} else {
		s, problem := state()
		t.check("PollStates reads the open ticket", all(problem, phaseIs(s, domain.SeenTodo, domain.SeenDoing), when(s.GetCurrentRef() != "" && s.GetCurrentRef() != ref, "current_ref is %s, and it was not moved", s.GetCurrentRef()), link("ticket_url", s.GetTicketUrl())))
		if none := lastNumber.ReplaceAllString(ref, "99999999"); none != ref {
			res, _, problem := call(t, t.c.PollStates, &trackerv1.PollStatesRequest{Target: t.target(), TicketRefs: []string{none}})
			t.check("PollStates says that a ticket is missing which is not there", all(problem, when(problem == "" && (len(res.GetStates()) != 1 || !res.GetStates()[0].GetMissing()), "it says %v", res.GetStates())))
		}
		res, _, _ := call(t, t.c.PollStates, &trackerv1.PollStatesRequest{Target: t.targetWithWrongToken(), TicketRefs: []string{ref}})
		t.check("PollStates with a wrong token is an error, and no ticket is missing", all(refusal(res.GetError(), when(res.GetError() != nil, "refused")), when(slices.ContainsFunc(res.GetStates(), (*trackerv1.PolledTicketState).GetMissing), "a ticket that is there looks deleted")))
	}

	t.hands(ref, made.GetTicketUrl())

	_, missing, problem = call(t, t.c.Comment, &trackerv1.CommentRequest{Target: t.target(), TicketRef: ref, Body: "A comment of the test.\n\nWith a second line."})
	if missing {
		t.skip("Comment", "it is not there, so tickets are closed without a word")
	} else {
		t.check("Comment", problem)
	}

	missing, problem = shut()
	if missing {
		t.skip("Close", "it is not there, so tickets stay open, and this one too: "+made.GetTicketUrl())
		closed = true
		return
	}
	t.check("Close", problem)
	_, closeProblem := shut()
	closeOK := closeProblem == ""
	t.check("Close of a closed ticket is a success", closeProblem)
	if reads {
		t.check("PollStates reads the closed ticket", t.until(func() string {
			s, problem := state()
			return all(problem, phaseIs(s, domain.SeenDone), when(!slices.Contains(reasons, s.GetReason()), "reason is %q, and Rampart closed it because it is fixed", s.GetReason()))
		}))
	}

	_, reopenMissing, reopenProblem := call(t, t.c.Reopen, &trackerv1.ReopenRequest{Target: t.target(), TicketRef: ref})
	if reopenMissing {
		t.skip("Reopen", "it is not there, so a new ticket names the old one")
	} else {
		t.check("Reopen", reopenProblem)
		if reads && reopenProblem == "" {
			t.check("PollStates reads the ticket that is open again", t.until(func() string {
				s, problem := state()
				return all(problem, phaseIs(s, domain.SeenTodo, domain.SeenDoing), when(s.GetReason() != "", "it has the old reason %q", s.GetReason()))
			}))
		}
		var close2Missing bool
		close2Missing, closeProblem = shut()
		closeOK = !close2Missing && closeProblem == ""
		t.check("Close, a second time", all(closeProblem, when(close2Missing, "it is not there")))
	}
	if closeOK || reads {
		problem = t.until(isClosed)
		t.check("the ticket is closed when the test is over", problem)
		closed = problem == "" && (closeOK || reads)
	}
}

// phaseIs says what is wrong when a ticket that is there is in none of these phases. It reads an answer as Rampart does: the category counts,
// and closed only where there is no category.
func phaseIs(s *trackerv1.PolledTicketState, want ...string) string {
	if s == nil {
		return "" // the problem is told already
	}
	phase := s.GetCategory()
	switch {
	case s.GetMissing():
		return "it says that it is missing"
	case phase == "" && s.GetClosed():
		phase = domain.SeenDone
	case phase == "":
		phase = domain.SeenTodo
	case !slices.Contains([]string{domain.SeenTodo, domain.SeenDoing, domain.SeenDone}, phase):
		return fmt.Sprintf("category %q is not in the contract", phase)
	}
	return when(!slices.Contains(want, phase), "it is %q, and not %s", phase, strings.Join(want, " or "))
}

// hands is what a person does with a ticket from Rampart (D292).
func (t *run) hands(ref, address string) {
	for _, by := range [][2]string{{"its key", ref}, {"its address", address}} {
		name, pasted := "FindTicket finds it by "+by[0], by[1]
		res, missing, problem := call(t, t.c.FindTicket, &trackerv1.FindTicketRequest{Target: t.target(), Text: pasted, Places: t.o.Places})
		if missing {
			t.skip(name, "it is not there, so no ticket can be linked")
			continue
		}
		t.check(name, all(problem, when(problem == "" && !res.GetFound(), "it is not found: %s", res.GetReason()), when(res.GetFound() && res.GetTicketId() != ref, "it gives %q, and CreateIssue gave %q", res.GetTicketId(), ref), when(res.GetFound() && res.GetTitle() == "", "title is empty"), link("ticket_url", res.GetTicketUrl())))
	}
	if none := lastNumber.ReplaceAllString(ref, "99999999"); none != ref {
		if res, missing, problem := call(t, t.c.FindTicket, &trackerv1.FindTicketRequest{Target: t.target(), Text: none, Places: t.o.Places}); !missing {
			t.check("FindTicket does not find a ticket that is not there", all(problem, when(res.GetFound(), "it found %s", res.GetTicketId())))
		}
	}
	if res, missing, problem := call(t, t.c.FindTicket, &trackerv1.FindTicketRequest{Target: t.targetWithWrongToken(), Text: ref, Places: t.o.Places}); !missing {
		t.check("FindTicket with a wrong token is an error, and not \"there is none\"", refusal(res.GetError(), problem))
	}
	res, missing, problem := call(t, t.c.Assign, &trackerv1.AssignRequest{Target: t.target(), TicketRef: ref, Email: "nobody-" + uuid.NewString()[:8] + "@example.com"})
	if missing {
		t.skip("Assign", "it is not there, so a ticket cannot be given to anybody")
		return
	}
	t.check("Assign gives the ticket to nobody by a guess, and says why", all(problem, when(res.GetAssigned(), "it gave it to %q", res.GetAssigneeName()), when(problem == "" && !res.GetAssigned() && res.GetReason() == "", "it gives no reason")))
	res, _, problem = call(t, t.c.Assign, &trackerv1.AssignRequest{Target: t.target(), TicketRef: ref})
	t.check("Assign takes the ticket from everybody", all(problem, when(problem == "" && !res.GetAssigned(), "it did not: %s", res.GetReason()), when(res.GetAssigneeName() != "", "%q has it", res.GetAssigneeName())))
}

// stateOf gives a function that reads a ticket. False: the container cannot read any.
func (t *run) stateOf(ref string) (func() (*trackerv1.PolledTicketState, string), bool) {
	read := func() (*trackerv1.PolledTicketState, string) {
		res, _, problem := call(t, t.c.PollStates, &trackerv1.PollStatesRequest{Target: t.target(), TicketRefs: []string{ref}})
		if problem != "" {
			return nil, problem
		}
		if n := len(res.GetStates()); n != 1 || res.GetStates()[0].GetTicketRef() != ref {
			return nil, fmt.Sprintf("it answers for %d tickets, and not for %s as it was asked", n, ref)
		}
		return res.GetStates()[0], ""
	}
	_, missing, _ := call(t, t.c.PollStates, &trackerv1.PollStatesRequest{Target: t.target(), TicketRefs: []string{ref}})
	return read, !missing
}

// until asks again while there is a problem, because platforms do many things a moment later.
func (t *run) until(problem func() string) string {
	for end := time.Now().Add(t.o.Patience); ; {
		p := problem()
		if p == "" || time.Now().After(end) {
			return p
		}
		select {
		case <-t.ctx.Done():
			return all(p, t.ctx.Err().Error())
		case <-time.After(t.o.Pause):
		}
	}
}

// Failed says whether anything is not as it should be.
func Failed(results []Result) error {
	n := 0
	for _, r := range results {
		if r.Problem != "" {
			n++
		}
	}
	if n > 0 {
		return errors.New(plural(n))
	}
	return nil
}

func plural(n int) string {
	if n == 1 {
		return "1 thing is not as it should be"
	}
	return fmt.Sprintf("%d things are not as they should be", n)
}
