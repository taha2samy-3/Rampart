package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"

	"rampart/internal/domain"
)

// redmine is docs/19 §6's example in this engine's form: config, secrets and egress as for a notifier, and one request
// per operation under tracker.
const redmine = `{"kind":"tracker","runtime":"declarative","version":"1.0.0",
 "configSchema":{"type":"object","required":["url","projectId"],"properties":{"url":{"type":"string"},"projectId":{"type":"integer"},"closedStatusId":{"type":"integer"}}},
 "secrets":[{"name":"apiKey"}],
 "egress":["redmine.acme.example"],
 "tracker":{
  "create":{"request":{"method":"POST","url":"{{ config.url }}/issues.json","headers":{"X-Redmine-API-Key":"{{ secrets.apiKey }}"},
    "json":{"issue":{"project_id":"{{ config.projectId }}","subject":"{{ issue.title }}","description":"{{ issue.body }}\n\n{{ issue.url }}\n{{ issue.label }}"}}},
   "expect":"status == 201",
   "result":{"key":"string(body.issue.id)","url":"config.url + '/issues/' + string(body.issue.id)"}},
  "find":{"request":{"method":"GET","url":"{{ config.url }}/issues.json?subject=~{{ issue.label }}","headers":{"X-Redmine-API-Key":"{{ secrets.apiKey }}"}},
   "result":{"key":"size(body.issues) > 0 ? string(body.issues[0].id) : ''","url":"size(body.issues) > 0 ? config.url + '/issues/' + string(body.issues[0].id) : ''"}},
  "comment":{"request":{"method":"PUT","url":"{{ config.url }}/issues/{{ ref.key }}.json","headers":{"X-Redmine-API-Key":"{{ secrets.apiKey }}"},
    "json":{"issue":{"notes":"{{ comment.text }}"}}}},
  "close":{"request":{"method":"PUT","url":"{{ config.url }}/issues/{{ ref.key }}.json","headers":{"X-Redmine-API-Key":"{{ secrets.apiKey }}"},
    "json":{"issue":{"status_id":"{{ config.closedStatusId }}"}}}},
  "check":{"request":{"method":"GET","url":"{{ config.url }}/users/current.json","headers":{"X-Redmine-API-Key":"{{ secrets.apiKey }}"}}}
 }}`

// script answers each request with the next status and body, and keeps what was sent.
type script struct {
	answers []answer
	sent    []sent
}

type answer struct {
	status int
	body   string
}

// waiting is a platform that asks to be left alone, in the words of its Retry-After.
type waiting string

func (w waiting) Do(*http.Request) ([]byte, int, http.Header, error) {
	return []byte(`{}`), http.StatusTooManyRequests, http.Header{"Retry-After": {string(w)}}, nil
}

type sent struct {
	method, url, body string
	header            http.Header
}

func (s *script) Do(req *http.Request) ([]byte, int, http.Header, error) {
	var b []byte
	if req.Body != nil {
		b, _ = io.ReadAll(req.Body)
	}
	s.sent = append(s.sent, sent{req.Method, req.URL.String(), string(b), req.Header.Clone()})
	if len(s.answers) == 0 {
		return nil, 599, nil, nil
	}
	a := s.answers[0]
	s.answers = s.answers[1:]
	return []byte(a.body), a.status, nil, nil
}

func newRedmine(t *testing.T, d Doer) *Tracker {
	t.Helper()
	spec, err := Parse([]byte(redmine))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := spec.ValidateConfig([]byte(`{"url":"https://redmine.acme.example","projectId":7,"closedStatusId":5}`))
	if err != nil {
		t.Fatal(err)
	}
	tr, err := NewTracker("redmine-sec", spec, cfg, map[string]string{"apiKey": "k-123"}, d)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

// D189: a tracker described only as data opens a ticket, finds it by label, comments on it, closes it and checks its
// credentials, each with the request the package wrote.
func TestDeclarativeTrackerLifecycle(t *testing.T) {
	ctx := context.Background()
	d := &script{answers: []answer{
		{201, `{"issue":{"id":42,"subject":"x"}}`},
		{200, `{"issues":[{"id":42}],"total_count":1}`},
		{200, `{"issues":[],"total_count":0}`},
		{204, ``},
		{204, ``},
		{200, `{"user":{"id":1}}`},
	}}
	tr := newRedmine(t, d)
	if tr.Name() != "redmine-sec" {
		t.Fatalf("name %q", tr.Name())
	}
	f := &domain.Finding{ID: uuid.MustParse("01931f6a-0000-7000-8000-000000000001"), Title: `SQL "injection" in {login}`,
		Description: "line one\nline two", Severity: domain.SeverityCritical}

	key, link, err := tr.CreateWith(ctx, IssueValues(f, "shop", "", "https://rampart.example/t/acme/findings/x", "rampart-finding-01"))
	if err != nil || key != "42" || link != "https://redmine.acme.example/issues/42" {
		t.Fatalf("create: %q %q %v", key, link, err)
	}
	c := d.sent[0]
	if c.method != "POST" || c.url != "https://redmine.acme.example/issues.json" || c.header.Get("X-Redmine-API-Key") != "k-123" ||
		c.header.Get("Content-Type") != "application/json" {
		t.Fatalf("create request: %+v", c)
	}
	var body struct {
		Issue map[string]string `json:"issue"`
	}
	if err := json.Unmarshal([]byte(c.body), &body); err != nil {
		t.Fatalf("the body is not JSON: %s", c.body)
	}
	// The title is escaped into its string, not spliced into the JSON; the link and label are in the description.
	if body.Issue["subject"] != `SQL "injection" in {login}` || body.Issue["project_id"] != "7" ||
		body.Issue["description"] != "line one\nline two\n\nhttps://rampart.example/t/acme/findings/x\nrampart-finding-01" {
		t.Fatalf("create body: %+v", body.Issue)
	}

	if key, link, err := tr.FindIssueByLabel(ctx, "rampart-finding-01"); err != nil || key != "42" || link != "https://redmine.acme.example/issues/42" {
		t.Fatalf("find: %q %q %v", key, link, err)
	}
	if d.sent[1].method != "GET" || d.sent[1].body != "" || d.sent[1].url != "https://redmine.acme.example/issues.json?subject=~rampart-finding-01" {
		t.Fatalf("find request: %+v", d.sent[1])
	}
	if key, link, err := tr.FindIssueByLabel(ctx, "rampart-finding-02"); err != nil || key != "" || link != "" {
		t.Fatalf("find, none: %q %q %v", key, link, err)
	}

	if err := tr.Comment(ctx, "42", `Fixed in "main"`); err != nil {
		t.Fatal(err)
	}
	if s := d.sent[3]; s.method != "PUT" || s.url != "https://redmine.acme.example/issues/42.json" || s.body != `{"issue":{"notes":"Fixed in \"main\""}}` {
		t.Fatalf("comment request: %+v", s)
	}
	if err := tr.Close(ctx, "42"); err != nil {
		t.Fatal(err)
	}
	if s := d.sent[4]; s.method != "PUT" || s.body != `{"issue":{"status_id":"5"}}` {
		t.Fatalf("close request: %+v", s)
	}
	if err := tr.Check(ctx); err != nil {
		t.Fatal(err)
	}
	if s := d.sent[5]; s.method != "GET" || s.url != "https://redmine.acme.example/users/current.json" {
		t.Fatalf("check request: %+v", s)
	}
}

// A ticket key or a label lands in the url percent-encoded: it cannot add a segment, a query, a fragment or a host.
func TestDeclarativeTrackerEscapesValuesInTheURL(t *testing.T) {
	ctx := context.Background()
	for key, want := range map[string]string{
		"42":                   "/issues/42.json",
		"../../admin?x=1#frag": "/issues/..%2F..%2Fadmin%3Fx%3D1%23frag.json",
		"a b/c":                "/issues/a%20b%2Fc.json",
		"@evil.example":        "/issues/%40evil.example.json",
		"..":                   "/issues/%2E%2E.json",
		"ü":                    "/issues/%C3%BC.json",
	} {
		d := &script{answers: []answer{{204, ""}}}
		if err := newRedmine(t, d).Comment(ctx, key, "x"); err != nil {
			t.Fatalf("%q: %v", key, err)
		}
		u, _ := url.Parse(d.sent[0].url)
		if u.Host != "redmine.acme.example" || u.EscapedPath() != want || u.RawQuery != "" || u.Fragment != "" {
			t.Errorf("%q: sent %s (path %s), want path %s", key, d.sent[0].url, u.EscapedPath(), want)
		}
	}
	d := &script{answers: []answer{{200, `{"issues":[]}`}}}
	if _, _, err := newRedmine(t, d).FindIssueByLabel(ctx, "x&status_id=*"); err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(d.sent[0].url); u.Query().Get("subject") != "~x&status_id=*" || u.Query().Has("status_id") {
		t.Fatalf("a label added a query parameter: %s", d.sent[0].url)
	}
}

// What the answer says decides: an unexpected status is a TrackerError (a 4xx stops retries), and a result that is
// not a string, or an empty key on create, is an error, never a ticket.
func TestDeclarativeTrackerAnswers(t *testing.T) {
	ctx := context.Background()
	issue := IssueValues(&domain.Finding{ID: uuid.New(), Title: "t"}, "shop", "", "", "l")
	cases := []struct {
		name  string
		ans   answer
		fatal bool
		want  string
	}{
		{"422 refuses", answer{422, `{"errors":["Subject cannot be blank"]}`}, true, "did not meet its expect"},
		{"401 refuses", answer{401, ``}, true, "did not meet its expect"},
		{"500 retries", answer{500, ``}, false, "did not meet its expect"},
		{"200 is not the 201 it expects", answer{200, `{"issue":{"id":1}}`}, false, "did not meet its expect"},
		{"no id", answer{201, `{"issue":{}}`}, false, "result.key"},
		{"not JSON", answer{201, `<html>ok</html>`}, false, "result.key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := &script{answers: []answer{c.ans}}
			key, _, err := newRedmine(t, d).CreateWith(ctx, issue)
			if err == nil || key != "" || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %q, %v", key, err)
			}
			if fatal, _ := domain.IsFatalTrackerError(err); fatal != c.fatal {
				t.Fatalf("fatal %v, want %v: %v", fatal, c.fatal, err)
			}
		})
	}

	// A result that gives a number, an empty key, and a url that is not a web address.
	mk := func(result string, ans answer) *Tracker {
		raw := strings.Replace(redmine, `"result":{"key":"string(body.issue.id)","url":"config.url + '/issues/' + string(body.issue.id)"}`, result, 1)
		spec, err := Parse([]byte(raw))
		if err != nil {
			t.Fatalf("%s: %v", result, err)
		}
		tr, err := NewTracker("r", spec, map[string]any{"url": "https://redmine.acme.example", "projectId": float64(7)}, map[string]string{"apiKey": "k"}, &script{answers: []answer{ans}})
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	created := answer{201, `{"issue":{"id":42}}`}
	if _, _, err := mk(`"result":{"key":"body.issue.id"}`, created).CreateWith(ctx, issue); err == nil || !strings.Contains(err.Error(), "not a string") {
		t.Fatalf("a number as key: %v", err)
	}
	if _, _, err := mk(`"result":{"key":"''"}`, created).CreateWith(ctx, issue); err == nil || !strings.Contains(err.Error(), "empty key") {
		t.Fatalf("an empty key: %v", err)
	}
	if key, link, err := mk(`"result":{"key":"'42'","url":"'javascript:alert(1)'"}`, created).CreateWith(ctx, issue); err != nil || key != "42" || link != "" {
		t.Fatalf("a link that is not a web address is dropped: %q %q %v", key, link, err)
	}
	// An answer that is not JSON is readable as its text.
	if key, _, err := mk(`"result":{"key":"body"}`, answer{201, "ABC-17"}).CreateWith(ctx, issue); err != nil || key != "ABC-17" {
		t.Fatalf("a plain-text answer: %q %v", key, err)
	}
	// An answer too large to read is refused, not truncated into a wrong key.
	if _, _, err := mk(`"result":{"key":"'x'"}`, answer{201, strings.Repeat("a", maxAnswer+1)}).CreateWith(ctx, issue); err == nil || !strings.Contains(err.Error(), "bytes") {
		t.Fatalf("an oversized answer: %v", err)
	}
}

// Egress, https and secrets hold for trackers as for notifiers.
func TestDeclarativeTrackerRefusesBeforeSending(t *testing.T) {
	ctx := context.Background()
	spec, _ := Parse([]byte(redmine))
	issue := IssueValues(&domain.Finding{ID: uuid.New(), Title: "t"}, "shop", "", "", "l")
	for name, base := range map[string]string{
		"an undeclared host": "https://attacker.example",
		"plain http":         "http://redmine.acme.example",
		"a lookalike host":   "https://redmine.acme.example.attacker.example",
		"userinfo trick":     "https://redmine.acme.example@attacker.example",
	} {
		d := &script{}
		tr, err := NewTracker("r", spec, map[string]any{"url": base, "projectId": float64(7)}, map[string]string{"apiKey": "k"}, d)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := tr.CreateWith(ctx, issue); err == nil || len(d.sent) != 0 {
			t.Errorf("%s: sent %d requests, err %v", name, len(d.sent), err)
		}
	}
	if _, err := NewTracker("r", spec, nil, map[string]string{}, &script{}); err == nil {
		t.Fatal("a declared secret must be supplied")
	}
	if _, err := NewTracker("r", &Spec{Kind: "notifier"}, nil, nil, &script{}); err == nil {
		t.Fatal("a notifier is not a tracker")
	}
}

// D281: a package may declare how a closed ticket is opened again, and Retry-After reaches the ticket loop.
func TestDeclarativeTrackerReopens(t *testing.T) {
	ctx := context.Background()
	raw := strings.Replace(redmine, `"check":{`, `"reopen":{"request":{"method":"PUT","url":"{{ config.url }}/issues/{{ ref.key }}.json","headers":{"X-Redmine-API-Key":"{{ secrets.apiKey }}"},
    "json":{"issue":{"status_id":"1"}}}},
  "check":{`, 1)
	make := func(d Doer) *Tracker {
		t.Helper()
		spec, err := Parse([]byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := spec.ValidateConfig([]byte(`{"url":"https://redmine.acme.example","projectId":7,"closedStatusId":5}`))
		if err != nil {
			t.Fatal(err)
		}
		tr, err := NewTracker("redmine-sec", spec, cfg, map[string]string{"apiKey": "k-123"}, d)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	d := &script{answers: []answer{{204, ``}, {404, `{}`}}}
	tr := make(d)
	if err := tr.Reopen(ctx, "4/2"); err != nil {
		t.Fatal(err)
	}
	if s := d.sent[0]; s.method != "PUT" || s.url != "https://redmine.acme.example/issues/4%2F2.json" || s.body != `{"issue":{"status_id":"1"}}` {
		t.Fatalf("reopen request: %+v", s)
	}
	var te *domain.TrackerError
	if err := tr.Reopen(ctx, "43"); !errors.As(err, &te) || te.Status != 404 {
		t.Fatalf("a ticket that is not there: %v", err)
	}
	for in, want := range map[string]time.Duration{"120": 2 * time.Minute, " 5 ": 5 * time.Second, "-3": 0, "soon": 0, "Wed, 21 Oct 2026 07:28:00 GMT": 0, "": 0} {
		te = nil
		if err := make(waiting(in)).Reopen(ctx, "42"); !errors.As(err, &te) || te.Status != 429 || te.RetryAfter != want {
			t.Fatalf("Retry-After %q: %+v", in, te)
		}
	}

	bad := strings.Replace(raw, `"json":{"issue":{"status_id":"1"}}`, `"json":{"issue":{"status_id":"{{ comment.text }}"}}`, 1)
	if _, err := Parse([]byte(bad)); err == nil {
		t.Fatal("reopen may only read the ticket")
	}
}

// An operation the package does not declare says so; find without a request finds nothing (the outbox then relies on
// its own record).
func TestDeclarativeTrackerUndeclaredOperations(t *testing.T) {
	ctx := context.Background()
	raw := `{"kind":"tracker","runtime":"declarative","version":"1.0.0","egress":["t.example"],
	 "tracker":{"create":{"request":{"url":"https://t.example/issues","json":{"t":"{{ issue.title }}"}},"result":{"key":"string(body.id)"}}}}`
	spec, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	d := &script{}
	tr, err := NewTracker("min", spec, nil, nil, d)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Comment(ctx, "1", "x"); !errors.Is(err, ErrNotDeclared) {
		t.Fatalf("comment: %v", err)
	}
	if err := tr.Close(ctx, "1"); !errors.Is(err, ErrNotDeclared) {
		t.Fatalf("close: %v", err)
	}
	if err := tr.Reopen(ctx, "1"); !errors.Is(err, ErrNotDeclared) || !errors.Is(err, domain.ErrTrackerCannot) {
		t.Fatalf("reopen: %v", err)
	}
	if err := tr.Check(ctx); !errors.Is(err, ErrNotDeclared) {
		t.Fatalf("check: %v", err)
	}
	if k, u, err := tr.FindIssueByLabel(ctx, "l"); k != "" || u != "" || err != nil {
		t.Fatalf("find: %q %q %v", k, u, err)
	}
	if len(d.sent) != 0 {
		t.Fatalf("an undeclared operation sent %d requests", len(d.sent))
	}
}

func TestDeclarativeTrackerParseRefusals(t *testing.T) {
	base := func(tracker string) string {
		return `{"kind":"tracker","runtime":"declarative","version":"1.0.0","egress":["t.example"],"secrets":[{"name":"k"}],"tracker":` + tracker + `}`
	}
	create := `"create":{"request":{"url":"https://t.example/i","json":{"t":"{{ issue.title }}"}},"result":{"key":"string(body.id)"}}`
	refused := map[string]string{
		"no tracker block":           `{"kind":"tracker","runtime":"declarative","version":"1.0.0","egress":["t.example"]}`,
		"no create":                  base(`{"close":{"request":{"url":"https://t.example/i/{{ ref.key }}"}}}`),
		"create without result":      base(`{"create":{"request":{"url":"https://t.example/i"}}}`),
		"create result not a string": base(`{"create":{"request":{"url":"https://t.example/i"},"result":{"key":"status + 1"}}}`),
		"result that does not parse": base(`{"create":{"request":{"url":"https://t.example/i"},"result":{"key":"body.(("}}}`),
		"result on close":            base(`{` + create + `,"close":{"request":{"url":"https://t.example/i/{{ ref.key }}"},"result":{"key":"'x'"}}}`),
		"find reads the title":       base(`{` + create + `,"find":{"request":{"method":"GET","url":"https://t.example/s?q={{ issue.title }}"},"result":{"key":"''"}}}`),
		"close reads a comment":      base(`{` + create + `,"close":{"request":{"url":"https://t.example/i/{{ ref.key }}","body":"{{ comment.text }}"}}}`),
		"create reads a ref":         base(`{"create":{"request":{"url":"https://t.example/i/{{ ref.key }}"},"result":{"key":"'x'"}}}`),
		"issue text in a header":     base(`{"create":{"request":{"url":"https://t.example/i","headers":{"X-T":"{{ issue.title }}"}},"result":{"key":"'x'"}}}`),
		"comment text in a header":   base(`{` + create + `,"comment":{"request":{"url":"https://t.example/i","headers":{"X-C":"{{comment.text}}"}}}}`),
		"a GET with a body":          base(`{` + create + `,"check":{"request":{"method":"GET","url":"https://t.example/me","body":"x"}}}`),
		"method TRACE":               base(`{` + create + `,"check":{"request":{"method":"TRACE","url":"https://t.example/me"}}}`),
		"no url":                     base(`{` + create + `,"check":{"request":{"method":"GET"}}}`),
		"misspelt issue field":       base(`{"create":{"request":{"url":"https://t.example/i","json":{"t":"{{ issue.titel }}"}},"result":{"key":"'x'"}}}`),
		"undeclared secret":          base(`{"create":{"request":{"url":"https://t.example/i","headers":{"A":"{{ secrets.other }}"}},"result":{"key":"'x'"}}}`),
		"expect not a condition":     base(`{"create":{"request":{"url":"https://t.example/i"},"expect":"status","result":{"key":"'x'"}}}`),
		"a filter":                   base(`{"create":{"request":{"url":"https://t.example/i","body":"{{ issue.title | upper }}"},"result":{"key":"'x'"}}}`),
		"unknown operation":          base(`{` + create + `,"transition":{"request":{"url":"https://t.example/t"}}}`),
		"send on a tracker":          `{"kind":"tracker","runtime":"declarative","version":"1.0.0","egress":["t.example"],"send":{"request":{"url":"https://t.example"}},"tracker":{` + create + `}}`,
		"tracker on a notifier":      `{"kind":"notifier","runtime":"declarative","version":"1.0.0","egress":["t.example"],"send":{"request":{"url":"https://t.example"}},"tracker":{` + create + `}}`,
	}
	for why, raw := range refused {
		if _, err := Parse([]byte(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: accepted (%v)", why, err)
		}
	}
	if _, err := Parse([]byte(base(`{` + create + `}`))); err != nil {
		t.Fatalf("a tracker with only create: %v", err)
	}
}

func FuzzEscapeComponent(f *testing.F) {
	f.Add("../../admin?x=1#f")
	f.Add("..")
	f.Fuzz(func(t *testing.T, s string) {
		e := escapeComponent(s)
		for i := 0; i < len(e); i++ {
			c := e[i]
			kept := c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.IndexByte("-._~%", c) >= 0
			if !kept {
				t.Fatalf("%q escaped to %q, which keeps %q", s, e, c)
			}
		}
		if e == "." || e == ".." {
			t.Fatalf("%q escaped to a dot segment", s)
		}
		if back, err := url.PathUnescape(e); err != nil || back != s {
			t.Fatalf("%q -> %q -> %q (%v)", s, e, back, err)
		}
	})
}

// The tracker example in docs/25 §5 is the contract authors copy: it must install, and its connector's config must
// validate, so the document cannot drift from the engine.
func TestDocs25TrackerExampleInstalls(t *testing.T) {
	raw, err := os.ReadFile("../../../docs/25-integration-contracts.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	start := strings.Index(doc, "## 5. Tracker package")
	if start < 0 {
		t.Fatal("docs/25 has no §5 Tracker package")
	}
	block := doc[start:]
	block = block[strings.Index(block, "```yaml")+len("```yaml"):]
	block = block[:strings.Index(block, "```")]
	parts := strings.Split(block, "\n---\n")
	if len(parts) != 3 {
		t.Fatalf("expected a package, a connector and a secret, got %d documents", len(parts))
	}
	var pkg, conn struct {
		Spec map[string]any `yaml:"spec"`
	}
	if err := yaml.Unmarshal([]byte(parts[0]), &pkg); err != nil {
		t.Fatal(err)
	}
	if err := yaml.Unmarshal([]byte(parts[1]), &conn); err != nil {
		t.Fatal(err)
	}
	specJSON, _ := json.Marshal(pkg.Spec)
	spec, err := Parse(specJSON)
	if err != nil {
		t.Fatalf("the docs/25 package does not install: %v", err)
	}
	plugin, _ := conn.Spec["plugin"].(map[string]any)
	cfgJSON, _ := json.Marshal(plugin["config"])
	cfg, err := spec.ValidateConfig(cfgJSON)
	if err != nil {
		t.Fatalf("the docs/25 connector's config: %v", err)
	}
	d := &script{answers: []answer{{201, `{"issue":{"id":9}}`}}}
	tr, err := NewTracker("redmine-sec", spec, cfg, map[string]string{"apiKey": "k"}, d)
	if err != nil {
		t.Fatal(err)
	}
	if key, link, err := tr.CreateWith(context.Background(), map[string]string{"title": "t"}); err != nil || key != "9" || link != "https://redmine.acme.example/issues/9" {
		t.Fatalf("the docs/25 tracker opens a ticket: %q %q %v", key, link, err)
	}
}
