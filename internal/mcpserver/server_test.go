package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"rampart/internal/query/grammar"
)

// answers is an API with fixed answers, by method and path. It keeps what it was asked.
type answers struct {
	by    map[string]string
	asked []string
	err   error
}

func (a *answers) Call(_ context.Context, method, path string, q url.Values, body any) (int, []byte, error) {
	b, _ := json.Marshal(body)
	a.asked = append(a.asked, strings.TrimSpace(method+" "+path+" "+q.Encode()+" "+strings.TrimPrefix(string(b), "null")))
	if a.err != nil {
		return 0, nil, a.err
	}
	v, ok := a.by[method+" "+path]
	switch {
	case !ok:
		return http.StatusNotFound, []byte(`{"title":"Not found","status":404}`), nil
	case strings.HasPrefix(v, "!"):
		return http.StatusForbidden, []byte(v[1:]), nil
	}
	return http.StatusOK, []byte(v), nil
}

func session(t *testing.T, api API, o Options) *mcp.ClientSession {
	t.Helper()
	near, far := mcp.NewInMemoryTransports()
	if _, err := New(api, o).Connect(context.Background(), far, nil); err != nil {
		t.Fatal(err)
	}
	s, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(context.Background(), near, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func use(t *testing.T, s *mcp.ClientSession, tool string, args map[string]any) (object, string) {
	t.Helper()
	res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if res.IsError {
		return nil, res.Content[0].(*mcp.TextContent).Text
	}
	var o object
	b, _ := json.Marshal(res.StructuredContent)
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	return o, ""
}

// The syntax that an assistant is taught is the syntax that the search has.
func TestTheSearchSyntaxIsReal(t *testing.T) {
	seen := map[string]bool{}
	fields := regexp.MustCompile(`(?m)(?:^|\s)(-?[a-z]+:[^\s]+)`)
	for _, m := range fields.FindAllStringSubmatch(strings.ReplaceAll(querySyntax, "Example:", ""), -1) {
		term := strings.TrimRight(m[1], ",.")
		for _, alt := range strings.Split(term, "|") {
			if _, v, ok := strings.Cut(alt, ":"); !ok {
				field, _, _ := strings.Cut(term, ":")
				alt = strings.TrimPrefix(field, "-") + ":" + alt
			} else if strings.HasPrefix(v, "<") && !strings.HasPrefix(v, "<=") {
				alt = strings.NewReplacer("<slug>", "shop", "<name>", "trivy", "<id>", "r1", "<email>", "a@b.example", "<tag>", "t", "<campaign", uuid.NewString()).Replace(alt)
			}
			alt = strings.ReplaceAll(alt, "<email>", "a@b.example")
			q, err := grammar.Parse(alt)
			if err != nil || len(q.Terms) != 1 || q.Terms[0].Field == "" {
				t.Errorf("%q: %+v %v", alt, q, err)
				continue
			}
			seen[q.Terms[0].Field] = true
		}
	}
	for _, f := range []string{"is", "state", "severity", "risk", "score", "cve", "cwe", "kev", "fix", "category", "app", "env", "path", "purl", "scanner", "rule", "owner", "tag", "sla", "age", "group"} {
		if !seen[f] {
			t.Errorf("%s: is not in the description, or this test does not read it", f)
		}
	}
}

const finding = `{"finding":{"id":"01931f6a-0000-7000-8000-000000000001","title":"` + "TITLE" + `","description":"DESC","state":"open","risk_score":800,"risk_band":"critical","kev":false,"finding_key":"secret-hash",
	"dedup_scope":"x","tenant_id":"t","cwes":[],"owner":""},"reported_by":[{"name":"a","scanner":"s","present":true,"fingerprint":"f"}],"risk":{"score":800}}`

func TestTools_ShapeWhatTheySay(t *testing.T) {
	id := "01931f6a-0000-7000-8000-000000000001"
	long := strings.NewReplacer("TITLE", strings.Repeat("é", 301), "DESC", strings.Repeat("d", 6001)).Replace(finding)
	var events, overdue, groups, apps []string
	for range 60 {
		events = append(events, `{"at":"2026-01-01T00:00:00Z","type":"state","from":"open","to":"affected","id":"internal","note":""}`)
		overdue = append(overdue, `{"id":"`+id+`","title":"x"}`)
		groups = append(groups, `{"id":"`+id+`","name":"g","finding_ids":[1]}`)
		apps = append(apps, `{"id":"`+id+`","name":"Shop","slug":"shop"}`)
	}
	items := func(name string, l []string) string { return `{"` + name + `":[` + strings.Join(l, ",") + `]}` }
	api := &answers{by: map[string]string{
		"GET /api/v1/findings":                              `{"items":[` + long + `],"total":1,"total_more":false,"next_cursor":"c2"}`,
		"GET /api/v1/findings/" + id:                        long,
		"GET /api/v1/findings/" + id + "/events":            items("items", events),
		"GET /api/v1/dashboards/overview":                   items("overdue", overdue),
		"GET /api/v1/groups":                                items("groups", groups),
		"GET /api/v1/applications":                          items("items", apps),
		"GET /api/v1/applications/" + id + "/summary":       `{"id":"` + id + `","top_findings":[{"id":"` + id + `"}],"coverage":[` + strings.Repeat(`{},`, 60) + `{}]}`,
		"GET /api/v1/inventory/components":                  `{"components":[{"name":"lodash","version":"4","asset_id":"x","outdated":false}],"total":1,"truncated":true}`,
		"GET /api/v1/vulnerabilities/CVE-2021-44228":        `{"id":"CVE-2021-44228","known":true,"record":{"description":"` + strings.Repeat("v", 4001) + `","references":[` + strings.Repeat(`"r",`, 30) + `"r"]}}`,
		"GET /api/v1/vulnerabilities/CVE-2021-44228/impact": `{"applications":[{"id":"` + id + `","name":"Shop","open":2,"tenant_id":"t"}],"open":2}`,
	}}
	s := session(t, api, Options{Web: "https://rampart.example/"})

	o, _ := use(t, s, "search_findings", map[string]any{"query": "is:open", "sort": "-age", "limit": 500, "cursor": "c1"})
	f := rows(o, "findings")[0]
	if got := api.asked[len(api.asked)-1]; got != "GET /api/v1/findings cursor=c1&limit=50&q=is%3Aopen&sort=-age" {
		t.Errorf("asked %s", got)
	}
	if o["next_cursor"] != "c2" || f["url"] != "https://rampart.example/findings/"+id || !strings.HasSuffix(f["title"].(string), "é… (cut)") || len([]rune(f["title"].(string))) != 300+len([]rune("… (cut)")) {
		t.Errorf("search: %v", o)
	}
	for _, no := range []string{"finding_key", "dedup_scope", "tenant_id", "kev", "cwes", "owner", "description"} {
		if v, ok := f[no]; ok {
			t.Errorf("a finding of a list says %s: %v", no, v)
		}
	}
	if _, _ = use(t, s, "search_findings", nil); api.asked[len(api.asked)-1] != "GET /api/v1/findings limit=20" {
		t.Errorf("asked %s", api.asked[len(api.asked)-1])
	}

	o, _ = use(t, s, "get_finding", map[string]any{"id": " " + id + " "})
	if h := rows(o, "history"); len(h) != 30 || h[0]["id"] != nil || h[0]["to"] != "affected" {
		t.Errorf("history: %d %v", len(h), h[0])
	}
	if by := rows(o, "reported_by"); len(by) != 1 || by[0]["scanner"] != "s" || by[0]["fingerprint"] != nil || child(o, "risk")["score"] != float64(800) || len(o["description"].(string)) != 6000+len("… (cut)") {
		t.Errorf("finding: %v", o["reported_by"])
	}

	o, _ = use(t, s, "get_overview", nil)
	if l := rows(o, "overdue"); len(l) != 20 || o["overdue_total"] != float64(60) || l[0]["url"] != "https://rampart.example/findings/"+id {
		t.Errorf("overview: %d of %v", len(l), o["overdue_total"])
	}
	if o, _ = use(t, s, "list_campaigns", nil); len(rows(o, "campaigns")) != 50 || o["total"] != float64(60) || rows(o, "campaigns")[0]["finding_ids"] != nil {
		t.Errorf("campaigns: %v", o["total"])
	}
	for want, n := range map[int]int{20: 0, 7: 7, 60: 1000} {
		if o, _ = use(t, s, "list_applications", map[string]any{"limit": n}); len(rows(o, "applications")) != want || o["total"] != float64(60) {
			t.Errorf("applications, limit %d: %d", n, len(rows(o, "applications")))
		}
	}
	if o, _ = use(t, s, "get_application", map[string]any{"application": "shop"}); len(o["coverage"].([]any)) != 50 || o["coverage_total"] != float64(61) || rows(o, "top_findings")[0]["url"] == nil {
		t.Errorf("application: %v", o)
	}
	o, _ = use(t, s, "find_package", map[string]any{"name": " lodash ", "application": "SHOP"})
	if got := api.asked[len(api.asked)-1]; got != "GET /api/v1/inventory/components application="+id+"&limit=20&q=lodash" || o["truncated"] != true || rows(o, "packages")[0]["asset_id"] != nil {
		t.Errorf("package: %s %v", got, o)
	}
	o, _ = use(t, s, "get_vulnerability", map[string]any{"id": "CVE-2021-44228"})
	if rec := child(o, "record"); o["known"] != true || o["open_findings"] != float64(2) || len(rec["references"].([]any)) != 20 || len(rec["description"].(string)) != 4000+len("… (cut)") || rows(o, "affected_applications")[0]["tenant_id"] != nil {
		t.Errorf("vulnerability: %v", o)
	}
	// Without an address of the web app there are no links.
	if o, _ = use(t, session(t, api, Options{}), "search_findings", nil); rows(o, "findings")[0]["url"] != nil {
		t.Error("a link to nowhere")
	}
}

func TestTools_TellWhatWentWrong(t *testing.T) {
	id := uuid.NewString()
	api := &answers{by: map[string]string{"GET /api/v1/findings": `!{"title":"Your role may not do this","detail":"It needs triage."}`, "GET /api/v1/groups": `!<html>`}}
	s := session(t, api, Options{MayWrite: true})
	for tool, want := range map[string]string{"search_findings": "Your role may not do this: It needs triage (403)", "list_campaigns": "Forbidden (403)", "get_overview": "Not found (404)"} {
		if _, got := use(t, s, tool, nil); strings.TrimSpace(got) != want {
			t.Errorf("%s: %q, not %q", tool, got, want)
		}
	}
	api.err = errors.New("connection refused")
	if _, got := use(t, s, "get_overview", nil); !strings.Contains(got, "did not answer") {
		t.Errorf("no server: %q", got)
	}
	api.err = nil

	// What an assistant makes up never becomes a part of the address.
	for tool, args := range map[string]map[string]any{"get_finding": {"id": "../applications"}, "get_vulnerability": {"id": "CVE-1/impact"}, "update_findings": {"ids": []string{id, "x"}, "state": "open"}} {
		n := len(api.asked)
		if _, refused := use(t, s, tool, args); refused == "" || len(api.asked) != n {
			t.Errorf("%s asked %v", tool, api.asked[n:])
		}
	}
}

func TestUpdate_OnlyWhenThePersonAllowedIt(t *testing.T) {
	id := uuid.NewString()
	api := &answers{by: map[string]string{"POST /api/v1/findings/bulk": `{"updated":1}`}}
	args := map[string]any{"ids": []string{id}, "state": "not_affected", "justification": "component_not_present", "owner": "a@b.example", "note": "n"}
	if _, refused := use(t, session(t, api, Options{}), "update_findings", args); !strings.Contains(refused, "only read") || len(api.asked) != 0 {
		t.Errorf("read only: %q %v", refused, api.asked)
	}
	s := session(t, api, Options{MayWrite: true})
	if o, refused := use(t, s, "update_findings", args); refused != "" || o["updated"] != float64(1) {
		t.Errorf("%v %s", o, refused)
	}
	for answer, refused := range map[string]bool{`{"matched":1,"updated":0,"unchanged":0,"failed":[{"id":"1","error":"no such state"}]}`: true,
		`{"matched":2,"updated":1,"unchanged":0,"failed":[{"id":"1","error":"no such state"}]}`: false, `{"matched":2,"updated":0,"unchanged":1,"failed":[{"id":"1","error":"no such state"}]}`: false} {
		o, why := use(t, session(t, &answers{by: map[string]string{"POST /api/v1/findings/bulk": answer}}, Options{MayWrite: true}), "update_findings", args)
		if (why != "") != refused || refused && !strings.Contains(why, "no such state") || !refused && len(rows(o, "failed")) != 1 {
			t.Errorf("%s: %v %q", answer, o, why)
		}
	}
	if want := `POST /api/v1/findings/bulk  {"ids":["` + id + `"],"patch":{"justification":"component_not_present","note":"n","owner":"a@b.example","state":"not_affected"}}`; !slices.Equal(api.asked, []string{want}) {
		t.Errorf("asked %v, not %s", api.asked, want)
	}
}

func TestRemote_CallsAsThePerson(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		got = append(got, r.Method, r.URL.String(), r.Header.Get("Authorization"), r.UserAgent())
		w.WriteHeader(http.StatusTeapot)
		_, _ = w.Write([]byte(`{"a":1}`))
	}))
	defer srv.Close()
	c := &Remote{Server: srv.URL + "/", Token: "t1", Client: srv.Client()}
	code, b, err := c.Call(context.Background(), "POST", "/api/v1/x", url.Values{"q": {"a b"}}, object{"k": 1})
	if err != nil || code != http.StatusTeapot || string(b) != `{"a":1}` || strings.Join(got, "|") != "POST|/api/v1/x?q=a+b|Bearer t1|Assistant: rampart mcp" {
		t.Errorf("%d %s %v %v", code, b, err, got)
	}
	srv.Close()
	if _, _, err := c.Call(context.Background(), "GET", "/", nil, nil); err == nil {
		t.Error("a server that is gone answered")
	}
}
