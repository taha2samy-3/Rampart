package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

// formSite is a Jira with the forms of a few projects, written from the documentation of createmeta.
type formSite struct {
	types   map[string]string // project: issue types
	fields  map[string]string // project: fields
	labels  string
	code    int // the answer to a new follower
	asked   []string
	sent    []string
	custom  map[string]string
	refuses int // the answer to everything
}

func (f *formSite) target(t *testing.T, project string) *trackerv1.TargetContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.asked = append(f.asked, r.Method+" "+r.URL.Path)
		if f.refuses != 0 {
			w.WriteHeader(f.refuses)
			return
		}
		p := strings.Split(strings.TrimPrefix(r.URL.Path, "/rest/api/3/issue/"), "/")
		switch {
		case p[0] == "createmeta" && len(p) == 3 && f.types[p[1]] != "":
			_, _ = io.WriteString(w, `{"issueTypes":[`+f.types[p[1]]+`]}`)
		case p[0] == "createmeta" && len(p) == 4 && p[3] == "10":
			_, _ = io.WriteString(w, f.fields[p[1]])
		case r.Method == http.MethodGet && p[0] == "SEC-1" && r.URL.Query().Get("fields") == "labels":
			_, _ = io.WriteString(w, `{"fields":{"labels":[`+f.labels+`]}}`)
		case r.Method == http.MethodPost && len(p) == 2 && p[1] == "watchers":
			b, _ := io.ReadAll(r.Body)
			f.sent = append(f.sent, p[0]+" "+string(b))
			w.WriteHeader(f.code)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	raw, _ := json.Marshal(map[string]any{"url": srv.URL, "defaultProject": project, "customFields": f.custom})
	return &trackerv1.TargetContext{ConfigJson: raw, Secrets: map[string]string{"token": "tok"}}
}

func fields(ids ...string) string {
	var out []string
	for _, id := range ids {
		name, required := strings.CutSuffix(id, "!")
		name, hasDefault := strings.CutSuffix(name, "=")
		out = append(out, fmt.Sprintf(`{"fieldId":%q,"key":%q,"name":"The %s","required":%v,"hasDefaultValue":%v}`, name, name, name, required, hasDefault))
	}
	return strings.Join(out, ",")
}

// The page says before the first ticket what Jira would say to it.
func TestJira_TheProjectsPage(t *testing.T) {
	const bug = `{"id":"9","name":"Story"},{"id":"10","name":"bug"}`
	site := &formSite{
		types: map[string]string{"SEC": bug, "PAY": bug, "OPS": bug, "OLD": bug, "WEB": `{"id":"9","name":"Story"},{"id":"8","name":"Task"}`, "SET": bug},
		fields: map[string]string{
			"SEC": `{"fields":[` + fields("project!", "summary!", "issuetype!", "reporter!", "labels", "assignee", "priority=!") + `]}`,
			"PAY": `{"results":[` + fields("project!", "summary!", "labels") + `]}`,
			"OPS": `{"fields":[` + fields("labels", "customfield_1!", "duedate!") + `]}`,
			"OLD": `{"fields":[` + fields("summary!") + `]}`,
			"SET": `{"fields":[` + fields("labels", "customfield_7!") + `]}`,
		},
		custom: map[string]string{"customfield_7": "x"},
	}
	res, err := NewServer().Show(context.Background(), &trackerv1.ShowRequest{Target: site.target(t, "SEC"), Page: "projects", Places: []string{"PAY", "SEC", "OPS", "OLD", "WEB", "SET", "GONE"}})
	if err != nil || res.GetError() != nil || len(res.GetBlocks()) != 1 {
		t.Fatal(err, res)
	}
	table := res.GetBlocks()[0].GetTable()
	want := []string{
		"SEC|Can be opened/good|Set/|Set/",
		"PAY|Can be opened/good|Not in this project, left out/warning|Not in this project, left out/warning",
		"OPS|It asks for fields that Rampart does not always send: The customfield_1, The duedate. Set them in customFields/bad",
		"OLD|Labels is not a field of a new ticket here. Rampart finds its tickets by them/bad",
		"WEB|It has no type Bug. It has: Story, Task/bad",
		"SET|Can be opened/good|Not in this project, left out/warning|Not in this project, left out/warning",
		"GONE|There is no such project, or this token may not open tickets in it/bad",
	}
	if len(table.GetRows()) != len(want) {
		t.Fatalf("each project once: %v", table.GetRows())
	}
	for i, r := range table.GetRows() {
		got := r.GetCells()[0].GetText()
		for _, c := range r.GetCells()[1:] {
			got += "|" + c.GetText() + "/" + c.GetTone()
		}
		if got != want[i] || !strings.HasSuffix(r.GetCells()[0].GetLink(), "/browse/"+r.GetId()) {
			t.Errorf("%s\nexpected %s", got, want[i])
		}
	}
	for _, a := range site.asked {
		if !strings.HasPrefix(a, "GET ") {
			t.Fatalf("a look changes nothing: %s", a)
		}
	}

	// Nothing is chosen, too much is chosen, and Jira does not answer.
	res, _ = NewServer().Show(context.Background(), &trackerv1.ShowRequest{Target: (&formSite{}).target(t, ""), Page: "projects"})
	if tb := res.GetBlocks()[0].GetTable(); len(tb.GetRows()) != 0 || tb.GetEmpty() == "" {
		t.Fatalf("no project: %v", res)
	}
	many := make([]string, 30)
	for i := range many {
		many[i] = fmt.Sprint("P", i)
	}
	res, _ = NewServer().Show(context.Background(), &trackerv1.ShowRequest{Target: (&formSite{}).target(t, ""), Page: "projects", Places: many})
	if b := res.GetBlocks()[0]; len(b.GetTable().GetRows()) != 20 || b.GetText() != "The first 20 of 30 projects are shown." {
		t.Fatalf("many projects: %q", b.GetText())
	}
	res, _ = NewServer().Show(context.Background(), &trackerv1.ShowRequest{Target: (&formSite{refuses: 401}).target(t, "SEC"), Page: "projects"})
	if res.GetError().GetHttpStatus() != 401 {
		t.Fatalf("a refused token is not a missing project: %v", res)
	}
}

func TestJira_AddingAFollower(t *testing.T) {
	const ours, theirs = `"x","rampart-0190"`, `"x"`
	for _, c := range []struct {
		name, ticket, person, labels string
		code                         int
		status                       int32 // of the error, or 0
		sent                         string
	}{
		{"done", " sec-1 ", "acc-1", ours, 204, 0, `SEC-1 "acc-1"`},
		{"not opened by Rampart", "SEC-1", "acc-1", theirs, 204, 400, ""},
		{"no such ticket", "SEC-2", "acc-1", ours, 204, 404, ""},
		{"Jira refuses the person", "SEC-1", "acc-1", ours, 403, 403, `SEC-1 "acc-1"`},
		{"not a key", "../SEC-1", "acc-1", ours, 204, 400, ""},
		{"nobody", "SEC-1", "", ours, 204, 400, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			site := &formSite{labels: c.labels, code: c.code}
			res, err := NewServer().Act(context.Background(), &trackerv1.ActRequest{Target: site.target(t, "SEC"), Page: "followers", Action: "follow", Values: map[string]string{"ticket": c.ticket, "person": c.person}})
			if err != nil || res.GetError().GetHttpStatus() != c.status || strings.Join(site.sent, ",") != c.sent {
				t.Fatalf("%v %v, sent %v", err, res, site.sent)
			}
			if c.status == 0 && (res.GetMessage() != "The person follows SEC-1 now." || !strings.HasSuffix(res.GetLink(), "/browse/SEC-1")) {
				t.Fatalf("said: %v", res)
			}
		})
	}
}

// Every page that Describe names can be shown, every button on it is known to Act, and a lookup has a kind that Lookup answers.
func TestJira_EveryPageWorks(t *testing.T) {
	ctx, srv := context.Background(), NewServer()
	target := (&formSite{}).target(t, "")
	d, _ := srv.Describe(ctx, &trackerv1.DescribeRequest{Target: target})
	if len(d.GetPages()) != 2 {
		t.Fatalf("pages: %v", d.GetPages())
	}
	for _, p := range d.GetPages() {
		res, err := srv.Show(ctx, &trackerv1.ShowRequest{Target: target, Page: p.GetId()})
		if err != nil || res.GetError() != nil || len(res.GetBlocks()) == 0 {
			t.Errorf("%s: %v %v", p.GetId(), err, res)
		}
		for _, a := range res.GetActions() {
			if out, _ := srv.Act(ctx, &trackerv1.ActRequest{Target: target, Page: p.GetId(), Action: a.GetId()}); out.GetError().GetHttpStatus() == 404 {
				t.Errorf("%s: nobody knows %s", p.GetId(), a.GetId())
			}
		}
	}
	if res, _ := srv.Show(ctx, &trackerv1.ShowRequest{Target: target, Page: "gone"}); res.GetError().GetHttpStatus() != 404 {
		t.Errorf("no such page: %v", res)
	}
	if res, _ := srv.Act(ctx, &trackerv1.ActRequest{Target: target, Page: "projects", Action: "follow"}); res.GetError().GetHttpStatus() != 404 {
		t.Errorf("an action of another page: %v", res)
	}
}
