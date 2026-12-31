package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

// jiraSite is a small Jira: it searches people as the documentation says, and refuses what a test tells it to.
type jiraSite struct {
	users    string            // the answer of the search for people
	refuse   map[string]string // fields that a ticket may not have, with the reason
	status   int               // the answer to a search for people when it is not 200
	asked    []string
	tickets  []map[string]any
	projects string
}

func (j *jiraSite) target(t *testing.T, project string) *trackerv1.TargetContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		j.asked = append(j.asked, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		switch r.URL.Path {
		case "/rest/api/3/user/search":
			if j.status != 0 {
				w.WriteHeader(j.status)
				return
			}
			if id := r.URL.Query().Get("accountId"); id != "" {
				_, _ = fmt.Fprintf(w, `[{"accountId":%q,"accountType":"atlassian","active":true,"displayName":"Name of %s"}]`, id, id)
				return
			}
			_, _ = io.WriteString(w, j.users)
		case "/rest/api/3/project/search":
			_, _ = io.WriteString(w, j.projects)
		case "/rest/api/3/priority/search":
			_, _ = io.WriteString(w, `{"isLast":true,"values":[{"id":"1","name":"Highest"},{"id":"2","name":"High"},{"id":"3","name":"Medium"},{"id":"9","name":"Someday"}]}`)
		case "/rest/api/3/issue":
			var in struct {
				Fields map[string]any `json:"fields"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			errs := map[string]string{}
			for f, why := range j.refuse {
				if _, sent := in.Fields[f]; sent {
					errs[f] = why
				}
			}
			if len(errs) > 0 {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]any{"errorMessages": []string{}, "errors": errs})
				return
			}
			j.tickets = append(j.tickets, in.Fields)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"key":"SEC-1"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	raw, _ := json.Marshal(map[string]any{"url": srv.URL, "defaultProject": project})
	return &trackerv1.TargetContext{ConfigJson: raw, Secrets: map[string]string{"token": "tok"}}
}

func user(id, kind, name, email string, active bool) string {
	b, _ := json.Marshal(map[string]any{"accountId": id, "accountType": kind, "displayName": name, "emailAddress": email, "active": active})
	return string(b)
}

// A ticket is given only to an account that is certain. Jira hides addresses, and its search matches names as well.
func TestJira_WhoIsCertain(t *testing.T) {
	const mail = "sam@acme.example"
	many, left := make([]string, maxLookup), make([]string, maxLookup)
	for i := range many {
		many[i] = user(fmt.Sprint("m", i), "atlassian", fmt.Sprint("Sam ", i), "", true)
		left[i] = user(fmt.Sprint("m", i), "atlassian", fmt.Sprint("Sam ", i), "", i == 0)
	}
	for _, c := range []struct {
		name  string
		users []string
		want  string
	}{
		{"the address is shown", []string{user("a", "atlassian", "Sam", mail, true)}, "a"},
		{"in other letters", []string{user("a", "atlassian", "Sam", "Sam@Acme.example", true)}, "a"},
		{"shown for one of two", []string{user("a", "atlassian", "Sam", mail, true), user("b", "atlassian", "Sam", "", true)}, "a"},
		{"one account that hides it", []string{user("a", "atlassian", "Sam", "", true)}, "a"},
		{"two that hide it", []string{user("a", "atlassian", "Sam", "", true), user("b", "atlassian", "Sam", "", true)}, ""},
		{"two that show it", []string{user("a", "atlassian", "Sam", mail, true), user("b", "atlassian", "Sam", mail, true)}, ""},
		{"another address", []string{user("a", "atlassian", "Sam", "sam@acme.example.org", true)}, ""},
		{"a name that is an address", []string{user("a", "atlassian", mail, "", true)}, ""},
		{"an account that left", []string{user("a", "atlassian", "Sam", mail, false)}, ""},
		{"an app", []string{user("a", "app", "Sam", mail, true)}, ""},
		{"a customer of the service desk", []string{user("a", "customer", "Sam", mail, true)}, ""},
		{"an app beside a person", []string{user("a", "atlassian", "Sam", "", true), user("b", "app", "Sam bot", "", true)}, "a"},
		{"a full page, so there may be more", many, ""},
		{"a full page of which one is left", left, ""},
		{"nobody", nil, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			site := &jiraSite{users: "[" + strings.Join(c.users, ",") + "]"}
			target := site.target(t, "SEC")
			res, err := NewServer().Lookup(context.Background(), &trackerv1.LookupRequest{Target: target, Kind: "person", ForValue: mail})
			if err != nil || res.GetError() != nil {
				t.Fatal(err, res.GetError())
			}
			got := ""
			for _, it := range res.GetItems() {
				if it.GetExact() {
					got += it.GetId()
				}
			}
			if got != c.want {
				t.Fatalf("certain: %q, expected %q: %v", got, c.want, res.GetItems())
			}

			// The ticket goes to the same account, or names the owner in its text.
			made, err := NewServer().CreateIssue(context.Background(), &trackerv1.CreateIssueRequest{Target: target, Issue: &trackerv1.IssuePayload{Title: "x", OwnerEmail: mail}})
			if err != nil || made.GetError() != nil || len(site.tickets) != 1 {
				t.Fatal(err, made.GetError(), len(site.tickets))
			}
			text, _ := json.Marshal(site.tickets[0])
			if named := strings.Contains(string(text), "Owner in Rampart: "+mail); named != (c.want == "") {
				t.Fatalf("the text names the owner: %v, %s", named, text)
			}
			who, _ := site.tickets[0]["assignee"].(map[string]any)
			if c.want == "" && who != nil || c.want != "" && who["accountId"] != c.want {
				t.Fatalf("assignee %v, expected %q", who, c.want)
			}
		})
	}
	// What somebody types finds the same people, and one hit for a part of a name is not certain.
	site := &jiraSite{users: "[" + user("a", "atlassian", "Sam", "", true) + "]"}
	res, _ := NewServer().Lookup(context.Background(), &trackerv1.LookupRequest{Target: site.target(t, "SEC"), Kind: "person", Search: "sam", ForValue: mail})
	if len(res.GetItems()) != 1 || res.GetItems()[0].GetExact() || !strings.Contains(site.asked[0], "query=sam") {
		t.Fatalf("typed: %v, asked %v", res.GetItems(), site.asked)
	}
}

// Where a ticket goes and what it says is decided once, for the preview and for the ticket.
func TestJira_ThePreviewIsTheTicket(t *testing.T) {
	const mail = "sam@acme.example"
	base := func() *trackerv1.IssuePayload {
		return &trackerv1.IssuePayload{Title: "SQL injection", Description: "Bad", Severity: "critical", AppName: "shop", Team: "payments", OwnerEmail: mail,
			IdempotencyLabel: "rampart-1", FindingUrl: "https://rampart.example/f/1"}
	}
	for _, c := range []struct {
		name                       string
		def, fixed                 string
		mapped                     map[string]string
		project, priority, assigns string
		note                       string
	}{
		{name: "nothing chosen", def: "SEC", project: "SEC", assigns: "a"},
		{name: "the project of the connection", def: "SEC", fixed: "OPS", project: "OPS", assigns: "a"},
		{name: "the project of the team", def: "SEC", fixed: "OPS", mapped: map[string]string{"team": "PAY"}, project: "PAY", assigns: "a"},
		{name: "the application counts before the team", def: "SEC", mapped: map[string]string{"team": "PAY", "application": "SHOP"}, project: "SHOP", assigns: "a"},
		{name: "a priority", def: "SEC", mapped: map[string]string{"severity": "1"}, project: "SEC", priority: "1", assigns: "a"},
		{name: "a chosen person", def: "SEC", mapped: map[string]string{"person": "z"}, project: "SEC", assigns: "z"},
		{name: "nobody was chosen", def: "SEC", mapped: map[string]string{"person": ""}, project: "SEC", note: "Nobody was chosen for " + mail},
	} {
		t.Run(c.name, func(t *testing.T) {
			site := &jiraSite{users: "[" + user("a", "atlassian", "Sam", mail, true) + "]"}
			target, iss := site.target(t, c.def), base()
			iss.Project, iss.Mapped = c.fixed, c.mapped
			ctx, srv := context.Background(), NewServer()
			seen, err := srv.Preview(ctx, &trackerv1.PreviewRequest{Target: target, Issue: iss})
			if err != nil || seen.GetError() != nil {
				t.Fatal(err, seen.GetError())
			}
			if slices.ContainsFunc(site.asked, func(s string) bool { return strings.HasPrefix(s, "POST") }) {
				t.Fatalf("a preview opens nothing: %v", site.asked)
			}
			if made, err := srv.CreateIssue(ctx, &trackerv1.CreateIssueRequest{Target: target, Issue: iss}); err != nil || made.GetError() != nil {
				t.Fatal(err, made.GetError())
			}
			got := site.tickets[0]
			shown := map[string]string{}
			for _, f := range seen.GetFields() {
				shown[f.GetName()] = f.GetValue()
			}
			if p := got["project"].(map[string]any)["key"]; p != c.project || shown["Project"] != c.project {
				t.Fatalf("project %v, shown %q, expected %q", p, shown["Project"], c.project)
			}
			prio, _ := got["priority"].(map[string]any)
			if c.priority == "" && (prio != nil || shown["Priority"] != "") || c.priority != "" && (prio["id"] != c.priority || shown["Priority"] != "Highest") {
				t.Fatalf("priority %v, shown %q", prio, shown["Priority"])
			}
			who, _ := got["assignee"].(map[string]any)
			if c.assigns == "" && (who != nil || shown["Assignee"] != "") || c.assigns != "" && (who["accountId"] != c.assigns || shown["Assignee"] == "") {
				t.Fatalf("assignee %v, shown %q", who, shown["Assignee"])
			}
			if notes := strings.Join(seen.GetNotes(), " "); !strings.Contains(notes, c.note) || c.note == "" && notes != "" {
				t.Fatalf("notes %q, expected %q", notes, c.note)
			}
			if want := document(seen.GetBody()); !sameJSON(got["description"], want) {
				t.Fatalf("the text differs:\n%v\n%v", got["description"], want)
			}
			if got["summary"] != seen.GetTitle() {
				t.Fatalf("title %v, shown %q", got["summary"], seen.GetTitle())
			}
		})
	}
	// Without any project the ticket is refused before Jira is asked.
	site := &jiraSite{}
	made, _ := NewServer().CreateIssue(context.Background(), &trackerv1.CreateIssueRequest{Target: site.target(t, ""), Issue: base()})
	if made.GetError().GetHttpStatus() != 400 || len(site.asked) != 0 {
		t.Fatalf("no project: %v, asked %v", made.GetError(), site.asked)
	}
}

func sameJSON(a, b any) bool {
	var x, y any
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	_ = json.Unmarshal(ja, &x)
	_ = json.Unmarshal(jb, &y)
	return reflect.DeepEqual(x, y)
}

// A ticket is not lost because of its assignee or its priority. Anything else that Jira refuses is said.
func TestJira_ATicketWithoutThePersonIsBetterThanNone(t *testing.T) {
	const mail = "sam@acme.example"
	for _, c := range []struct {
		name    string
		refuse  map[string]string
		opened  bool
		without []string
	}{
		{"may not be assigned here", map[string]string{"assignee": "cannot be assigned"}, true, []string{"assignee"}},
		{"no priorities here", map[string]string{"priority": "not on the screen"}, true, []string{"priority"}},
		{"both", map[string]string{"assignee": "no", "priority": "no"}, true, []string{"assignee", "priority"}},
		{"the type is wrong as well", map[string]string{"assignee": "no", "issuetype": "no such type"}, false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			site := &jiraSite{refuse: c.refuse}
			res, err := NewServer().CreateIssue(context.Background(), &trackerv1.CreateIssueRequest{Target: site.target(t, "SEC"), Issue: &trackerv1.IssuePayload{
				Title: "x", Severity: "high", OwnerEmail: mail, Mapped: map[string]string{"person": "a", "severity": "2"}}})
			if err != nil {
				t.Fatal(err)
			}
			if !c.opened {
				if res.GetError() == nil || len(site.tickets) != 0 {
					t.Fatalf("it must be refused: %v", res)
				}
				return
			}
			if res.GetError() != nil || len(site.tickets) != 1 {
				t.Fatalf("opened: %v %v", res.GetError(), site.tickets)
			}
			for _, f := range []string{"assignee", "priority"} {
				if _, sent := site.tickets[0][f]; sent == slices.Contains(c.without, f) {
					t.Errorf("%s sent: %v", f, sent)
				}
			}
			text, _ := json.Marshal(site.tickets[0]["description"])
			if strings.Contains(string(text), mail) != slices.Contains(c.without, "assignee") {
				t.Errorf("the owner is named in the text when there is no assignee: %s", text)
			}
		})
	}
}

// A token that may not search people still opens tickets. A Jira that asks to wait is left alone.
func TestJira_PeopleCannotBeSearched(t *testing.T) {
	site := &jiraSite{status: http.StatusForbidden}
	target := site.target(t, "SEC")
	iss := &trackerv1.IssuePayload{Title: "x", OwnerEmail: "sam@acme.example"}
	res, _ := NewServer().CreateIssue(context.Background(), &trackerv1.CreateIssueRequest{Target: target, Issue: iss})
	if res.GetError() != nil || len(site.tickets) != 1 || site.tickets[0]["assignee"] != nil {
		t.Fatalf("forbidden: %v %v", res.GetError(), site.tickets)
	}
	seen, _ := NewServer().Preview(context.Background(), &trackerv1.PreviewRequest{Target: target, Issue: iss})
	if len(seen.GetNotes()) != 1 || !strings.Contains(seen.GetNotes()[0], "Browse users and groups") {
		t.Fatalf("the preview says what is missing: %v", seen.GetNotes())
	}
	look, _ := NewServer().Lookup(context.Background(), &trackerv1.LookupRequest{Target: target, Kind: "person", ForValue: "sam@acme.example"})
	if look.GetError().GetHttpStatus() != 403 {
		t.Fatalf("the list says that it is refused: %v", look.GetError())
	}

	busy := &fakeJira{status: http.StatusTooManyRequests, header: map[string]string{"Retry-After": "30"}}
	res, _ = NewServer().CreateIssue(context.Background(), &trackerv1.CreateIssueRequest{Target: busy.target(t), Issue: iss})
	if res.GetError().GetRetryAfterSeconds() != 30 || len(busy.posted) != 0 {
		t.Fatalf("busy: %v, sent %v", res.GetError(), busy.posted)
	}
}

func TestJira_TheScreen(t *testing.T) {
	ctx, srv := context.Background(), NewServer()
	site := &jiraSite{projects: `{"isLast":false,"values":[{"key":"PAY","name":"Payments"},{"key":"OPS","name":"Operations"}]}`}
	target := site.target(t, "SEC")
	d, err := srv.Describe(ctx, &trackerv1.DescribeRequest{Target: target})
	if err != nil || d.GetError() != nil || !d.GetPreview() || !strings.HasSuffix(d.GetPlace(), ", project SEC") || len(site.asked) != 0 {
		t.Fatalf("describe: %v %v, asked %v", err, d, site.asked)
	}
	kinds := []string{}
	for _, m := range d.GetMappings() {
		kinds = append(kinds, m.GetKind())
		if m.GetTitle() == "" || m.GetHelp() == "" || m.GetWhenEmpty() == "" || m.GetAutomatic() != (m.GetKind() == "person") {
			t.Errorf("mapping: %v", m)
		}
	}
	if !slices.Equal(kinds, []string{"person", "team", "application", "severity"}) {
		t.Fatalf("kinds: %v", kinds)
	}
	look := func(kind, search, value string) *trackerv1.LookupResponse {
		t.Helper()
		res, err := srv.Lookup(ctx, &trackerv1.LookupRequest{Target: target, Kind: kind, Search: search, ForValue: value, Limit: 1000})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := look("team", "", "payments")
	if len(res.GetItems()) != 2 || !res.GetMore() || res.GetItems()[0].GetId() != "PAY" || !res.GetItems()[0].GetExact() || res.GetItems()[1].GetExact() {
		t.Fatalf("projects: %v", res)
	}
	if last := site.asked[len(site.asked)-1]; !strings.Contains(last, "action=create") || !strings.Contains(last, "maxResults=50") {
		t.Fatalf("only projects where tickets can be opened, and no more than a page: %s", last)
	}
	for severity, want := range map[string]string{"critical": "1", "high": "2", "medium": "3", "low": ""} {
		got := ""
		for _, it := range look("severity", "", severity).GetItems() {
			if it.GetExact() {
				got += it.GetId()
			}
		}
		if got != want {
			t.Errorf("%s fits %q, expected %q", severity, got, want)
		}
	}
	if res := look("severity", "some", "critical"); len(res.GetItems()) != 1 || res.GetItems()[0].GetName() != "Someday" || res.GetItems()[0].GetExact() {
		t.Fatalf("search: %v", res)
	}
	if res := look("colour", "", ""); res.GetError().GetHttpStatus() != 400 {
		t.Fatalf("an unknown kind: %v", res)
	}
	if res, _ := srv.Describe(ctx, &trackerv1.DescribeRequest{}); res.GetError() == nil {
		t.Fatal("settings that are wrong are said")
	}
}

// Only a refusal of the ticket itself is tried again without the person: after a server error Jira may have opened it.
func TestJira_OnlyARefusalIsTriedAgain(t *testing.T) {
	body := []byte(`{"errorMessages":[],"errors":{"assignee":"cannot be assigned"}}`)
	for code, want := range map[int]bool{400: true, 403: false, 500: false} {
		d := draft{assignee: "acc"}
		if got := d.without(code, body, &trackerv1.IssuePayload{}); got != want || (d.assignee == "") != want {
			t.Errorf("%d: %v, assignee %q", code, got, d.assignee)
		}
	}
	d := draft{assignee: "acc"}
	if d.without(400, []byte(`{"errors":{"assignee":"no","issuetype":"no such type"}}`), &trackerv1.IssuePayload{}) {
		t.Error("the type is wrong as well, so a ticket without the person is refused too")
	}
}
