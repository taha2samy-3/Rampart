package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

// fakeJira answers every request with what the test set, and keeps what was sent.
type fakeJira struct {
	status int
	header map[string]string
	body   string
	posted []string
}

func (f *fakeJira) target(t *testing.T) *trackerv1.TargetContext {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(r.Body)
			f.posted = append(f.posted, r.URL.Path+" "+strings.TrimSpace(string(b)))
			if strings.HasSuffix(r.URL.Path, "/transitions") && f.status == http.StatusOK {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		for k, v := range f.header {
			w.Header().Set(k, v)
		}
		w.WriteHeader(f.status)
		_, _ = w.Write([]byte(f.body))
	}))
	t.Cleanup(srv.Close)
	raw, _ := json.Marshal(map[string]any{"url": srv.URL, "defaultProject": "SEC"})
	return &trackerv1.TargetContext{ConfigJson: raw, Secrets: map[string]string{"token": "tok"}}
}

// The way to the wanted status is found by its name, and else by its category: whoever made the workflow chose the names.
func TestJira_CloseAndReopenFindTheirWay(t *testing.T) {
	const todo = `{"id":"11","name":"Back","to":{"name":"To Do","statusCategory":{"key":"new"}}}`
	const doing = `{"id":"21","name":"Start","to":{"name":"In Arbeit","statusCategory":{"key":"indeterminate"}}}`
	const wontDo = `{"id":"30","name":"Reject","to":{"name":"Won't Do","statusCategory":{"key":"done"}}}`
	const done = `{"id":"31","name":"Finish","to":{"name":"Done","statusCategory":{"key":"done"}}}`
	const fertig = `{"id":"41","name":"Fertigstellen","to":{"name":"Fertig","statusCategory":{"key":"done"}}}`
	for _, c := range []struct{ name, op, transitions, want string }{
		{"close by the configured name", "close", todo + "," + wontDo + "," + done, "31"},
		{"close in another language", "close", todo + "," + fertig, "41"},
		{"no way to close", "close", todo + "," + doing, ""},
		{"reopen to do", "reopen", done + "," + doing + "," + todo, "11"},
		{"reopen in progress when that is all there is", "reopen", done + "," + doing, "21"},
		{"no way to reopen", "reopen", done + "," + wontDo, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeJira{status: http.StatusOK, body: `{"transitions":[` + c.transitions + `]}`}
			ctx, target := context.Background(), f.target(t)
			var e *trackerv1.TrackerCallError
			if c.op == "close" {
				res, err := NewServer().Close(ctx, &trackerv1.CloseRequest{Target: target, TicketRef: "SEC-1"})
				if err != nil {
					t.Fatal(err)
				}
				e = res.GetError()
			} else {
				res, err := NewServer().Reopen(ctx, &trackerv1.ReopenRequest{Target: target, TicketRef: "SEC-1"})
				if err != nil {
					t.Fatal(err)
				}
				e = res.GetError()
			}
			if c.want == "" {
				if e == nil || !e.GetFatal() || len(f.posted) != 0 {
					t.Fatalf("it must say that there is no way: %v, sent %v", e, f.posted)
				}
				return
			}
			if e != nil || len(f.posted) != 1 || !strings.Contains(f.posted[0], `{"id":"`+c.want+`"}`) || !strings.HasPrefix(f.posted[0], "/rest/api/3/issue/SEC-1/transitions ") {
				t.Fatalf("error %v, sent %v, wanted the transition %s", e, f.posted, c.want)
			}
		})
	}
}

// What a refusal is about decides whether one ticket is given up or all of them wait.
func TestJira_RefusalsSayWhatTheyAreAbout(t *testing.T) {
	for _, c := range []struct {
		name, body, wait string
		status           int
		scope            string
		seconds, code    int32
	}{
		{"unknown project", `{"errors":{"project":"valid project is required"}}`, "", 400, "tracker", 0, 400},
		{"unknown type", `{"errors":{"issuetype":"The issue type selected is invalid."}}`, "", 400, "tracker", 0, 400},
		{"a field of this ticket", `{"errors":{"summary":"The summary is too long"}}`, "", 400, "ticket", 0, 400},
		{"no JSON", `<html>`, "", 400, "ticket", 0, 400},
		{"token", `{}`, "", 401, "", 0, 401},
		{"slow down", `{}`, "120", 429, "", 120, 429},
		{"slow down without a time", `{}`, "", 429, "", 0, 429},
		{"maintenance", `{}`, "60", 503, "", 60, 429},
		{"maintenance without a time", `{}`, "", 503, "", 0, 503},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := &fakeJira{status: c.status, body: c.body}
			if c.wait != "" {
				f.header = map[string]string{"Retry-After": c.wait}
			}
			res, err := NewServer().CreateIssue(context.Background(), &trackerv1.CreateIssueRequest{Target: f.target(t), Issue: &trackerv1.IssuePayload{Title: "RCE", Project: "SEC"}})
			if err != nil {
				t.Fatal(err)
			}
			if e := res.GetError(); e == nil || e.GetScope() != c.scope || e.GetRetryAfterSeconds() != c.seconds || e.GetHttpStatus() != c.code {
				t.Fatalf("got %v", e)
			}
		})
	}
}
