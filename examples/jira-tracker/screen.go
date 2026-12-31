package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

// The screen of Jira in Rampart (D282). It is described here as data and drawn by Rampart. Nothing is kept in this container.

const maxLookup = 50

// Describe says what of Rampart has a counterpart in Jira.
func (s *Server) Describe(_ context.Context, req *trackerv1.DescribeRequest) (*trackerv1.DescribeResponse, error) {
	cfg, _, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.DescribeResponse{Error: fatalErr(400, err.Error())}, nil
	}
	place := cfg.URL
	if u, err := url.Parse(cfg.URL); err == nil && u.Host != "" {
		place = u.Host
	}
	inDefault := "The ticket has no project, and Jira refuses it."
	if cfg.DefaultProject != "" {
		place += ", project " + cfg.DefaultProject
		inDefault = "The ticket goes to " + cfg.DefaultProject + "."
	}
	return &trackerv1.DescribeResponse{
		Place:   place,
		Preview: true,
		Mappings: []*trackerv1.MappingKind{
			{Kind: "person", Title: "Assignee", Automatic: true,
				Help:      "Who in Jira gets the ticket of somebody's finding. Jira is asked for the e-mail address.",
				WhenEmpty: "The ticket has no assignee and names the owner in its text."},
			{Kind: "team", Title: "Project", Help: "The Jira project that gets the tickets of a team.", WhenEmpty: inDefault},
			{Kind: "application", Title: "Project", Help: "The Jira project that gets the tickets of an application. It counts before the project of the team.",
				WhenEmpty: "The project of the team. Without one: " + inDefault},
			{Kind: "severity", Title: "Priority", Help: "The Jira priority of a ticket.", WhenEmpty: "Jira sets its own default."},
		},
		Pages: jiraPages,
	}, nil
}

// Lookup lists what can be chosen in Jira.
func (s *Server) Lookup(ctx context.Context, req *trackerv1.LookupRequest) (*trackerv1.LookupResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.LookupResponse{Error: fatalErr(400, err.Error())}, nil
	}
	limit := int(req.GetLimit())
	if limit <= 0 || limit > maxLookup {
		limit = maxLookup
	}
	search, value := strings.TrimSpace(req.GetSearch()), strings.TrimSpace(req.GetForValue())
	var items []*trackerv1.LookupItem
	var more bool
	switch req.GetKind() {
	case "person":
		if search == "" {
			search = value
		}
		items, more, err = s.people(ctx, cfg, auth, search, value, limit)
	case "team", "application":
		items, more, err = s.projects(ctx, cfg, auth, search, value, limit)
	case "severity":
		items, more, err = s.priorities(ctx, cfg, auth, search, value, limit)
	default:
		return &trackerv1.LookupResponse{Error: fatalErr(400, fmt.Sprintf("Jira has no counterpart for %q", req.GetKind()))}, nil
	}
	if err != nil {
		return &trackerv1.LookupResponse{Error: errOf(err)}, nil
	}
	return &trackerv1.LookupResponse{Items: items, More: more}, nil
}

// statusError is an answer of Jira that is not a success.
type statusError struct {
	code int
	msg  string
}

func (e *statusError) Error() string { return e.msg }

func errOf(err error) *trackerv1.TrackerCallError {
	var st *statusError
	if errors.As(err, &st) {
		return fatalErr(st.code, st.msg)
	}
	return callErr(err)
}

func (s *Server) getJSON(ctx context.Context, cfg jiraConfig, auth, path string, q url.Values, out any) error {
	code, body, err := s.doJSON(ctx, http.MethodGet, cfg.URL+path+"?"+q.Encode(), auth, nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return &statusError{code: code, msg: fmt.Sprintf("jira %s returned %d: %s", path, code, string(body))}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("jira %s gave an answer that is not JSON", path)
	}
	return nil
}

type jiraUser struct {
	AccountID   string `json:"accountId"`
	AccountType string `json:"accountType"`
	Active      bool   `json:"active"`
	DisplayName string `json:"displayName"`
	Email       string `json:"emailAddress"`
}

// people searches accounts. The search matches names and addresses, also those that Jira hides. An account is certain when it shows the
// wanted address, or when the whole address finds exactly one account, that account hides its address, and its name is not an address
// itself: then nothing but the hidden address can have matched.
func (s *Server) people(ctx context.Context, cfg jiraConfig, auth, search, email string, limit int) ([]*trackerv1.LookupItem, bool, error) {
	q := url.Values{"maxResults": {fmt.Sprint(limit)}, "query": {search}}
	var users []jiraUser
	if err := s.getJSON(ctx, cfg, auth, "/rest/api/3/user/search", q, &users); err != nil {
		return nil, false, err
	}
	more := len(users) >= limit
	users = slices.DeleteFunc(users, func(u jiraUser) bool { return !u.Active || u.AccountID == "" || u.AccountType != "atlassian" })
	shown := 0
	for _, u := range users {
		if email != "" && strings.EqualFold(u.Email, email) {
			shown++
		}
	}
	var items []*trackerv1.LookupItem
	for _, u := range users {
		same := email != "" && strings.EqualFold(u.Email, email)
		hidden := len(users) == 1 && !more && u.Email == "" && strings.Contains(email, "@") && strings.EqualFold(search, email) && !strings.Contains(u.DisplayName, "@")
		it := &trackerv1.LookupItem{Id: u.AccountID, Name: u.DisplayName, Hint: u.Email, Exact: same && shown == 1 || hidden}
		if it.Name == "" {
			it.Name = u.AccountID
		}
		items = append(items, it)
	}
	return items, more, nil
}

// projects lists the projects in which this token may open tickets.
func (s *Server) projects(ctx context.Context, cfg jiraConfig, auth, search, value string, limit int) ([]*trackerv1.LookupItem, bool, error) {
	q := url.Values{"maxResults": {fmt.Sprint(limit)}, "action": {"create"}, "orderBy": {"name"}}
	if search != "" {
		q.Set("query", search)
	}
	var page struct {
		IsLast *bool `json:"isLast"`
		Values []struct {
			Key  string `json:"key"`
			Name string `json:"name"`
		} `json:"values"`
	}
	if err := s.getJSON(ctx, cfg, auth, "/rest/api/3/project/search", q, &page); err != nil {
		return nil, false, err
	}
	var items []*trackerv1.LookupItem
	for _, p := range page.Values {
		items = append(items, &trackerv1.LookupItem{Id: p.Key, Name: p.Name, Hint: p.Key,
			Exact: value != "" && (strings.EqualFold(p.Name, value) || strings.EqualFold(p.Key, value))})
	}
	return items, page.IsLast != nil && !*page.IsLast, nil
}

// priorityNames are what a severity is called among the priorities that Jira comes with. A site can have others.
var priorityNames = map[string][]string{
	"critical": {"highest", "critical", "blocker"},
	"high":     {"high"},
	"medium":   {"medium"},
	"low":      {"low"},
}

func (s *Server) priorities(ctx context.Context, cfg jiraConfig, auth, search, severity string, limit int) ([]*trackerv1.LookupItem, bool, error) {
	var page struct {
		IsLast *bool `json:"isLast"`
		Values []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"values"`
	}
	if err := s.getJSON(ctx, cfg, auth, "/rest/api/3/priority/search", url.Values{"maxResults": {fmt.Sprint(limit)}}, &page); err != nil {
		return nil, false, err
	}
	best := ""
	for _, name := range priorityNames[strings.ToLower(severity)] {
		for _, p := range page.Values {
			if best == "" && strings.EqualFold(p.Name, name) {
				best = p.ID
			}
		}
	}
	var items []*trackerv1.LookupItem
	for _, p := range page.Values {
		if search == "" || strings.Contains(strings.ToLower(p.Name), strings.ToLower(search)) {
			items = append(items, &trackerv1.LookupItem{Id: p.ID, Name: p.Name, Exact: p.ID == best})
		}
	}
	return items, page.IsLast != nil && !*page.IsLast, nil
}

// draft is a ticket before it is sent: what Jira gets, and what a person reads about it.
type draft struct {
	project  string
	priority string
	assignee string
	body     string
	shown    []*trackerv1.PreviewField
	notes    []string
}

// plan decides where a ticket goes, who gets it and how urgent it is. Preview and CreateIssue both use it, so that what is shown is what is
// sent. names asks Jira for the names of what was chosen, which only a reader needs.
func (s *Server) plan(ctx context.Context, cfg jiraConfig, auth string, iss *trackerv1.IssuePayload, names bool) (draft, error) {
	d := draft{}
	show := func(name, value, because string) {
		d.shown = append(d.shown, &trackerv1.PreviewField{Name: name, Value: value, Because: because})
	}
	chosen := iss.GetMapped()

	because := ""
	switch {
	case chosen["application"] != "":
		d.project, because = chosen["application"], "application "+iss.GetAppName()
	case chosen["team"] != "":
		d.project, because = chosen["team"], "team "+iss.GetTeam()
	case iss.GetProject() != "":
		d.project, because = iss.GetProject(), "the project of the connection"
	default:
		d.project, because = cfg.DefaultProject, "the project of the connection"
	}
	if d.project == "" {
		return d, &statusError{code: 400, msg: "no Jira project is chosen for this ticket, and the connection has no defaultProject"}
	}
	show("Project", d.project, because)
	show("Type", cfg.IssueType, "")

	if d.priority = chosen["severity"]; d.priority != "" {
		name := d.priority
		if names {
			if items, _, err := s.priorities(ctx, cfg, auth, "", "", maxLookup); err == nil {
				for _, it := range items {
					if it.GetId() == d.priority {
						name = it.GetName()
					}
				}
			}
		}
		show("Priority", name, "severity "+strings.ToLower(iss.GetSeverity()))
	}

	who, decided := chosen["person"]
	owner := iss.GetOwnerEmail()
	switch {
	case who != "":
		d.assignee = who
		name := who
		if names {
			var users []jiraUser
			if err := s.getJSON(ctx, cfg, auth, "/rest/api/3/user/search", url.Values{"accountId": {who}}, &users); err == nil && len(users) == 1 && users[0].DisplayName != "" {
				name = users[0].DisplayName
			}
		}
		show("Assignee", name, owner)
	case owner == "":
		d.notes = append(d.notes, "Nobody in Rampart owns this finding, so the ticket has no assignee.")
	case decided:
		d.notes = append(d.notes, "Nobody was chosen for "+owner+", so the ticket has no assignee.")
	default:
		items, _, err := s.people(ctx, cfg, auth, owner, owner, maxLookup)
		var wait *waitError
		if errors.As(err, &wait) {
			return d, err // everything waits, so the ticket does too
		}
		for _, it := range items {
			if it.GetExact() {
				d.assignee = it.GetId()
				show("Assignee", it.GetName(), owner)
			}
		}
		if d.assignee == "" {
			switch {
			case err != nil:
				d.notes = append(d.notes, "Jira could not be asked for "+owner+", so the ticket has no assignee. The token needs the permission \"Browse users and groups\".")
			case len(items) > 1:
				d.notes = append(d.notes, fmt.Sprintf("%d accounts match %s, so the ticket has no assignee.", len(items), owner))
			default:
				d.notes = append(d.notes, "No account was found for "+owner+", so the ticket has no assignee.")
			}
		}
	}

	d.body = fmt.Sprintf("%s\nSeverity: %s | Score: %.0f (%s)", iss.GetDescription(), iss.GetSeverity(), iss.GetRiskScore(), iss.GetRiskBand())
	if owner != "" && d.assignee == "" {
		d.body += "\nOwner in Rampart: " + owner
	}
	if iss.GetFindingUrl() != "" {
		d.body += "\n" + iss.GetFindingUrl()
	}
	if l := iss.GetIdempotencyLabel(); l != "" {
		show("Labels", l, "")
	}
	for _, cf := range iss.GetCustomFields() {
		show(cf.GetName(), fmt.Sprint(customValue(cf)), "customFields of the connection")
	}
	return d, nil
}

func customValue(cf *trackerv1.CustomFieldValue) any {
	switch cf.GetKind() {
	case "number":
		return cf.GetNumberValue()
	case "bool":
		return cf.GetBoolValue()
	}
	return cf.GetStringValue()
}

// fields is the ticket as Jira takes it.
func (d draft) fields(cfg jiraConfig, iss *trackerv1.IssuePayload) map[string]any {
	labels := []string{}
	if iss.GetIdempotencyLabel() != "" {
		labels = append(labels, iss.GetIdempotencyLabel())
	}
	f := map[string]any{
		"project":     map[string]string{"key": d.project},
		"summary":     iss.GetTitle(),
		"issuetype":   map[string]string{"name": cfg.IssueType},
		"labels":      labels,
		"description": document(d.body),
	}
	if d.priority != "" {
		f["priority"] = map[string]string{"id": d.priority}
	}
	if d.assignee != "" {
		f["assignee"] = map[string]string{"accountId": d.assignee}
	}
	for _, cf := range iss.GetCustomFields() {
		f[cf.GetName()] = customValue(cf)
	}
	return f
}

// document is a text in the format that Jira wants for long texts.
func document(text string) map[string]any {
	return map[string]any{
		"type": "doc", "version": 1,
		"content": []any{map[string]any{
			"type":    "paragraph",
			"content": []any{map[string]any{"type": "text", "text": text}},
		}},
	}
}

// without drops the assignee and the priority when they alone are what Jira refused: a person who may not be assigned in this project, or a
// project that has no priorities. A ticket without them is better than none. It says whether something was dropped.
func (d *draft) without(code int, body []byte, iss *trackerv1.IssuePayload) bool {
	if code != http.StatusBadRequest {
		return false
	}
	var res struct {
		Messages []string          `json:"errorMessages"`
		Errors   map[string]string `json:"errors"`
	}
	if json.Unmarshal(body, &res) != nil || len(res.Errors) == 0 || len(res.Messages) > 0 {
		return false
	}
	for f := range res.Errors {
		if f != "assignee" && f != "priority" {
			return false
		}
	}
	dropped := false
	if res.Errors["assignee"] != "" && d.assignee != "" {
		d.assignee, dropped = "", true
		if iss.GetOwnerEmail() != "" {
			d.body += "\nOwner in Rampart: " + iss.GetOwnerEmail()
		}
	}
	if res.Errors["priority"] != "" && d.priority != "" {
		d.priority, dropped = "", true
	}
	return dropped
}

// Preview gives the ticket as CreateIssue would make it.
func (s *Server) Preview(ctx context.Context, req *trackerv1.PreviewRequest) (*trackerv1.PreviewResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.PreviewResponse{Error: fatalErr(400, err.Error())}, nil
	}
	d, err := s.plan(ctx, cfg, auth, req.GetIssue(), true)
	if err != nil {
		return &trackerv1.PreviewResponse{Error: errOf(err)}, nil
	}
	return &trackerv1.PreviewResponse{Title: req.GetIssue().GetTitle(), Body: d.body, Fields: d.shown, Notes: d.notes}, nil
}
