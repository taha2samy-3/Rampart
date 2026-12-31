package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

// The pages that only Jira has (D282). They are also the example for whoever writes a container: a page is a list of blocks and buttons.

const (
	pageProjects  = "projects"
	pageFollowers = "followers"
	maxProjects   = 20 // two calls for each
)

var jiraPages = []*trackerv1.ScreenPage{
	{Id: pageProjects, Title: "Projects", Help: "Whether Jira would take a ticket in each project that is used."},
	{Id: pageFollowers, Title: "Followers", Help: "Jira gives a ticket to one person. Here others can follow it."},
}

// Show gives what is on a page.
func (s *Server) Show(ctx context.Context, req *trackerv1.ShowRequest) (*trackerv1.ShowResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.ShowResponse{Error: fatalErr(400, err.Error())}, nil
	}
	switch req.GetPage() {
	case pageProjects:
		return s.showProjects(ctx, cfg, auth, req)
	case pageFollowers:
		return &trackerv1.ShowResponse{
			Blocks: []*trackerv1.PageBlock{{Text: "Whoever follows a ticket gets a message from Jira about each change. The person must be allowed to see the project."}},
			Actions: []*trackerv1.PageAction{{
				Id: "follow", Title: "Add a follower",
				Fields: []*trackerv1.ActionField{
					{Name: "ticket", Title: "Ticket", Help: "Its key, as SEC-104. Only tickets that Rampart opened.", Kind: "text", Required: true},
					{Name: "person", Title: "Person", Kind: "lookup", LookupKind: "person", Required: true},
				},
			}},
		}, nil
	}
	return &trackerv1.ShowResponse{Error: fatalErr(404, "Jira has no page "+req.GetPage())}, nil
}

// showProjects reads the form of a new ticket in each project, and compares it with what Rampart sends.
func (s *Server) showProjects(ctx context.Context, cfg jiraConfig, auth string, req *trackerv1.ShowRequest) (*trackerv1.ShowResponse, error) {
	keys := []string{}
	for _, k := range append([]string{cfg.DefaultProject}, req.GetPlaces()...) {
		if k != "" && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	table := &trackerv1.PageTable{Columns: []string{"Project", "Tickets", "Assignee", "Priority"}, Empty: "No project is chosen. Choose one for a team or an application, or set defaultProject."}
	block := &trackerv1.PageBlock{Table: table}
	if len(keys) > maxProjects {
		block.Text = fmt.Sprintf("The first %d of %d projects are shown.", maxProjects, len(keys))
		keys = keys[:maxProjects]
	}
	for _, key := range keys {
		f, err := s.form(ctx, cfg, auth, key)
		if err != nil {
			return &trackerv1.ShowResponse{Error: errOf(err)}, nil
		}
		row := &trackerv1.PageRow{Id: key, Cells: []*trackerv1.PageCell{{Text: key, Link: cfg.URL + "/browse/" + url.PathEscape(key)}}}
		if f.problem != "" {
			row.Cells = append(row.Cells, &trackerv1.PageCell{Text: f.problem, Tone: "bad"})
		} else {
			row.Cells = append(row.Cells, &trackerv1.PageCell{Text: "Can be opened", Tone: "good"}, onForm(f.has["assignee"]), onForm(f.has["priority"]))
		}
		table.Rows = append(table.Rows, row)
	}
	return &trackerv1.ShowResponse{Blocks: []*trackerv1.PageBlock{block}}, nil
}

func onForm(has bool) *trackerv1.PageCell {
	if has {
		return &trackerv1.PageCell{Text: "Set"}
	}
	return &trackerv1.PageCell{Text: "Not in this project, left out", Tone: "warning"}
}

// form is what a project asks of a new ticket.
type form struct {
	problem string // why Jira would refuse a ticket. Empty: it would not
	has     map[string]bool
}

// sentAlways are the fields of every ticket that Rampart opens. Jira fills in the reporter from the token.
var sentAlways = []string{"project", "issuetype", "summary", "description", "labels", "reporter"}

func (s *Server) form(ctx context.Context, cfg jiraConfig, auth, project string) (form, error) {
	base := "/rest/api/3/issue/createmeta/" + url.PathEscape(project) + "/issuetypes"
	page := url.Values{"maxResults": {"200"}}
	var types struct {
		IssueTypes []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"issueTypes"`
	}
	err := s.getJSON(ctx, cfg, auth, base, page, &types)
	var st *statusError
	if errors.As(err, &st) && slices.Contains([]int{http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound}, st.code) || err == nil && len(types.IssueTypes) == 0 {
		return form{problem: "There is no such project, or this token may not open tickets in it"}, nil
	}
	if err != nil {
		return form{}, err
	}
	id, names := "", []string{}
	for _, t := range types.IssueTypes {
		names = append(names, t.Name)
		if strings.EqualFold(t.Name, cfg.IssueType) {
			id = t.ID
		}
	}
	if id == "" {
		return form{problem: fmt.Sprintf("It has no type %s. It has: %s", cfg.IssueType, strings.Join(names, ", "))}, nil
	}
	type field struct {
		ID         string `json:"fieldId"`
		Name       string `json:"name"`
		Required   bool   `json:"required"`
		HasDefault bool   `json:"hasDefaultValue"`
	}
	var fields struct {
		Fields  []field `json:"fields"`
		Results []field `json:"results"` // the documentation names both
	}
	if err := s.getJSON(ctx, cfg, auth, base+"/"+url.PathEscape(id), page, &fields); err != nil {
		return form{}, err
	}
	f, missing := form{has: map[string]bool{}}, []string{}
	for _, x := range append(fields.Fields, fields.Results...) {
		f.has[x.ID] = true
		if _, custom := cfg.CustomFields[x.ID]; x.Required && !x.HasDefault && !custom && !slices.Contains(sentAlways, x.ID) && !slices.Contains(missing, x.Name) {
			missing = append(missing, x.Name)
		}
	}
	switch {
	case len(missing) > 0:
		f.problem = "It asks for fields that Rampart does not always send: " + strings.Join(missing, ", ") + ". Set them in customFields"
	case !f.has["labels"]:
		f.problem = "Labels is not a field of a new ticket here. Rampart finds its tickets by them"
	}
	return f, nil
}

var ticketKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]*-[0-9]+$`)

// Act does what a button says.
func (s *Server) Act(ctx context.Context, req *trackerv1.ActRequest) (*trackerv1.ActResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.ActResponse{Error: fatalErr(400, err.Error())}, nil
	}
	if req.GetPage() != pageFollowers || req.GetAction() != "follow" {
		return &trackerv1.ActResponse{Error: fatalErr(404, "Jira has no action "+req.GetAction())}, nil
	}
	ticket, person := strings.ToUpper(strings.TrimSpace(req.GetValues()["ticket"])), req.GetValues()["person"]
	if !ticketKey.MatchString(ticket) || person == "" {
		return &trackerv1.ActResponse{Error: fatalErr(400, "a person and the key of a ticket are needed, as SEC-104")}, nil
	}
	path := "/rest/api/3/issue/" + url.PathEscape(ticket)
	var issue struct {
		Fields struct {
			Labels []string `json:"labels"`
		} `json:"fields"`
	}
	if err := s.getJSON(ctx, cfg, auth, path, url.Values{"fields": {"labels"}}, &issue); err != nil {
		return &trackerv1.ActResponse{Error: errOf(err)}, nil
	}
	if !slices.ContainsFunc(issue.Fields.Labels, func(l string) bool { return strings.HasPrefix(l, "rampart-") }) {
		return &trackerv1.ActResponse{Error: fatalErr(400, ticket+" was not opened by Rampart, so it is left alone")}, nil
	}
	code, body, err := s.doJSON(ctx, http.MethodPost, cfg.URL+path+"/watchers", auth, person)
	if err != nil {
		return &trackerv1.ActResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.ActResponse{Error: fatalErr(code, fmt.Sprintf("jira add a follower returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.ActResponse{Message: "The person follows " + ticket + " now.", Link: cfg.URL + "/browse/" + ticket}, nil
}
