package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/store"
)

type groupPage struct {
	Group        domain.FindingGroup       `json:"group"`
	FindingIDs   []uuid.UUID               `json:"finding_ids"`
	Applications []domain.GroupApplication `json:"applications"`
}

// sentMessages keeps the messages that would go out with the connectors.
type sentMessages []string

func (m *sentMessages) RouteInAppNotification(_ context.Context, _ uuid.UUID, n *domain.Notification) []error {
	if n.Kind == domain.NotifyCampaign {
		*m = append(*m, n.Title)
	}
	return nil
}

func inDays(n int) string { return time.Now().UTC().AddDate(0, 0, n).Format(time.DateOnly) }

// D240, on PostgreSQL: a campaign is made from a filter, follows what becomes of its findings in each application, is changed, closed and
// opened again, and takes new findings only when it is asked to.
func TestCampaigns_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	admin := h.tokenFor(auth.RoleAdmin, "root@acme.example")
	call := func(token, method, path string, body any, want int, into any) {
		t.Helper()
		code, b := h.callAs(token, method, path, body, nil)
		if code != want {
			t.Fatalf("%s %s: %d %s", method, path, code, b)
		}
		if into != nil {
			if err := json.Unmarshal(b, into); err != nil {
				t.Fatalf("%s %s: %v in %s", method, path, err, b)
			}
		}
	}
	sql := func(q string, args ...any) {
		t.Helper()
		if _, err := h.sys.Pool().Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	ingestRules(t, h, map[string]string{"rule.a": "9.8", "rule.b": "9.8", "rule.c": "9.8", "rule.d": "9.8", "rule.low": "2.0"}, "main")
	ids := findingIDs(t, h)
	first := mustFinding(t, h, ids["rule.a"]).ApplicationID
	other := &domain.Application{ID: uuid.New(), TenantID: h.tenant, Name: "Search", Slug: "search-" + uuid.NewString()[:6], BusinessCriticality: "low", Lifecycle: "production"}
	if err := h.store.CreateApplication(ctx, other); err != nil {
		t.Fatal(err)
	}
	sql(`UPDATE finding SET application_id = $2 WHERE id = $1`, ids["rule.d"], other.ID)
	sql(`UPDATE finding SET state = 'fixed' WHERE id = $1`, ids["rule.c"])
	h.member("sara@acme.example")

	var g domain.FindingGroup
	call(admin, "POST", "/api/v1/groups", map[string]any{"name": "  Criticals first ", "description": "Before the audit", "due_on": inDays(30), "contact": "https://chat.example/criticals",
		"owner": "Sara@acme.example", "q": "severity:critical"}, http.StatusCreated, &g)
	if g.Name != "Criticals first" || g.DueOn != inDays(30) || g.Owner != "user:sara@acme.example" || g.Query != "severity:critical" || g.ApplicationID != nil || g.MemberCount != 3 {
		t.Fatalf("made: %+v", g)
	}
	if g.Progress != (domain.GroupProgress{Open: 3}) {
		t.Fatalf("what is closed already is not work to do: %+v", g.Progress)
	}
	path := "/api/v1/groups/" + g.ID.String()
	read := func() groupPage {
		t.Helper()
		var p groupPage
		call(admin, "GET", path, nil, http.StatusOK, &p)
		return p
	}
	progress := func(what string, want domain.GroupProgress) groupPage {
		t.Helper()
		p := read()
		if p.Group.Progress != want {
			t.Fatalf("%s: %+v, not %+v", what, p.Group.Progress, want)
		}
		var sum domain.GroupProgress
		for _, a := range p.Applications {
			sum.Open, sum.InProgress, sum.Fixed, sum.Dismissed = sum.Open+a.Progress.Open, sum.InProgress+a.Progress.InProgress, sum.Fixed+a.Progress.Fixed, sum.Dismissed+a.Progress.Dismissed
		}
		sum.Gone = want.Gone
		if sum != want {
			t.Errorf("%s: the applications add up to %+v, not %+v", what, sum, want)
		}
		return p
	}

	call(admin, "PATCH", "/api/v1/findings/"+ids["rule.a"].String(), map[string]any{"state": "under_investigation"}, http.StatusOK, nil)
	sql(`UPDATE finding SET state = 'fixed' WHERE id = $1`, ids["rule.d"])
	if p := progress("work", domain.GroupProgress{Open: 1, InProgress: 1, Fixed: 1}); len(p.Applications) != 2 || p.Applications[0].ID != first || p.Applications[1].Slug != other.Slug || p.Applications[1].Progress.Fixed != 1 {
		t.Errorf("by application: %+v", p.Applications)
	}
	// A finding that a policy sets aside is as far as the one that stands for it.
	sql(`UPDATE finding SET state = 'duplicate', duplicate_of_id = $2 WHERE id = $1`, ids["rule.b"], ids["rule.low"])
	progress("a duplicate of an open one", domain.GroupProgress{Open: 1, InProgress: 1, Fixed: 1})
	sql(`UPDATE finding SET state = 'fixed' WHERE id = $1`, ids["rule.low"])
	progress("its first is fixed", domain.GroupProgress{InProgress: 1, Fixed: 2})
	sql(`UPDATE finding SET state = 'out_of_scope', duplicate_of_id = NULL WHERE id = $1`, ids["rule.b"])
	progress("dismissed", domain.GroupProgress{InProgress: 1, Fixed: 1, Dismissed: 1})

	// The filter finds its findings, whatever their state.
	list := func(q string) []string {
		t.Helper()
		var l struct {
			Items []struct {
				Finding domain.Finding `json:"finding"`
			}
		}
		call(admin, "GET", "/api/v1/findings?q="+url.QueryEscape(q), nil, http.StatusOK, &l)
		var out []string
		for _, i := range l.Items {
			out = append(out, i.Finding.RuleID)
		}
		slices.Sort(out)
		return out
	}
	for q, want := range map[string]string{"group:" + g.ID.String(): "rule.a rule.b rule.d", "group:" + g.ID.String() + " is:open": "rule.a", "-group:" + g.ID.String(): "rule.c rule.low", "group:nonsense": "", "group:" + uuid.NewString(): ""} {
		if got := strings.Join(list(q), " "); got != want {
			t.Errorf("%s finds %q, not %q", q, got, want)
		}
	}

	// New findings join when somebody asks, and only the open ones that match.
	ingestRules(t, h, map[string]string{"rule.a": "9.8", "rule.new": "9.8", "rule.low2": "2.0"}, "main")
	fresh := findingIDs(t, h)["rule.new"]
	if p := read(); slices.Contains(p.FindingIDs, fresh) {
		t.Error("a new finding joined by itself")
	}
	call(admin, "POST", path+"/members", map[string]any{"q": g.Query}, http.StatusNoContent, nil)
	if p := read(); !slices.Contains(p.FindingIDs, fresh) || len(p.FindingIDs) != 4 {
		t.Errorf("after asking: %v", p.FindingIDs)
	}
	var of struct{ Groups []domain.FindingGroup }
	call(admin, "GET", "/api/v1/groups?finding="+fresh.String(), nil, http.StatusOK, &of)
	if len(of.Groups) != 1 || of.Groups[0].ID != g.ID {
		t.Errorf("the campaigns of a finding: %+v", of.Groups)
	}
	call(admin, "GET", "/api/v1/groups?finding="+ids["rule.low"].String(), nil, http.StatusOK, &of)
	if len(of.Groups) != 0 {
		t.Errorf("a finding of none: %+v", of.Groups)
	}
	call(admin, "GET", "/api/v1/groups?finding=x", nil, http.StatusBadRequest, nil)

	// Changing it, closing it, and opening it again.
	g = domain.FindingGroup{}
	call(admin, "PATCH", path, map[string]any{"name": "Criticals", "due_on": inDays(40), "contact": ""}, http.StatusOK, &g)
	if g.Name != "Criticals" || g.DueOn != inDays(40) || g.Contact != "" || g.Description != "Before the audit" || g.Owner != "user:sara@acme.example" {
		t.Errorf("changed: %+v", g)
	}
	g = domain.FindingGroup{}
	call(admin, "PATCH", path, map[string]any{"closed": true}, http.StatusOK, &g)
	if g.ClosedAt == nil || g.ClosedBy == "" || g.DueOn != inDays(40) {
		t.Errorf("closed: %+v", g)
	}
	closedAt := *g.ClosedAt
	call(admin, "PATCH", path, map[string]any{"closed": true, "name": "Criticals"}, http.StatusOK, &g)
	if !g.ClosedAt.Equal(closedAt) {
		t.Error("closing it twice moved the day")
	}
	call(admin, "GET", "/api/v1/groups?finding="+fresh.String(), nil, http.StatusOK, &of)
	if len(of.Groups) != 0 {
		t.Error("a closed campaign is still shown on its findings")
	}
	g = domain.FindingGroup{}
	call(admin, "PATCH", path, map[string]any{"closed": false, "due_on": ""}, http.StatusOK, &g)
	if g.ClosedAt != nil || g.ClosedBy != "" || g.DueOn != "" {
		t.Errorf("opened again, with no date: %+v", g)
	}

	// A finding that is deleted is told, and not counted as fixed.
	sql(`DELETE FROM finding WHERE id = $1`, fresh)
	if p := read(); p.Group.Progress.Gone != 1 || p.Group.MemberCount != 4 {
		t.Errorf("a deleted finding: %+v of %d", p.Group.Progress, p.Group.MemberCount)
	}

	// Another tenant neither sees nor changes it.
	stranger := newTenant(t, ctx, h.sys, "campaign-other")
	if err := h.store.UpdateFindingGroup(ctx, stranger, g.ID, domain.GroupPatch{}); !errorsIsNotFound(err) {
		t.Errorf("another tenant changed it: %v", err)
	}
	if apps, err := h.store.GroupProgressByApplication(ctx, stranger, g.ID); err != nil || len(apps) != 0 {
		t.Errorf("another tenant sees its applications: %v %v", apps, err)
	}
	if got, err := h.store.ApplicationsOfFindings(ctx, stranger, []uuid.UUID{ids["rule.a"]}); err != nil || len(got) != 0 {
		t.Errorf("another tenant sees the application of a finding: %v %v", got, err)
	}
}

// Who may start one: a maintainer for their application, and an administrator for several. What is refused leaves nothing behind.
func TestCampaigns_WhoMayStartOne(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	ingestRules(t, h, map[string]string{"rule.a": "9.8", "rule.b": "9.8"}, "main")
	ids := findingIDs(t, h)
	mine := mustFinding(t, h, ids["rule.a"]).ApplicationID
	other := &domain.Application{ID: uuid.New(), TenantID: h.tenant, Name: "Search", Slug: "search-" + uuid.NewString()[:6], BusinessCriticality: "low", Lifecycle: "production"}
	if err := h.store.CreateApplication(ctx, other); err != nil {
		t.Fatal(err)
	}
	if _, err := h.sys.Pool().Exec(ctx, `UPDATE finding SET application_id = $2 WHERE id = $1`, ids["rule.b"], other.ID); err != nil {
		t.Fatal(err)
	}
	maint := h.tokenFor(auth.RoleViewer, "maint@acme.example")
	if err := h.store.UpsertAccessBinding(ctx, h.tenant, &domain.AccessBinding{ID: uuid.New(), Subject: "maint@acme.example", Role: "maintainer", ApplicationID: mine}); err != nil {
		t.Fatal(err)
	}
	slug := func(id uuid.UUID) string {
		a, err := h.store.GetApplication(ctx, h.tenant, id)
		if err != nil {
			t.Fatal(err)
		}
		return a.Slug
	}
	for name, c := range map[string]struct {
		body map[string]any
		want int
		says string
	}{
		"both applications":     {map[string]any{"q": "severity:critical"}, http.StatusForbidden, "admin"},
		"another's by its id":   {map[string]any{"application_id": mine, "finding_ids": []any{ids["rule.b"]}}, http.StatusUnprocessableEntity, "another application"},
		"another's application": {map[string]any{"q": "app:" + slug(other.ID)}, http.StatusForbidden, "maintainer"},
		"no finding":            {map[string]any{"q": "severity:low"}, http.StatusUnprocessableEntity, "No open finding"},
		"no such finding":       {map[string]any{"finding_ids": []any{uuid.New()}}, http.StatusForbidden, ""},
		"both ways":             {map[string]any{"q": "severity:critical", "finding_ids": []any{ids["rule.a"]}}, http.StatusBadRequest, "not both"},
		"a filter that is none": {map[string]any{"q": "colour:red"}, http.StatusBadRequest, "colour"},
		"a day that has passed": {map[string]any{"due_on": inDays(-1), "finding_ids": []any{ids["rule.a"]}}, http.StatusBadRequest, "due_on"},
		"not a day":             {map[string]any{"due_on": "soon", "finding_ids": []any{ids["rule.a"]}}, http.StatusBadRequest, "due_on"},
		"a script as a link":    {map[string]any{"contact": "javascript:alert(1)", "finding_ids": []any{ids["rule.a"]}}, http.StatusBadRequest, "contact"},
		"a link to nowhere":     {map[string]any{"contact": "https:", "finding_ids": []any{ids["rule.a"]}}, http.StatusBadRequest, "contact"},
		"led by a stranger":     {map[string]any{"owner": "nobody@else.example", "finding_ids": []any{ids["rule.a"]}}, http.StatusBadRequest, "member"},
	} {
		c.body["name"] = name
		if code, b := h.callAs(maint, "POST", "/api/v1/groups", c.body, nil); code != c.want || !strings.Contains(string(b), c.says) {
			t.Errorf("%s: %d %s", name, code, b)
		}
	}
	if gs, err := h.store.ListFindingGroups(ctx, h.tenant); err != nil || len(gs) != 0 {
		t.Fatalf("a refused campaign was made: %+v %v", gs, err)
	}
	code, b := h.callAs(maint, "POST", "/api/v1/groups", map[string]any{"name": "mine", "q": "app:" + slug(mine), "due_on": inDays(0)}, nil)
	var g domain.FindingGroup
	if code != http.StatusCreated || json.Unmarshal(b, &g) != nil || g.ApplicationID == nil || *g.ApplicationID != mine || g.MemberCount != 1 || g.Owner != "user:maint@acme.example" {
		t.Fatalf("their own application: %d %s", code, b)
	}
	path := "/api/v1/groups/" + g.ID.String()
	if code, b := h.callAs(maint, "POST", path+"/members", map[string]any{"q": "severity:critical"}, nil); code != http.StatusUnprocessableEntity {
		t.Errorf("another application's finding joined: %d %s", code, b)
	}
	if code, _ := h.callAs(h.tokenFor(auth.RoleViewer, "vera@acme.example"), "PATCH", path, map[string]any{"closed": true}, nil); code != http.StatusForbidden {
		t.Errorf("a viewer closed it: %d", code)
	}
	if code, b := h.callAs(maint, "PATCH", path, map[string]any{"due": inDays(3)}, nil); code != http.StatusBadRequest {
		t.Errorf("a misspelt field: %d %s", code, b)
	}
	// "me" in a filter is another person when somebody else asks for what is new.
	if _, err := h.sys.Pool().Exec(ctx, `UPDATE finding SET owner = 'maint@acme.example' WHERE id = $1`, ids["rule.a"]); err != nil {
		t.Fatal(err)
	}
	if code, b := h.callAs(maint, "POST", "/api/v1/groups", map[string]any{"name": "my work", "q": "owner:me"}, nil); code != http.StatusCreated || json.Unmarshal(b, &g) != nil || g.MemberCount != 1 || strings.Contains(string(b), "owner:me") {
		t.Errorf("my own findings: %d %s", code, b)
	}
}

// People are told when a campaign starts, a week and a day before it ends, and when it is late: once each, and not when nothing is left to do.
func TestCampaigns_Reminders(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	ingestRules(t, h, map[string]string{"rule.a": "9.8", "rule.b": "9.8"}, "main")
	ids := findingIDs(t, h)
	mk := func(name, due string, members ...uuid.UUID) *domain.FindingGroup {
		t.Helper()
		g := &domain.FindingGroup{TenantID: h.tenant, Name: name, DueOn: due, Owner: "user:sara@acme.example"}
		if err := h.store.CreateFindingGroup(ctx, g, members...); err != nil {
			t.Fatal(err)
		}
		return g
	}
	now := time.Now().UTC()
	g := mk("Upgrade", inDays(20), ids["rule.a"], ids["rule.b"])
	mk("no date", "", ids["rule.a"])
	mk("nothing in it", inDays(1))
	said := 0
	var out sentMessages // what the connectors are given
	h.scorer.SetNotificationRouter(&out)
	at := func(day int, want ...string) {
		t.Helper()
		when := now.AddDate(0, 0, day)
		news, err := h.sys.TenantsWithCampaignNews(ctx, when)
		if err != nil {
			t.Fatal(err)
		}
		if len(want) > 0 && !slices.Contains(news, h.tenant) {
			t.Errorf("day %d: the tenant is not looked at", day)
		}
		if _, err := h.scorer.AnnounceCampaigns(ctx, h.tenant, when); err != nil {
			t.Fatal(err)
		}
		var got []string
		all, _, err := h.store.ListNotifications(ctx, h.tenant, "user:reader@acme.example", 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range all {
			if n.Kind == domain.NotifyCampaign {
				got = append(got, n.Title+" | "+n.Body)
				if !strings.HasPrefix(n.Link, "/workflow?tab=groups&sel=") {
					t.Errorf("link %q", n.Link)
				}
			}
		}
		if len(got)-said != len(want) {
			t.Fatalf("day %d: %d new messages, not %d: %q", day, len(got)-said, len(want), got)
		}
		for _, w := range want {
			if !slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, w) }) {
				t.Errorf("day %d: %q is not among %q", day, w, got)
			}
		}
		said = len(got)
		if len(out) != said {
			t.Errorf("day %d: the connectors were given %d messages, not %d", day, len(out), said)
		}
	}
	d, _ := time.Parse(time.DateOnly, g.DueOn)
	at(0, fmt.Sprintf("A campaign started: Upgrade | 2 findings in 1 application to fix by %s. Led by sara@acme.example.", d.Format("2 January 2006")))
	at(0)
	at(12)
	at(13, `The campaign "Upgrade" ends in 7 days`)
	at(14)
	at(19, `The campaign "Upgrade" ends tomorrow`)
	at(20)
	at(21, `The campaign "Upgrade" is late`)
	at(40)
	// A later date: it did not start again, and it is announced again before that day.
	due := inDays(60)
	if err := h.store.UpdateFindingGroup(ctx, h.tenant, g.ID, domain.GroupPatch{DueOn: &due}); err != nil {
		t.Fatal(err)
	}
	at(41)
	at(54, "ends in 6 days")
	// The name alone changes nothing about the reminders.
	name := "Upgrade all"
	if err := h.store.UpdateFindingGroup(ctx, h.tenant, g.ID, domain.GroupPatch{Name: &name}); err != nil {
		t.Fatal(err)
	}
	at(55)
	// Closed, or with nothing left: nobody is reminded.
	yes, no := true, false
	_ = h.store.UpdateFindingGroup(ctx, h.tenant, g.ID, domain.GroupPatch{Closed: &yes})
	at(61)
	_ = h.store.UpdateFindingGroup(ctx, h.tenant, g.ID, domain.GroupPatch{Closed: &no})
	if _, err := h.sys.Pool().Exec(ctx, `UPDATE finding SET state = 'fixed' WHERE tenant_id = $1`, h.tenant); err != nil {
		t.Fatal(err)
	}
	at(61)
	if _, err := h.sys.Pool().Exec(ctx, `UPDATE finding SET state = 'open' WHERE id = $1`, ids["rule.a"]); err != nil {
		t.Fatal(err)
	}
	at(61, `The campaign "Upgrade all" is late | 1 finding in 1 application`)
	// One made in its last week starts, and is not also reminded the same day.
	mk("Short", inDays(3), ids["rule.a"])
	at(0, "A campaign started: Short")
	at(1)
	at(2, `The campaign "Short" ends tomorrow`)
}

var _ store.Campaigns = (*store.PostgresStore)(nil)
