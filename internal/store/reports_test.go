package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/query"
	"rampart/internal/report"
	"rampart/internal/store"
	"rampart/internal/workflow"
)

// The server asks for this at run time: a method that does not fit would switch the reports off without a word.
var _ workflow.ReportStore = (*store.PostgresStore)(nil)

// posted keeps what would be sent.
type posted []string

func (p *posted) RouteReport(_ context.Context, _ uuid.UUID, n *domain.Notification, id uuid.UUID, names []string) []error {
	*p = append(*p, n.Title+" | "+strings.Join(names, ",")+" | "+id.String())
	return nil
}

func (h *uploadHarness) scheduledReport(name, spec string) {
	h.t.Helper()
	if _, err := report.Parse([]byte(spec)); err != nil {
		h.t.Fatal(err)
	}
	if err := h.sys.SaveTenantPolicy(context.Background(), h.tenant, report.Kind, apply.PolicyObject{Namespace: "team", Name: name, Spec: []byte(spec)}); err != nil {
		h.t.Fatal(err)
	}
}

// mine is the schedule of this tenant as the sweep reads it.
func (h *uploadHarness) mine(source string) *store.ScheduledReport {
	h.t.Helper()
	all, err := h.sys.ScheduledReports(context.Background())
	if err != nil {
		h.t.Fatal(err)
	}
	for _, s := range all {
		if s.TenantID == h.tenant && s.Source == source {
			return &s
		}
	}
	return nil
}

func (h *uploadHarness) reports(token string) query.ReportsResponse {
	h.t.Helper()
	code, b := h.do(token, http.MethodGet, "/api/v1/reports", nil, nil)
	var res query.ReportsResponse
	if err := json.Unmarshal(b, &res); err != nil || code != http.StatusOK {
		h.t.Fatalf("GET /reports: %d %s", code, b)
	}
	return res
}

// D241, on PostgreSQL: a report is made when it is due and only then, once, and is kept as it was sent.
func TestReports_OnASchedule(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	ingestRules(t, h, map[string]string{"rule.a": "9.8", "rule.b": "5.0"}, "main")
	h.connector("mail", domain.ConnectorSpec{Type: domain.ConnectorTypeEmail, Email: &domain.EmailConnectorConfig{From: "rampart@example.com", To: []string{"ciso@example.com"}}})
	h.connector("jira", domain.ConnectorSpec{Type: domain.ConnectorTypeJira, Jira: &domain.JiraConnectorConfig{}})
	h.scheduledReport("monthly", `{"title":"Monthly report","schedule":"0 7 1 * *","connectors":["mail","jira","gone"]}`)
	var out posted
	rs := workflow.NewReports(h.store, &out, nil, h.api, "https://rampart.example.com", slog.New(slog.NewTextHandler(io.Discard, nil)))
	run := func(at time.Time) bool {
		t.Helper()
		s := h.mine("team/monthly")
		if s == nil {
			t.Fatal("the schedule is not listed")
		}
		made, err := rs.Run(ctx, *s, at)
		if err != nil {
			t.Fatal(err)
		}
		return made
	}
	start := time.Date(2027, 1, 10, 12, 0, 0, 0, time.UTC)
	if run(start) || run(start.AddDate(0, 0, 5)) {
		t.Fatal("made before it was due")
	}
	stale := *h.mine("team/monthly")
	if !run(time.Date(2027, 2, 1, 7, 0, 30, 0, time.UTC)) {
		t.Fatal("not made when it was due")
	}
	if made, err := rs.Run(ctx, stale, time.Date(2027, 2, 1, 7, 1, 0, 0, time.UTC)); made || err != nil {
		t.Errorf("another replica made it again: %v %v", made, err)
	}
	if run(time.Date(2027, 2, 1, 7, 1, 30, 0, time.UTC)) {
		t.Error("made twice")
	}
	// No server ran for three months: one report, about now.
	if !run(time.Date(2027, 5, 3, 9, 0, 0, 0, time.UTC)) || run(time.Date(2027, 5, 3, 9, 1, 0, 0, time.UTC)) {
		t.Error("after a long stop there is one report")
	}
	viewer := h.tokenFor(auth.RoleViewer, "viewer@acme.example")
	got := h.reports(viewer)
	if len(got.Items) != 2 || len(out) != 2 || len(got.Schedules) != 1 {
		t.Fatalf("%d kept, %d sent, %d schedules", len(got.Items), len(out), len(got.Schedules))
	}
	r := got.Items[0]
	if r.Title != "Monthly report" || r.Source != "team/monthly" || !r.DueAt.Equal(time.Date(2027, 5, 1, 7, 0, 0, 0, time.UTC)) || r.Size == 0 ||
		r.To.Sub(r.From) != 30*24*time.Hour || r.Error != "no connector that sends messages is named jira, gone" {
		t.Errorf("report %+v", r)
	}
	if want := "Monthly report, 3 May 2027 | mail | " + r.ID.String(); out[1] != want {
		t.Errorf("sent %q, not %q", out[1], want)
	}
	if s := got.Schedules[0]; s.Next == nil || s.Next.Day() != 1 || s.Next.Hour() != 7 || s.Days != 30 || s.Name != "monthly" {
		t.Errorf("schedule %+v", s)
	}
	code, pdf := h.do(viewer, http.MethodGet, "/api/v1/reports/"+r.ID.String()+"/pdf", nil, nil)
	if code != http.StatusOK || !bytes.HasPrefix(pdf, []byte("%PDF-")) || len(pdf) != r.Size {
		t.Errorf("the kept file: %d, %d bytes of %d", code, len(pdf), r.Size)
	}
	if rep, b, err := h.store.ReportFile(ctx, h.tenant, r.ID); err != nil || rep.ID != r.ID || !bytes.Equal(b, pdf) {
		t.Errorf("the file for the mail: %v", err)
	}
	// Another tenant sees none of it.
	other := newTenant(t, ctx, h.sys, "report-other")
	if _, _, err := h.store.ReportFile(ctx, other, r.ID); err != store.ErrNotFound {
		t.Errorf("another tenant reads the report: %v", err)
	}
	if rows, err := h.store.ListReports(ctx, other); err != nil || len(rows) != 0 {
		t.Errorf("another tenant lists %d reports, %v", len(rows), err)
	}
	for _, id := range []string{uuid.NewString(), "x"} {
		if code, _ := h.do(viewer, http.MethodGet, "/api/v1/reports/"+id+"/pdf", nil, nil); code != http.StatusNotFound {
			t.Errorf("report %s: %d", id, code)
		}
	}
	// What was missed while it was suspended, deleted, or had other times is not made up for.
	h.scheduledReport("monthly", `{"title":"Monthly report","schedule":"0 7 1 * *","connectors":["mail"],"suspend":true}`)
	if run(time.Date(2027, 7, 2, 0, 0, 0, 0, time.UTC)) {
		t.Error("made while suspended")
	}
	h.scheduledReport("monthly", `{"title":"Monthly report","schedule":"0 7 1 * *","connectors":["mail"]}`)
	if run(time.Date(2027, 7, 3, 0, 0, 0, 0, time.UTC)) {
		t.Error("made for the time it was suspended")
	}
	h.scheduledReport("monthly", `{"title":"Monthly report","schedule":"@weekly","connectors":["mail"]}`)
	if run(time.Date(2027, 8, 20, 0, 0, 0, 0, time.UTC)) {
		t.Error("made for times it did not have")
	}
	if !run(time.Date(2027, 8, 22, 0, 0, 5, 0, time.UTC)) {
		t.Error("the new times do not count")
	}
	if err := h.sys.DeleteTenantPolicy(ctx, h.tenant, report.Kind, "team", "monthly"); err != nil {
		t.Fatal(err)
	}
	if h.mine("team/monthly") != nil {
		t.Error("a deleted schedule is still there")
	}
	h.scheduledReport("monthly", `{"title":"Monthly report","schedule":"@weekly","connectors":["mail"]}`)
	if run(time.Date(2027, 11, 20, 0, 0, 0, 0, time.UTC)) {
		t.Error("one that was deleted and made again sent what it missed")
	}
	if n := len(h.reports(viewer).Items); n != 3 {
		t.Errorf("%d reports are kept", n)
	}
}

// The last 24 of a schedule are kept, and those of another schedule are not counted with them.
func TestReports_OldOnesAreDeleted(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	day := time.Date(2027, 1, 1, 7, 0, 0, 0, time.UTC)
	save := func(source string, at time.Time) {
		t.Helper()
		ok, err := h.store.SaveReport(ctx, h.tenant, &domain.Report{ID: uuid.New(), Source: source, Title: source, DueAt: at, From: at.AddDate(0, 0, -7), To: at,
			Connectors: []string{"mail"}, CreatedAt: at}, []byte("%PDF-"))
		if err != nil || !ok {
			t.Fatalf("%s %s: %v %v", source, at, ok, err)
		}
	}
	save("team/rare", day.AddDate(-1, 0, 0))
	for i := range 26 {
		save("team/weekly", day.AddDate(0, 0, 7*i))
	}
	all, err := h.store.ListReports(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 25 || all[24].Source != "team/rare" || !all[0].DueAt.Equal(day.AddDate(0, 0, 175)) || !all[23].DueAt.Equal(day.AddDate(0, 0, 14)) {
		t.Errorf("%d are kept: %+v", len(all), all)
	}
}

// An application that is not there stops the report, and people are told: a report without it would read as if all were well with it.
func TestReports_AnApplicationIsMissing(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	ingestRules(t, h, map[string]string{"rule.a": "9.8"}, "main")
	apps, err := h.store.ApplicationSummaries(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	h.scheduledReport("one", `{"schedule":"@daily","applications":["`+apps[0].Name+`","nowhere"],"connectors":["mail"]}`)
	var out posted
	rs := workflow.NewReports(h.store, &out, nil, h.api, "", slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Now().UTC()
	for i := range 2 {
		if _, err := rs.Run(ctx, *h.mine("team/one"), now.AddDate(0, 0, i)); err != nil {
			t.Fatal(err)
		}
	}
	got := h.reports(h.token)
	if len(got.Items) != 1 || got.Items[0].Size != 0 || got.Items[0].Error != "there is no application nowhere" || len(out) != 0 {
		t.Fatalf("%+v, sent %q", got.Items, out)
	}
	if code, _ := h.do(h.token, http.MethodGet, "/api/v1/reports/"+got.Items[0].ID.String()+"/pdf", nil, nil); code != http.StatusNotFound {
		t.Errorf("a file of a report that was not made: %d", code)
	}
	list, _, err := h.store.ListNotifications(ctx, h.tenant, "user:reader@acme.example", 100)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(list, func(n domain.Notification) bool {
		return n.Kind == domain.NotifyReport && n.Title == "A report could not be made: Security report" && n.Body == "there is no application nowhere."
	}) {
		t.Errorf("nobody was told: %+v", list)
	}
}

func onDay(p domain.BandTrendPoint) int { return p.Critical + p.High + p.Medium + p.Low }

// The numbers of a report are those of the findings, for all the applications and for one of them.
func TestReports_Facts(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	ingestRules(t, h, map[string]string{"rule.a": "9.8", "rule.b": "9.8", "rule.c": "5.0", "rule.d": "5.0", "rule.e": "5.0"}, "main")
	ids := findingIDs(t, h)
	other := &domain.Application{ID: uuid.New(), TenantID: h.tenant, Slug: "quiet", Name: "Quiet", CreatedAt: time.Now().UTC()}
	if err := h.store.CreateApplication(ctx, other); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	from := now.AddDate(0, 0, -30)
	set := func(rule, sql string, args ...any) {
		t.Helper()
		if _, err := h.pool.Exec(ctx, `UPDATE finding SET `+sql+` WHERE id = $1`, append([]any{ids[rule]}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	set("rule.a", `kev = true, sla_due_date = $2, sla_breached_at = $2, first_seen = $3, risk_score = 990`, now.AddDate(0, 0, -2), now.AddDate(0, 0, -60))
	set("rule.b", `state = 'under_investigation', sla_due_date = $2, sla_breached_at = NULL, first_seen = $3, risk_score = 900`, now.AddDate(0, 0, 9), now.AddDate(0, 0, -20))
	set("rule.c", `state = 'fixed', resolution = 'fixed', resolved_at = $2, sla_due_date = $3, first_seen = $4`, now.AddDate(0, 0, -5), now.AddDate(0, 0, -4), now.AddDate(0, 0, -50))
	set("rule.d", `state = 'fixed', resolution = 'fixed', resolved_at = $2, sla_due_date = $3, first_seen = $4`, now.AddDate(0, 0, -40), now.AddDate(0, 0, -41), now.AddDate(0, 0, -70))
	set("rule.e", `state = 'false_positive', resolution = 'false_positive', resolved_at = $2, sla_due_date = NULL, first_seen = $3`, now.AddDate(0, 0, -3), now.AddDate(0, 0, -10))

	apps, err := h.store.ApplicationSummaries(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	busy := apps[slices.IndexFunc(apps, func(a domain.AppSummary) bool { return a.Slug != "quiet" })].ID
	for _, c := range []struct {
		name string
		apps []uuid.UUID
		n    int
	}{{"all", nil, len(apps)}, {"one", []uuid.UUID{busy}, 1}} {
		f, err := h.store.ReportFacts(ctx, h.tenant, c.apps, from, now)
		if err != nil {
			t.Fatal(err)
		}
		if f.OpenTotal() != 2 || f.OpenBefore != 2 || f.Changes.New != 2 || f.Changes.Fixed != 1 || f.Changes.Reopened != 0 {
			t.Errorf("%s: open %v, before %d, changes %+v", c.name, f.Open, f.OpenBefore, f.Changes)
		}
		if f.SLA.Within != 1 || f.SLA.Late != 1 || f.SLA.Breached != 1 || f.SLA.Adherence == nil {
			t.Errorf("%s: deadlines %+v", c.name, f.SLA)
		}
		if f.ExploitedTotal != 1 || len(f.Exploited) != 1 || f.Exploited[0].ID != ids["rule.a"] || f.OverdueTotal != 1 || len(f.Overdue) != 1 || f.Overdue[0].ID != ids["rule.a"] {
			t.Errorf("%s: exploited %+v, late %+v", c.name, f.Exploited, f.Overdue)
		}
		if len(f.Top) != 2 || f.Top[0].ID != ids["rule.a"] || f.Top[0].Score != 990 || f.Top[0].Application == "" {
			t.Errorf("%s: top %+v", c.name, f.Top)
		}
		if len(f.Trend) != 30 || onDay(f.Trend[29]) != 2 || onDay(f.Trend[0]) != 2 || f.Trend[29].Day != now.Format(time.DateOnly) {
			t.Errorf("%s: trend %+v", c.name, f.Trend)
		}
		if len(f.Applications) != c.n || f.NotScanned != c.n-1 {
			t.Errorf("%s: %d applications, %d not scanned", c.name, len(f.Applications), f.NotScanned)
		}
	}
	// An application with no open findings and no scans still loses the NotScanned deduction (20 points).
	none, err := h.store.ReportFacts(ctx, h.tenant, []uuid.UUID{other.ID}, from, now)
	if err != nil || none.OpenTotal() != 0 || len(none.Top) != 0 || none.Posture != 980 || none.Loss.NotScanned != 20 {
		t.Errorf("the quiet application: %+v, %v", none, err)
	}
	// What is late is found by the link in the report, whoever is looking at it.
	set("rule.b", `sla_due_date = $2`, now.AddDate(0, 0, -1))
	code, b := h.call(http.MethodGet, "/api/v1/findings?q=sla:breached", nil, nil)
	if code != http.StatusOK || !strings.Contains(string(b), ids["rule.b"].String()) {
		t.Errorf("a late finding under investigation is not in sla:breached: %d", code)
	}
	// Nobody is late while the clock stands still: neither in the report nor behind its link.
	set("rule.b", `sla_paused_at = $2`, now.AddDate(0, 0, -3))
	code, b = h.call(http.MethodGet, "/api/v1/findings?q=sla:breached", nil, nil)
	f, err := h.store.ReportFacts(ctx, h.tenant, nil, from, now)
	if err != nil || f.OverdueTotal != 1 || code != http.StatusOK || strings.Contains(string(b), ids["rule.b"].String()) || !strings.Contains(string(b), ids["rule.a"].String()) {
		t.Errorf("a finding with a paused deadline is late: %+v, %d, %v", f, code, err)
	}

	for path, want := range map[string]int{
		"": 200, "?days=7": 200, "?days=180&application=" + busy.String(): 200,
		"?days=6": 400, "?days=181": 400, "?days=x": 400, "?application=" + uuid.NewString(): 404, "?application=x": 404,
	} {
		code, b := h.call(http.MethodGet, "/api/v1/reports/pdf"+path, nil, nil)
		if code != want || want == 200 != bytes.HasPrefix(b, []byte("%PDF-")) {
			t.Errorf("GET /reports/pdf%s: %d, not %d", path, code, want)
		}
	}
	if n := len(h.reports(h.token).Items); n != 0 {
		t.Errorf("a report that was asked for is kept: %d", n)
	}
}
