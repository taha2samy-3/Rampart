package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

type historyFixture struct {
	h    *uploadHarness
	apps map[string]*domain.Application
	as   map[string]uuid.UUID
}

func newHistoryFixture(t *testing.T, teams map[string]string) *historyFixture {
	t.Helper()
	f := &historyFixture{h: newUploadHarness(t), apps: map[string]*domain.Application{}, as: map[string]uuid.UUID{}}
	now := time.Now().UTC()
	for name, team := range teams {
		app := &domain.Application{ID: uuid.New(), TenantID: f.h.tenant, Slug: name, Name: "App " + name, BusinessCriticality: "high", Lifecycle: "production", CreatedAt: now}
		if err := f.h.store.CreateApplication(context.Background(), app); err != nil {
			t.Fatal(err)
		}
		if _, err := f.h.pool.Exec(context.Background(), `UPDATE application SET team = $1 WHERE id = $2`, team, app.ID); err != nil {
			t.Fatal(err)
		}
		asset := &domain.Asset{ID: uuid.New(), TenantID: f.h.tenant, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/" + name, DisplayName: name, Active: true, FirstSeen: now, LastSeen: now}
		if err := f.h.store.CreateAsset(context.Background(), asset); err != nil {
			t.Fatal(err)
		}
		f.apps[name], f.as[name] = app, asset.ID
	}
	return f
}

func (f *historyFixture) finding(app string, band domain.Severity, first time.Time, change func(*domain.Finding)) *domain.Finding {
	x := &domain.Finding{ID: uuid.New(), TenantID: f.h.tenant, FindingKey: uuid.NewString(), DedupScope: app, AssetID: f.as[app], ApplicationID: f.apps[app].ID, Track: "main",
		RuleScannerFamily: "semgrep", RuleID: "r", Title: "t", Category: domain.CategorySAST, Severity: "high", ToolSeverity: "high", RiskBand: band,
		State: domain.StateOpen, FirstSeen: first, LastSeen: first, OccurrenceCount: 1, Version: 1, CreatedAt: first, UpdatedAt: first}
	if change != nil {
		change(x)
	}
	return x
}

func (f *historyFixture) save(t *testing.T, fs ...*domain.Finding) {
	t.Helper()
	if err := f.h.store.UpsertFindings(context.Background(), f.h.tenant, fs); err != nil {
		t.Fatal(err)
	}
}

func resolved(state domain.FindingState, r domain.Resolution, at time.Time) func(*domain.Finding) {
	return func(x *domain.Finding) { x.State, x.Resolution, x.ResolvedAt = state, &r, &at }
}

// The history adds up what came and what went. Counted finding by finding, every day has to give the same.
func TestTenantCharts_EveryDayIsWhatCountingEachFindingGives(t *testing.T) {
	f := newHistoryFixture(t, map[string]string{"a": "", "b": ""})
	now := time.Now().UTC()
	rnd := rand.New(rand.NewPCG(7, 11))
	bands := []domain.Severity{"critical", "high", "medium", "low", ""}
	var all []*domain.Finding
	for i := range 300 {
		app := []string{"a", "b"}[i%2]
		first := now.Add(-time.Duration(rnd.IntN(60*24*60)) * time.Minute)
		var change func(*domain.Finding)
		switch i % 4 {
		case 1:
			change = resolved(domain.StateFixed, domain.ResolutionFixed, first.Add(time.Duration(rnd.Int64N(int64(now.Sub(first))+1))))
		case 2:
			change = resolved(domain.StateRiskAccepted, domain.ResolutionRiskAccepted, first.Add(time.Duration(rnd.Int64N(int64(now.Sub(first))+1))))
		}
		all = append(all, f.finding(app, bands[rnd.IntN(len(bands))], first, change))
	}
	// On the edges: midnight of the first day of the period and the moment before it.
	start := now.Truncate(24*time.Hour).AddDate(0, 0, -29)
	all = append(all, f.finding("a", "critical", start, nil), f.finding("a", "critical", start.Add(-time.Microsecond), nil),
		f.finding("b", "high", start.Add(-time.Hour), resolved(domain.StateFixed, domain.ResolutionFixed, start)))
	f.save(t, all...)

	check := func(name string, got []domain.BandTrendPoint, app *uuid.UUID) {
		if len(got) != 30 {
			t.Fatalf("%s: %d days", name, len(got))
		}
		for i, p := range got {
			from := start.AddDate(0, 0, i)
			to := from.AddDate(0, 0, 1)
			want := domain.BandTrendPoint{Day: from.Format(time.DateOnly)}
			for _, x := range all {
				if app != nil && x.ApplicationID != *app {
					continue
				}
				if !x.FirstSeen.Before(from) && x.FirstSeen.Before(to) {
					want.New++
				}
				if x.State == domain.StateFixed && !x.ResolvedAt.Before(from) && x.ResolvedAt.Before(to) {
					want.Fixed++
				}
				if x.FirstSeen.Before(to) && (x.ResolvedAt == nil || !x.ResolvedAt.Before(to)) {
					switch x.RiskBand {
					case "critical":
						want.Critical++
					case "high":
						want.High++
					case "medium":
						want.Medium++
					default:
						want.Low++
					}
				}
			}
			if p != want {
				t.Fatalf("%s, day %d: got %+v, want %+v", name, i, p, want)
			}
		}
	}
	c, err := f.h.store.TenantCharts(context.Background(), f.h.tenant, 30)
	if err != nil {
		t.Fatal(err)
	}
	check("tenant", c.Points, nil)
	for name, app := range f.apps {
		h, err := f.h.store.ApplicationHistory(context.Background(), f.h.tenant, app.ID, 30)
		if err != nil {
			t.Fatal(err)
		}
		check(name, h.Points, &app.ID)
	}
}

func TestTenantCharts_DeadlinesTeamsAndWhoMayRead(t *testing.T) {
	f := newHistoryFixture(t, map[string]string{"shop": "payments", "bill": "payments", "blog": "", "wiki": ""})
	ctx := context.Background()
	now := time.Now().UTC()
	first := now.Add(-100 * 24 * time.Hour)
	due := func(d time.Duration) func(*domain.Finding) {
		return func(x *domain.Finding) { at := now.Add(d); x.SLADue = &at }
	}
	day := 24 * time.Hour
	fixed := func(x *domain.Finding) {
		due(-50 * day)(x)
		resolved(domain.StateFixed, domain.ResolutionFixed, first.Add(20*day))(x)
	}
	f.save(t,
		f.finding("shop", "critical", first, due(-day)), f.finding("shop", "high", first, due(-3*day)), f.finding("bill", "high", first, due(-time.Hour)),
		f.finding("blog", "high", first, due(-2*day)), f.finding("blog", "low", first, func(x *domain.Finding) { due(-day)(x); x.SLAPausedAt = &now }),
		f.finding("wiki", "low", now.Add(-day), due(3*day)), f.finding("wiki", "low", now.Add(-day), due(20*day)), f.finding("wiki", "low", now.Add(-day), due(90*day)),
		f.finding("wiki", "low", now.Add(-day), nil), f.finding("wiki", "critical", first, fixed))
	// The team of an application that names none is the owner in its catalog entity.
	if _, err := f.h.pool.Exec(ctx, `INSERT INTO application_catalog_entity (tenant_id, application_id, content, entity_ref, owner_ref)
		VALUES ($1, $2, 'x', 'component:default/blog', 'group:web')`, f.h.tenant, f.apps["blog"].ID); err != nil {
		t.Fatal(err)
	}

	viewer := f.h.tokenFor(auth.RoleViewer, "viewer@acme.example")
	code, c := getJSON[domain.TenantCharts](t, f.h, viewer, "/api/v1/dashboards/charts?days=30")
	if code != http.StatusOK || c.Days != 30 || len(c.Points) != 30 {
		t.Fatalf("charts: %d, %d days", code, c.Days)
	}
	if want := (domain.DueBuckets{Overdue: 4, Week: 1, Month: 1, Later: 1, Paused: 1, None: 1}); c.Due != want {
		t.Fatalf("deadlines: %+v, want %+v", c.Due, want)
	}
	if want := (domain.AgeBuckets{Under30: 4, To180: 5}); c.Aging != want {
		t.Fatalf("ages: %+v, want %+v", c.Aging, want)
	}
	if len(c.MTTR) != 1 || c.MTTR[0].Band != "critical" || c.MTTR[0].Fixed != 1 || c.MTTR[0].Days < 19.9 || c.MTTR[0].Days > 20.1 {
		t.Fatalf("time to fix: %+v", c.MTTR)
	}
	say := func(gs []domain.LateGroup) string {
		s := ""
		for _, g := range gs {
			s += fmt.Sprintf("%s:%d/%d ", g.Name, g.Late, g.Open)
		}
		return s
	}
	if got := say(c.LateApps); got != "App shop:2/2 App bill:1/1 App blog:1/2 " || c.LateApps[0].ID == nil || *c.LateApps[0].ID != f.apps["shop"].ID {
		t.Fatalf("late applications: %s", got)
	}
	if got := say(c.LateTeams); got != "payments:3/3 group:web:1/2 " || c.LateTeams[0].ID != nil {
		t.Fatalf("late teams: %s", got)
	}
	// The links beside the numbers list as many findings as the numbers say, and the overview counts the same.
	for q, want := range map[string]int{"sla:breached": c.Due.Overdue, "sla:due:7d": c.Due.Week} {
		if _, l := getJSON[struct {
			Total int `json:"total"`
		}](t, f.h, viewer, "/api/v1/findings?q="+q); l.Total != want {
			t.Fatalf("%s lists %d, the chart says %d", q, l.Total, want)
		}
	}
	if _, o := getJSON[domain.Overview](t, f.h, viewer, "/api/v1/dashboards/overview"); o.OverdueTotal != c.Due.Overdue {
		t.Fatalf("the overview says %d late, the chart %d", o.OverdueTotal, c.Due.Overdue)
	} else if l := o.PostureLoss; l.OpenFindings == 0 || l.NotScanned != 80 || o.PostureScore+l.OpenFindings+l.Deadlines+l.NotScanned != 1000 {
		t.Fatalf("four applications that nothing scanned take 80 points off: %+v and a score of %d", l, o.PostureScore)
	}
	if _, p := getJSON[domain.AppDetail](t, f.h, viewer, "/api/v1/applications/"+f.apps["shop"].ID.String()+"/summary"); p.PostureLoss.OpenFindings != 350 || p.PostureScore != 650 {
		t.Fatalf("one critical and one high on one asset: %+v and a score of %d", p.PostureLoss, p.PostureScore)
	}
	// One application: only its own.
	_, one := getJSON[domain.RiskHistory](t, f.h, viewer, "/api/v1/applications/"+f.apps["wiki"].ID.String()+"/trend")
	if want := (domain.DueBuckets{Week: 1, Month: 1, Later: 1, None: 1}); one.Due != want || one.Days != 90 {
		t.Fatalf("one application: %+v over %d days", one.Due, one.Days)
	}
	// A period that is not allowed is the usual one.
	for _, q := range []string{"", "?days=6", "?days=181", "?days=x"} {
		if _, d := getJSON[domain.TenantCharts](t, f.h, viewer, "/api/v1/dashboards/charts"+q); d.Days != 90 || len(d.Points) != 90 {
			t.Fatalf("%q: %d days", q, d.Days)
		}
	}
	if code, _ := getJSON[any](t, f.h, "nope", "/api/v1/dashboards/charts"); code != http.StatusUnauthorized {
		t.Fatalf("without a sign-in: %d", code)
	}
	// Another tenant has empty lists, not null, and nothing of this one.
	other := newUploadHarness(t)
	code, body := other.callAs(other.tokenFor(auth.RoleViewer, "eve@other.example"), "GET", "/api/v1/dashboards/charts?days=7", nil, nil)
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil || code != http.StatusOK {
		t.Fatalf("another tenant: %d %v", code, err)
	}
	for _, k := range []string{"mttr", "late_applications", "late_teams"} {
		if string(raw[k]) != "[]" {
			t.Fatalf("SECURITY VIOLATION or null: another tenant's %s is %s", k, raw[k])
		}
	}
	var empty domain.TenantCharts
	_ = json.Unmarshal(body, &empty)
	if empty.Due != (domain.DueBuckets{}) || empty.Points[6] != (domain.BandTrendPoint{Day: now.Format(time.DateOnly)}) {
		t.Fatalf("SECURITY VIOLATION: another tenant's charts show data: %+v", empty)
	}
}
