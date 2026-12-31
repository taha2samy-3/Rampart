package store_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"rampart/internal/domain"
)

// What is chosen on the screen of a tracker is kept for that tracker of that tenant, and the values come from the open findings.
func TestTrackerMappings_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	app, sys := setupStores(t, ctx)
	l, other := newLoopTenant(t, ctx, app, sys), newLoopTenant(t, ctx, app, sys)
	read := func(of *loopTenant, connector string) string {
		t.Helper()
		ms, err := app.ListTrackerMappings(ctx, of.id, connector)
		l.must(err)
		out := ""
		for _, m := range ms {
			if m.Origin != domain.MappingFromScreen || m.At == nil {
				t.Fatalf("mapping: %+v", m)
			}
			out += fmt.Sprintf("%s/%s=%s(%s,%s) ", m.Kind, m.Source, m.Target, m.TargetName, m.By)
		}
		return out
	}
	set := func(kind, source, target, name, by string) {
		t.Helper()
		l.must(app.SetTrackerMapping(ctx, l.id, "jira", domain.TrackerMapping{Kind: kind, Source: source, Target: target, TargetName: name, By: by}))
	}
	set("person", "Sam@Acme.example", "acc-1", "Sam", "ada")
	set("person", "sam@acme.example", "acc-2", "Sam R.", "bob")
	set("person", "eve@acme.example", "", "", "ada")
	set("team", "Payments", "PAY", "", "ada")
	const want = "person/eve@acme.example=(,ada) person/sam@acme.example=acc-2(Sam R.,bob) team/Payments=PAY(,ada) "
	if got := read(l, "jira"); got != want {
		t.Fatalf("kept: %s", got)
	}
	if a, b := read(l, "github"), read(other, "jira"); a+b != "" {
		t.Fatalf("another tracker or tenant sees it: %q %q", a, b)
	}
	if ok, err := app.ClearTrackerMapping(ctx, other.id, "jira", "team", "Payments"); err != nil || ok {
		t.Fatalf("another tenant takes it back: %v %v", ok, err)
	}
	for _, expected := range []bool{true, false} {
		if ok, err := app.ClearTrackerMapping(ctx, l.id, "jira", "person", "SAM@acme.example"); err != nil || ok != expected {
			t.Fatalf("taken back: %v %v, expected %v", ok, err, expected)
		}
	}
	if ms, err := sys.ListTrackerMappings(ctx, l.id, "jira"); err != nil || len(ms) != 2 {
		t.Fatalf("the sweeper reads them with the system role: %v %v", ms, err)
	}
	if err := app.SetTrackerMapping(ctx, l.id, "jira", domain.TrackerMapping{Kind: "colour", Source: "a", Target: "b"}); err == nil {
		t.Fatal("the database refuses a kind that does not exist")
	}

	a, b, c, d := l.finding("a", domain.SeverityCritical), l.finding("b", domain.SeverityHigh), l.finding("c", domain.SeverityHigh), l.finding("d", domain.SeverityLow)
	l.put(a, b, c, d)
	give := func(f *domain.Finding, owner, team string) {
		t.Helper()
		got, _, err := app.GetFinding(ctx, l.id, f.ID)
		l.must(err)
		got.Owner, got.Team = owner, team
		l.must(app.UpdateFindingTriage(ctx, l.id, got, got.Version, nil))
	}
	give(a, "Sam@acme.example", "payments")
	give(b, "sam@acme.example", "payments")
	give(c, "eve@acme.example", "")
	give(d, "gone@acme.example", "old")
	got, _, err := app.GetFinding(ctx, l.id, d.ID)
	l.must(err)
	got.State = domain.StateFixed
	l.must(app.UpdateFindingTriage(ctx, l.id, got, got.Version, nil))
	for kind, want := range map[string]string{
		"person": "[{sam@acme.example 2} {eve@acme.example 1}]", "team": "[{payments 2}]", "severity": "[{high 2} {critical 1}]",
	} {
		s, err := app.TrackerSources(ctx, l.id, kind, 10)
		l.must(err)
		if fmt.Sprint(s) != want {
			t.Errorf("%s: %v, expected %s", kind, s, want)
		}
	}
	apps, err := app.TrackerSources(ctx, l.id, "application", 10)
	l.must(err)
	if len(apps) != 1 || apps[0].Open != 3 || apps[0].Value == "" {
		t.Errorf("applications: %v", apps)
	}
	if s, err := app.TrackerSources(ctx, l.id, "person", 1); err != nil || len(s) != 1 {
		t.Errorf("the limit: %v %v", s, err)
	}
	if s, err := app.TrackerSources(ctx, other.id, "person", 10); err != nil || len(s) != 0 {
		t.Errorf("another tenant: %v %v", s, err)
	}
	if _, err := app.TrackerSources(ctx, l.id, "colour", 10); err == nil {
		t.Error("a kind that does not exist")
	}
}
