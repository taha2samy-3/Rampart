package store_test

import (
	"context"
	"maps"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/compliance"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// compliance.Control.Breaks (one finding, in Go: the finding page uses it) and the SQL of ControlCounts and
// ControlDeadlines (every finding of a tenant: the compliance page uses it) must give the same answer. If they drift, the
// finding page says a finding breaks a control that the compliance page does not count, or the other way round.
func TestControlBreaks_GoAndSQLAgree_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	tn := &domain.Tenant{ID: uuid.New(), Slug: "brk-" + uuid.NewString()[:8], DisplayName: "T", CreatedAt: time.Now().UTC()}
	if err := sys.CreateTenant(ctx, tn); err != nil {
		t.Fatal(err)
	}
	seedFindings(t, ctx, appStore, tn.ID, 0)
	app, _ := appStore.LookupApplication(ctx, tn.ID, "shop")
	asset, _ := appStore.LookupAsset(ctx, tn.ID, domain.AssetRepository, "github.com/acme/shop")

	soon, late := time.Now().Add(72*time.Hour), time.Now().Add(-48*time.Hour)
	type fx struct {
		name   string
		cwes   []int
		cat    domain.FindingCategory
		family string
		rule   string
		band   domain.Severity
		state  domain.FindingState
		due    *time.Time
	}
	cases := []fx{
		{"xss high", []int{79}, domain.CategorySAST, "semgrep", "xss", domain.SeverityHigh, domain.StateOpen, &soon},
		{"xss low", []int{79}, domain.CategorySAST, "semgrep", "xss", domain.SeverityLow, domain.StateOpen, &late},
		{"sqli critical", []int{89, 564}, domain.CategorySAST, "semgrep", "sqli", domain.SeverityCritical, domain.StateAffected, &late},
		{"secret", nil, domain.CategorySecret, "gitleaks", "aws-key", domain.SeverityHigh, domain.StateOpen, nil},
		{"sca medium", nil, domain.CategorySCA, "trivy", "CVE-2021-23337", domain.SeverityMedium, domain.StateUnderInvestigation, &soon},
		{"iac rule", nil, domain.CategoryIaC, "checkov", "CKV_K8S_20", domain.SeverityMedium, domain.StateOpen, &soon},
		{"iac other", nil, domain.CategoryIaC, "checkov", "CKV_AWS_1", domain.SeverityLow, domain.StateOpen, nil},
		{"fixed xss", []int{79}, domain.CategorySAST, "semgrep", "xss", domain.SeverityHigh, domain.StateFixed, &late}, // not open: counts for nothing
	}
	var fs []*domain.Finding
	for _, c := range cases {
		f := &domain.Finding{ID: uuid.New(), TenantID: tn.ID, FindingKey: uuid.NewString(), DedupScope: "shop:main", AssetID: asset.ID, ApplicationID: app.ID, Track: "main",
			RuleScannerFamily: c.family, RuleID: c.rule, Title: c.name, Category: c.cat, Severity: c.band, ToolSeverity: string(c.band), RiskBand: c.band, CWEs: c.cwes,
			State: c.state, SLADue: c.due, FirstSeen: time.Now(), LastSeen: time.Now(), OccurrenceCount: 1, Version: 1, CreatedAt: time.Now(), UpdatedAt: time.Now()}
		fs = append(fs, f)
	}
	if err := appStore.UpsertFindings(ctx, tn.ID, fs); err != nil {
		t.Fatal(err)
	}

	controls := []compliance.Control{
		{ID: "by-cwe", CWEs: []int{79, 80}},
		{ID: "by-cwe-high", CWEs: []int{79, 89}, MinSeverity: "high"},
		{ID: "by-category", Categories: []string{"secret", "sca"}},
		{ID: "by-rule", Rules: []compliance.RuleMatch{{ScannerFamily: "checkov", RuleID: "CKV_K8S_20"}}},
		{ID: "by-rule-prefix", Rules: []compliance.RuleMatch{{ScannerFamily: "checkov", RuleID: "CKV_*"}}},
		{ID: "wrong-family", Rules: []compliance.RuleMatch{{ScannerFamily: "trivy", RuleID: "CKV_K8S_20"}}},
		{ID: "category-min-medium", Categories: []string{"iac"}, MinSeverity: "medium"},
		{ID: "nothing", CWEs: []int{1}},
		{ID: "manual", Manual: true},
	}
	var matches []store.ControlMatch
	for _, c := range controls {
		if c.Manual {
			continue
		}
		m := store.ControlMatch{ID: c.ID, CWEs: c.CWEs, Categories: c.Categories, MinSeverity: c.MinSeverity}
		for _, r := range c.Rules {
			m.Rules = append(m.Rules, store.RuleMatch{ScannerFamily: r.ScannerFamily, RuleID: r.RuleID})
		}
		matches = append(matches, m)
	}
	counts, err := appStore.ControlCounts(ctx, tn.ID, []uuid.UUID{app.ID}, matches)
	if err != nil {
		t.Fatal(err)
	}
	deadlines, err := appStore.ControlDeadlines(ctx, tn.ID, []uuid.UUID{app.ID}, matches)
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range controls {
		var wantOpen, wantOverdue, wantNone int
		var wantEarliest *time.Time
		for i, f := range fs {
			if cases[i].state != domain.StateOpen && cases[i].state != domain.StateAffected && cases[i].state != domain.StateUnderInvestigation {
				continue
			}
			if !c.Breaks(compliance.FindingFacts{CWEs: cases[i].cwes, Category: string(cases[i].cat), ScannerFamily: cases[i].family, RuleID: cases[i].rule, Band: string(cases[i].band)}) {
				continue
			}
			wantOpen++
			if f.SLADue == nil {
				wantNone++
			}
			if f.SLADue != nil {
				if f.SLADue.Before(time.Now()) {
					wantOverdue++
				}
				if wantEarliest == nil || f.SLADue.Before(*wantEarliest) {
					wantEarliest = f.SLADue
				}
			}
		}
		sqlOpen := 0
		for _, n := range counts[c.ID].Open {
			sqlOpen += n
		}
		if sqlOpen != wantOpen {
			t.Errorf("%s: SQL counts %d open findings, Go says %d", c.ID, sqlOpen, wantOpen)
		}
		d := deadlines[c.ID]
		if d.NoDeadline != wantNone {
			t.Errorf("%s: %d findings with no deadline, want %d", c.ID, d.NoDeadline, wantNone)
		}
		if d.Open != wantOpen || d.Overdue != wantOverdue {
			t.Errorf("%s: deadlines open %d overdue %d, want %d and %d", c.ID, d.Open, d.Overdue, wantOpen, wantOverdue)
		}
		if (d.Earliest == nil) != (wantEarliest == nil) || (wantEarliest != nil && d.Earliest.Sub(*wantEarliest).Abs() > time.Second) {
			t.Errorf("%s: earliest due %v, want %v", c.ID, d.Earliest, wantEarliest)
		}
	}
	// A finding that bears on several controls is one finding in the totals of the framework.
	totals, err := appStore.DistinctFindings(ctx, tn.ID, []uuid.UUID{app.ID}, matches)
	if err != nil {
		t.Fatal(err)
	}
	wantTotal, wantLate, sum := 0, 0, 0
	for i, f := range fs {
		if cases[i].state != domain.StateOpen && cases[i].state != domain.StateAffected && cases[i].state != domain.StateUnderInvestigation {
			continue
		}
		hits := 0
		for _, c := range controls {
			if !c.Manual && c.Breaks(compliance.FindingFacts{CWEs: cases[i].cwes, Category: string(cases[i].cat), ScannerFamily: cases[i].family, RuleID: cases[i].rule, Band: string(cases[i].band)}) {
				hits++
			}
		}
		if hits > 0 {
			wantTotal++
			if f.SLADue != nil && f.SLADue.Before(time.Now()) {
				wantLate++
			}
		}
	}
	for _, d := range deadlines {
		sum += d.Open
	}
	if totals.Open != wantTotal || totals.Overdue != wantLate || sum <= totals.Open {
		t.Errorf("distinct findings %+v, want open %d overdue %d (and fewer than the %d counted per control)", totals, wantTotal, wantLate, sum)
	}
	// A control with nothing against it has no deadline, and the manual control is not counted at all.
	if d := deadlines["nothing"]; d.Open != 0 || d.Earliest != nil {
		t.Errorf("nothing: %+v", d)
	}
	if (compliance.Control{ID: "m", Manual: true, CWEs: []int{79}}).Breaks(compliance.FindingFacts{CWEs: []int{79}}) {
		t.Error("a manual control is broken by no finding")
	}
}

// ControlsByApplication (a security report) reads for many applications at once what ControlCounts and ControlDeadlines (the pages) read for
// one. The three must agree, or the report and the page of an application say different things.
func TestControlsByApplication_AgreesWithThePages_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	soon, late := time.Now().Add(72*time.Hour).UTC().Truncate(time.Second), time.Now().Add(-48*time.Hour).UTC().Truncate(time.Second)
	// seed makes a tenant with two applications, shop and till. Each finding is there n times, so that some look the same to a control.
	seed := func(slug string) (tenant uuid.UUID, apps []uuid.UUID) {
		tenant = newTenant(t, ctx, sys, slug)
		for _, name := range []string{"shop", "till"} {
			app := &domain.Application{ID: uuid.New(), TenantID: tenant, Slug: name, Name: name, CreatedAt: time.Now()}
			asset := &domain.Asset{ID: uuid.New(), TenantID: tenant, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/" + name, Active: true, FirstSeen: time.Now(), LastSeen: time.Now()}
			if err := appStore.CreateApplication(ctx, app); err != nil {
				t.Fatal(err)
			}
			if err := appStore.CreateAsset(ctx, asset); err != nil {
				t.Fatal(err)
			}
			apps = append(apps, app.ID)
			var fs []*domain.Finding
			add := func(n int, cat domain.FindingCategory, family, rule string, band domain.Severity, state domain.FindingState, due *time.Time, cwes ...int) {
				for range n {
					fs = append(fs, &domain.Finding{ID: uuid.New(), TenantID: tenant, FindingKey: uuid.NewString(), DedupScope: name + ":main", AssetID: asset.ID, ApplicationID: app.ID, Track: "main",
						RuleScannerFamily: family, RuleID: rule, Title: rule, Category: cat, Severity: band, ToolSeverity: string(band), RiskBand: band, CWEs: cwes, State: state, SLADue: due,
						FirstSeen: time.Now(), LastSeen: time.Now(), OccurrenceCount: 1, Version: 1, CreatedAt: time.Now(), UpdatedAt: time.Now()})
				}
			}
			add(3, domain.CategorySAST, "semgrep", "xss", domain.SeverityHigh, domain.StateOpen, &soon, 79)
			add(1, domain.CategorySAST, "semgrep", "xss", domain.SeverityHigh, domain.StateAffected, nil, 79)
			add(2, domain.CategorySAST, "semgrep", "xss", domain.SeverityLow, domain.StateUnderInvestigation, &late, 79)
			add(1, domain.CategorySAST, "semgrep", "xss", "", domain.StateOpen, nil, 79) // not scored yet
			add(2, domain.CategorySAST, "semgrep", "xss", domain.SeverityHigh, domain.StateRiskAccepted, &late, 79)
			add(4, domain.CategorySAST, "semgrep", "xss", domain.SeverityHigh, domain.StateFixed, &late, 79)
			if name == "till" {
				add(5, domain.CategorySAST, "semgrep", "sqli", domain.SeverityCritical, domain.StateOpen, &late, 89, 79) // both CWEs, counted once
				add(1, domain.CategoryIaC, "checkov", "CKV_K8S_20", domain.SeverityMedium, domain.StateOpen, &soon)
				add(1, domain.CategorySecret, "gitleaks", "aws-key", domain.SeverityHigh, domain.StateRiskAccepted, nil)
			}
			if err := appStore.UpsertFindings(ctx, tenant, fs); err != nil {
				t.Fatal(err)
			}
		}
		return tenant, apps
	}
	tenant, apps := seed("by-app")
	other, others := seed("by-app-other")

	controls := []store.ControlMatch{{ID: "xss", CWEs: []int{79, 89}}, {ID: "xss-high", CWEs: []int{79}, MinSeverity: "high"}, {ID: "secret", Categories: []string{"secret"}},
		{ID: "rule", Rules: []store.RuleMatch{{ScannerFamily: "checkov", RuleID: "CKV_*"}}}, {ID: "nothing", CWEs: []int{1}}}
	got, err := appStore.ControlsByApplication(ctx, tenant, apps, controls)
	if err != nil || len(got) != 2 {
		t.Fatalf("%d applications, %v", len(got), err)
	}
	for i, app := range apps {
		counts, err := appStore.ControlCounts(ctx, tenant, []uuid.UUID{app}, controls)
		if err != nil {
			t.Fatal(err)
		}
		deadlines, err := appStore.ControlDeadlines(ctx, tenant, []uuid.UUID{app}, controls)
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range controls {
			r, page, due := got[app][c.ID], counts[c.ID], deadlines[c.ID]
			if !maps.Equal(r.Count.Open, page.Open) || r.Count.Accepted != page.Accepted {
				t.Errorf("application %d, %s: %+v, and the page has %+v", i, c.ID, r.Count, page)
			}
			if d := r.Deadline; d.Open != due.Open || d.Overdue != due.Overdue || d.NoDeadline != due.NoDeadline || (d.Earliest == nil) != (due.Earliest == nil) || d.Earliest != nil && !d.Earliest.Equal(*due.Earliest) {
				t.Errorf("application %d, %s: deadlines %+v, and the page has %+v", i, c.ID, d, due)
			}
		}
	}
	// They could agree and both be wrong.
	if r := got[apps[0]]["xss"]; r.Count.Open["high"] != 4 || r.Count.Open["low"] != 3 || r.Count.Accepted != 2 || r.Deadline.Open != 7 || r.Deadline.Overdue != 2 || r.Deadline.NoDeadline != 2 || !r.Deadline.Earliest.Equal(late) {
		t.Errorf("shop %+v", r)
	}
	if r := got[apps[1]]["xss"]; r.Count.Open["critical"] != 5 || r.Deadline.Open != 12 {
		t.Errorf("till %+v", r)
	}
	if _, ok := got[apps[0]]["nothing"]; ok || len(got[apps[0]]) != 2 {
		t.Errorf("controls that nothing bears on: %+v", got[apps[0]])
	}
	// One tenant never sees what another has, also not by the id of its application.
	if got, err := appStore.ControlsByApplication(ctx, tenant, others, controls); err != nil || len(got) != 0 {
		t.Errorf("the applications of another tenant: %+v, %v", got, err)
	}
	if got, err := appStore.ControlsByApplication(ctx, other, others[:1], controls); err != nil || len(got) != 1 {
		t.Errorf("one of the other's: %d applications, %v", len(got), err)
	}
}
