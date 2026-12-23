package store_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"sigs.k8s.io/yaml"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/config/presets"
	"rampart/internal/domain"
	"rampart/internal/risk"
)

// D239, on PostgreSQL: what CISA answered about a CVE, whether the application is exposed, and the policy decide when it is due. Each of
// them changes, and the finding follows.
func TestDecisions_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := context.Background()
	cve := fmt.Sprintf("CVE-2098-%d", 100000+uuid.New().ID()%800000)
	sql := func(q string, args ...any) {
		t.Helper()
		if _, err := h.sys.Pool().Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	answer := func(automatable, impact string) {
		t.Helper()
		sql(`INSERT INTO vulnerability (id, ssvc) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO UPDATE SET ssvc = EXCLUDED.ssvc`, cve,
			`{"id":"`+cve+`","role":"CISA Coordinator","options":[{"Exploitation":"none"},{"Automatable":"`+automatable+`"},{"Technical Impact":"`+impact+`"}],"version":"2.0.3"}`)
	}
	t.Cleanup(func() { _, _ = h.sys.Pool().Exec(context.Background(), `DELETE FROM vulnerability WHERE id = $1`, cve) })
	answer("yes", "total")
	rules := map[string]string{cve: "9.8", "rule.a": "9.8"}
	ingestRules(t, h, rules, "main")
	ids := findingIDs(t, h)
	sql(`UPDATE finding SET vulnerability_id = $2 WHERE id = $1`, ids[cve], cve)
	app := mustFinding(t, h, ids[cve]).ApplicationID
	exposed := func(v bool) { t.Helper(); sql(`UPDATE application SET internet_facing = $2 WHERE id = $1`, app, v) }
	exposed(true)

	raw, err := presets.GetPreset("clusterslapolicy-cisa-bod-26-04")
	if err != nil {
		t.Fatal(err)
	}
	var obj struct {
		Spec json.RawMessage `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	if _, err := risk.ParseSLAPolicy(obj.Spec); err != nil {
		t.Fatal(err)
	}
	if err := h.sys.SaveSLAPolicy(ctx, h.tenant, apply.PolicyObject{Namespace: "team", Name: "default", Spec: obj.Spec, Generation: 1}); err != nil {
		t.Fatal(err)
	}
	viewer := h.tokenFor(auth.RoleViewer, "vera@acme.example")
	type row struct {
		Finding domain.Finding      `json:"finding"`
		Risk    risk.ScoreBreakdown `json:"risk"`
		Due     *time.Time          `json:"sla_due_date"`
	}
	read := func(id uuid.UUID) row {
		t.Helper()
		var r row
		code, b := h.callAs(viewer, "GET", "/api/v1/findings/"+id.String(), nil, nil)
		if code != http.StatusOK || json.Unmarshal(b, &r) != nil {
			t.Fatalf("%d %s", code, b)
		}
		return r
	}
	want := func(what, name string, days int) {
		t.Helper()
		if _, err := h.scorer.RecomputeSLA(ctx, h.tenant); err != nil {
			t.Fatal(err)
		}
		r := read(ids[cve])
		if r.Finding.Decision != name || r.Risk.Decision == nil || r.Risk.Decision.Name != name || r.Risk.Decision.Title == "" {
			t.Fatalf("%s: stored %q, explained %+v, not %q", what, r.Finding.Decision, r.Risk.Decision, name)
		}
		switch {
		case days == 0:
			if r.Finding.SLADue != nil || r.Due != nil {
				t.Errorf("%s: it has a deadline: %v %v", what, r.Finding.SLADue, r.Due)
			}
		case r.Due == nil || !r.Due.Equal(r.Finding.SLAStart.AddDate(0, 0, days)):
			t.Errorf("%s: due %v, not %d days after %v", what, r.Due, days, r.Finding.SLAStart)
		}
	}
	want("exposed, can be automated, total control", "3-days", 3)
	if r := read(ids["rule.a"]); r.Finding.Decision != "" || r.Risk.Decision != nil || r.Due == nil {
		t.Errorf("a finding without a CVE keeps the matrix: %q %+v %v", r.Finding.Decision, r.Risk.Decision, r.Due)
	}
	for q, n := range map[string]string{"decision:3-days": cve, "decision:none": "rule.a", "-decision:3-days": "rule.a", "decision:3-days,none": cve + " rule.a", "decision:act": ""} {
		code, b := h.callAs(viewer, "GET", "/api/v1/findings?q="+url.QueryEscape(q), nil, nil)
		var list struct{ Items []row }
		if code != http.StatusOK || json.Unmarshal(b, &list) != nil {
			t.Fatalf("%s: %d %s", q, code, b)
		}
		got := map[string]bool{}
		for _, r := range list.Items {
			got[r.Finding.RuleID] = true
		}
		if w := strings.Fields(n); len(got) != len(w) || len(w) > 0 && !got[w[0]] || len(w) > 1 && !got[w[1]] {
			t.Errorf("%s finds %v, not %q", q, got, n)
		}
	}
	code, b := h.callAs(viewer, "GET", "/api/v1/scoring", nil, nil)
	if code != http.StatusOK || !strings.Contains(string(b), `"name":"3-days-forensic"`) || !strings.Contains(string(b), `vuln.id.startsWith`) {
		t.Errorf("the table is not explained: %d %.300s", code, b)
	}

	// Somebody works on it: the decision stays with it.
	if code, b := h.callAs(h.tokenFor(auth.RoleTriager, "sara@acme.example"), "PATCH", "/api/v1/findings/"+ids[cve].String(), map[string]any{"state": "under_investigation"}, nil); code != http.StatusOK {
		t.Fatalf("%d %s", code, b)
	}
	if r := read(ids[cve]); r.Finding.Decision != "3-days" {
		t.Errorf("after a change of its state: %q", r.Finding.Decision)
	}

	exposed(false)
	want("not exposed any more", "60-days", 60)
	answer("no", "total")
	want("cannot be automated either", "next-upgrade", 0)
	exposed(true)
	ingestRules(t, h, map[string]string{cve: "7.5", "rule.a": "9.8"}, "main") // a scan that says something new decides again by itself
	if got := mustFinding(t, h, ids[cve]).Decision; got == "next-upgrade" {
		t.Errorf("the scan kept the old decision %q", got)
	}
	exposed(false)
	sql(`UPDATE finding SET vulnerability_id = $2 WHERE id = $1`, ids[cve], cve)
	want("after another scan", "next-upgrade", 0)
	if n, err := h.scorer.MarkBreaches(ctx, h.tenant, time.Now().AddDate(1, 0, 0)); err != nil || n != 1 {
		t.Errorf("a year later %d are late, not only the one with a deadline: %v", n, err)
	}
	sql(`UPDATE vulnerability SET kev_date_added = now() WHERE id = $1`, cve)
	want("CISA adds it to the catalog", "14-days", 14)

	// A deadline that has passed is not given back, also when the new decision has none.
	sql(`UPDATE finding SET sla_start = now() - interval '40 days' WHERE id = $1`, ids[cve])
	if _, err := h.scorer.RecomputeSLA(ctx, h.tenant); err != nil {
		t.Fatal(err)
	}
	if n, err := h.scorer.MarkBreaches(ctx, h.tenant, time.Now()); err != nil || n != 1 {
		t.Fatalf("%d breached: %v", n, err)
	}
	late := read(ids[cve]).Due
	sql(`UPDATE vulnerability SET kev_date_added = NULL WHERE id = $1`, cve)
	if _, err := h.scorer.RecomputeSLA(ctx, h.tenant); err != nil {
		t.Fatal(err)
	}
	if r := read(ids[cve]); r.Finding.Decision != "next-upgrade" || r.Due == nil || !r.Due.Equal(*late) {
		t.Errorf("a breach was taken back: %q %v, not %v", r.Finding.Decision, r.Due, late)
	}

	if err := h.sys.DeleteSLAPolicy(ctx, h.tenant, "team", "default"); err != nil {
		t.Fatal(err)
	}
	if _, err := h.scorer.RecomputeSLA(ctx, h.tenant); err != nil {
		t.Fatal(err)
	}
	if r := read(ids[cve]); r.Finding.Decision != "" || r.Risk.Decision != nil {
		t.Errorf("the policy is gone, and its decision is not: %q %+v", r.Finding.Decision, r.Risk.Decision)
	}
}
