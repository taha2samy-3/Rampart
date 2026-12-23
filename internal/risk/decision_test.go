package risk_test

import (
	"encoding/csv"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/yaml"

	"rampart/internal/config/presets"
	"rampart/internal/domain"
	"rampart/internal/risk"
)

func preset(t *testing.T, name string) risk.SLA {
	t.Helper()
	raw, err := presets.GetPreset(name)
	if err != nil {
		t.Fatal(err)
	}
	shipped, err := os.ReadFile("../../deploy/presets/" + name + ".yaml")
	if err != nil || string(shipped) != string(raw) {
		t.Fatalf("%s: the embedded copy is not the one in deploy/presets: %v", name, err)
	}
	var obj struct {
		Spec json.RawMessage `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &obj); err != nil {
		t.Fatal(err)
	}
	p, err := risk.ParseSLAPolicy(obj.Spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// table reads a decision table as CERT/CC publishes it (github.com/CERTCC/SSVC, data/csv/cisa).
func table(t *testing.T, name string, rows int) [][]string {
	t.Helper()
	f, err := os.Open("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	all, err := csv.NewReader(f).ReadAll()
	if err != nil || len(all) != rows+1 {
		t.Fatalf("%s: %d rows: %v", name, len(all)-1, err)
	}
	return all[1:]
}

func decide(t *testing.T, p risk.SLA, in risk.Input) *risk.Decision {
	t.Helper()
	d, err := p.Decide(in)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// D239: the policy gives what the published table of BOD 26-04 gives, in every one of its rows.
func TestDecisions_BOD2604(t *testing.T) {
	p := preset(t, "clusterslapolicy-cisa-bod-26-04")
	want := map[string]risk.Decision{
		"3 days & forensic investigation": {Name: "3-days-forensic", Days: 3}, "3 days": {Name: "3-days", Days: 3}, "14 days": {Name: "14-days", Days: 14},
		"60 days": {Name: "60-days", Days: 60}, "fix on system upgrade": {Name: "next-upgrade", NoDeadline: true},
	}
	for _, r := range table(t, "cisa_bod_26_04_1_0_0.csv", 16) {
		in := risk.Input{Vuln: risk.VulnInput{ID: "CVE-2026-1", KEV: r[1] == "yes", Automatable: r[3], TechnicalImpact: r[4]}, App: risk.AppInput{InternetFacing: r[2] == "yes"}}
		got, w := decide(t, p, in), want[r[5]]
		if got == nil || got.Name != w.Name || got.Days != w.Days || got.NoDeadline != w.NoDeadline || got.Title == "" || got.Reason == "" {
			t.Errorf("row %v: %+v", r, got)
		}
	}
	// Not answered yet: CISA treats automatable as no and the impact as total.
	if d := decide(t, p, risk.Input{Vuln: risk.VulnInput{ID: "CVE-2026-1"}, App: risk.AppInput{InternetFacing: true}}); d.Name != "14-days" {
		t.Errorf("exposed and not answered: %+v", d)
	}
	if d := decide(t, p, risk.Input{Vuln: risk.VulnInput{ID: "CVE-2026-1"}}); d.Name != "next-upgrade" {
		t.Errorf("not exposed and not answered: %+v", d)
	}
	for _, id := range []string{"", "GHSA-aaaa-bbbb-cccc"} { // the directive is about CVEs
		if d := decide(t, p, risk.Input{Vuln: risk.VulnInput{ID: id, KEV: true}}); d != nil {
			t.Errorf("%q: %+v", id, d)
		}
	}
	if !p.KEVDueDate {
		t.Error("CISA's own date is not kept")
	}
}

// D239: the same for CISA's Act, Attend, Track* and Track.
func TestDecisions_CISALevels(t *testing.T) {
	p := preset(t, "clusterslapolicy-cisa-ssvc")
	want := map[string]string{"act": "act", "attend": "attend", "track*": "track-closely", "track": "track"}
	mission := map[string][]string{"low": {"low", "", "unknown"}, "medium": {"medium"}, "high": {"high", "critical"}}
	for _, r := range table(t, "cisa_coordinator_2_0_3.csv", 36) {
		vulns := map[string][]risk.VulnInput{"none": {{}}, "public poc": {{ExploitMaturity: "poc"}, {ExploitMaturity: "weaponized"}}, "active": {{KEV: true}, {Exploited: true}, {KEV: true, ExploitMaturity: "poc"}}}[r[1]]
		for _, v := range vulns {
			v.ID, v.Automatable, v.TechnicalImpact = "CVE-2026-1", r[2], r[3]
			for _, c := range mission[r[4]] {
				if got := decide(t, p, risk.Input{Vuln: v, App: risk.AppInput{Criticality: c}}); got == nil || got.Name != want[r[5]] || got.Days != 0 || got.NoDeadline {
					t.Errorf("row %v, %+v, %q: %+v", r, v, c, got)
				}
			}
		}
	}
	if d := decide(t, p, risk.Input{App: risk.AppInput{Criticality: "critical"}}); d != nil {
		t.Errorf("a finding that is not a known vulnerability: %+v", d)
	}
}

func TestDecisions_Refused(t *testing.T) {
	for name, tc := range map[string]struct{ spec, want string }{
		"no rows":             {`{"decisions":{"table":[]}}`, "from 1 to 40"},
		"too many":            {`{"decisions":{"table":[` + strings.TrimSuffix(strings.Repeat(`{"name":"a","when":"true"},`, 41), ",") + `]}}`, "from 1 to 40"},
		"a bad name":          {`{"decisions":{"table":[{"name":"Act now","when":"true"}]}}`, "lower-case"},
		"no condition":        {`{"decisions":{"table":[{"name":"act"}]}}`, "when is missing"},
		"days twice":          {`{"decisions":{"table":[{"name":"act","when":"true","days":3,"noDeadline":true}]}}`, "exclude each other"},
		"negative days":       {`{"decisions":{"table":[{"name":"act","when":"true","days":-1}]}}`, "not between"},
		"too long":            {`{"decisions":{"table":[{"name":"act","when":"true","days":3651}]}}`, "not between"},
		"a misspelt key":      {`{"decisions":{"table":[{"name":"act","when":"true","day":3}]}}`, "day"},
		"a misspelt field":    {`{"decisions":{"table":[{"name":"act","when":"vuln.automatic == \"yes\""}]}}`, "table act: when"},
		"not a yes or no":     {`{"decisions":{"table":[{"name":"act","when":"vuln.epss"}]}}`, "true or false"},
		"a number":            {`{"decisions":{"table":[{"name":"act","when":"1 + 1"}]}}`, "true or false"},
		"whose, misspelt":     {`{"decisions":{"when":"vuln.nr != \"\"","table":[{"name":"act","when":"true"}]}}`, "decisions.when"},
		"a very long title":   {`{"decisions":{"table":[{"name":"act","when":"true","title":"` + strings.Repeat("x", 81) + `"}]}}`, "80 characters"},
		"not a table":         {`{"decisions":[]}`, "decisions"},
		"the matrix is wrong": {`{"matrix":{"x":{}},"decisions":{"table":[{"name":"act","when":"true"}]}}`, "matrix"},
	} {
		if _, err := risk.ParseSLAPolicy([]byte(tc.spec)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, spec := range []string{``, `{}`, `{"decisions":null}`} {
		if p, err := risk.ParseSLAPolicy([]byte(spec)); err != nil || p.Decisions != nil || p.Days(domain.SeverityCritical, "critical") != 3 {
			t.Errorf("%q: %+v %v", spec, p, err)
		} else if d := decide(t, p, risk.Input{}); d != nil {
			t.Errorf("a decision without a table: %+v", d)
		}
	}
}

// A condition that fails on one finding decides nothing: the next row would be less urgent than the truth.
func TestDecisions_AConditionThatFails(t *testing.T) {
	p, err := risk.ParseSLAPolicy([]byte(`{"decisions":{"table":[{"name":"act","when":"app.data_classification.size() == 0 || app.data_classification[0] == \"pii\"","days":1},{"name":"rest","when":"true","days":90}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if d := decide(t, p, risk.Input{App: risk.AppInput{DataClassification: []string{"pci"}}}); d == nil || d.Name != "rest" {
		t.Fatalf("%+v", d)
	}
	p, err = risk.ParseSLAPolicy([]byte(`{"decisions":{"table":[{"name":"act","when":"app.data_classification[0] == \"pii\"","days":1},{"name":"rest","when":"true","days":90}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	if d, err := p.Decide(risk.Input{}); err == nil || d != nil || !strings.Contains(err.Error(), "act") {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestDecisions_Deadline(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	day := func(n int) *time.Time { v := start.AddDate(0, 0, n); return &v }
	soon, late := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC), time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	endOf := func(d time.Time) *time.Time { v := d.Add(24 * time.Hour); return &v }
	p, err := risk.ParseSLAPolicy([]byte(`{"caps":{"maxDays":10}}`))
	if err != nil {
		t.Fatal(err)
	}
	off := p
	off.KEVDueDate = false
	for name, tc := range map[string]struct {
		p    risk.SLA
		d    *risk.Decision
		kev  *time.Time
		want *time.Time
	}{
		"no decision: the matrix":           {p, nil, nil, day(3)},
		"a decision without days":           {p, &risk.Decision{Name: "act"}, nil, day(3)},
		"its days, longer than maxDays too": {p, &risk.Decision{Days: 60}, nil, day(60)},
		"no deadline":                       {p, &risk.Decision{NoDeadline: true}, nil, nil},
		"CISA's date is earlier":            {p, &risk.Decision{Days: 14}, &soon, endOf(soon)},
		"CISA's date is later":              {p, &risk.Decision{Days: 14}, &late, day(14)},
		"no deadline, and CISA has one":     {p, &risk.Decision{NoDeadline: true}, &late, endOf(late)},
		"CISA's date is not kept to":        {off, &risk.Decision{NoDeadline: true}, &soon, nil},
		"the matrix and CISA's date":        {p, nil, &soon, endOf(soon)},
	} {
		got := tc.p.DueOf(tc.d, domain.SeverityCritical, "critical", start, tc.kev)
		if (got == nil) != (tc.want == nil) || got != nil && !got.Equal(*tc.want) {
			t.Errorf("%s: %v, not %v", name, got, tc.want)
		}
	}
}
