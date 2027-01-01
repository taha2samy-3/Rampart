package compliance

import (
	"rampart/internal/query/grammar"
	"strings"
	"testing"
)

func TestFrameworksLoadAndAreWellFormed(t *testing.T) {
	fs, err := All()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"owasp-top10-2021": 10, "owasp-top10-2025": 10, "cwe-top25": 25, "owasp-asvs-4.0.3": 14, "cis-kubernetes-2.0": 131}
	got := map[string]bool{}
	for _, f := range fs {
		got[f.ID] = true
		if n, ok := want[f.ID]; ok && len(f.Controls) != n {
			t.Errorf("%s has %d controls, want %d", f.ID, len(f.Controls), n)
		}
		if f.Source == "" || f.Version == "" {
			t.Errorf("%s: a framework says where it comes from and which version", f.ID)
		}
	}
	for _, id := range []string{"owasp-top10-2021", "owasp-top10-2025", "owasp-asvs-4.0.3", "cwe-top25", "pci-dss-4.0.1-req6", "iso27001-2022-a8", "nist-ssdf-1.1", "cis-kubernetes-2.0", "slsa-build-1.2"} {
		if !got[id] {
			t.Errorf("framework %s is missing", id)
		}
	}
	// A weakness belongs where OWASP says: injection and cross-site scripting are A03, SSRF is A10.
	o, _ := Get("owasp-top10-2021")
	has := func(ctl string, cwe int) bool {
		for _, c := range o.Controls {
			if c.ID == ctl {
				for _, n := range c.CWEs {
					if n == cwe {
						return true
					}
				}
			}
		}
		return false
	}
	if !has("A03:2021", 89) || !has("A03:2021", 79) || !has("A10:2021", 918) {
		t.Fatal("the OWASP mapping lost CWE-89, CWE-79 or CWE-918")
	}
}

func TestStatusRule(t *testing.T) {
	none := map[string]bool{}
	sast := Control{ID: "x", Name: "x", Categories: []string{"sast"}}
	if sast.Assessed(map[string]bool{"sca": true}, none) || !sast.Assessed(map[string]bool{"sast": true}, none) {
		t.Fatal("a control is assessed by the kinds of scan it names")
	}
	// D102: a weakness in the application's own code is found by a code scan; a dependency or image scan alone does
	// not assess an injection control.
	byCWE := Control{ID: "y", Name: "y", CWEs: []int{89}}
	if !byCWE.Assessed(map[string]bool{"dast": true}, none) || byCWE.Assessed(map[string]bool{"sca": true, "container": true}, none) {
		t.Fatal("a control matched by weakness needs a code scan (SAST or DAST)")
	}
	withEvidence := Control{ID: "z", Name: "z", CWEs: []int{89}, Evidence: []string{"sca"}}
	if !withEvidence.Assessed(map[string]bool{"sca": true}, none) {
		t.Fatal("evidence named by the control replaces the default")
	}
	byRule := Control{ID: "r", Name: "r", Rules: []RuleMatch{{ScannerFamily: "semgrep", RuleID: "python.*"}}}
	if byRule.Assessed(map[string]bool{"sast": true}, none) || !byRule.Assessed(none, map[string]bool{"semgrep": true}) {
		t.Fatal("a control matched by rules is assessed by its rules' scanner")
	}
	if q, exact := byCWE.Query(); q != "cwe:89 state:open,under_investigation,affected" || !exact {
		t.Fatalf("query: %q %v", q, exact)
	}
	if q, exact := sast.Query(); q != "category:sast state:open,under_investigation,affected" || !exact {
		t.Fatalf("query: %q %v", q, exact)
	}
	mixed := Control{ID: "m", Name: "m", CWEs: []int{89}, Categories: []string{"secret"}}
	if _, exact := mixed.Query(); exact {
		t.Fatal("a control matched two ways cannot be listed by one filter, and must say so")
	}
	if _, exact := byRule.Query(); exact {
		t.Fatal("a wildcard rule cannot be listed exactly")
	}
}

// D102: a clean run is recorded under its parser's id; it still counts for the parser's categories, and a family
// nothing knows takes what the tenant says about it.
func TestCategoriesOf(t *testing.T) {
	if c := CategoriesOf("cluster:semgrep", nil); len(c) == 0 || c[0] != "sast" {
		t.Fatalf("cluster:semgrep: %v", c)
	}
	if c := CategoriesOf("cluster:dependencycheck", nil); len(c) != 1 || c[0] != "sca" {
		t.Fatalf("cluster:dependencycheck: %v", c)
	}
	if c := CategoriesOf("codeql", nil); len(c) != 1 || c[0] != "sast" {
		t.Fatalf("codeql: %v", c)
	}
	if c := CategoriesOf("generic:acme", map[string][]string{"generic:acme": {"dast"}}); len(c) != 1 || c[0] != "dast" {
		t.Fatalf("an unknown family takes the tenant's categories: %v", c)
	}
	if c := CategoriesOf("sarif:unknown", nil); len(c) != 0 {
		t.Fatalf("a family nothing knows evidences nothing: %v", c)
	}
}

// D102: a framework resource is checked strictly, and every refusal names the control and what to do.
func TestParseFrameworkSpec(t *testing.T) {
	good := `{"displayName":"ACME policy","version":"2026.1","appliesTo":{"complianceScope":"pci"},"controls":[
	  {"id":"SC-1","name":"No hard-coded credentials","match":{"categories":["secret"]}},
	  {"id":"SC-2","name":"No critical or high injection","match":{"cwes":[89,79],"minSeverity":"high"},"evidence":{"categories":["sast","dast"]}},
	  {"id":"SC-3","name":"Threat model each release","manual":true},
	  {"id":"SC-4","name":"No eval","match":{"rules":[{"scannerFamily":"semgrep","ruleId":"python.lang.security.audit.eval*"}]}}]}`
	spec, err := ParseFrameworkSpec([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	f := spec.Framework("acme", "tenant")
	if f.Scope != "pci" || len(f.Controls) != 4 || !f.Controls[2].Manual || f.Controls[1].MinSeverity != "high" || f.Window() != DefaultWindowDays {
		t.Fatalf("framework: %+v", f)
	}
	for name, raw := range map[string]string{
		"misspelled field":  `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a","match":{"categories":["sast"]}}],"evidenceWindow":3}`,
		"no version":        `{"displayName":"x","controls":[{"id":"a","name":"a","match":{"categories":["sast"]}}]}`,
		"no controls":       `{"displayName":"x","version":"1","controls":[]}`,
		"matches nothing":   `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a"}]}`,
		"unknown category":  `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a","match":{"categories":["sasst"]}}]}`,
		"repeated id":       `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a","manual":true},{"id":"a","name":"b","manual":true}]}`,
		"manual with match": `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a","manual":true,"match":{"categories":["sast"]}}]}`,
		"bad severity":      `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a","match":{"cwes":[89],"minSeverity":"severe"}}]}`,
		"wildcard mid-rule": `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a","match":{"rules":[{"scannerFamily":"semgrep","ruleId":"a*b"}]}}]}`,
		"window too long":   `{"displayName":"x","version":"1","evidenceWindowDays":400,"controls":[{"id":"a","name":"a","manual":true}]}`,
		"scope upper case":  `{"displayName":"x","version":"1","appliesTo":{"complianceScope":"PCI"},"controls":[{"id":"a","name":"a","manual":true}]}`,
		"empty evidence":    `{"displayName":"x","version":"1","controls":[{"id":"a","name":"a","match":{"cwes":[89]},"evidence":{}}]}`,
	} {
		if _, err := ParseFrameworkSpec([]byte(raw)); err == nil {
			t.Errorf("%s: want a refusal", name)
		}
	}
}

// The 2025 list as OWASP's category pages print it (D58): the counts each page states, weaknesses where 2025 moved
// them (SSRF into broken access control, XXE into misconfiguration, a new category for exceptional conditions),
// the A03 correction, and the newer version listed first.
func TestOWASP2025(t *testing.T) {
	o, ok := Get("owasp-top10-2025")
	if !ok {
		t.Fatal("owasp-top10-2025 is missing")
	}
	want := map[string]int{"A01:2025": 40, "A02:2025": 16, "A03:2025": 6, "A04:2025": 32, "A05:2025": 37,
		"A06:2025": 39, "A07:2025": 36, "A08:2025": 14, "A09:2025": 5, "A10:2025": 24}
	has := map[string]map[int]bool{}
	for _, c := range o.Controls {
		if len(c.CWEs) != want[c.ID] {
			t.Errorf("%s maps %d weaknesses, the OWASP page says %d", c.ID, len(c.CWEs), want[c.ID])
		}
		has[c.ID] = map[int]bool{}
		for _, n := range c.CWEs {
			has[c.ID][n] = true
		}
	}
	for ctl, cwe := range map[string]int{"A01:2025": 918, "A02:2025": 611, "A05:2025": 89, "A10:2025": 703, "A03:2025": 477} {
		if !has[ctl][cwe] {
			t.Errorf("CWE-%d should be under %s", cwe, ctl)
		}
	}
	if has["A03:2025"][447] {
		t.Error("CWE-447 is the page's typo for CWE-477")
	}
	fs, _ := All()
	var order []string
	for _, f := range fs {
		if f.Name == "OWASP Top 10" {
			order = append(order, f.Version)
		}
	}
	if len(order) != 2 || order[0] != "2025" {
		t.Errorf("the newer OWASP list should come first: %v", order)
	}
}

func TestFrameworkSpec_LogoURL(t *testing.T) {
	doc := func(logo string) []byte {
		return []byte(`{"displayName":"Acme","version":"1","logoUrl":"` + logo + `","controls":[{"id":"A-1","name":"x","manual":true}]}`)
	}
	for _, ok := range []string{"", "https://logos.acme.example/mark.svg", "https://cdn.example.com/a/b.png?v=2"} {
		spec, err := ParseFrameworkSpec(doc(ok))
		if err != nil {
			t.Errorf("%q must be accepted: %v", ok, err)
			continue
		}
		if f := spec.Framework("acme", "tenant"); f.LogoURL != ok {
			t.Errorf("the framework must carry the address to the server: %q", f.LogoURL)
		}
	}
	long := "https://example.com/" + strings.Repeat("a", 2100)
	for _, bad := range []string{"http://logos.acme.example/mark.png", "ftp://x/y.png", "data:image/png;base64,AAAA", "//logos.acme.example/m.png", "javascript:alert(1)", "https://user:pw@logos.acme.example/m.png", "https:///m.png", long} {
		if _, err := ParseFrameworkSpec(doc(bad)); err == nil || !strings.Contains(err.Error(), "logoUrl") {
			t.Errorf("%q must be refused, naming logoUrl: %v", bad[:min(len(bad), 30)], err)
		}
	}
	// A built-in framework has no logoUrl: the screen draws its mark.
	all, err := All()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range all {
		if f.LogoURL != "" {
			t.Errorf("built-in %s must not point at another site", f.ID)
		}
	}
}

// D192: the CIS Kubernetes Benchmark comes from kube-bench's cis-2.0 checks (hack/compliance/cis_kubebench.py). Each
// check kube-bench tests is broken by the kube-bench finding with its id, and only that one; each check it cannot
// test is attested by a person.
func TestCISKubernetesFromKubeBench(t *testing.T) {
	f, ok := Get("cis-kubernetes-2.0")
	if !ok {
		t.Fatal("cis-kubernetes-2.0 is missing")
	}
	if f.Kind != "rule" || f.Version != "2.0" || !strings.Contains(f.Source, "kube-bench/tree/v0.17.0/cfg/cis-2.0") {
		t.Errorf("framework header: kind %q version %q source %q", f.Kind, f.Version, f.Source)
	}
	byID := map[string]Control{}
	manual := 0
	for _, c := range f.Controls {
		byID[c.ID] = c
		switch {
		case c.Manual:
			manual++
			if len(c.Rules) != 0 || len(c.CWEs) != 0 || len(c.Categories) != 0 {
				t.Errorf("%s: a manual control matches nothing", c.ID)
			}
		case len(c.Rules) != 1 || c.Rules[0] != (RuleMatch{ScannerFamily: "kube-bench", RuleID: c.ID}):
			t.Errorf("%s: rules %v, want the kube-bench rule of the same id", c.ID, c.Rules)
		}
		if strings.HasSuffix(c.Name, " ") || strings.Contains(c.Name, "\n") || c.Name == "" {
			t.Errorf("%s: name %q", c.ID, c.Name)
		}
	}
	if manual != 28 {
		t.Errorf("%d manual controls, want the 28 kube-bench marks manual", manual)
	}
	// two checks read from kube-bench's cis-2.0 files at v0.17.0
	if c := byID["1.1.1"]; c.Manual || !strings.HasPrefix(c.Name, "Ensure that the API server pod specification file permissions are set to 600") {
		t.Errorf("1.1.1 = %+v", c)
	}
	if c := byID["5.6.4"]; !c.Manual || c.Name != "The default namespace should not be used (Manual)" {
		t.Errorf("5.6.4 = %+v", c)
	}

	// 1.1.1 is broken by its own finding only: not by 1.1.10, not by another scanner's rule 1.1.1, not when fixed
	c111 := byID["1.1.1"]
	open := FindingFacts{ScannerFamily: "kube-bench", RuleID: "1.1.1", Band: "high"}
	if !c111.Breaks(open) {
		t.Error("the kube-bench finding 1.1.1 does not break control 1.1.1")
	}
	for _, other := range []FindingFacts{
		{ScannerFamily: "kube-bench", RuleID: "1.1.10", Band: "high"},
		{ScannerFamily: "kube-bench", RuleID: "1.1", Band: "high"},
		{ScannerFamily: "checkov", RuleID: "1.1.1", Band: "high"},
	} {
		if c111.Breaks(other) {
			t.Errorf("control 1.1.1 is broken by %+v", other)
		}
	}
	// assessed once kube-bench has reported; a manual control is never assessed from scans
	if c111.Assessed(map[string]bool{"compliance": true}, map[string]bool{"trivy": true}) {
		t.Error("1.1.1 assessed without a kube-bench report")
	}
	if !c111.Assessed(nil, map[string]bool{"kube-bench": true}) {
		t.Error("1.1.1 not assessed after a kube-bench report")
	}
	if byID["5.6.4"].Assessed(map[string]bool{"compliance": true}, map[string]bool{"kube-bench": true}) {
		t.Error("a manual control was read from scans")
	}
}

// A built-in framework is refused when a control is both manual and matched, neither, or names a malformed rule.
func TestBuiltinFrameworkValidation(t *testing.T) {
	base := func(c Control) Framework {
		return Framework{ID: "x", Name: "X", Version: "1", Source: "s", Controls: []Control{c}}
	}
	for name, c := range map[string]Control{
		"manual and matched": {ID: "a", Name: "A", Manual: true, Rules: []RuleMatch{{ScannerFamily: "kube-bench", RuleID: "1"}}},
		"neither":            {ID: "a", Name: "A"},
		"bad family":         {ID: "a", Name: "A", Rules: []RuleMatch{{ScannerFamily: "Kube Bench", RuleID: "1"}}},
		"empty rule":         {ID: "a", Name: "A", Rules: []RuleMatch{{ScannerFamily: "kube-bench", RuleID: ""}}},
		"space in rule":      {ID: "a", Name: "A", Rules: []RuleMatch{{ScannerFamily: "kube-bench", RuleID: "1 1"}}},
		"unknown category":   {ID: "a", Name: "A", Categories: []string{"vibes"}},
		"level and manual":   {ID: "a", Name: "A", BuildLevel: 2, Manual: true},
		"level and matched":  {ID: "a", Name: "A", BuildLevel: 2, CWEs: []int{89}},
		"level 4":            {ID: "a", Name: "A", BuildLevel: 4},
		"level -1":           {ID: "a", Name: "A", BuildLevel: -1},
	} {
		if err := base(c).validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, c := range map[string]Control{
		"manual":   {ID: "a", Name: "A", Manual: true},
		"rule":     {ID: "a", Name: "A", Rules: []RuleMatch{{ScannerFamily: "kube-bench", RuleID: "1.2.*"}}},
		"cwe":      {ID: "a", Name: "A", CWEs: []int{89}},
		"category": {ID: "a", Name: "A", Categories: []string{"sast"}},
		"level 1":  {ID: "a", Name: "A", BuildLevel: 1},
		"level 3":  {ID: "a", Name: "A", BuildLevel: 3},
	} {
		if err := base(c).validate(); err != nil {
			t.Errorf("%s: refused: %v", name, err)
		}
	}
}

// A clean run is recorded under its parser's id; a rule names the tool. Both read as the same family.
func TestCanonicalFamily(t *testing.T) {
	for in, want := range map[string]string{
		"cluster:kubebench":       "kube-bench",
		"cluster:dependencycheck": "dependency-check",
		"kubebench":               "kube-bench", // how a run with a format hint is recorded
		"dependencycheck":         "dependency-check",
		"cluster:semgrep":         "semgrep",
		"Cluster:Trivy":           "trivy",
		"kube-bench":              "kube-bench",
		"KUBE-BENCH":              "kube-bench",
		"tenant-pkg":              "tenant-pkg",
		"cluster:":                "",
	} {
		if got := CanonicalFamily(in); got != want {
			t.Errorf("CanonicalFamily(%q) = %q, want %q", in, got, want)
		}
	}
	if got := strings.Join(CategoriesOf("dependencycheck", nil), ","); got != "sca" {
		t.Errorf("a parser id evidences what its tool does: %q", got)
	}
	// what a clean kube-bench run is recorded as evidences a kube-bench rule
	c := Control{ID: "1.1.1", Name: "x", Rules: []RuleMatch{{ScannerFamily: "kube-bench", RuleID: "1.1.1"}}}
	if !c.Assessed(nil, map[string]bool{CanonicalFamily("cluster:kubebench"): true}) {
		t.Error("a clean kube-bench run does not evidence a kube-bench rule")
	}
}

// G3, D194: the SLSA Build track as SLSA v1.2 names it (docs/spec/v1.2/build-track-basics.md, tag v1.2): L1-L3, each
// read from build provenance, none from findings.
func TestSLSABuildTrack(t *testing.T) {
	f, ok := Get("slsa-build-1.2")
	if !ok {
		t.Fatal("missing")
	}
	if f.Kind != "provenance" || len(f.Controls) != 3 || f.Version != "1.2" {
		t.Fatalf("%+v", f)
	}
	want := []struct {
		id, name string
	}{
		{"Build L1", "Provenance showing how the package was built"},
		{"Build L2", "Signed provenance, generated by a hosted build platform"},
		{"Build L3", "Hardened build platform"},
	}
	for i, c := range f.Controls {
		if c.ID != want[i].id || c.Name != want[i].name || c.BuildLevel != i+1 || c.Manual || len(c.CWEs)+len(c.Categories)+len(c.Rules) != 0 {
			t.Errorf("control %d: %+v", i, c)
		}
	}
}

func TestControlQueries_MultiFamilyPairing(t *testing.T) {
	c := Control{
		ID:   "MULTI-1",
		Name: "Cluster checks",
		Rules: []RuleMatch{
			{ScannerFamily: "kube-bench", RuleID: "1.1.1"},
			{ScannerFamily: "checkov", RuleID: "CKV_K8S_1"},
			{ScannerFamily: "kube-bench", RuleID: "1.1.2"},
		},
	}
	fqs, exact := c.Queries()
	if !exact || len(fqs) != 2 {
		t.Fatalf("expected 2 exact family queries, got exact=%v fqs=%+v", exact, fqs)
	}
	if fqs[0].Scanner != "kube-bench" || fqs[0].Query != "scanner:kube-bench rule:1.1.1,1.1.2 state:open,under_investigation,affected" {
		t.Errorf("family 0 mismatch: %+v", fqs[0])
	}
	if fqs[1].Scanner != "checkov" || fqs[1].Query != "scanner:checkov rule:CKV_K8S_1 state:open,under_investigation,affected" {
		t.Errorf("family 1 mismatch: %+v", fqs[1])
	}
	q, qExact := c.Query()
	if qExact || q != fqs[0].Query {
		t.Errorf("legacy Query() mismatch: q=%q exact=%v", q, qExact)
	}

	// Wildcard rules mark exact=false while still returning exact representable pairs.
	c.Rules = append(c.Rules, RuleMatch{ScannerFamily: "trivy", RuleID: "AVD-*"})
	fqs, exact = c.Queries()
	if exact || len(fqs) != 2 {
		t.Errorf("wildcard rule must set exact=false and keep 2 representable families: exact=%v fqs=%+v", exact, fqs)
	}

	// Mixed rule + CWE controls stay non-rule-only.
	c.CWEs = []int{89}
	if fqs, _ := c.Queries(); len(fqs) != 0 {
		t.Errorf("expected nil queries for mixed control, got %+v", fqs)
	}
}

// A link holds only values that the findings list reads back as they are. What is left out makes it "part of the findings".
func TestControlQueries_ValuesThatTheListCannotRead(t *testing.T) {
	for _, id := range []string{`say "no"`, `a"b`, "two words", "a,b", `back\\slash`, "", "AVD-*"} {
		c := Control{Rules: []RuleMatch{{ScannerFamily: "one", RuleID: "R1"}, {ScannerFamily: "two", RuleID: "R2"}, {ScannerFamily: "two", RuleID: id}}}
		qs, exact := c.Queries()
		if exact || len(qs) != 2 || qs[1].Query != "scanner:two rule:R2 state:open,under_investigation,affected" {
			t.Errorf("%q: exact=%v %+v", id, exact, qs)
		}
		for _, q := range qs {
			if _, err := grammar.Parse(q.Query); err != nil {
				t.Errorf("%q: %v", id, err)
			}
		}
	}
}
