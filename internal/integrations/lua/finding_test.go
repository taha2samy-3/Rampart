package lua_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"rampart/internal/domain"
	"rampart/internal/integrations/lua"
)

type told struct{ family, version string }

// emitted runs the body of parse() and returns what it emits, what could not be read, and the tools it names.
func emitted(t *testing.T, body, input string) (found []domain.RawFinding, bad []domain.RecordError, tools []told) {
	t.Helper()
	p, err := lua.NewLuaParserFromSpec("mine", []byte("spec:\n  family: linter\n  category: iac\n  script: |\n    function parse(input, emit, scanner)\n      "+
		strings.ReplaceAll(body, "\n", "\n      ")+"\n    end\n"))
	if err != nil {
		t.Fatal(err)
	}
	pc := domain.ParseContext{
		RecordError: func(e domain.RecordError) { bad = append(bad, e) },
		Scanner:     func(family, version string) { tools = append(tools, told{family, version}) },
	}
	for f, err := range p.Parse(context.Background(), strings.NewReader(input), pc) {
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		found = append(found, f)
	}
	return found, bad, tools
}

// one is the only finding that a script emits.
func one(t *testing.T, body string) domain.RawFinding {
	t.Helper()
	found, bad, _ := emitted(t, body, "")
	if len(found) != 1 || len(bad) != 0 {
		t.Fatalf("%s: %d findings, not read: %v", body, len(found), bad)
	}
	return found[0]
}

// D286: a script can say all that a WASM parser can. Every field of the contract is given under its JSON name and must arrive.
func TestFinding_EveryFieldOfTheContract(t *testing.T) {
	const all = `{"rule_id":"R1","rule_name":"n","rule_description":"d","scanner_family":"f","scanner_name":"sn","scanner_version":"1.2",
"category":"sca","tool_record_id":"id","tool_severity":"Sev 5","severity":"critical","title":"t","description":"long","cwes":[79,89],"vuln_ids":["CVE-2026-1","GHSA-x"],
"cvss_vector":"CVSS:3.1/AV:N","secret_value":"s3cret","secret_verified":true,
"location":{"code":{"file_path":"a.go","start_line":3,"end_line":4,"start_column":5,"end_column":6,"logical_location":"f()","snippet":"x","snippet_hash":"h"},
"package":{"purl":"pkg:npm/a@1","purl_base":"pkg:npm/a","component_name":"a","installed_version":"1","fixed_version":"2","manifest_path":"p.json","dependency_path":["r","a"]},
"web":{"normalized_url":"https://x/","method":"GET","param":"q"},"resource":{"resource_address":"aws.b","resource_key":"arn:1","resource_type":"bucket"},"image":"i:1"},
"vex":{"statement_id":"11111111-1111-1111-1111-111111111111","vuln_id":"CVE-2026-1","state":"not_affected","justification":"j","impact":"i","remediation":"r","action":"a"},
"attributes":{"k":"v"},"raw_payload":{"raw":1}}`
	var want domain.RawFinding
	if err := json.Unmarshal([]byte(all), &want); err != nil {
		t.Fatal(err)
	}
	filled(t, reflect.ValueOf(want), "finding") // a field that the contract gains must come into this test
	found, bad, _ := emitted(t, "emit(json.decode(input))", all)
	if len(found) != 1 || len(bad) != 0 {
		t.Fatalf("%d findings, not read: %v", len(found), bad)
	}
	if !reflect.DeepEqual(found[0], want) {
		got, _ := json.MarshalIndent(found[0], "", " ")
		t.Errorf("a script gave %s", got)
	}
}

func filled(t *testing.T, v reflect.Value, name string) {
	switch v.Kind() {
	case reflect.Pointer:
		if v.IsNil() {
			t.Errorf("%s is not in the test", name)
			return
		}
		filled(t, v.Elem(), name)
	case reflect.Struct:
		for i := range v.NumField() {
			filled(t, v.Field(i), name+"."+v.Type().Field(i).Name)
		}
	default:
		if v.IsZero() {
			t.Errorf("%s is not in the test", name)
		}
	}
}

func TestFinding_FlatPlaces(t *testing.T) {
	f := one(t, `emit({rule_id = "R", file = "a.go", line = 3, end_line = 4, snippet = "x"})`)
	if !reflect.DeepEqual(f.Location, domain.Location{Code: &domain.CodeLocation{FilePath: "a.go", StartLine: 3, EndLine: 4, Snippet: "x"}}) {
		t.Errorf("file: %+v", f.Location.Code)
	}
	if f = one(t, `emit({rule_id = "R", path = "b.go"})`); f.Location.Code == nil || f.Location.Code.FilePath != "b.go" {
		t.Errorf("path: %+v", f.Location.Code)
	}
	f = one(t, `emit({rule_id = "R", purl = "pkg:npm/a@1", package = "a", installed_version = "1", fixed_version = "2", cve = "CVE-2026-1", vuln_ids = {"GHSA-x", "CVE-2026-1"}})`)
	if !reflect.DeepEqual(f.Location, domain.Location{Package: &domain.PackageLocation{Purl: "pkg:npm/a@1", ComponentName: "a", InstalledVersion: "1", FixedVersion: "2"}}) {
		t.Errorf("package: %+v", f.Location.Package)
	}
	if !reflect.DeepEqual(f.VulnIDs, []string{"GHSA-x", "CVE-2026-1"}) {
		t.Errorf("the CVE is there twice: %v", f.VulnIDs)
	}
	f = one(t, `emit({rule_id = "R", url = "https://x/", method = "POST", param = "q", cve = "CVE-2026-1", vuln_ids = {"GHSA-x"}})`)
	if !reflect.DeepEqual(f.Location, domain.Location{Web: &domain.WebLocation{NormalizedURL: "https://x/", Method: "POST", Parameter: "q"}}) || !reflect.DeepEqual(f.VulnIDs, []string{"CVE-2026-1", "GHSA-x"}) {
		t.Errorf("web: %+v %v", f.Location.Web, f.VulnIDs)
	}
	// What location says comes first.
	f = one(t, `emit({rule_id = "R", file = "flat.go", package = "flat", url = "flat", location = {code = {file_path = "a.go"}, package = {component_name = "a"}, web = {normalized_url = "u"}}})`)
	if f.Location.Code.FilePath != "a.go" || f.Location.Package.ComponentName != "a" || f.Location.Web.NormalizedURL != "u" {
		t.Errorf("both: %+v %+v %+v", f.Location.Code, f.Location.Package, f.Location.Web)
	}
}

func TestFinding_WhatIsLeftOut(t *testing.T) {
	f := one(t, `emit({title = "only a title"})`)
	if f.RuleID != "only a title" || f.Category != domain.CategoryIaC || f.ScannerFamily != "linter" || f.Severity != domain.SeverityMedium || f.ToolSeverity != "" || !f.Location.IsEmpty() {
		t.Errorf("%+v", f)
	}
	// An empty table is a list or names to Lua, and nil is not there at all: neither is an error.
	f = one(t, `emit({rule_id = "R", cwes = {}, vuln_ids = {}, location = {code = {}}, attributes = {}, vex = {}, description = nil})`)
	if f.Title != "R" || f.CWEs != nil || f.VulnIDs != nil || f.Location.Code != nil || f.VEX != nil {
		t.Errorf("%+v", f)
	}
}

func TestFinding_Severity(t *testing.T) {
	for given, want := range map[string]told{ // severity, tool_severity
		`severity = "HIGH"`:                           {"high", "HIGH"},
		`severity = "Moderate"`:                       {"medium", "Moderate"},
		`severity = "terrible"`:                       {"unknown", "terrible"}, // it was medium: a guess
		`severity = 9`:                                {"unknown", "9"},
		`tool_severity = "blocker"`:                   {"critical", "blocker"},
		`severity = "low", tool_severity = "Level 2"`: {"low", "Level 2"},
	} {
		if f := one(t, `emit({rule_id = "R", `+given+`})`); string(f.Severity) != want.family || f.ToolSeverity != want.version {
			t.Errorf("%s: %s, the tool's %q", given, f.Severity, f.ToolSeverity)
		}
	}
}

func TestFinding_NumbersAndTexts(t *testing.T) {
	f := one(t, `emit({rule_id = 1001, title = 2.5, scanner_version = 3, cwes = {"CWE-89", "79", " cwe-20 ", 22}})`)
	if f.RuleID != "1001" || f.Title != "2.5" || f.ScannerVersion != "3" || !reflect.DeepEqual(f.CWEs, []int{89, 79, 20, 22}) {
		t.Errorf("%q %q %q %v", f.RuleID, f.Title, f.ScannerVersion, f.CWEs)
	}
}

// A field of the wrong kind: the finding is not taken with a place it does not have, the run says which one, and the others are read.
func TestFinding_TheWrongKind(t *testing.T) {
	for given, want := range map[string]string{
		`location = "secret-a.go"`:                     "location holds a string, not a table with names",
		`location = {code = {start_line = "secret"}}`:  "location.code.start_line holds a string, not a whole number",
		`location = {code = {file_path = {"secret"}}}`: "location.code.file_path holds a list, not a string",
		`line = 42.5`:                     "line holds a number, not a whole number",
		`file = {name = "secret"}`:        "file holds a table with names, not a string",
		`cwes = "secret"`:                 "cwes holds a string, not a list",
		`cwes = {"secret"}`:               "cwes holds a text that is not the number of a CWE",
		`vuln_ids = {{"secret"}}`:         "vuln_ids holds a list, not a string",
		`secret_verified = "secret"`:      "secret_verified holds a string, not a bool",
		`attributes = {"secret"}`:         "attributes holds a list, not a table with names",
		`vex = {statement_id = "secret"}`: "a field has a value that cannot be read",
		`attributes = {score = 0/0}`:      "it holds a number that is not one",
		`attributes = (function() local t = {}; t.t = t; return t end)()`: "a table holds more than 100 tables in one another, or it holds itself",
	} {
		found, bad, _ := emitted(t, `emit({rule_id = "first"}) emit({rule_id = "R", `+given+`}) emit({rule_id = "last"})`, "")
		if len(found) != 2 || found[0].RuleID != "first" || found[1].RuleID != "last" {
			t.Errorf("%s: %d findings", given, len(found))
		}
		if len(bad) != 1 || bad[0].Where != "finding 2 of the script" || bad[0].Message != want {
			t.Errorf("%s: %v", given, bad)
		}
	}
	for given, want := range map[string]string{`{severity = "high"}`: "it has neither rule_id nor title", `{}`: "it is empty, or a list", `{"a"}`: "it is empty, or a list"} {
		if found, bad, _ := emitted(t, "emit("+given+")", ""); len(found) != 0 || len(bad) != 1 || bad[0].Message != want {
			t.Errorf("%s: %d findings, %v", given, len(found), bad)
		}
	}
}

// Nobody collects what could not be read: the first one ends the reading with its reason, and the script does not go on.
func TestFinding_TheWrongKindEndsTheReading(t *testing.T) {
	p, err := lua.NewLuaParserFromSpec("mine", []byte("spec:\n  script: |\n    function parse(input, emit)\n      emit({rule_id = 'a'}) emit({rule_id = 'b', line = 'x'}) emit({rule_id = 'c'})\n    end\n"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for f, err := range p.Parse(context.Background(), strings.NewReader(""), domain.ParseContext{}) {
		if err != nil {
			got = append(got, err.Error())
			continue
		}
		got = append(got, f.RuleID)
	}
	if want := []string{"a", "finding 2 of the script: line holds a string, not a whole number"}; !reflect.DeepEqual(got, want) {
		t.Errorf("%q", got)
	}
}

func TestFinding_WhatTheScriptSaidIsKept(t *testing.T) {
	f := one(t, `emit({rule_id = "R", confidence = "sure", file = "a.go", extra = {1, 2}})`)
	want := map[string]any{"rule_id": "R", "confidence": "sure", "file": "a.go", "extra": []any{1.0, 2.0}}
	if !reflect.DeepEqual(f.Attributes, want) {
		t.Errorf("attributes %v", f.Attributes)
	}
	var raw map[string]any
	if err := json.Unmarshal(f.RawPayload, &raw); err != nil || !reflect.DeepEqual(raw, want) {
		t.Errorf("raw %s %v", f.RawPayload, err)
	}
	if f = one(t, `emit({rule_id = "R", confidence = "sure", attributes = {a = 1}})`); !reflect.DeepEqual(f.Attributes, map[string]any{"a": 1.0}) {
		t.Errorf("its own attributes: %v", f.Attributes)
	}
	// A secret is for its hash only.
	for _, given := range []string{`secret_value = "hunter2"`, `category = "secret", secret = "hunter2"`, `secret_value = "hunter2", attributes = {secret_value = "hunter2", secret = "hunter2", Secret = "hunter2"}`} {
		f = one(t, `emit({rule_id = "R", `+given+`})`)
		if attrs, _ := json.Marshal(f.Attributes); strings.Contains(string(attrs), "hunter2") || f.RawPayload != nil {
			t.Errorf("%s: attributes %s, raw %s", given, attrs, f.RawPayload)
		}
	}
}

// D226, D286: a script names the tool, so that a report without findings closes what is gone and says which version looked.
func TestScript_NamesTheTool(t *testing.T) {
	for call, want := range map[string][]told{
		`scanner("semgrep", "1.99.0")`:       {{"semgrep", "1.99.0"}},
		`scanner("semgrep")`:                 {{"semgrep", ""}},
		`scanner(nil, "2")`:                  {{"linter", "2"}},
		`scanner()`:                          {{"linter", ""}},
		`scanner("a", "1") scanner("b", 22)`: {{"a", "1"}, {"b", "22"}},
		``:                                   nil,
	} {
		if found, bad, tools := emitted(t, call, ""); !reflect.DeepEqual(tools, want) || len(found)+len(bad) != 0 {
			t.Errorf("%s: %v %v %v", call, tools, found, bad)
		}
	}
	// Nobody asks.
	if _, err := runScript(t, `emit({title = "x"})`); err != nil {
		t.Error(err)
	}
	p, _ := lua.NewLuaParserFromSpec("mine", []byte("spec:\n  script: |\n    function parse(input, emit, scanner)\n      scanner('a', '1')\n    end\n"))
	for _, err := range p.Parse(context.Background(), strings.NewReader(""), domain.ParseContext{}) {
		t.Error(err)
	}
}

func TestJSONEncode_ATableThatHoldsItself(t *testing.T) {
	got, err := runScript(t, `local t = {}
t.t = t
local text, why = json.encode(t)
emit({title = tostring(text) .. ": " .. why})`)
	if err != nil || got != "nil: a table holds more than 100 tables in one another, or it holds itself" {
		t.Errorf("%q %v", got, err)
	}
	if got, err = runScript(t, `emit({title = json.encode({1, {a = "b"}})})`); err != nil || got != `[1,{"a":"b"}]` {
		t.Errorf("%q %v", got, err)
	}
}
