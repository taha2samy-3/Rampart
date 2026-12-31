package ingest_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/integrations"
)

// namingParser is listParser for a format that many tools write: a line "scanner X version" names a tool, "X rule severity version" is its finding.
// The version can be left out.
type namingParser struct{}

func (namingParser) Descriptor() integrations.Descriptor {
	return integrations.Descriptor{ID: "cluster:shared", Name: "shared", Kind: integrations.KindParser}
}
func (namingParser) Detect([]byte, string, string) int { return 0 }
func (namingParser) Parse(_ context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error] {
	return func(yield func(domain.RawFinding, error) bool) {
		data, _ := io.ReadAll(r)
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			switch {
			case (len(f) == 2 || len(f) == 3) && f[0] == "scanner":
				if pc.Scanner != nil {
					pc.Scanner(f[1], strings.Join(f[2:], ""))
				}
			case len(f) == 3 || len(f) == 4: // "X rule severity version"
				if !yield(domain.RawFinding{ScannerVersion: strings.Join(f[3:], ""), Category: domain.CategorySAST, RuleID: f[1], Title: f[1], ToolSeverity: f[2], Severity: domain.Severity(f[2]), ScannerFamily: f[0],
					Location: domain.Location{Code: &domain.CodeLocation{FilePath: f[1] + ".go", StartLine: 1}}}, nil) {
					return
				}
			}
		}
	}
}

func (e *policyEnv) shared(report string) ingest.ProcessParams {
	pp := e.params(report)
	pp.Parser = namingParser{}
	return pp
}

// D226: the last finding of a tool is fixed, so its report is empty. The report still names the tool, and the finding is closed.
func TestNamedScanner_ACleanReportClosesTheLastFinding(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.run(e.shared("scanner semgrep\nsemgrep a high"))
	if st := e.run(e.shared("scanner semgrep")); st.Closed != 1 {
		t.Fatalf("stats %+v", st)
	}
	e.want("a", domain.StateFixed, domain.DetectionAbsent)
}

func TestNamedScanner_ACleanReportLeavesTheOtherToolsAlone(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.run(e.shared("scanner semgrep\nsemgrep a high"))
	if st := e.run(e.shared("scanner codeql")); st.Closed != 0 {
		t.Fatalf("the first report of a new tool, and it is clean: %+v", st)
	}
	e.want("a", domain.StateOpen, domain.DetectionPresent)
}

// One report of two tools, of which one is clean: it was closed for neither before.
func TestNamedScanner_OneOfTwoToolsIsClean(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.run(e.shared("scanner semgrep\nsemgrep a high\nscanner trivy\ntrivy b high"))
	if st := e.run(e.shared("scanner semgrep\nscanner trivy\ntrivy b high")); st.Closed != 1 || st.Untouched != 1 {
		t.Fatalf("stats %+v", st)
	}
	e.want("a", domain.StateFixed, domain.DetectionAbsent)
	e.want("b", domain.StateOpen, domain.DetectionPresent)
}

// A report that names nobody (the scan failed, or the module is an older one) is not taken for a clean one of another tool.
func TestNamedScanner_NobodyIsNamed(t *testing.T) {
	e := newPolicyEnv(t, nil)
	e.run(e.shared("scanner semgrep\nsemgrep a high"))
	if st := e.run(e.shared("")); st.Closed != 0 {
		t.Fatalf("stats %+v", st)
	}
	e.want("a", domain.StateOpen, domain.DetectionPresent)
}

// What the client says comes before what the report says, for the findings and for the scope alike.
func TestNamedScanner_TheClientsNameWins(t *testing.T) {
	e := newPolicyEnv(t, nil)
	pp := e.shared("scanner semgrep\nsemgrep a high")
	pp.ScannerOverride = "mine"
	e.run(pp)
	if st := e.run(e.shared("scanner semgrep")); st.Closed != 0 {
		t.Fatalf("semgrep did not report it: %+v", st)
	}
	pp = e.shared("scanner semgrep")
	pp.ScannerOverride = "mine"
	if st := e.run(pp); st.Closed != 1 {
		t.Fatalf("stats %+v", st)
	}
	scopes, err := e.st.ListRunScopes(context.Background(), e.base.TenantID, pp.Run.ID)
	if err != nil || len(scopes) != 1 || scopes[0] != "mine" {
		t.Errorf("scopes %v %v", scopes, err)
	}
}

// A clean pull request: the gate finds the run by the tool it expects, and what it fixes is counted.
func TestNamedScanner_ACleanPullRequest(t *testing.T) {
	for name, c := range map[string]struct {
		parser        integrations.ParserContract
		base, pull    string
		scope         string
		fixed, scopes int
	}{
		"the tool is named":                     {namingParser{}, "scanner semgrep\nsemgrep a high", "scanner semgrep", "semgrep", 1, 1},
		"the parser is the tool":                {listParser{}, "a high", "", "list", 1, 1}, // it was cluster:list, which no finding carries
		"another tool":                          {namingParser{}, "scanner semgrep\nsemgrep a high", "scanner codeql", "codeql", 0, 1},
		"two tools, and one still has findings": {namingParser{}, "scanner semgrep\nsemgrep a high\nscanner trivy\ntrivy b high", "scanner semgrep\nscanner trivy\ntrivy b high", "semgrep", 1, 2},
	} {
		t.Run(name, func(t *testing.T) {
			e := newPolicyEnv(t, nil)
			pp := e.params(c.base)
			pp.Parser = c.parser
			e.run(pp)
			pp = e.params(c.pull)
			pp.Parser, pp.IsEphemeral = c.parser, true
			if st := e.run(pp); st.Closed != c.fixed || st.Created != 0 {
				t.Errorf("stats %+v, want %d fixed", st, c.fixed)
			}
			scopes, err := e.st.ListRunScopes(context.Background(), e.base.TenantID, pp.Run.ID)
			if err != nil || len(scopes) != c.scopes || !strings.Contains(strings.Join(scopes, ","), c.scope) {
				t.Errorf("scopes %v %v, want %d with %s", scopes, err, c.scopes, c.scope)
			}
		})
	}
}

// Both upload paths take the tool's name, and refuse one that cannot be a name.
func TestNamedScanner_TheRequest(t *testing.T) {
	_, mux, _, token := setupBindingTest(t)
	post := func(path, contentType string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", contentType)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	for scanner, want := range map[string]int{" Semgrep ": http.StatusCreated, "": http.StatusCreated, strings.Repeat("s", 101): http.StatusBadRequest, "a\nb": http.StatusBadRequest} {
		b, _ := json.Marshal(ingest.CreateUploadRequest{ScanSourceID: "default", FormatHint: "sarif", Scanner: scanner, SizeBytes: 10})
		if rec := post("/ingest/v1/uploads", "application/json", b); rec.Code != want {
			t.Errorf("presigned, scanner %q: %d %s", scanner, rec.Code, rec.Body)
		}
	}
	if rec := post("/ingest/v1/reports?format=sarif&scanner="+strings.Repeat("s", 101), "application/json", []byte("{}")); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "scanner is longer") {
		t.Errorf("direct: %d %s", rec.Code, rec.Body)
	}
}

// D284: the run keeps the version of the tool, for the report that says where the numbers come from. One that holds two tools has none:
// it would be told of both.
func TestScannerVersion_IsKeptWithTheRun(t *testing.T) {
	for report, want := range map[string]string{
		"semgrep a high 1.99.0\nsemgrep b high 1.99.0": "1.99.0",
		"semgrep a high\nsemgrep b high 1.99.0":        "1.99.0",
		"semgrep a high":                               "",
		"semgrep a high 1.99.0\nsemgrep b high 2.0.0":  "",
		"semgrep a high 1.99.0\ntrivy b high 1.99.0":   "",
		"semgrep a high 1.99.0\ntrivy b high":          "",
		"semgrep a high " + strings.Repeat("9", 101):   "",
		// D286: also what the parser says about the tool itself, so a report without findings has one too.
		"scanner semgrep 1.99.0":                         "1.99.0",
		"scanner semgrep":                                "",
		"scanner semgrep 1.99.0\nscanner semgrep 1.99.0": "1.99.0",
		"scanner semgrep 1.99.0\nscanner semgrep 2.0.0":  "",
		"semgrep a high\nscanner semgrep 1.99.0":         "1.99.0",
		"semgrep a high 1.99.0\nscanner semgrep":         "1.99.0",
		"semgrep a high 1.99.0\nscanner semgrep 2.0.0":   "",
		"scanner semgrep 1.99.0\nscanner trivy":          "",
		"scanner semgrep 1.99.0\nscanner trivy 1.99.0":   "",
		"semgrep a high 1.99.0\nscanner trivy":           "",
		"scanner semgrep " + strings.Repeat("9", 101):    "",
	} {
		e := newPolicyEnv(t, nil)
		pp := e.shared(report)
		e.run(pp)
		if pp.Run.ScannerVersion != want {
			t.Errorf("%.60q: version %q, not %q", report, pp.Run.ScannerVersion, want)
		}
	}
}

// D286: the gate of a pull request reads the version from the same place.
func TestScannerVersion_OfAPullRequest(t *testing.T) {
	for report, want := range map[string]string{"scanner semgrep 1.99.0": "1.99.0", "semgrep a high 1.99.0\nscanner trivy 1": ""} {
		e := newPolicyEnv(t, nil)
		e.run(e.shared("scanner semgrep\nsemgrep a high"))
		pp := e.shared(report)
		pp.IsEphemeral = true
		e.run(pp)
		if pp.Run.ScannerVersion != want {
			t.Errorf("%q: version %q, not %q", report, pp.Run.ScannerVersion, want)
		}
	}
}
