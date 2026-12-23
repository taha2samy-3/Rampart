package store_test

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"rampart/internal/domain"
	"rampart/internal/ingest"
)

// D226, with the real parser modules: the last finding of a tool is fixed, its next report is empty, and the finding is closed.
// Before, it stayed open for ever, for each parser whose name is not the family of its findings.
func TestCleanReport_ClosesTheLastFinding_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	const semgrepClean = `{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep","rules":[]}},"results":[]}]}`
	cases := []struct{ name, format, found, clean string }{
		{"sarif", "sarif", string(policyReport(t)), semgrepClean},
		{"kube-bench", "kubebench",
			`{"Controls":[{"id":"1","tests":[{"results":[{"test_number":"1.1","test_desc":"d","status":"FAIL"}]}]}]}`,
			`{"Controls":[{"id":"1","tests":[{"results":[{"test_number":"1.1","test_desc":"d","status":"PASS"}]}]}]}`},
		{"gitlab", "gitlab",
			`{"version":"15.0.0","scan":{"type":"sast","status":"success"},"vulnerabilities":[{"id":"1","name":"SQL","severity":"High","identifiers":[{"type":"semgrep_id","name":"x","value":"x"}],"location":{"file":"a.go","start_line":1}}]}`,
			`{"version":"15.0.0","scan":{"type":"sast","status":"success"},"vulnerabilities":[]}`},
		{"dependency-check", "dependencycheck",
			`{"reportSchema":"1.1","dependencies":[{"fileName":"a.jar","packages":[{"id":"pkg:maven/a/a@1.0"}],"vulnerabilities":[{"name":"CVE-2020-1234","severity":"HIGH"}]}]}`,
			`{"reportSchema":"1.1","dependencies":[{"fileName":"a.jar"}]}`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			uctx := domain.UploadContext{Repository: "github.com/acme/clean-" + c.format, Branch: "main"}
			if first := h.send("default", c.format, []byte(c.found), uctx); first.Stats.Created != 1 {
				t.Fatalf("run %+v", first)
			}
			pull := uctx
			pull.Branch = "refs/pull/1/merge"
			if st := h.send("default", c.format, []byte(c.clean), pull).Stats; st.Closed != 1 {
				t.Errorf("the pull request that fixes it: %+v", st)
			}
			if st := h.send("default", c.format, []byte(c.clean), uctx).Stats; st.Closed != 1 {
				t.Errorf("the clean report: %+v", st)
			}
		})
	}
	if n := h.count(`SELECT count(*) FROM finding WHERE tenant_id = $1 AND state <> 'fixed'`, h.tenant); n != 0 {
		t.Errorf("%d findings are still open", n)
	}
}

// The direct path does the same, and a scan that failed closes nothing.
func TestCleanReport_Direct_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	send := func(report string) (res ingest.DirectReportResponse) {
		t.Helper()
		code, body := h.direct("default", "sarif", []byte(report))
		if code != http.StatusCreated {
			t.Fatalf("%d %s", code, body)
		}
		_ = json.Unmarshal(body, &res)
		return res
	}
	if res := send(string(policyReport(t))); res.Created != 1 {
		t.Fatalf("%+v", res)
	}
	if res := send(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep"}},"invocations":[{"executionSuccessful":false}],"results":[]}]}`); res.Closed != 0 {
		t.Errorf("a scan that failed is not a clean one: %+v", res)
	}
	if res := send(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"CodeQL"}},"results":[]}]}`); res.Closed != 0 {
		t.Errorf("a clean report of another tool: %+v", res)
	}
	if res := send(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep"}},"results":[]}]}`); res.Closed != 1 {
		t.Errorf("the clean report: %+v", res)
	}
}

// A client may name the tool on the presigned path too. The name is kept on the upload until the worker reads it.
func TestScannerName_Presigned_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	send := func(report string) domain.IngestRun {
		t.Helper()
		code, body := h.call("POST", "/ingest/v1/uploads", ingest.CreateUploadRequest{ScanSourceID: "default", FormatHint: "sarif", Scanner: " Acme ", SizeBytes: int64(len(report)),
			Context: domain.UploadContext{Repository: "github.com/acme/named", Branch: "main"}}, nil)
		if code != http.StatusCreated {
			t.Fatalf("create: %d %s", code, body)
		}
		var up ingest.CreateUploadResponse
		_ = json.Unmarshal(body, &up)
		if status := h.put(up, []byte(report)); status != http.StatusOK {
			t.Fatalf("PUT: %d", status)
		}
		code, body = h.call("POST", "/ingest/v1/uploads/"+url.PathEscape(up.UploadID)+"/complete", ingest.CompleteUploadRequest{SHA256: sha([]byte(report))}, nil)
		if code != http.StatusAccepted {
			t.Fatalf("complete: %d %s", code, body)
		}
		var done ingest.CompleteUploadResponse
		_ = json.Unmarshal(body, &done)
		return h.waitRun(done.IngestRunID)
	}
	if run := send(string(policyReport(t))); run.Stats.Created != 1 || run.ScannerFamily != "acme" {
		t.Fatalf("run %+v", run)
	}
	if n := h.count(`SELECT count(*) FROM finding WHERE tenant_id = $1 AND rule_scanner_family = 'acme'`, h.tenant); n != 1 {
		t.Errorf("%d findings of acme, want 1", n)
	}
	// This report names no tool at all, so only the client's word says whose it is.
	if run := send(strings.Replace(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"NAME"}},"results":[]}]}`, "NAME", "", 1)); run.Stats.Closed != 1 {
		t.Errorf("run %+v", run)
	}
}
