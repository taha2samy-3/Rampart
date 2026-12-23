package store_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/query"
)

// D192 end to end: a kube-bench report goes through the kubebench parser module, and the CIS Kubernetes Benchmark
// reads it. The failed check breaks its control; a passed check is assessed and not open; a WARN on a check
// kube-bench cannot test does not decide a manual control, which waits for a person.
func TestCISKubernetesReadsAKubeBenchReport(t *testing.T) {
	h := newUploadHarness(t)
	h.formatHint = "kubebench"
	for _, slug := range []string{"cluster", "cluster-b"} { // one application per cluster
		app, err := domain.ApplicationSpec{Type: "repo", Repository: "github.com/acme/" + slug, Branch: "main"}.ToApplication(uuid.New(), h.tenant, slug)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.sys.SaveApplication(context.Background(), app); err != nil {
			t.Fatal(err)
		}
	}
	report := []byte(`{"Controls":[{"id":"1","version":"cis-2.0","text":"Control Plane Security Configuration","node_type":"master","tests":[
	  {"section":"1.1","desc":"Control Plane Node Configuration Files","results":[
	    {"test_number":"1.1.1","test_desc":"Ensure that the API server pod specification file permissions are set to 600 or more restrictive (Automated)","status":"FAIL","scored":true},
	    {"test_number":"1.1.2","test_desc":"Ensure that the API server pod specification file ownership is set to root:root (Automated)","status":"PASS","scored":true}]},
	  {"section":"5.6","desc":"General Policies","results":[
	    {"test_number":"5.6.4","test_desc":"The default namespace should not be used (Manual)","status":"WARN","scored":false}]}]}]}`)
	run := h.waitRun(h.uploadAndComplete(report, domain.UploadContext{Repository: "github.com/acme/cluster", Branch: "main"}))
	if run.Status != domain.RunCompleted {
		t.Fatalf("the kube-bench run: %+v", run)
	}
	// A second cluster where every check passed: no finding at all, so the run is recorded under the parser's id
	// ("cluster:kubebench"). It still evidences the kube-bench rules: before D192 it did not, and a fully passing
	// cluster read "not assessed".
	clean := []byte(`{"Controls":[{"id":"1","version":"cis-2.0","node_type":"master","tests":[{"section":"1.1","results":[
	    {"test_number":"1.1.1","test_desc":"permissions","status":"PASS","scored":true},
	    {"test_number":"1.1.2","test_desc":"ownership","status":"PASS","scored":true}]}]}]}`)
	if run := h.waitRun(h.uploadAndComplete(clean, domain.UploadContext{Repository: "github.com/acme/cluster-b", Branch: "main"})); run.Status != domain.RunCompleted {
		t.Fatalf("the clean run: %+v", run)
	}
	viewer := h.tokenFor(auth.RoleViewer, "viewer@acme.example")
	code, st := getJSON[query.TaxonomyStatus](t, h, viewer, "/api/v1/taxonomies/cis-kubernetes-2.0/status")
	if code != http.StatusOK {
		t.Fatalf("status: %d", code)
	}
	byID := map[string]query.ControlStatus{}
	for _, c := range st.Controls {
		byID[c.ID] = c
	}
	if len(byID) != 131 {
		t.Fatalf("%d controls, want 131", len(byID))
	}
	if c := byID["1.1.1"]; c.Open != 1 || c.AssessedApps != 2 || (c.Status != "open" && c.Status != "at_risk") {
		t.Errorf("1.1.1 = %s open %d (%s); the failed check must break it", c.Status, c.Open, c.Reason)
	}
	for _, id := range []string{"1.1.2", "1.2.1"} { // passed, and not reported: kube-bench ran in both clusters, nothing is open
		if c := byID[id]; c.Open != 0 || c.AssessedApps != 2 || c.Status == "open" {
			t.Errorf("%s = %s open %d assessed %d/%d (%s)", id, c.Status, c.Open, c.AssessedApps, c.TotalApps, c.Reason)
		}
	}
	if c := byID["5.6.4"]; !c.Manual || c.Open != 0 || c.Status != "not_assessed" {
		t.Errorf("5.6.4 = manual %v %s open %d (%s); a manual control is decided by a person", c.Manual, c.Status, c.Open, c.Reason)
	}
}
