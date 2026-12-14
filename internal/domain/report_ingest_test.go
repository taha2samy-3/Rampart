package domain

import "testing"

func TestParseReportIngestSpec(t *testing.T) {
	good := `{"applicationSlug":"payments","parser":"trivy","objectKey":"reports/2026/trivy.json","branch":"main"}`
	sp, err := ParseReportIngestSpec([]byte(good))
	if err != nil {
		t.Fatalf("expected valid spec, got error: %v", err)
	}
	if sp.ApplicationSlug != "payments" || sp.Parser != "trivy" || sp.ObjectKey != "reports/2026/trivy.json" {
		t.Fatalf("unexpected parsed spec: %+v", sp)
	}

	for _, bad := range []string{
		`{"parser":"trivy","objectKey":"a.json"}`,
		`{"applicationSlug":"payments","objectKey":"a.json"}`,
		`{"applicationSlug":"payments","parser":"trivy"}`,
		`{"applicationSlug":"payments","parser":"trivy","objectKey":"../secret.json"}`,
		`{"applicationSlug":"payments","parser":"trivy","objectKey":"/abs/path.json"}`,
	} {
		if _, err := ParseReportIngestSpec([]byte(bad)); err == nil {
			t.Errorf("expected error for %s", bad)
		}
	}
}
