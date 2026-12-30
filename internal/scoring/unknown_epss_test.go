package scoring_test

import (
	"encoding/json"
	"strings"
	"testing"

	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/risk"
	"rampart/internal/scoring"
)

// D278: "nobody published a score" is not "0 %".
func TestUnknownEPSSIsNotZero(t *testing.T) {
	feeds := enrich.NewFeedStore()
	feeds.SetEPSS(enrich.EPSSScore{CVEID: "CVE-2099-1", EPSS: 0.0004})
	feeds.SetEPSS(enrich.EPSSScore{CVEID: "CVE-2099-2", EPSS: 0.6})
	for _, tc := range []struct {
		cve, json, bucket string
	}{
		{"CVE-2099-1", `"epss_score":0.0004`, "low"},
		{"CVE-2099-2", `"epss_score":0.6`, "high"},
		{"CVE-2099-3", "", ""},
		{"", "", ""},
	} {
		f := &domain.Finding{Severity: domain.SeverityHigh}
		if tc.cve != "" {
			f.VulnerabilityID = &tc.cve
		}
		b := risk.Builtin().Evaluate(scoring.InputOf(f, nil, feeds))
		raw, _ := json.Marshal(b)
		if got := strings.Contains(string(raw), "epss_score"); got != (tc.json != "") || !strings.Contains(string(raw), tc.json) {
			t.Errorf("%q: %s", tc.cve, raw)
		}
		if got := scoring.EPSSBucket(b.EPSSScore); got != tc.bucket {
			t.Errorf("%q: bucket %q, want %q", tc.cve, got, tc.bucket)
		}
	}
}
