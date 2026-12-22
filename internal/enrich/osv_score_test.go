package enrich

import "testing"

// An OSV record gives a vector and no score. Before D174 a vulnerability NVD had not scored was graded info by the
// matcher, whatever its vector; now the score comes from FIRST's method.
func TestOSVRecordScoredFromItsVector(t *testing.T) {
	for _, c := range []struct {
		sev  []osvSeverity
		want float64
	}{
		{[]osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}, 10.0},
		{[]osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}, 9.8},
		// v4 is preferred when both are given, as osvCVSS orders them; 9.3 is FIRST's score for this vector
		{[]osvSeverity{
			{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
			{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"},
		}, 9.3},
	} {
		rec := synthesizeRecordFromOSV(&OSVRecord{ID: "GHSA-test", Severity: c.sev})
		if rec.CVSSScore == nil || *rec.CVSSScore != c.want {
			t.Errorf("%v: score %v, want %v", c.sev, rec.CVSSScore, c.want)
		}
	}
	if rec := synthesizeRecordFromOSV(&OSVRecord{ID: "GHSA-none"}); rec.CVSSScore != nil {
		t.Errorf("no vector, no score: %v", *rec.CVSSScore)
	}
	if rec := synthesizeRecordFromOSV(&OSVRecord{ID: "GHSA-bad", Severity: []osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:X"}}}); rec.CVSSScore != nil {
		t.Errorf("a vector the calculator refuses gives no score: %v", *rec.CVSSScore)
	}
}
