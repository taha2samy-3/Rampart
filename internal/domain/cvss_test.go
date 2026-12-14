package domain

import "testing"

func TestParseAndScoreCVSS(t *testing.T) {
	cases := []struct {
		name     string
		vector   string
		wantVer  string
		wantMin  float64
		wantMax  float64
		wantSev  string
		wantFail bool
	}{
		{
			name:    "CVSS 3.1 Log4Shell 10.0",
			vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			wantVer: "3.1", wantMin: 10.0, wantMax: 10.0, wantSev: "critical",
		},
		{
			name:    "CVSS 3.1 Medium 6.5",
			vector:  "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
			wantVer: "3.1", wantMin: 6.5, wantMax: 6.5, wantSev: "medium",
		},
		{
			name:    "CVSS 3.1 Zero impact",
			vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			wantVer: "3.1", wantMin: 0.0, wantMax: 0.0, wantSev: "none",
		},
		{
			name:    "CVSS 3.0 High",
			vector:  "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
			wantVer: "3.0", wantMin: 7.5, wantMax: 7.5, wantSev: "high",
		},
		{
			name:    "CVSS 2.0 7.5",
			vector:  "AV:N/AC:L/Au:N/C:P/I:P/A:P",
			wantVer: "2.0", wantMin: 7.5, wantMax: 7.5, wantSev: "high",
		},
		{
			name:    "CVSS 2.0 10.0 with parens",
			vector:  "(AV:N/AC:L/Au:N/C:C/I:C/A:C)",
			wantVer: "2.0", wantMin: 10.0, wantMax: 10.0, wantSev: "high",
		},
		{
			name:    "CVSS 4.0 Critical 10.0",
			vector:  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H",
			wantVer: "4.0", wantMin: 10.0, wantMax: 10.0, wantSev: "critical",
		},
		{
			name:    "CVSS 4.0 Zero impact",
			vector:  "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N",
			wantVer: "4.0", wantMin: 0.0, wantMax: 0.0, wantSev: "none",
		},
		{
			name:     "empty vector",
			vector:   "",
			wantFail: true,
		},
		{
			name:     "unknown prefix",
			vector:   "CVSS:5.0/AV:N",
			wantFail: true,
		},
		{
			name:     "invalid metric in 3.1",
			vector:   "CVSS:3.1/AV:Z/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			wantFail: true,
		},
		{
			name:     "missing metric in 4.0",
			vector:   "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H",
			wantFail: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseAndScoreCVSS(tc.vector)
			if tc.wantFail {
				if err == nil {
					t.Fatalf("expected error for %q, got %+v", tc.vector, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.vector, err)
			}
			if got.Version != tc.wantVer {
				t.Errorf("version = %q, want %q", got.Version, tc.wantVer)
			}
			if got.Score < tc.wantMin || got.Score > tc.wantMax {
				t.Errorf("score = %.1f, want [%.1f, %.1f]", got.Score, tc.wantMin, tc.wantMax)
			}
			if got.Severity != tc.wantSev {
				t.Errorf("severity = %q, want %q", got.Severity, tc.wantSev)
			}
		})
	}
}
