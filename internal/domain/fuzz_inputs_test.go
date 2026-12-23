package domain

import (
	"math"
	"path"
	"strings"
	"testing"

	"github.com/google/uuid"
)

// Inputs from outside the server: a CVSS vector from a scanner or a feed, a release tag from a repository, the object
// key of a ReportIngest written by a tenant. Each fuzz target checks a property, not only that nothing panics.

func severityOfScore(s float64) string {
	switch {
	case s == 0:
		return "none"
	case s < 4:
		return "low"
	case s < 7:
		return "medium"
	case s < 9:
		return "high"
	default:
		return "critical"
	}
}

func FuzzParseAndScoreCVSS(f *testing.F) {
	for _, s := range []string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:N/A:N",
		"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
		"AV:N/AC:L/Au:N/C:P/I:P/A:P",
		"(AV:L/AC:H/Au:M/C:N/I:N/A:C)",
		"CVSS:2.0/AV:N/AC:M/Au:S/C:C/I:C/A:C",
		"CVSS:3.1/AV:N/AV:N/AC:L",
		"CVSS:4.0/",
		"",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		r, err := ParseAndScoreCVSS(raw)
		if err != nil {
			return
		}
		if r.Score < 0 || r.Score > 10 || math.IsNaN(r.Score) {
			t.Fatalf("%q: score %v out of 0..10", raw, r.Score)
		}
		if math.Abs(r.Score*10-math.Round(r.Score*10)) > 1e-9 {
			t.Fatalf("%q: score %v is not rounded to one decimal", raw, r.Score)
		}
		switch r.Version {
		case "2.0", "3.0", "3.1", "4.0":
		default:
			t.Fatalf("%q: version %q", raw, r.Version)
		}
		// v2 has no qualitative scale in its specification; v3 and v4 map the score to the scale of their specs.
		if r.Version != "2.0" && r.Severity != severityOfScore(r.Score) {
			t.Fatalf("%q: severity %q for score %v", raw, r.Severity, r.Score)
		}
		// The vector it returns is one it accepts again, with the same score: storing it and reading it back agree.
		again, err := ParseAndScoreCVSS(r.Vector)
		if err != nil || again.Score != r.Score || again.Version != r.Version {
			t.Fatalf("%q: its own vector %q re-scores to %+v, %v (was %+v)", raw, r.Vector, again, err, r)
		}
	})
}

func FuzzReleaseMatch(f *testing.F) {
	f.Add("v*", "v1.2.3")
	f.Add("v1.2.3", "v1.2.3")
	f.Add("release-*", "v1")
	f.Add("v1.*", "v1.")
	f.Fuzz(func(t *testing.T, pattern, tag string) {
		spec := ReleaseSpec{Tags: []string{pattern}}
		if spec.validate() != nil {
			return
		}
		got := ReleaseMatch(spec.Tags, tag)
		p := strings.TrimSpace(pattern)
		prefix, wild := strings.CutSuffix(p, "*")
		switch {
		case !wild && p == tag:
			if got != 1<<20 {
				t.Fatalf("exact %q on %q scored %d", p, tag, got)
			}
		case wild && strings.HasPrefix(tag, prefix):
			if got != len(prefix)+1 {
				t.Fatalf("prefix %q on %q scored %d", p, tag, got)
			}
		default:
			if got != 0 {
				t.Fatalf("%q does not match %q but scored %d", p, tag, got)
			}
		}
		// A pattern always scores below an exact name, so the most specific application wins (D173).
		if wild && got >= 1<<20 {
			t.Fatalf("a pattern scored like an exact name")
		}
	})
}

func TestCheckReportIngestObject(t *testing.T) {
	tenant := uuid.MustParse("6f1c1a7e-0b9b-4a51-9a63-2f2a5c4a0d11")
	other := uuid.MustParse("0d0e6a39-5b1f-4c2a-8f0e-77a1c9d3b222")
	own := ReportIngestObjectPrefix(tenant)
	for _, tc := range []struct {
		key, bucket string
		ok          bool
	}{
		{own + "ci/report.sarif", "", true},
		{own + "ci/report.sarif", "rampart-raw", true},
		{own + "a/b/c.json", "", true},
		{own + "ci/report.sarif", "another-bucket", false},
		{ReportIngestObjectPrefix(other) + "r.json", "", false},
		{own + "../" + other.String() + "/r.json", "", false},
		{own + "./r.json", "", false},
		{own + "a//r.json", "", false},
		{own + "a/../r.json", "", false},
		{own + "dir/", "", false},
		{own + `a\..\r.json`, "", false},
		{own + "r\x00.json", "", false},
		{own + "r\n.json", "", false},
		{own, "", false},
		{"tenants/" + tenant.String() + "-evil/r.json", "", false},
		{"/" + own + "r.json", "", false},
		{"", "", false},
	} {
		err := CheckReportIngestObject(ReportIngestSpec{ObjectKey: tc.key, Bucket: tc.bucket}, tenant, "rampart-raw")
		if (err == nil) != tc.ok {
			t.Errorf("key %q bucket %q: err %v, want ok=%v", tc.key, tc.bucket, err, tc.ok)
		}
	}
}

func FuzzCheckReportIngestObject(f *testing.F) {
	tenant := uuid.MustParse("6f1c1a7e-0b9b-4a51-9a63-2f2a5c4a0d11")
	own := ReportIngestObjectPrefix(tenant)
	f.Add(own+"ci/report.sarif", "")
	f.Add(own+"../x/r.json", "")
	f.Add(own+"a//b", "rampart-raw")
	f.Fuzz(func(t *testing.T, key, bucket string) {
		if CheckReportIngestObject(ReportIngestSpec{ObjectKey: key, Bucket: bucket}, tenant, "rampart-raw") != nil {
			return
		}
		// Whatever a store does with the key, it stays in the tenant's prefix: the key is already clean.
		if !strings.HasPrefix(path.Clean("/"+key), "/"+own) {
			t.Fatalf("accepted %q, which cleans to %q outside %s", key, path.Clean("/"+key), own)
		}
		if strings.Contains(key, "..") && strings.Contains("/"+key+"/", "/../") {
			t.Fatalf("accepted a parent step: %q", key)
		}
		if bucket != "" && bucket != "rampart-raw" {
			t.Fatalf("accepted another bucket %q", bucket)
		}
	})
}
