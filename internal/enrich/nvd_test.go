package enrich

import (
	"strings"
	"testing"
)

func TestFeedStore_NVD(t *testing.T) {
	sampleNVD := `{
  "vulnerabilities": [
    {
      "cve": {
        "id": "CVE-2023-1234",
        "descriptions": [
          {"lang": "en", "value": "A buffer overflow flaw was found in the example service."}
        ],
        "metrics": {
          "cvssMetricV31": [
            {
              "cvssData": {
                "baseScore": 8.8,
                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
              }
            }
          ]
        },
        "weaknesses": [
          {
            "description": [
              {"lang": "en", "value": "CWE-120"}
            ]
          }
        ],
        "references": [
          {"url": "https://nvd.nist.gov/vuln/detail/CVE-2023-1234"}
        ]
      }
    }
  ]
}`

	fs := NewFeedStore()
	count, err := fs.LoadNVD(strings.NewReader(sampleNVD))
	if err != nil {
		t.Fatalf("failed to load NVD: %v", err)
	}
	if count != 1 {
		t.Fatalf("expected count 1, got %d", count)
	}

	entry, ok := fs.GetNVD("cve-2023-1234")
	if !ok {
		t.Fatalf("failed to find CVE-2023-1234")
	}

	if entry.CVSSv3Score != 8.8 {
		t.Errorf("expected score 8.8, got %f", entry.CVSSv3Score)
	}
	if entry.CVSSv3Vector != "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" {
		t.Errorf("vector = %s", entry.CVSSv3Vector)
	}
	if len(entry.CWEIDs) != 1 || entry.CWEIDs[0] != "CWE-120" {
		t.Errorf("cwes = %+v", entry.CWEIDs)
	}
}

func TestNVDAffectedRows(t *testing.T) {
	blocks := []nvdAffectedBlock{
		{
			AffectedData: []struct {
				Vendor   string `json:"vendor"`
				Product  string `json:"product"`
				Versions []struct {
					Version         string `json:"version"`
					LessThan        string `json:"lessThan"`
					LessThanOrEqual string `json:"lessThanOrEqual"`
					VersionType     string `json:"versionType"`
					Status          string `json:"status"`
				} `json:"versions"`
			}{
				{
					Vendor:  "npm",
					Product: "fastify",
					Versions: []struct {
						Version         string `json:"version"`
						LessThan        string `json:"lessThan"`
						LessThanOrEqual string `json:"lessThanOrEqual"`
						VersionType     string `json:"versionType"`
						Status          string `json:"status"`
					}{
						{Version: "0", LessThan: "5.12.10", VersionType: "semver", Status: "affected"},
						{Version: "5.12.10", LessThan: "*", VersionType: "semver", Status: "unaffected"},
						{Version: "0", LessThan: "*", VersionType: "semver", Status: "affected"},
						{Version: "4.0.0", LessThanOrEqual: "4.29.0", VersionType: "semver", Status: "affected"},
					},
				},
				{
					Vendor:  "openjs",
					Product: "fastify",
					Versions: []struct {
						Version         string `json:"version"`
						LessThan        string `json:"lessThan"`
						LessThanOrEqual string `json:"lessThanOrEqual"`
						VersionType     string `json:"versionType"`
						Status          string `json:"status"`
					}{
						{Version: "0", LessThan: "5.12.10", VersionType: "semver", Status: "affected"},
					},
				},
			},
		},
	}

	rows := nvdAffectedRows(blocks)
	if len(rows) != 2 {
		t.Fatalf("got %d rows, want 2: %+v", len(rows), rows)
	}
	if r := rows[0]; r.Ecosystem != "npm" || r.PurlBase != "pkg:npm/fastify" || r.RangeType != "SEMVER" || r.Introduced != "0" || r.Fixed != "5.12.10" || r.LastAffected != "" {
		t.Errorf("row[0] = %+v", r)
	}
	if r := rows[1]; r.Ecosystem != "npm" || r.PurlBase != "pkg:npm/fastify" || r.Introduced != "4.0.0" || r.Fixed != "" || r.LastAffected != "4.29.0" {
		t.Errorf("row[1] = %+v", r)
	}
}
