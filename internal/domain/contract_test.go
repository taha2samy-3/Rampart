package domain_test

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// The JSON of a finding is what every published parser module writes. A name that changes here is a field that is lost, without an
// error, from every parser that was built before.
func TestRawFindingReadsWhatPublishedParsersWrite(t *testing.T) {
	const line = `{"rule_id":"r","rule_name":"n","rule_description":"d","scanner_family":"f","scanner_name":"s","scanner_version":"1","category":"sca",
		"tool_record_id":"t","tool_severity":"HIGH","severity":"high","title":"title","description":"text","location":{"package":{"purl":"pkg:npm/a@1"}},
		"cwes":[79],"vuln_ids":["CVE-2024-1"],"cvss_vector":"v","secret_value":"x","secret_verified":true,
		"vex":{"statement_id":"6ba7b810-9dad-11d1-80b4-00c04fd430c8","vuln_id":"CVE-2024-1","state":"fixed","justification":"j","impact":"i","remediation":"m","action":"a"},
		"attributes":{"k":"v"},"raw_payload":{"a":1}}`
	var f domain.RawFinding
	if err := json.Unmarshal([]byte(line), &f); err != nil {
		t.Fatal(err)
	}
	if f.RuleID != "r" || f.RuleName != "n" || f.RuleDescription != "d" || f.ScannerFamily != "f" || f.ScannerName != "s" || f.ScannerVersion != "1" ||
		f.Category != domain.CategorySCA || f.ToolRecordID != "t" || f.ToolSeverity != "HIGH" || f.Severity != domain.SeverityHigh || f.Title != "title" ||
		f.Description != "text" || f.CVSSVector != "v" || f.SecretValue != "x" || !f.SecretVerified || string(f.RawPayload) != `{"a":1}` {
		t.Errorf("a field was not read: %+v", f)
	}
	if f.Location.Package == nil || f.Location.Package.Purl != "pkg:npm/a@1" || len(f.CWEs) != 1 || f.CWEs[0] != 79 || len(f.VulnIDs) != 1 || f.Attributes["k"] != "v" {
		t.Errorf("a list or an object was not read: %+v", f)
	}
	if v := f.VEX; v == nil || v.StatementID != uuid.MustParse("6ba7b810-9dad-11d1-80b4-00c04fd430c8") || v.VulnID != "CVE-2024-1" || v.State != "fixed" ||
		v.Justification != "j" || v.Impact != "i" || v.Remediation != "m" || v.Action != "a" {
		t.Errorf("the VEX statement: %+v", f.VEX)
	}
}

func TestRecordErrorSaysWhere(t *testing.T) {
	if got := (&domain.RecordError{Where: "runs[0]", Message: "no rule"}).Error(); got != "runs[0]: no rule" {
		t.Errorf("%q", got)
	}
	if got := (&domain.RecordError{Message: "no rule"}).Error(); got != "no rule" {
		t.Errorf("%q", got)
	}
}
