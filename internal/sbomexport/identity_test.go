package sbomexport

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
)

// docs/54 W7, D160: what the SBOM stated about a component is exported again; nothing is written for what it did not state.
func TestExportsCarryTheStatedIdentity(t *testing.T) {
	parts := []Part{{AssetName: "shop", SBOM: &domain.SBOM{}, Components: []domain.SBOMComponent{
		{Ref: "a", Name: "billing", Version: "2", Purl: "pkg:maven/com.acme/billing@2", CPE: "cpe:2.3:a:acme:billing:2:*:*:*:*:*:*:*",
			Supplier: "Acme Corp", Authors: []string{"Jane Doe"}, Publisher: "Acme", Copyright: "Copyright 2024 Acme", Type: "framework",
			ExternalRefs: []domain.ExternalRef{{Type: "vcs", URL: "https://github.com/acme/billing"}, {Type: "cpe23type", URL: "https://x.example"}, {Type: "website", URL: "https://acme.example"}}},
		{Ref: "b", Name: "lodash", Version: "4", Purl: "pkg:npm/lodash@4"},
	}}}
	now := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)

	cdx, _ := json.Marshal(CycloneDX(Subject{Name: "shop"}, parts, now))
	var doc struct {
		Components []map[string]any `json:"components"`
	}
	_ = json.Unmarshal(cdx, &doc)
	byName := map[string]map[string]any{}
	for _, c := range doc.Components {
		byName[c["name"].(string)] = c
	}
	b := byName["billing"]
	if b["type"] != "framework" || b["cpe"] == nil || b["publisher"] != "Acme" || b["copyright"] == nil ||
		b["supplier"].(map[string]any)["name"] != "Acme Corp" || len(b["authors"].([]any)) != 1 {
		t.Errorf("CycloneDX billing: %v", b)
	}
	refs, _ := json.Marshal(b["externalReferences"])
	if !strings.Contains(string(refs), `"type":"vcs"`) || !strings.Contains(string(refs), `"type":"other"`) {
		t.Errorf("a reference type CycloneDX does not know is written as other: %s", refs)
	}
	l := byName["lodash"]
	if l["type"] != "library" {
		t.Errorf("a component with no stated type is written as a library, as before: %v", l["type"])
	}
	for _, k := range []string{"cpe", "supplier", "authors", "publisher", "copyright", "externalReferences"} {
		if _, ok := l[k]; ok {
			t.Errorf("CycloneDX lodash has %s, which its SBOM did not state", k)
		}
	}

	spdx, _ := json.Marshal(SPDX(Subject{Name: "shop"}, parts, now, "https://rampart.example"))
	s := string(spdx)
	for _, want := range []string{`"referenceType":"cpe23Type"`, `"copyrightText":"Copyright 2024 Acme"`, `"primaryPackagePurpose":"FRAMEWORK"`, `"homepage":"https://acme.example"`} {
		if !strings.Contains(s, want) {
			t.Errorf("SPDX misses %s", want)
		}
	}
}
