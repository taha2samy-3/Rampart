package sbom

import (
	"reflect"
	"strings"
	"testing"

	"rampart/internal/domain"
)

// docs/54 W7, D160: a reader of contract version 2 writes the identity of a component; the host keeps it as written,
// cleaned, and a reader that writes none gives components with none (nothing is filled in).
func TestReadEventsKeepsTheIdentityOfAComponent(t *testing.T) {
	in := strings.Join([]string{
		`{"type":"metadata","format":"CycloneDX","root_ref":"app"}`,
		`{"type":"component","ref":"app","name":"app","purl":"pkg:npm/app@1","component_type":"Application"}`,
		`{"type":"component","ref":"lib","name":"lib","version":"2","purl":"pkg:maven/com.acme/lib@2",` +
			`"cpe":"cpe:2.3:a:acme:lib:2:*:*:*:*:*:*:*","supplier":" Acme Corp ","authors":["Jane Doe",""],"publisher":"Acme",` +
			`"copyright":"Copyright 2024 Acme","component_type":"library",` +
			`"external_refs":[{"type":"VCS","url":"https://github.com/acme/lib"},{"type":"website","url":"javascript:alert(1)"},` +
			`{"type":"vcs","url":"https://github.com/acme/lib"},{"url":"git+ssh://git@github.com/acme/lib.git"}]}`,
		`{"type":"component","ref":"old","name":"old","version":"1","purl":"pkg:npm/old@1"}`,
	}, "\n")
	res, err := readEvents(strings.NewReader(in), Limits{})
	if err != nil {
		t.Fatal(err)
	}
	app, lib, old := res.Components[0], res.Components[1], res.Components[2]
	if app.Type != "application" {
		t.Errorf("component_type = %q, want application (lower-cased)", app.Type)
	}
	want := domain.SBOMComponent{
		Ref: "lib", Name: "lib", Version: "2", Purl: "pkg:maven/com.acme/lib@2", Direct: lib.Direct,
		CPE: "cpe:2.3:a:acme:lib:2:*:*:*:*:*:*:*", Supplier: "Acme Corp", Authors: []string{"Jane Doe"}, Publisher: "Acme",
		Copyright: "Copyright 2024 Acme", Type: "library",
		ExternalRefs: []domain.ExternalRef{{Type: "vcs", URL: "https://github.com/acme/lib"}, {Type: "other", URL: "git+ssh://git@github.com/acme/lib.git"}},
	}
	if !reflect.DeepEqual(lib, want) {
		t.Errorf("identity:\n got %+v\nwant %+v", lib, want)
	}
	if old.CPE != "" || old.Supplier != "" || old.Authors != nil || old.Publisher != "" || old.Copyright != "" || old.Type != "" || old.ExternalRefs != nil {
		t.Errorf("a component without identity keys must carry none: %+v", old)
	}
}

// What is not a CycloneDX type, not a CPE, or written in the wrong shape is dropped, and the rest of the SBOM is kept:
// the identity keys are optional, so one written wrongly costs that key only.
func TestReadEventsDropsIdentityItCannotTrust(t *testing.T) {
	in := `{"type":"component","ref":"x","name":"x","purl":"pkg:npm/x@1","component_type":"npm","cpe":"not-a-cpe",` +
		`"supplier":"NOASSERTION","copyright":"NONE","authors":"Solo Author","external_refs":{"type":"vcs"}}`
	res, err := readEvents(strings.NewReader(in), Limits{})
	if err != nil {
		t.Fatalf("a wrongly shaped identity key must not fail the SBOM: %v", err)
	}
	c := res.Components[0]
	if c.Type != "" || c.CPE != "" || c.Supplier != "" || c.Copyright != "" || c.ExternalRefs != nil {
		t.Errorf("untrusted identity was kept: %+v", c)
	}
	if !reflect.DeepEqual(c.Authors, []string{"Solo Author"}) {
		t.Errorf("one author written as a string is still one author, got %v", c.Authors)
	}
}

// docs/53 section 4: the CPE of a component is stored, never matched. A vulnerability that names a component by its CPE
// names nothing in the document.
func TestAVulnerabilityIsNeverAttachedThroughACPE(t *testing.T) {
	cpe := "cpe:2.3:a:acme:lib:2:*:*:*:*:*:*:*"
	in := strings.Join([]string{
		`{"type":"metadata","format":"CycloneDX"}`,
		`{"type":"component","ref":"lib","name":"lib","version":"2","purl":"pkg:npm/lib@2","cpe":"` + cpe + `"}`,
		`{"type":"vulnerability","id":"CVE-2024-0002","severity":"high","affected_ref":"` + cpe + `"}`,
	}, "\n")
	res, err := readEvents(strings.NewReader(in), Limits{ExtractVulnerabilities: true})
	if err != nil {
		t.Fatal(err)
	}
	if res.Components[0].CPE != cpe {
		t.Fatalf("the CPE must be stored, got %q", res.Components[0].CPE)
	}
	var recErrs []domain.RecordError
	got := findingsOf(res, "cyclonedx", domain.ParseContext{RecordError: func(e domain.RecordError) { recErrs = append(recErrs, e) }})
	if len(got) != 0 || len(recErrs) != 1 {
		t.Errorf("findings = %d, record errors = %d; a CPE must not attach a vulnerability", len(got), len(recErrs))
	}
}
