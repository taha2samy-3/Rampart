package enrich

import (
	"strings"
	"testing"

	"rampart/internal/domain"
)

func TestParseSPDXLicenses(t *testing.T) {
	// entries as spdx.org publishes them in 3.29.0
	l, err := ParseSPDXLicenses(strings.NewReader(`{"licenseListVersion":"3.29.0","licenses":[
		{"reference":"https://spdx.org/licenses/MIT.html","isDeprecatedLicenseId":false,"referenceNumber":1,"name":"MIT License","licenseId":"MIT","seeAlso":["https://opensource.org/license/mit/"],"isOsiApproved":true,"isFsfLibre":true},
		{"isDeprecatedLicenseId":false,"name":"JSON License","licenseId":"JSON","isOsiApproved":false,"isFsfLibre":false},
		{"isDeprecatedLicenseId":true,"name":"GNU General Public License v2.0 only","licenseId":" GPL-2.0 ","isOsiApproved":true}],"releaseDate":"2026-09-16T00:00:00Z"}`))
	if err != nil {
		t.Fatal(err)
	}
	mit, js, gpl := l.Licenses[0], l.Licenses[1], l.Licenses[2]
	if l.Version != "3.29.0" || !mit.OSIApproved || mit.FSFLibre == nil || !*mit.FSFLibre || js.OSIApproved || js.FSFLibre == nil || *js.FSFLibre {
		t.Fatalf("%+v", l)
	}
	if gpl.ID != "GPL-2.0" || !gpl.Deprecated || gpl.FSFLibre != nil {
		t.Fatalf("an absent isFsfLibre is not a no: %+v", gpl)
	}
	for name, bad := range map[string]string{
		"not json": `<html>`, "another file": `{"hello":1}`, "no licences": `{"licenseListVersion":"3.29.0","licenses":[]}`,
		"no version": `{"licenses":[{"licenseId":"MIT"}]}`, "no id": `{"licenseListVersion":"1","licenses":[{"name":"x"}]}`,
		"an id twice": `{"licenseListVersion":"1","licenses":[{"licenseId":"MIT"},{"licenseId":"mit"}]}`,
	} {
		if _, err := ParseSPDXLicenses(strings.NewReader(bad)); err == nil {
			t.Errorf("%s: must be refused", name)
		}
	}
}

func TestSPDXLicensesSource(t *testing.T) {
	off := false
	for _, c := range []struct {
		name string
		m    domain.FeedMirrorSpec
		url  string // "": not read
	}{
		{"absent", domain.FeedMirrorSpec{}, ""},
		{"named", domain.FeedMirrorSpec{SPDXLicenses: &domain.FeedSource{}}, DefaultSPDXLicensesURL},
		{"mirror", domain.FeedMirrorSpec{Egress: "deny", SPDXLicenses: &domain.FeedSource{URL: "https://m/l.json"}}, "https://m/l.json"},
		{"egress deny", domain.FeedMirrorSpec{Egress: "deny", SPDXLicenses: &domain.FeedSource{}}, ""},
		{"off", domain.FeedMirrorSpec{SPDXLicenses: &domain.FeedSource{Enabled: &off}}, ""},
	} {
		srcs, keep, errs := optionalSources(&c.m, t.TempDir())
		if len(errs) != 0 || (c.url != "") != (len(srcs) == 1 && len(keep) == 1) || (c.url != "" && (srcs[0].url != c.url || keep[0] != SourceSPDXLicenses)) {
			t.Errorf("%s: %+v %v %v", c.name, srcs, keep, errs)
		}
	}
}
