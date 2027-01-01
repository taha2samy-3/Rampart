package compare

import (
	"slices"
	"strings"
	"testing"
)

func TestIndexNamesAPackageOnceForEveryScanner(t *testing.T) {
	ix := NewIndex([]string{
		"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?distro=debian-12&upstream=openssl",
		"pkg:deb/debian/openssl@3.0.11-1~deb12u2?distro=debian-12",
		"pkg:deb/debian/libgcc-s1@12.2.0-14?distro=debian-12&upstream=gcc-12%4012.2.0-13",
		"pkg:rpm/rocky/openssl-libs@3.0.7-20.el9?epoch=1&upstream=openssl-3.0.7-20.el9.src.rpm",
		"pkg:npm/%40babel/core@7.0.0", "pkg:maven/io.netty/netty-all@4.1.9", "pkg:golang/golang.org/x/net@v0.1.0", "pkg:golang/stdlib@1.20.4", "pkg:pypi/ruamel.yaml@1.0",
		"not a package url",
	})
	for _, tc := range []struct {
		name string
		hit  Hit
		want string
	}{
		{"the installed package", Hit{Purl: "pkg:deb/debian/libssl3@3.0.11-1~deb12u2"}, "deb/openssl"},
		{"the source, by name", Hit{Type: "deb", Name: "openssl", Version: "3.0.11-1~deb12u2"}, "deb/openssl"},
		{"a source with a version of its own", Hit{Type: "deb", Name: "gcc-12", Version: "12.2.0-13"}, "deb/gcc-12"},
		{"the epoch in the version", Hit{Type: "rpm", Name: "openssl-libs", Version: "1:3.0.7-20.el9"}, "rpm/openssl"},
		{"a namespace of npm", Hit{Type: "npm", Name: "@babel/core", Version: "7.0.0"}, "npm/@babel/core@7.0.0"},
		{"Maven's group", Hit{Type: "maven", Name: "io.netty:netty-all", Version: "4.1.9"}, "maven/io.netty:netty-all@4.1.9"},
		{"Go without the v", Hit{Type: "golang", Name: "golang.org/x/net", Version: "0.1.0"}, "golang/golang.org/x/net@0.1.0"},
		{"Go's library", Hit{Purl: "pkg:golang/stdlib@go1.20.4"}, "golang/stdlib@1.20.4"},
		{"PyPI's spelling", Hit{Type: "pypi", Name: "ruamel-yaml", Version: "1.0"}, "pypi/ruamel-yaml@1.0"},
	} {
		if got, ok := ix.Package(tc.hit); !ok || got != tc.want {
			t.Errorf("%s: %q %v, want %q", tc.name, got, ok, tc.want)
		}
	}
	for _, h := range []Hit{{Purl: "pkg:npm/%40babel/core@7.0.1"}, {Type: "npm", Name: "other", Version: "1"}, {}} {
		if got, ok := ix.Package(h); ok {
			t.Errorf("%+v is not in the SBOM, got %q", h, got)
		}
	}
}

func TestAliases(t *testing.T) {
	a := &Aliases{}
	a.Add([]string{"GHSA-AAAA-bbbb-cccc", "PYSEC-2024-1"})
	a.Add([]string{"PYSEC-2024-1", "CVE-2024-1"})
	a.Add([]string{"RHSA-2024:1", "CVE-2024-1"})
	a.Add([]string{"RHSA-2024:1", "CVE-2024-2"})
	for _, tc := range [][2]string{{"ghsa-aaaa-BBBB-cccc", "CVE-2024-1"}, {"DEBIAN-CVE-2024-1", "CVE-2024-1"}, {"CVE-2024-2", "CVE-2024-2"}, {"USN-1-1", "USN-1-1"}} {
		if got := a.Name([]string{tc[0]}); got != tc[1] {
			t.Errorf("%s is %s, want %s", tc[0], got, tc[1])
		}
	}
}

func TestCompare(t *testing.T) {
	ix := NewIndex([]string{"pkg:npm/a@1", "pkg:npm/b@1", "pkg:deb/debian/libx@1?upstream=x", "pkg:generic/node@1"})
	hit := func(purl string, ids ...string) Hit { return Hit{Purl: purl, IDs: ids} }
	rows, unplaced := Compare("doc", ix,
		[]Hit{hit("pkg:npm/a@1", "CVE-1-1"), hit("pkg:npm/b@1", "CVE-1-9"), hit("pkg:deb/debian/libx@1", "CVE-1-3")},
		map[string][]Hit{
			"grype": {hit("pkg:npm/a@1", "GHSA-1", "CVE-1-1"), hit("pkg:npm/a@1", "CVE-1-2"), hit("pkg:npm/b@1", "CVE-1-7"), hit("pkg:deb/debian/libx@1", "CVE-1-3"), hit("pkg:generic/node@1", "CVE-1-5")},
			"trivy": {hit("pkg:npm/a@1", "GHSA-1"), hit("pkg:npm/a@1", "CVE-1-2"), hit("pkg:npm/gone@1", "CVE-1-1"), hit("pkg:generic/node@1", "CVE-1-5")},
			"osv":   {{Type: "deb", Name: "x", Version: "1", IDs: []string{"DEBIAN-CVE-1111-3"}}, hit("pkg:npm/a@1", "CVE-1-2")},
		})
	if len(rows) != 2 || rows[0].Type != "deb" || rows[1].Type != "npm" {
		t.Fatalf("rows: %+v", rows)
	}
	n := rows[1]
	if n.Agreed != 2 || n.Found != 1 || n.Ours != 2 || !slices.Equal(n.Alone, []Pair{{"npm/b@1", "CVE-1-9"}}) || n.Recall() != 0.5 || n.Tools["grype"] != 3 || n.Tools["trivy"] != 2 {
		t.Errorf("npm: %+v", n)
	}
	if len(n.Missed) != 1 || n.Missed[0].Pair != (Pair{"npm/a@1", "CVE-1-2"}) || !slices.Equal(n.Missed[0].By, []string{"grype", "osv", "trivy"}) {
		t.Errorf("missed: %+v", n.Missed)
	}
	if d := rows[0]; d.Agreed != 0 || d.Recall() != 1 || len(d.Alone) != 0 {
		t.Errorf("deb: %+v", d)
	}
	if unplaced["trivy"] != 1 || unplaced["grype"] != 0 || unplaced["matcher"] != 0 {
		t.Errorf("unplaced: %v", unplaced)
	}
}

func TestReaders(t *testing.T) {
	g, err := ReadGrype(strings.NewReader(`{"matches":[{"vulnerability":{"id":"GHSA-1"},"relatedVulnerabilities":[{"id":"CVE-2024-1"}],"artifact":{"name":"a","version":"1","purl":"pkg:npm/a@1"}}]}`))
	if err != nil || len(g) != 1 || g[0].Purl != "pkg:npm/a@1" || !slices.Equal(g[0].IDs, []string{"GHSA-1", "CVE-2024-1"}) {
		t.Errorf("grype: %+v %v", g, err)
	}
	tr, err := ReadTrivy(strings.NewReader(`{"SchemaVersion":2,"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2024-1","VendorIDs":["RHSA-1"],"PkgName":"a","InstalledVersion":"1","PkgIdentifier":{"PURL":"pkg:npm/a@1"}}]},{}]}`))
	if err != nil || len(tr) != 1 || tr[0].Purl != "pkg:npm/a@1" || !slices.Equal(tr[0].IDs, []string{"CVE-2024-1"}) {
		t.Errorf("trivy: %+v %v", tr, err)
	}
	o, err := ReadOSVScanner(strings.NewReader(`{"results":[{"packages":[{"package":{"name":"openssl","version":"1","ecosystem":"Red Hat:enterprise_linux:9"},
		"vulnerabilities":[{"id":"RHSA-1","upstream":["CVE-2024-1","CVE-2024-2"]},{"id":"GO-1","aliases":["CVE-2024-3"]}]}]}]}`))
	if err != nil || len(o) != 3 || o[0].Type != "rpm" || o[1].IDs[0] != "CVE-2024-2" || !slices.Equal(o[2].IDs, []string{"GO-1", "CVE-2024-3"}) {
		t.Errorf("osv-scanner: %+v %v", o, err)
	}
	// Ubuntu's notice names three CVEs, and says that two of them concern 24.04.
	o, err = ReadOSVScanner(strings.NewReader(`{"results":[{"packages":[{"package":{"name":"openssl","version":"1","ecosystem":"Ubuntu:24.04:LTS"},
		"vulnerabilities":[{"id":"USN-1","upstream":["CVE-2024-1","CVE-2024-2","CVE-2024-3"],"affected":[
			{"package":{"ecosystem":"Ubuntu:25.10"},"database_specific":{"cves_map":{"cves":[{"id":"CVE-2024-2"}]}}},
			{"package":{"ecosystem":"Ubuntu:24.04:LTS"},"database_specific":{"cves_map":{"cves":[{"id":"CVE-2024-1"},{"id":"CVE-2024-3"}]}}}]}]}]}]}`))
	if err != nil || len(o) != 2 || o[0].IDs[0] != "CVE-2024-1" || o[1].IDs[0] != "CVE-2024-3" {
		t.Errorf("Ubuntu's notice: %+v %v", o, err)
	}
	// A document of another kind must not read as "nothing found".
	for name, read := range map[string]func() error{
		"grype": func() error { _, err := ReadGrype(strings.NewReader(`{"error":"no database"}`)); return err },
		"trivy": func() error { _, err := ReadTrivy(strings.NewReader(`{}`)); return err },
		"osv":   func() error { _, err := ReadOSVScanner(strings.NewReader(`{}`)); return err },
		"empty": func() error { _, err := ReadGrype(strings.NewReader(``)); return err },
	} {
		if read() == nil {
			t.Errorf("%s: a document without results was accepted", name)
		}
	}
}

// A pair that OSV has no record of is a gap of the source: it stays in the recall, and is left out of the matcher's own.
func TestMarkGaps(t *testing.T) {
	ix := NewIndex([]string{"pkg:rpm/rocky/curl-minimal@7.76.1-23.el9?distro=rocky-9.2&upstream=curl-7.76.1-23.el9.src.rpm"})
	hit := func(id string) Hit {
		return Hit{Purl: "pkg:rpm/rocky/curl-minimal@7.76.1-23.el9?distro=rocky-9.2", IDs: []string{id}}
	}
	all := []Hit{hit("CVE-2024-1"), hit("CVE-2024-2"), hit("CVE-2024-3")}
	rows, _ := Compare("x", ix, all[:1], map[string][]Hit{"grype": all, "trivy": all})
	if len(rows) != 1 || rows[0].Agreed != 3 || rows[0].Found != 1 {
		t.Fatalf("rows = %+v", rows)
	}
	r := rows[0]
	r.MarkGaps(func(p Pair) bool { return p.Vulnerability == "CVE-2024-2" })
	if r.NoRecord != 1 || r.Recall() != 1.0/3 || r.RecallOnRecord() != 0.5 {
		t.Errorf("no record %d, recall %v, on record %v; want 1, 1/3, 1/2", r.NoRecord, r.Recall(), r.RecallOnRecord())
	}
	for _, m := range r.Missed {
		if m.NoRecord != (m.Vulnerability == "CVE-2024-3") {
			t.Errorf("%s: NoRecord = %v", m.Vulnerability, m.NoRecord)
		}
	}
	if got := strings.Join(ix.Names("rpm/curl"), ","); got != "curl,curl-minimal" {
		t.Errorf("names = %q, want the source and the installed package", got)
	}
	if (Row{}).RecallOnRecord() != 1 {
		t.Error("nothing agreed is no miss")
	}
}

func TestSharedAdvisoryDoesNotMergeDistinctCVEs(t *testing.T) {
	ix := NewIndex([]string{"pkg:npm/shared@1.0.0"})
	hit := func(ids ...string) Hit { return Hit{Purl: "pkg:npm/shared@1.0.0", IDs: ids} }
	// Both scanners report a shared advisory naming two distinct CVEs; our matcher reports only one.
	rows, _ := Compare("shared", ix,
		[]Hit{hit("CVE-2024-1")},
		map[string][]Hit{
			"grype": {hit("GHSA-shared-0001", "CVE-2024-1", "CVE-2024-2")},
			"trivy": {hit("GHSA-shared-0001", "CVE-2024-1"), hit("GHSA-shared-0001", "CVE-2024-2")},
		})
	if len(rows) != 1 || rows[0].Agreed != 2 || rows[0].Found != 1 || rows[0].Recall() != 0.5 {
		t.Fatalf("expected 2 agreed, 1 found (recall 0.5), got %+v", rows)
	}
	if len(rows[0].Missed) != 1 || rows[0].Missed[0].Vulnerability != "CVE-2024-2" {
		t.Fatalf("expected CVE-2024-2 missed, got %+v", rows[0].Missed)
	}
}
