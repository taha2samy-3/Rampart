package store_test

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
	"rampart/internal/enrich"
)

// The advisories of a distribution (D215): one about a single CVE is known by that CVE, one about several gives a finding for each,
// and neither replaces what the CVE's own sources say. The records have the shape of OSV's (DEBIAN-CVE-2025-15467, RHSA-2024:2447).
func TestDistributionAdvisories_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sysStore := setupStores(t, ctx)
	pool := sysStore.Pool()
	syncer := enrich.NewFeedSyncer(pool)

	n := uuid.NewString()[:8]
	known, alone, second := "CVE-2097-1"+n, "CVE-2097-2"+n, "CVE-2097-3"+n
	known, alone, second = strings.ToUpper(known), strings.ToUpper(alone), strings.ToUpper(second)
	src, rpm := "src-"+n, "rpm-"+n
	const high, low = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N"
	debian := func(cve, details, vector string) string {
		return `{"id":"DEBIAN-` + cve + `","upstream":["` + cve + `"],"details":"` + details + `","modified":"2024-01-01T00:00:00Z",
			"severity":[{"type":"CVSS_V3","score":"` + vector + `"}],
			"affected":[{"package":{"ecosystem":"Debian:12","name":"` + src + `","purl":"pkg:deb/debian/` + src + `?arch=source&distro=bookworm"},
			  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0-1"}]}],"versions":["1.0-1","1.1-1"]}]}`
	}
	ghsa := `{"id":"GHSA-` + n + `","aliases":["` + known + `"],"summary":"the summary","details":"GitHub's text","modified":"2024-01-01T00:00:00Z",
		"severity":[{"type":"CVSS_V3","score":"` + high + `"}],"affected":[]}`
	redhat := `{"id":"RHSA-` + n + `","upstream":["` + second + `","` + known + `"],"summary":"security update","details":"about two","modified":"2024-01-01T00:00:00Z",
		"severity":[{"type":"CVSS_V3","score":"` + low + `"}],
		"affected":[{"package":{"ecosystem":"Red Hat:enterprise_linux:9::baseos","name":"` + rpm + `","purl":"pkg:rpm/redhat/` + rpm + `"},
		  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0:2.0-1.el9"}]}]}]}`
	load := func(records ...string) {
		t.Helper()
		if _, err := syncer.SyncOSV(ctx, strings.NewReader("["+strings.Join(records, ",")+"]")); err != nil {
			t.Fatal(err)
		}
	}
	type row struct {
		summary, description, descriptionSource, vector, cvssSource string
		aliases                                                     []string
	}
	read := func(id string) row {
		t.Helper()
		var r row
		if err := pool.QueryRow(ctx, `SELECT coalesce(summary, ''), coalesce(description, ''), coalesce(description_source, ''), coalesce(cvss_best_vector, ''),
			coalesce(cvss_source, ''), aliases FROM vulnerability WHERE id = $1`, id).Scan(&r.summary, &r.description, &r.descriptionSource, &r.vector, &r.cvssSource, &r.aliases); err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return r
	}

	load(ghsa)
	load(debian(known, "Debian's copy", low), debian(alone, "only Debian", low), redhat)

	if r := read(known); r.summary != "the summary" || r.description != "GitHub's text" || r.vector != high || r.descriptionSource != "ghsa" {
		t.Errorf("Debian's record replaced what GitHub says: %+v", r)
	} else if !strings.Contains(strings.Join(r.aliases, ","), "DEBIAN-"+known) {
		t.Errorf("aliases: %v", r.aliases)
	}
	if r := read(alone); r.description != "only Debian" || r.vector != low || r.descriptionSource != "distribution" || r.cvssSource != "distribution" {
		t.Errorf("a CVE that only Debian describes: %+v", r)
	}
	// Any other source takes over from the distribution's copy, and the copy does not come back.
	load(strings.NewReplacer(known, alone, "GHSA-"+n, "GHSA-b"+n).Replace(ghsa))
	load(debian(alone, "only Debian", low))
	if r := read(alone); r.description != "GitHub's text" || r.vector != high || r.descriptionSource != "ghsa" {
		t.Errorf("after GitHub's advisory: %+v", r)
	}

	// The CVE's intelligence is found by the distribution's id; the id of an advisory about two CVEs means neither.
	if _, err := pool.Exec(ctx, `UPDATE vulnerability SET kev_date_added = '2024-01-01' WHERE id = $1`, known); err != nil {
		t.Fatal(err)
	}
	fs, err := syncer.Lookup(ctx, []string{"DEBIAN-" + known})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fs.GetKEV("DEBIAN-" + known); !ok {
		t.Error("the KEV entry of the CVE does not reach the Debian record")
	}
	var registered int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM vulnerability_alias WHERE alias = $1`, "RHSA-"+n).Scan(&registered)
	if registered != 0 {
		t.Error("an advisory about two CVEs was made an alias of one")
	}

	match := func(purl, base, version string) map[string]domain.RawFinding {
		t.Helper()
		findings, err := matcher.New(appStore).MatchComponentsWith(ctx, []domain.SBOMComponent{{Ref: "c", Purl: purl, PurlBase: base, Name: "c", Version: version}},
			matcher.Options{Comparison: matcher.CompareEcosystem})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]domain.RawFinding{}
		for _, f := range findings {
			if _, twice := out[f.RuleID]; twice {
				t.Errorf("%s is found twice", f.RuleID)
			}
			out[f.RuleID] = f
		}
		return out
	}
	ids := func(m map[string]domain.RawFinding) string {
		var out []string
		for id := range m {
			out = append(out, id)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}

	deb := match("pkg:deb/debian/lib"+n+"@1.0-1?distro=debian-12&upstream="+src, "pkg:deb/debian/lib"+n, "1.0-1")
	if ids(deb) != known+","+alone {
		t.Fatalf("Debian: %s", ids(deb))
	}
	if f := deb[known]; f.Location.Package.FixedVersion != "2.0-1" || f.Title != "the summary" || !strings.Contains(strings.Join(f.VulnIDs, ","), "DEBIAN-"+known) {
		t.Errorf("Debian's finding: %+v", f)
	}

	red := match("pkg:rpm/redhat/"+rpm+"@1.0-1.el9?distro=rhel-9.2", "pkg:rpm/redhat/"+rpm, "1.0-1.el9")
	if ids(red) != known+","+second {
		t.Fatalf("Red Hat: %s", ids(red))
	}
	// The CVE's own text and score; the advisory's score only for a CVE that nobody scored.
	if f := red[known]; f.Severity != domain.SeverityCritical || f.CVSSVector != high || f.Title != "the summary" || strings.Join(f.VulnIDs, ",") != known+",RHSA-"+n {
		t.Errorf("the scored CVE: %+v", f)
	}
	if f := red[second]; f.CVSSVector != low || f.Title == "security update" || f.Location.Package.FixedVersion != "0:2.0-1.el9" {
		t.Errorf("the CVE nobody scored: %+v", f)
	}
	if got := match("pkg:rpm/redhat/"+rpm+"@2.0-1.el9?distro=rhel-9.2", "pkg:rpm/redhat/"+rpm, "2.0-1.el9"); len(got) != 0 {
		t.Errorf("the fixed build: %s", ids(got))
	}

	// Ubuntu's notice about both covers two releases, and says that only one of the CVEs concerns 24.04 (D216).
	usn, ubuntu := "USN-"+n, "ubu-"+n
	release := func(name, codename, cves string) string {
		return `{"package":{"ecosystem":"` + name + `","name":"` + ubuntu + `","purl":"pkg:deb/ubuntu/` + ubuntu + `?arch=source&distro=` + codename + `"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.0-1"}]}],"database_specific":{"cves_map":{"cves":[` + cves + `]}}}`
	}
	notice := func(noble string) string {
		return `{"id":"` + usn + `","upstream":["` + second + `","` + known + `","UBUNTU-` + known + `"],"details":"about two","modified":"2024-01-01T00:00:00Z","affected":[` +
			release("Ubuntu:24.04:LTS", "noble", noble) + `,` + release("Ubuntu:25.10", "questing", `{"id":"`+known+`"},{"id":"`+second+`"}`) + `]}`
	}
	in := func(distro string) string {
		return ids(match("pkg:deb/ubuntu/"+ubuntu+"@1.0-1?distro=ubuntu-"+distro, "pkg:deb/ubuntu/"+ubuntu, "1.0-1"))
	}
	load(notice(`{"id":"` + known + `"}`))
	if got := in("24.04"); got != known {
		t.Errorf("24.04: %q, want only %s", got, known)
	}
	if got := in("25.10"); got != known+","+second {
		t.Errorf("25.10: %q, want both", got)
	}
	// The publisher corrects the notice: the release has neither, and nothing is left, not even the notice under its own id.
	load(notice(`{"id":"CVE-2097-9"}`))
	if got := in("24.04"); got != "" {
		t.Errorf("24.04 after the correction: %q, want nothing", got)
	}
	// An empty list is not a statement.
	load(notice(``))
	if got := in("24.04"); got != known+","+second {
		t.Errorf("24.04 with an empty list: %q, want both", got)
	}

	// A notice about one CVE is known by that CVE. It too can cover a release that the CVE does not concern.
	usn, ubuntu = "USN-one-"+n, "ubu-one-"+n
	load(`{"id":"` + usn + `","upstream":["` + alone + `"],"details":"about one","modified":"2024-01-01T00:00:00Z","affected":[` +
		release("Ubuntu:24.04:LTS", "noble", `{"id":"CVE-2097-9"}`) + `,` + release("Ubuntu:25.10", "questing", `{"id":"`+alone+`"}`) + `]}`)
	if got := in("24.04"); got != "" {
		t.Errorf("one CVE, 24.04: %q, want nothing", got)
	}
	if got := in("25.10"); got != alone {
		t.Errorf("one CVE, 25.10: %q, want %s", got, alone)
	}
}
