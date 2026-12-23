//go:build corpus

package store_test

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/package-url/packageurl-go"

	"rampart/hack/corpus/compare"
	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/sbom"
)

// TestMatcherAgainstOtherScanners compares the built-in matcher with Grype, Trivy and osv-scanner on the SBOMs of
// internal/testdata/sbom-corpus (docs/16 D216). It runs in .github/workflows/matcher-corpus.yml, which makes the scanners' answers and
// downloads the OSV archives first. The SBOMs are read by the shipped CycloneDX reader, and the advisories are loaded by the OSV feed's
// own code; only the records of packages that the corpus has are loaded, to keep the run short.
func TestMatcherAgainstOtherScanners(t *testing.T) {
	scans, archives, out := os.Getenv("RAMPART_CORPUS_SCANS"), os.Getenv("RAMPART_CORPUS_OSV"), os.Getenv("RAMPART_CORPUS_OUT")
	if scans == "" || archives == "" || out == "" {
		t.Fatal("set RAMPART_CORPUS_SCANS, RAMPART_CORPUS_OSV and RAMPART_CORPUS_OUT")
	}
	minRecall := 0.0
	if v := os.Getenv("RAMPART_CORPUS_MIN_RECALL"); v != "" {
		var err error
		if minRecall, err = strconv.ParseFloat(v, 64); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Minute)
	defer cancel()
	appStore, sysStore := setupStores(t, ctx)

	docs, err := filepath.Glob(filepath.Join("..", "testdata", "sbom-corpus", "*.cdx.json.gz"))
	if err != nil || len(docs) < 15 {
		t.Fatalf("%d SBOMs in the corpus, %v", len(docs), err)
	}
	type document struct {
		name  string
		comps []domain.SBOMComponent
	}
	var corpus []document
	wanted := map[string]bool{}
	for _, path := range docs {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		z, err := gzip.NewReader(f)
		if err != nil {
			t.Fatal(err)
		}
		_, comps, _, err := sbom.ParseSBOMStream(ctx, "cyclonedx", z)
		_ = f.Close()
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		corpus = append(corpus, document{strings.TrimSuffix(filepath.Base(path), ".cdx.json.gz"), comps})
		for _, c := range comps {
			if p, err := packageurl.FromString(c.Purl); err == nil {
				source, _, _ := strings.Cut(p.Qualifiers.Map()["upstream"], "@")
				if nvr, ok := strings.CutSuffix(source, ".src.rpm"); ok { // name-version-release
					if parts := strings.Split(nvr, "-"); len(parts) > 2 {
						source = strings.Join(parts[:len(parts)-2], "-")
					}
				}
				wanted[lastName(p.Name)], wanted[lastName(source)] = true, true
			}
		}
	}

	syncer := enrich.NewFeedSyncer(sysStore.Pool())
	zips, _ := filepath.Glob(filepath.Join(archives, "*.zip"))
	if len(zips) < 14 {
		t.Fatalf("%d OSV archives", len(zips))
	}
	for _, path := range zips {
		start := time.Now()
		small, kept := onlyWanted(t, path, wanted)
		n, err := syncer.SyncOSVZip(ctx, small)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		t.Logf("%s: %d of the archive's records name a package of the corpus, %d written, %s", filepath.Base(path), kept, n, time.Since(start).Round(time.Second))
	}
	ownerURL, _ := getTestPostgresURLs(t) // only the owner may ANALYZE
	owner, err := pgx.Connect(ctx, ownerURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = owner.Close(context.WithoutCancel(ctx)) }()
	if _, err := owner.Exec(ctx, `ANALYZE vulnerability_affected`); err != nil {
		t.Fatal(err)
	}

	readers := map[string]func(io.Reader) ([]compare.Hit, error){"grype": compare.ReadGrype, "trivy": compare.ReadTrivy, "osv-scanner": compare.ReadOSVScanner}
	var rows []compare.Row
	var notes []string
	for _, d := range corpus {
		findings, report, err := matcher.New(appStore).MatchComponentsReport(ctx, d.comps, matcher.Options{Comparison: matcher.CompareEcosystem})
		if err != nil {
			t.Fatalf("%s: %v", d.name, err)
		}
		purls := make([]string, 0, len(d.comps))
		for _, c := range d.comps {
			purls = append(purls, c.Purl)
		}
		var ours []compare.Hit
		for _, f := range findings {
			ours = append(ours, compare.Hit{Purl: f.Location.Package.Purl, IDs: append([]string{f.RuleID}, f.VulnIDs...)})
		}
		tools := map[string][]compare.Hit{}
		for tool, read := range readers {
			raw, err := os.ReadFile(filepath.Join(scans, d.name+"."+tool+".json"))
			if err != nil {
				t.Fatal(err)
			}
			if tools[tool], err = read(bytes.NewReader(raw)); err != nil {
				t.Fatalf("%s: %v", d.name, err)
			}
		}
		ix := compare.NewIndex(purls)
		got, unplaced := compare.Compare(d.name, ix, ours, tools)
		ecosystem := osvEcosystemOf(purls)
		for i := range got {
			got[i].MarkGaps(func(p compare.Pair) bool {
				var has bool
				if err := sysStore.Pool().QueryRow(ctx, `
					SELECT EXISTS (SELECT 1 FROM vulnerability_affected va JOIN vulnerability v ON v.id = va.vulnerability_id
					                WHERE lower(va.package_name) = ANY($1) AND (v.id = $2 OR $2 = ANY(v.aliases)) AND va.withdrawn IS NULL
					                  AND (va.cves IS NULL OR $2 = ANY(va.cves))
					                  AND ($3 = '' OR va.ecosystem LIKE $3))`,
					ix.Names(p.Package), p.Vulnerability, map[bool]string{true: ecosystem}[slices.Contains([]string{"deb", "apk", "rpm"}, got[i].Type)]).Scan(&has); err != nil {
					t.Fatal(err)
				}
				return has
			})
		}
		rows = append(rows, got...)
		if len(unplaced) > 0 {
			notes = append(notes, fmt.Sprintf("%s: hits on a package that the SBOM does not list: %v", d.name, unplaced))
		}
		if report.NotCompared > 0 {
			reasons := map[string]bool{}
			for _, s := range report.Samples {
				if s.Error != "" {
					reasons[s.Purl+": "+s.Error] = true
				}
			}
			list := make([]string, 0, len(reasons))
			for r := range reasons {
				list = append(list, r)
			}
			sort.Strings(list)
			notes = append(notes, fmt.Sprintf("%s: %d of %d not compared, for example %s", d.name, report.NotCompared, report.Compared, strings.Join(list[:min(3, len(list))], "; ")))
		}
	}

	agreed, found, noRecord := writeCorpusReport(t, out, rows, notes)
	if agreed < 1000 {
		t.Errorf("the scanners agree on %d pairs only: the comparison itself is broken", agreed)
	}
	recall := float64(found) / float64(max(agreed-noRecord, 1))
	t.Logf("two scanners agree on %d pairs; OSV has no record of %d; of the rest the matcher finds %d, %.2f%%", agreed, noRecord, found, 100*recall)
	if recall < minRecall {
		t.Errorf("the matcher finds %.2f%% of what two other scanners agree on and OSV has a record of; the least is %.2f%%", 100*recall, 100*minRecall)
	}
}

// osvEcosystemOf is the ecosystem of OSV for the distribution release that the package URLs name, as a LIKE pattern; "" when none does.
func osvEcosystemOf(purls []string) string {
	for _, raw := range purls {
		p, err := packageurl.FromString(raw)
		if err != nil || (p.Type != "deb" && p.Type != "apk" && p.Type != "rpm") {
			continue
		}
		distro := p.Qualifiers.Map()["distro"]
		release := distro[strings.LastIndexByte(distro, '-')+1:]
		if release == "" {
			continue
		}
		parts := strings.SplitN(release, ".", 3)
		switch p.Namespace {
		case "debian":
			return "Debian:" + parts[0]
		case "ubuntu":
			return "Ubuntu:" + release + "%"
		case "alpine":
			return "Alpine:v" + strings.Join(parts[:min(2, len(parts))], ".")
		case "rocky":
			return "Rocky Linux:" + parts[0]
		case "almalinux", "alma":
			return "AlmaLinux:" + parts[0]
		case "redhat":
			return "Red Hat:enterprise_linux:" + parts[0] + "%"
		}
	}
	return ""
}

// lastName is the part of a package's name that every way of writing it has.
func lastName(name string) string {
	name = strings.ToLower(name[strings.LastIndexAny(name, "/:")+1:])
	return strings.NewReplacer("_", "-", ".", "-").Replace(name)
}

// onlyWanted copies the records that name a wanted package into an archive of their own.
func onlyWanted(t *testing.T, path string, wanted map[string]bool) (string, int) {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = zr.Close() }()
	f, err := os.CreateTemp(t.TempDir(), "osv-*.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zw := zip.NewWriter(f)
	kept := 0
	for _, e := range zr.File {
		r, err := e.Open()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := io.ReadAll(r)
		_ = r.Close()
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			Affected []struct {
				Package struct {
					Name string `json:"name"`
				} `json:"package"`
			} `json:"affected"`
		}
		if json.Unmarshal(raw, &rec) != nil {
			continue
		}
		for _, a := range rec.Affected {
			if n := lastName(a.Package.Name); n != "" && wanted[n] {
				w, err := zw.CreateHeader(&zip.FileHeader{Name: e.Name, Method: zip.Store})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := w.Write(raw); err != nil {
					t.Fatal(err)
				}
				kept++
				break
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return f.Name(), kept
}

// writeCorpusReport writes report.md, the table, misses.tsv, what the matcher does not report, and alone.tsv, what only the matcher does.
func writeCorpusReport(t *testing.T, dir string, rows []compare.Row, notes []string) (agreed, found, noRecord int) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	var b, misses, alone strings.Builder
	byType := map[string]*compare.Row{}
	var types []string
	table := func(first string) {
		fmt.Fprintf(&b, "| %s | Two scanners agree | Matcher finds | Recall | OSV has no record | Recall on record | Matcher in all | Matcher alone | Grype | Trivy | osv-scanner |\n|---|---|---|---|---|---|---|---|---|---|---|\n", first)
	}
	line := func(name string, r compare.Row) {
		fmt.Fprintf(&b, "| %s | %d | %d | %.1f%% | %d | %.1f%% | %d | %d | %d | %d | %d |\n", name, r.Agreed, r.Found, 100*r.Recall(), r.NoRecord, 100*r.RecallOnRecord(), r.Ours, len(r.Alone), r.Tools["grype"], r.Tools["trivy"], r.Tools["osv-scanner"])
	}
	total := compare.Row{Tools: map[string]int{}}
	add := func(to *compare.Row, r compare.Row) {
		to.Agreed, to.Found, to.Ours, to.Alone, to.NoRecord = to.Agreed+r.Agreed, to.Found+r.Found, to.Ours+r.Ours, append(to.Alone, r.Alone...), to.NoRecord+r.NoRecord
		for k, v := range r.Tools {
			to.Tools[k] += v
		}
	}
	for _, r := range rows {
		if byType[r.Type] == nil {
			byType[r.Type] = &compare.Row{Tools: map[string]int{}}
			types = append(types, r.Type)
		}
		add(byType[r.Type], r)
		add(&total, r)
		for _, m := range r.Missed {
			why := "the matcher"
			if m.NoRecord {
				why = "OSV has no record"
			}
			fmt.Fprintf(&misses, "%s\t%s\t%s\t%s\t%s\n", r.SBOM, m.Package, m.Vulnerability, strings.Join(m.By, ","), why)
		}
		for _, p := range r.Alone {
			fmt.Fprintf(&alone, "%s\t%s\t%s\n", r.SBOM, p.Package, p.Vulnerability)
		}
	}
	sort.Strings(types)
	b.WriteString("## The matcher and three other scanners\n\n")
	table("Packages")
	for _, typ := range types {
		line(typ, *byType[typ])
	}
	line("**all**", total)
	b.WriteString("\n")
	table("SBOM")
	for _, r := range rows {
		line(r.SBOM+" ("+r.Type+")", r)
	}
	if len(notes) > 0 {
		b.WriteString("\n### Notes\n\n")
		for _, n := range notes {
			b.WriteString("- " + n + "\n")
		}
	}
	for name, text := range map[string]string{"report.md": b.String(), "misses.tsv": misses.String(), "alone.tsv": alone.String()} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return total.Agreed, total.Found, total.NoRecord
}
