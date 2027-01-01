package report

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

func at(s string) time.Time {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		panic(err)
	}
	return t
}

func ptr[T any](v T) *T { return &v }

// sample is a tenant with something in every part of the report. Its words are long on purpose: nothing may be cut.
func sample() *Data {
	to := at("2026-12-24T08:00:00Z")
	d := &Data{Title: "Monthly security report", Tenant: "Acme", From: to.AddDate(0, 0, -30), To: to, Link: "https://rampart.example.com",
		Reference: "SR-2026-12-24-7F3A", Version: "0.5.0", Risk: risk.Builtin().Describe(), SLAPolicy: domain.DefaultSLAPolicy()}
	d.Changes = domain.Changes{New: 0, Reopened: 4, Fixed: 0}
	d.SLA = domain.SLAStanding{Within: 81, Late: 9, Breached: 8, Adherence: ptr(81.0 / 98)}
	d.MTTR = []domain.MTTR{{Band: "critical", Days: 4.2}, {Band: "high", Days: 11}, {Band: "medium", Days: 38}}

	sev := func(n int, s string) domain.ReportPoints {
		return domain.ReportPoints{What: s + " severity", Group: "severity", Points: n}
	}
	kev := domain.ReportPoints{What: "known to be exploited", Group: "threat", Points: 300}
	epss := domain.ReportPoints{What: "likely to be exploited (EPSS 97%)", Group: "threat", Points: 150}
	net := domain.ReportPoints{What: "on the internet", Group: "context", Points: 100}
	crit := domain.ReportPoints{What: "critical application", Group: "context", Points: 100}
	prod := domain.ReportPoints{What: "in production", Group: "context", Points: 60}
	waf := domain.ReportPoints{What: "behind a firewall", Group: "reduction", Points: -80}
	find := func(app, title, tool, rule string, due, seen int, ps ...domain.ReportPoints) domain.ReportFinding {
		f := domain.ReportFinding{ID: uuid.New(), Title: title, Application: app, Tool: tool, Rule: rule, Points: ps, FirstSeen: to.AddDate(0, 0, -seen), Due: ptr(to.AddDate(0, 0, due))}
		for _, p := range ps {
			f.Score += p.Points
		}
		f.Score = min(1000, max(0, f.Score))
		f.Band = "low"
		for _, b := range []string{"medium", "high", "critical"} {
			if f.Score >= d.Risk.Bands[b] {
				f.Band = b
			}
		}
		return f
	}
	pay := "Payments API"
	log4j := find(pay, "CVE-2021-44228: remote code execution in log4j-core through a lookup in a logged message, in every version from 2.0-beta9 up to and including 2.14.1", "Trivy", "CVE-2021-44228", -3, 17, sev(600, "critical"), kev, epss, net, crit, prod)
	log4j.CVE, log4j.Package, log4j.Fixed, log4j.Exploited = "CVE-2021-44228", "org.apache.logging.log4j:log4j-core 2.14.1", "2.17.1", true
	log4j.Place = "registry.example.com/payments/payments-api@sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	http2 := find(pay, "HTTP/2 rapid reset: a client can open and cancel streams until the server has no resources left", "Grype", "CVE-2023-44487", 4, 10, sev(400, "high"), kev, net, crit)
	http2.CVE, http2.Package, http2.Fixed = "CVE-2023-44487", "golang.org/x/net v0.14.0", "0.17.0"
	http2.Exploited = true
	icu := find(pay, "ICU4C through 79.1: use after free and double free via uloc_getTerritory() when a locale name comes from an untrusted source", "Trivy", "CVE-2026-154395", 25, 3, sev(400, "high"), net, crit)
	icu.CVE, icu.Package = "CVE-2026-154395", "libicu74 74.2-1ubuntu3"
	sqli := find(pay, "SQL injection: a query is put together from request parameters in the search of orders", "Semgrep", "java.spring.security.audit.spring-sqli.spring-sqli", 11, 22, sev(400, "high"), net, crit, prod, waf)
	sqli.Place = "services/orders/src/main/java/com/example/orders/infrastructure/persistence/OrderSearchRepositoryImpl.java:218"
	var fs []domain.ReportFinding
	fs = append(fs, log4j, http2, icu, sqli)
	for _, l := range []string{"build.yml:31", "build.yml:58", "release.yml:22", "release.yml:47", "nightly.yml:19"} {
		f := find(pay, "Unpinned action reference: an action is not pinned to a hash, so whoever can move its tag can run code in this workflow (required by blanket policy)", "zizmor", "zizmor/unpinned-uses", 46, 9, sev(400, "high"))
		f.Place = ".github/workflows/" + l
		fs = append(fs, f)
	}
	for i := range 16 {
		f := find(pay, "Set the SHELL option -o pipefail before RUN with a pipe in it. If you are using /bin/sh in an Alpine image or if your shell is symlinked to busybox then consider explicitly setting your SHELL to /bin/ash, or disable this check", "Hadolint", "DL4006", 46, 40, sev(200, "medium"), crit)
		f.Place = fmt.Sprintf("images/base/Dockerfile:%d", 12+i*7)
		fs = append(fs, f)
	}
	fs = append(fs, find(pay, "Overly broad permissions: default permissions used due to no permissions: block", "zizmor", "zizmor/excessive-permissions", 80, 95, sev(80, "low"), crit))
	fs[len(fs)-1].Due = nil
	key := find("Web shop", "Hard-coded AWS key, which the provider says is live", "Gitleaks", "aws-access-token", -9, 23, sev(600, "critical"), domain.ReportPoints{What: "the secret works", Group: "threat", Points: 250})
	key.Place = "deploy/legacy/terraform.tfvars:4"
	gate := find("بوابة الدفع", "رمز الجلسة لا ينتهي عند تسجيل الخروج", "Semgrep", "session-not-invalidated", 20, 14, sev(400, "high"), net)

	last := func(days int, hour int) *time.Time {
		return ptr(to.AddDate(0, 0, -days).Add(-time.Duration(hour) * time.Hour))
	}
	kinds := func(states ...any) (out []domain.ReportKind) {
		for i, k := range []string{"sast", "sca", "secret", "iac", "container", "dast", "cspm"} {
			r := domain.ReportKind{Kind: k, State: domain.KindNone, Open: map[string]int{}}
			switch v := states[i].(type) {
			case string:
				r.State = v
			case map[string]int:
				r.State, r.Open = domain.KindOpen, v
			}
			out = append(out, r)
		}
		return out
	}
	type m = map[string]int
	add := func(name, team, crit string, internet bool, open m, late int, last *time.Time, ks []domain.ReportKind, src []domain.ReportSource, fs []domain.ReportFinding) {
		a := domain.ReportApplication{Listed: true, Team: team, Kinds: ks, Sources: src, Findings: fs}
		a.ID, a.Name, a.Criticality, a.InternetFacing, a.Open, a.SLABreached, a.LastScan, a.AssetCount = uuid.New(), name, crit, internet, open, late, last, 6
		a.PostureScore = risk.CalculatePostureScore(open, a.AssetCount, nil, 0)
		d.ReportFacts.Applications = append(d.ReportFacts.Applications, a)
	}
	add(pay, "Payments platform", "critical", true, m{"critical": 2, "high": 7, "medium": 16, "low": 1}, 1, last(0, 3),
		kinds(m{"high": 1}, m{"critical": 1, "high": 2}, domain.KindClean, m{"high": 5, "medium": 16, "low": 1}, m{"critical": 1, "high": 1}, domain.KindUnsure, nil),
		[]domain.ReportSource{
			{Tool: "Trivy", Version: "0.58.1", Parser: "trivy", Source: "payments-ci", Kinds: []string{"sca", "container", "secret", "iac"}, Scanned: last(0, 3), Received: last(0, 3), Runs: 41, Open: 2},
			{Tool: "Grype", Version: "0.87.0", Parser: "grype", Source: "payments-ci", Kinds: []string{"sca", "container"}, Scanned: last(0, 3), Received: last(0, 3), Runs: 41, Open: 1},
			{Tool: "Semgrep", Version: "1.99.0", Parser: "semgrep", Source: "payments-ci", Kinds: []string{"sast"}, Received: last(1, 6), Runs: 38, Open: 1},
			{Tool: "zizmor", Parser: "sarif", Source: "payments-workflows", Kinds: []string{"iac"}, Scanned: last(16, 2), Runs: 1, Open: 6,
				Failed: last(2, 0), Error: "the file is not SARIF: runs[0].tool.driver.name is missing"},
			{Tool: "Hadolint", Version: "2.12.0", Parser: "sarif", Source: "payments-ci", Kinds: []string{"iac"}, Scanned: last(0, 3), Runs: 41, Open: 16},
			{Tool: "ZAP", Version: "2.15.0", Parser: "zap", Source: "nightly-dast", Kinds: []string{"dast"}, Scanned: last(5, 7), Runs: 4},
		}, fs)
	add("Web shop", "Shop", "high", true, m{"critical": 1, "medium": 9, "low": 14}, 1, last(1, 5), kinds(m{"medium": 9}, m{"low": 14}, m{"critical": 1}, nil, domain.KindClean, nil, nil),
		[]domain.ReportSource{{Tool: "Gitleaks", Version: "8.21.2", Parser: "gitleaks", Source: "shop-ci", Kinds: []string{"secret"}, Scanned: last(1, 5), Runs: 29, Open: 1}}, []domain.ReportFinding{key})
	add("بوابة الدفع (نسخة 2)", "", "medium", true, m{"high": 1}, 0, last(3, 1), kinds(m{"high": 1}, domain.KindClean, domain.KindClean, nil, nil, nil, nil),
		[]domain.ReportSource{{Tool: "Semgrep", Version: "1.99.0", Parser: "semgrep", Source: "gateway", Kinds: []string{"sast"}, Scanned: last(3, 1), Runs: 7, Open: 1}}, []domain.ReportFinding{gate})
	add("Склад", "Logistics", "low", false, m{}, 0, last(20, 0), kinds(domain.KindClean, domain.KindClean, domain.KindUnsure, nil, nil, nil, nil),
		[]domain.ReportSource{{Tool: "Snyk", Parser: "snyk", Source: "warehouse", Kinds: []string{"sca", "sast"}, Scanned: last(20, 0), Runs: 1}}, nil)
	add("internal-back-office-reporting-and-reconciliation-service", "", "low", false, m{}, 0, nil, kinds(nil, nil, nil, nil, nil, nil, nil), nil, nil)

	d.Open = map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0}
	for i := range d.ReportFacts.Applications {
		a := &d.ReportFacts.Applications[i]
		d.Assets += a.AssetCount
		for b, n := range a.Open {
			d.Open[b] += n
		}
	}
	type c = domain.ReportControl
	type miss = domain.ReportMissing
	noDast, person := "No DAST scan ran in the last 30 days, so nothing can be said.", "A person attests this control, and nobody has yet."
	d.ReportFacts.Applications[0].Assets = &domain.ReportAssets{Total: 6, Lacking: 3, Gaps: []domain.ReportAsset{
		{Name: "https://payments.example.com", Type: "url", Missing: []string{"dast"}}, {Name: "payments/worker", Type: "workload"},
		{Name: "git.example.com/payments/platform/payments-reconciliation", Type: "repository", Last: last(44, 2), Missing: []string{"sast", "secret"}}}}
	for i := 1; i < 4; i++ {
		d.ReportFacts.Applications[i].Assets = &domain.ReportAssets{Total: 6}
	}
	d.ReportFacts.Applications[4].Assets = &domain.ReportAssets{}
	var cis []string
	for i := range 131 {
		cis = append(cis, fmt.Sprintf("%d.%d", i/20+1, i%20+1))
	}
	slsa := miss{Why: "No verified build provenance in the last 30 days, so nothing can be said.", Controls: []string{"build-l1", "build-l2", "build-l3"}}
	noCloud := miss{Why: "No cloud scan ran in the last 30 days, so nothing can be said.", Controls: cis}
	d.ReportFacts.Applications[0].Compliance = &domain.ReportCompliance{Scope: []string{"cis-kubernetes", "iso-27001", "owasp-top10-2025", "pci-dss", "slsa", "soc2"}, Unmet: []string{"soc2"}, Frameworks: []domain.ReportFramework{
		{ID: "cis", Name: "CIS Kubernetes Benchmark", Version: "2.0", Unknown: 131, Missing: []miss{noCloud}},
		{ID: "iso", Name: "ISO/IEC 27001, Annex A technology controls", Version: "2022", Met: 2, NotMet: 1, AtRisk: 1, Unknown: 1, Broken: []c{
			{ID: "8.8", Name: "Management of technical vulnerabilities", Why: "1 finding is past the deadline, so the control is out of compliance (3 open in all)."},
			{ID: "8.28", Name: "Secure coding", AtRisk: true, Why: "1 open finding counts against it, none past its deadline. The first falls due 4 Jan 2027."}}, Missing: []miss{{Why: person, Controls: []string{"8.25"}}}},
		{ID: "top", Name: "OWASP Top 10", Version: "2025", Met: 6, NotMet: 1, AtRisk: 1, Unknown: 2, Broken: []c{
			{ID: "A03", Name: "Software Supply Chain Failures", Why: "1 finding is past the deadline, so the control is out of compliance (3 open in all)."},
			{ID: "A05", Name: "Injection", AtRisk: true, Why: "1 open finding counts against it, none past its deadline. The first falls due 4 Jan 2027."}}, Missing: []miss{{Why: noDast, Controls: []string{"A02", "A10"}}}},
		{ID: "pci", Name: "PCI DSS, requirement 6 and 8.6.2", Version: "4.0.1", Met: 5, Unknown: 1, Missing: []miss{{Why: noDast, Controls: []string{"6.4.1"}}}},
		{ID: "slsa", Name: "SLSA Build track", Version: "1.2", Unknown: 3, Missing: []miss{slsa}},
	}}
	d.ReportFacts.Applications[1].Compliance = &domain.ReportCompliance{Frameworks: []domain.ReportFramework{{ID: "iso", Name: "ISO/IEC 27001, Annex A technology controls", Version: "2022", Met: 5}, {ID: "top", Name: "OWASP Top 10", Version: "2025", Met: 10}}}
	d.ReportFacts.Applications[4].Compliance = &domain.ReportCompliance{Scope: []string{"sox"}, Unmet: []string{"sox"}}
	d.ReportFacts.Applications[0].Type, d.ReportFacts.Applications[0].Repository, d.ReportFacts.Applications[0].Branch = "repo", "https://git.example.com/payments/platform/payments-api", "main"
	d.ReportFacts.Applications[0].Environment, d.ReportFacts.Applications[0].Version = "production", "v4.12.0"
	d.NotScanned = 2
	d.Loss = risk.PostureLoss(d.Open, d.Assets, d.SLA.Adherence, d.NotScanned)
	d.Posture = risk.CalculatePostureScore(d.Open, d.Assets, d.SLA.Adherence, d.NotScanned)
	for i := range 30 {
		p := domain.BandTrendPoint{Day: d.From.AddDate(0, 0, i+1).Format(time.DateOnly), Critical: 5 - i/12, High: 14 - i/5, Medium: 38 - i/2 + i%3, Low: 15 + i%2, New: (i * 7) % 5, Fixed: (i * 5) % 7}
		if i == 29 {
			p.Critical, p.High, p.Medium, p.Low = d.Open["critical"], d.Open["high"], d.Open["medium"], d.Open["low"]
		}
		d.Changes.New, d.Changes.Fixed = d.Changes.New+p.New, d.Changes.Fixed+p.Fixed
		d.Trend = append(d.Trend, p)
	}
	d.OpenBefore = 72
	d.Ages = [4]map[string]int{{"critical": 1, "high": 1, "low": 3}, {"critical": 2, "high": 7, "medium": 4, "low": 4}, {"medium": 19, "low": 5}, {"medium": 2, "low": 3}}
	d.Exploited, d.ExploitedTotal = []domain.ReportFinding{log4j, http2}, 2
	d.Overdue, d.OverdueTotal = []domain.ReportFinding{key, log4j}, 2
	d.Top = []domain.ReportFinding{log4j, http2, key, icu, sqli, gate, fs[4], fs[5], fs[6], fs[7]}
	d.Campaigns = []domain.FindingGroup{
		{Name: "Exploited vulnerabilities first", Owner: "security@example.com", DueOn: "2027-01-04", Progress: domain.GroupProgress{Open: 9, InProgress: 6, Fixed: 22, Dismissed: 3}},
		{Name: "Rotate the leaked keys", DueOn: "2026-12-21", Progress: domain.GroupProgress{Open: 3, Fixed: 5}},
	}
	d.Accepted = []domain.ReportAcceptance{
		{Reason: "The affected function is not called by this service, and the library is replaced in the next release. The team looks at it again when the release is out.", Findings: 3, Worst: "high", Owner: "payments@example.com", Approver: "security@example.com", Until: to.AddDate(0, 0, 40)},
		{Reason: "Test environment only.", Findings: 12, Worst: "medium", Owner: "shop@example.com", Until: to.AddDate(0, 0, 6)},
	}
	d.Feeds = []domain.ReportFeed{
		{Name: "OSV", Gives: "Vulnerabilities of packages, and the versions they are in", Records: 214530, Synced: last(0, 2)},
		{Name: "NVD", Gives: "Severity and description of a CVE", Records: 291112, Synced: last(0, 1)},
		{Name: "CISA KEV", Gives: "Which vulnerabilities are exploited, and until when agencies have to act", Records: 1498, Synced: last(0, 5)},
		{Name: "FIRST EPSS", Gives: "How likely a vulnerability is exploited in the next 30 days", Records: 301544, Synced: last(1, 5), Error: "HTTP 503"},
	}
	return d
}

func pdf(t *testing.T, d *Data) []byte {
	t.Helper()
	b, err := Render(d)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(b, []byte("%PDF-")) || !bytes.Contains(b[len(b)-16:], []byte("%%EOF")) {
		t.Fatal("not a whole PDF")
	}
	return b
}

func TestRender_Sample(t *testing.T) {
	b := pdf(t, sample())
	if len(b) > 400<<10 {
		t.Errorf("%d bytes: too large to send by mail to many people", len(b))
	}
	if out := os.Getenv("RAMPART_REPORT_SAMPLE"); out != "" {
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// oneApp is the report about one application of the sample.
func oneApp() *Data {
	d := sample()
	a := d.ReportFacts.Applications[0]
	d.ReportFacts.Applications, d.Applications = d.ReportFacts.Applications[:1], []string{a.Name}
	d.Open, d.Assets, d.NotScanned = a.Open, a.AssetCount, 0
	d.Loss, d.Posture = risk.PostureLoss(d.Open, d.Assets, d.SLA.Adherence, 0), risk.CalculatePostureScore(d.Open, d.Assets, d.SLA.Adherence, 0)
	return d
}

func TestRender_OneApplication(t *testing.T) {
	b := pdf(t, oneApp())
	if out := os.Getenv("RAMPART_REPORT_SAMPLE"); out != "" {
		if err := os.WriteFile(out, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// drawn is a line of text on a page.
type drawn struct {
	page       int
	x, y, w, h float64
	s          string
}

func lines(t *testing.T, d *Data) []drawn {
	t.Helper()
	var out []drawn
	if _, err := render(d, func(page int, x, y, w, h float64, s string) { out = append(out, drawn{page, x, y, w, h, s}) }); err != nil {
		t.Fatal(err)
	}
	return out
}

// hard is the sample with what breaks a layout: words without a space, titles of a whole page, hundreds of places, and many applications.
func hard() *Data {
	d := sample()
	a := &d.ReportFacts.Applications[0]
	a.Name = strings.Repeat("payments-", 30)
	a.Repository = "https://git.example.com/" + strings.Repeat("group/", 40)
	a.Team = strings.Repeat("Ü", 200)
	a.Sources[0].Version = strings.Repeat("1.2.3-rc", 20)
	a.Sources[3].Error = strings.Repeat("unexpected token at the end of the file ", 30)
	f := a.Findings[0]
	f.Title, f.Rule, f.Package, f.Place = strings.Repeat("W", 700), strings.Repeat("rule.", 60), strings.Repeat("p", 300), strings.Repeat("dir/", 90)+"x.go:1"
	a.Findings = append(a.Findings, f)
	for i := range 400 {
		g := a.Findings[1]
		g.ID, g.Title, g.Place = uuid.New(), "The same words", fmt.Sprintf("some/where/%s/%d", strings.Repeat("deep/", 12), i)
		a.Findings = append(a.Findings, g)
	}
	for i := range 40 {
		b := d.ReportFacts.Applications[1+i%4]
		b.ID, b.Name, b.Listed = uuid.New(), fmt.Sprintf("Service %d", i), i < 20
		d.ReportFacts.Applications = append(d.ReportFacts.Applications, b)
	}
	fw := &a.Compliance.Frameworks[1]
	for i := range 40 {
		fw.Broken = append(fw.Broken, domain.ReportControl{ID: strings.Repeat("9.", 40) + fmt.Sprint(i), Name: strings.Repeat("A control with a long name ", 12), AtRisk: i%2 == 0, Why: strings.Repeat("because ", 60)})
	}
	fw.Name, fw.Version = strings.Repeat("Framework", 20), strings.Repeat("v1.", 40)
	a.Assets.Total, a.Assets.Lacking = 9000, 8000
	a.Assets.Gaps[0].Name = "https://" + strings.Repeat("a", 380)
	d.Accepted[0].Reason = strings.Repeat("because we said so and nobody wrote it shorter ", 20)
	d.Campaigns[0].Name = strings.Repeat("campaign", 20)
	d.Risk.Factors[0].Reason = strings.Repeat("a very long reason ", 30)
	d.Title, d.Tenant = strings.Repeat("Security report of the whole group ", 6), strings.Repeat("Tenant ", 40)
	return d
}

// Nothing is cut, nothing leaves the page, and no line is written over another one.
func TestRender_EveryLineHasItsPlace(t *testing.T) {
	log := hard()
	endless := strings.Repeat("a line of a log ", 4000) + strings.Repeat("x", 20000)
	a := &log.ReportFacts.Applications[0]
	a.Findings = a.Findings[:3]
	for i := range a.Findings {
		f := &a.Findings[i]
		f.ID, f.Title, f.Rule, f.Package, f.Place, f.Fixed, f.Tool = uuid.New(), endless, endless, endless, endless, "1", endless
	}
	a.Sources[0].Tool, a.Sources[3].Error, log.Accepted[0].Reason = endless, endless, endless
	empty := &Data{Tenant: "New", From: at("2026-12-01T00:00:00Z"), To: at("2026-12-24T00:00:00Z"), Risk: risk.Builtin().Describe(), SLAPolicy: domain.DefaultSLAPolicy()}
	for name, d := range map[string]*Data{"sample": sample(), "one": oneApp(), "hard": hard(), "log": log, "empty": empty} {
		all := lines(t, d)
		byPage := map[int][]drawn{}
		for _, l := range all {
			if strings.Contains(l.s, "…") {
				t.Errorf("%s: page %d: %q is cut", name, l.page, l.s)
			}
			if l.x < margin-0.05 || l.x+l.w > pageW-margin+0.05 || l.y < margin-1 || l.y+l.h > pageH-9 {
				t.Errorf("%s: page %d: %q is outside of the page: %.1f to %.1f, at %.1f", name, l.page, l.s, l.x, l.x+l.w, l.y)
			}
			if strings.TrimSpace(l.s) != "" {
				byPage[l.page] = append(byPage[l.page], l)
			}
		}
		for page, ls := range byPage {
			for i, a := range ls {
				for _, b := range ls[i+1:] {
					if a.x+a.w > b.x+0.1 && b.x+b.w > a.x+0.1 && a.y+a.h > b.y+0.9 && b.y+b.h > a.y+0.9 {
						t.Errorf("%s: page %d: %q (%.1f, %.1f) is written over %q (%.1f, %.1f)", name, page, a.s, a.x, a.y, b.s, b.x, b.y)
					}
				}
			}
		}
	}
}

func text(ls []drawn) string {
	var b strings.Builder
	for _, l := range ls {
		b.WriteString(l.s)
		b.WriteByte(' ')
	}
	return b.String()
}

// The words of a finding are all there, whatever their length, up to what is a whole log; and that says that it goes on.
func TestRender_WholeTitles(t *testing.T) {
	d := sample()
	got := text(lines(t, d))
	for _, f := range d.ReportFacts.Applications[0].Findings {
		if !strings.Contains(got, f.Title) {
			t.Errorf("%q is not whole", f.Title)
		}
	}
	for _, want := range []string{
		"trivy parser", "Version 0.58.1", "From payments-ci", "Time of arrival", "Failed on 22 Dec 2026: the file is not SARIF", "16 days old", // where the data comes from
		"400 high severity + 100 on the internet + 100 critical application + 60 in production - 80 behind a firewall = 580", "= 1,310, counted as 1,000",
		"16 places: images/base/Dockerfile:12,", "and 4 more", "5 places: .github/workflows/build.yml:31,",
		"repaired in 2.17.1", "no repaired version is known", "SR-2026-12-24-7F3A", "Approved without a second person", "The last try failed", "Reviewed by",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in the report", want)
		}
	}
	d.ReportFacts.Applications[0].Findings[0].Title = strings.Repeat("long ", 200)
	if !strings.Contains(text(lines(t, d)), "(the text goes on in Rampart)") {
		t.Error("a title that was shortened does not say so")
	}
}

// Where an application stands, why, what is missing to know more, and which of its assets nobody looked at.
func TestRender_Compliance(t *testing.T) {
	d := sample()
	got := text(lines(t, d))
	for _, want := range []string{
		"Compliance, in applications", "Compliance, in controls", "PCI DSS, requirement 6 and 8.6.2", "Nothing can be said about any control of CIS Kubernetes Benchmark 2.0 and SLSA Build track 1.2.",
		"Management of technical vulnerabilities", "1 finding is past the deadline, so the control is out of compliance (3 open in all).", "The first falls due 4 Jan 2027.",
		"CIS Kubernetes Benchmark 2.0: 131 controls", "OWASP Top 10 2025: A02, A10", "A person attests this control, and nobody has yet.",
		"3 of 6 assets. The application can look fine while nobody has looked at these.", "https://payments.example.com", "By any tool", "Source code, Secrets", "10 Nov 2026",
		"None. In the last 30 days each of its 6 assets was tested", "Rampart knows no asset of this application.", "It is no certificate.",
		"The application asks for cis-kubernetes, iso-27001, owasp-top10-2025, pci-dss, slsa and soc2 (complianceScope).", "No framework here is for soc2, so nothing is said about it.",
		"The application asks for sox (complianceScope).", "No framework here is for sox,", "The application does not say which frameworks it has to meet",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in the report", want)
		}
	}
	if strings.Contains(got, "1.2, 1.3, 1.4") {
		t.Error("a whole benchmark is listed by its ids")
	}
	// The report about one application has no table that compares them.
	if got := text(lines(t, oneApp())); strings.Contains(got, "Compliance, in applications") || !strings.Contains(got, "Compliance, in controls") {
		t.Error("the report about one application")
	}
	if got := text(lines(t, hard())); !strings.Contains(got, "27 more are in Rampart.") || !strings.Contains(got, "7,997 more lack a test.") {
		t.Error("what is left out is not counted")
	}
	for i := range d.ReportFacts.Applications {
		d.ReportFacts.Applications[i].Compliance, d.ReportFacts.Applications[i].Assets = nil, nil
	}
	if got := text(lines(t, d)); strings.Contains(got, "Compliance, in") || strings.Contains(got, "Assets that lack") {
		t.Error("a heading without anything under it")
	}
}

// Every application counts once for a framework, by its worst control.
func TestRender_Standing(t *testing.T) {
	d := sample()
	fw := func(met, risk, broken, unknown int) *domain.ReportCompliance {
		return &domain.ReportCompliance{Frameworks: []domain.ReportFramework{{ID: "x", Name: "Framework X", Version: "1", Met: met, AtRisk: risk, NotMet: broken, Unknown: unknown}}}
	}
	for i, f := range []*domain.ReportCompliance{fw(9, 9, 9, 9), fw(9, 9, 0, 9), fw(9, 0, 0, 9), fw(9, 0, 0, 0), fw(3, 0, 1, 0)} {
		d.ReportFacts.Applications[i].Compliance = f
	}
	var row []string
	all := lines(t, d)
	for _, l := range all {
		if l.s == "Framework X" && row == nil {
			for _, n := range all {
				if n.page == l.page && n.y == l.y && n.x > l.x {
					row = append(row, n.s)
				}
			}
		}
	}
	if strings.Join(row, " ") != "1 1 2 1" {
		t.Errorf("met, at risk, not met, not known: %v", row)
	}
}

// What is about the whole tenant is said in one place.
func TestRender_TheTenantOnce(t *testing.T) {
	for name, d := range map[string]*Data{"all": sample(), "one": oneApp()} {
		n := 0
		for _, l := range lines(t, d) {
			if l.s == number(d.Posture) || strings.Contains(l.s, number(d.Posture)+" of 1,000") {
				n++
			}
		}
		if n != 1 {
			t.Errorf("%s: the posture score is there %d times", name, n)
		}
		if n := strings.Count(text(lines(t, d)), "82% were kept"); n != 1 {
			t.Errorf("%s: the deadlines are there %d times", name, n)
		}
	}
}

// The contents and the table of the applications have the pages on which things are.
func TestRender_Pages(t *testing.T) {
	d := hard()
	all := lines(t, d)
	begins := map[string]int{}
	last := 0
	for _, l := range all {
		last = max(last, l.page)
		for i, n := range partNames {
			if title := fmt.Sprintf("%d. %s", i+1, n); l.s == title && l.h == 8 {
				begins[title] = l.page
			}
		}
	}
	if len(begins) != len(partNames) {
		t.Fatalf("parts: %v", begins)
	}
	for title, page := range begins {
		ok := false
		for _, l := range all {
			if l.s != title || l.h == 8 {
				continue
			}
			for _, n := range all {
				ok = ok || n.page == l.page && n.y == l.y && n.x > l.x && n.x < l.x+90 && n.s == fmt.Sprint(page)
			}
		}
		if !ok {
			t.Errorf("the contents do not say that %q is on page %d", title, page)
		}
	}
	if !strings.Contains(text(all), fmt.Sprintf("Page %d of %d", last, last)) || !strings.Contains(text(all), "20 applications with lower scores are only in the table of part 2.") {
		t.Error("the number of pages, or of the applications that are left out, is not there")
	}
}

func TestTogether(t *testing.T) {
	due := at("2027-01-01T00:00:00Z")
	f := domain.ReportFinding{Title: "a", Tool: "t", Rule: "r", Application: "x", Score: 400, Due: &due, Place: "1"}
	other := func(change func(*domain.ReportFinding)) domain.ReportFinding { g := f; change(&g); return g }
	got := together([]domain.ReportFinding{f, other(func(g *domain.ReportFinding) { g.Place = "2" }), other(func(g *domain.ReportFinding) { g.Place = "2" }),
		other(func(g *domain.ReportFinding) { g.Score = 500 }), other(func(g *domain.ReportFinding) { g.Application = "y" }), other(func(g *domain.ReportFinding) { g.Due = nil }),
		other(func(g *domain.ReportFinding) { g.Paused = true }), other(func(g *domain.ReportFinding) { g.Tool = "u" })})
	if len(got) != 6 || got[0].n != 3 || len(got[0].places) != 2 {
		t.Errorf("%d rows, the first %+v", len(got), got[0])
	}
}

func TestPoints(t *testing.T) {
	epss := 0.97
	got := Points(risk.ScoreBreakdown{BaseSeverity: "high", BasePoints: 400, EPSSScore: &epss, Factors: []risk.Factor{
		{Name: "KEV", Points: 300, Group: "threat"}, {Name: "EPSS_HIGH", Points: 150, Group: "threat"}, {Name: "MY_OWN-rule", Points: -20, Group: "reduction"}}})
	if s := pointsText(got, 830); s != "400 high severity + 300 known to be exploited + 150 likely to be exploited (EPSS 97%) - 20 my own rule = 830" {
		t.Error(s)
	}
	// Every factor that comes with Rampart has words of its own.
	for _, f := range risk.Builtin().Describe().Factors {
		if shortReason[f.Name] == "" {
			t.Errorf("%s has no short name", f.Name)
		}
	}
}

func TestToolName(t *testing.T) {
	for in, want := range map[string]string{"trivy": "Trivy", "cluster:trivy": "Trivy", "sarif:zizmor": "zizmor", "mapping:acme": "acme", "generic:": "generic:", "KubeBench": "kube-bench", "unknown": "unknown"} {
		if got := ToolName(in); got != want {
			t.Errorf("%s: %q, not %q", in, got, want)
		}
	}
}

func TestRender_AnyTitle(t *testing.T) {
	for _, s := range []string{"", "one", strings.Repeat("x", 500), "a/b/c " + strings.Repeat("path/to/", 40), "كلمة " + strings.Repeat("طويلة", 60)} {
		d := sample()
		d.ReportFacts.Applications = nil
		d.Top = []domain.ReportFinding{{ID: uuid.New(), Title: s, Tool: "t"}}
		d.Exploited, d.Overdue = nil, nil
		if _, err := Render(d); err != nil {
			t.Errorf("%.20q: %v", s, err)
		}
	}
}
