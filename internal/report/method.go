package report

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"rampart/internal/domain"
)

// method says how the data is collected and how every number is worked out. It is written from the policies in force, so it cannot say
// something else than what was counted.
func (p *page) method() {
	d := p.d
	p.part("How the numbers are made")
	p.heading("From a tool to a finding", 30)
	for i, s := range []string{
		"A scanner runs where the code is built or where the application runs, and its report is sent to Rampart. For packages, an SBOM is read and compared with what is known about each version.",
		"A parser reads the report and gives every result the same form. The table of each application in part 4 names the tool, the parser and the time.",
		"A result that was reported before keeps its finding, with its first day and its history. A new one opens a finding.",
		"When the same tool scans the same place again and does not report it any more, the finding is closed as fixed.",
		"The score is worked out, and from it the deadline. Both are worked out again when something new is known about a vulnerability.",
	} {
		h := p.flow(0, 0, width-7, "L", "", 9.5, ink, s, "", true)
		p.need(h + 1.2)
		y := p.GetY()
		p.text(margin, y, 6, lead(9.5), "L", "B", 9.5, ink, fmt.Sprintf("%d.", i+1))
		p.flow(margin+7, y, width-7, "L", "", 9.5, ink, s, "", false)
		p.SetY(y + h + 1.2)
	}

	p.heading("What is known about vulnerabilities, and since when", 24)
	if len(d.Feeds) == 0 {
		p.paragraph(9.5, ink2, "No source of vulnerabilities is set up.")
	} else {
		t := p.table(col("Source", 40, "L"), col("What it gives", 72, "L"), col("Records", 24, "R"), col("Last read", 38, "R"))
		for _, f := range d.Feeds {
			last := colored("Never", red)
			if f.Synced != nil {
				last = plain(moment(*f.Synced))
			}
			if f.Error != "" {
				last.lines = append(last.lines, line{s: "The last try failed", size: 8, c: red})
			}
			t.row(plain(f.Name), soft(f.Gives), plain(number(int(f.Records))), last)
		}
	}

	p.heading("The score of a finding", 50)
	policy := "These are the values that Rampart comes with."
	if d.Customised {
		policy = "These are the values of your own risk policy."
	}
	p.paragraph(9.5, ink, "Score = points of the severity + points of every condition that holds, not less than 0 and not more than 1,000. "+policy)
	p.space(2)
	t := p.table(col("Condition", 128, "L"), col("Kind", 24, "L"), col("Points", 22, "R"))
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		t.row(plain("The severity is "+s), soft("Severity"), plain(number(d.Risk.Base[s])))
	}
	for _, f := range d.Risk.Factors {
		n := number(f.Points)
		if f.Points > 0 {
			n = "+" + n
		}
		t.row(plain(cmp.Or(f.Reason, factorName(f.Name))), soft(capital(f.Group)), plain(n))
	}
	p.space(2)
	b := d.Risk.Bands
	p.paragraph(9.5, ink, fmt.Sprintf("The band comes from the score: critical from %s, high from %s, medium from %s, and low below that. It can differ from the severity that the tool gave: a severity says how bad a weakness can be, and not how likely it is that somebody uses it here.",
		number(b["critical"]), number(b["high"]), number(b["medium"])))

	p.heading("Deadlines, in days from the first sight", 40)
	t = p.table(col("Band of the finding", 54, "L"), col("Critical application", 30, "R"), col("High", 30, "R"), col("Medium", 30, "R"), col("Low or not said", 30, "R"))
	for _, band := range domain.Bands {
		row := []cell{{band: band, lines: []line{{s: capital(band), size: 9, c: ink}}}}
		for _, c := range domain.Bands {
			row = append(row, plain(number(d.SLAPolicy.Days(domain.Severity(band), c))))
		}
		t.row(row...)
	}
	p.space(2)
	var more []string
	if d.SLAPolicy.KEVDueDate {
		more = append(more, "What CISA lists as exploited is never due later than CISA's own date.")
	}
	if d.SLAPolicy.PauseDuringRiskAcceptance {
		more = append(more, "The time stands still while a risk is accepted.")
	}
	if d.SLAPolicy.Decisions != nil {
		more = append(more, "A table of decisions is looked at before this one.")
	}
	if len(more) > 0 {
		p.paragraph(9.5, ink, strings.Join(more, " "))
	}

	p.heading("What the words mean, and what this report cannot say", 30)
	for _, s := range [][2]string{
		{"Open", "nobody has closed it. It is new, under investigation, or known to affect us. Duplicates and accepted risks are not counted."},
		{"Fixed", "the tool that reported it scanned the same place again and did not find it, or a person closed it as fixed."},
		{"History", "a day is counted with the band that a finding has now. Bands of the past are not kept."},
		{"Met", "a scan or a person looked at what the control is about in the last days that its framework sets, mostly 30, and nothing that counts against it is open. This is evidence for an audit. It is no certificate."},
		{"At risk", "something open counts against the control, and none of it is past its deadline yet."},
		{"Not met", "something that counts against it is past its deadline or has none, or a person said that it is not met."},
		{"Not known", "nothing that ran can tell, or nobody has attested it."},
		{"Limits", "a tool finds what it knows. What no tool looked for is marked as not tested, and nothing is said about it. A finding can be wrong until somebody has looked at it."},
		{"Times", "all of them are UTC."},
	} {
		h := p.flow(0, 0, width-22, "L", "", 9.5, ink, s[1], "", true)
		p.need(h + 1.2)
		y := p.GetY()
		p.text(margin, y, 21, lead(9.5), "L", "B", 9.5, ink, s[0])
		p.flow(margin+22, y, width-22, "L", "", 9.5, ink, capital(s[1]), "", false)
		p.SetY(y + h + 1.2)
	}
}

// factorName makes words of the name of a factor: INTERNET_FACING is "internet facing".
func factorName(name string) string {
	return strings.ToLower(strings.NewReplacer("_", " ", "-", " ").Replace(name))
}

// asks is what a text asks of a report such as this one, and where it is here. The words of NIST are from the publications themselves. ISO
// sells its text, so its clauses are named and not quoted, and the report says so.
var asks = []struct{ text, clause, want, here string }{
	{"NIST SP 800-115", "8.2 Reporting", "“Internal reports should include test methodology, test results, analysis, and POA&M.”", "Method: 6. Results: 4. Analysis: 2 and 3. Plan of action: 5, and the deadline of each finding."},
	{"NIST SP 800-53, revision 5", "RA-5 Vulnerability monitoring and scanning", "Scan at a set frequency, analyse the reports, and remediate “in accordance with an organizational assessment of risk”.", "The tools and their last scan: 4. The times to respond: 6. Which were kept: 2."},
	{"NIST SP 800-40, revision 4", "Metrics for patching", "Metrics “that reflect the relative importance of each vulnerability and patch”, and not only how many there are.", "Scores and deadlines that depend on the application: 3 and 6."},
	{"FIRST CVSS 4.0", "User guide", "A base score measures severity, and “should not be used alone to assess risk”.", "Threat and what the application is are added to the severity: 6."},
	{"ISO/IEC 27001:2022", "7.5 Documented information", "A document can be identified and is protected.", "Title, date, reference and handling: page 1. Who reviewed it: below."},
	{"ISO/IEC 27001:2022", "9.1 Monitoring, measurement, analysis and evaluation", "What is measured, how, when, and what came of it.", "What and how: 1 and 6. When: 4. The outcome: 1 and 2."},
	{"ISO/IEC 27001:2022", "Annex A, 8.8 Management of technical vulnerabilities", "Technical vulnerabilities are known, judged and dealt with.", "Known: 4. Judged: 3. Dealt with: 2 and 5. Whether the control is met: 4."},
}

func (p *page) standards() {
	p.part("What standards ask for")
	p.paragraph(9.5, ink, "None of these texts sets a layout for a vulnerability report. This is what they ask such a report to hold, and in which part it is. A report is evidence for an audit; it does not make anybody compliant.")
	p.space(2)
	t := p.table(col("Text", 48, "L"), col("What it asks for", 70, "L"), col("In this report, by part", 56, "L"))
	for _, a := range asks {
		t.row(cell{lines: []line{{s: a.text, style: "B", size: 9, c: ink}, {s: a.clause, size: 8, c: ink2}}}, plain(a.want), plain(a.here))
	}
	p.space(2)
	p.paragraph(8.5, ink2, "Words between quotation marks are those of the publication. ISO sells its standards, so its clauses are named and described in our words: check them against your own copy.")

	p.heading("Review", 40)
	p.paragraph(9.5, ink2, "For the people who read and approve this report.")
	p.space(6)
	y := p.GetY()
	for i, n := range []string{"Reviewed by", "Approved by"} {
		at := y + float64(i)*13
		p.rule(at+5, margin, 80)
		p.rule(at+5, margin+90, 30)
		p.rule(at+5, margin+130, width-130)
		p.text(margin, at+5.5, 60, 4, "L", "", 8, ink2, n)
		p.text(margin+90, at+5.5, 30, 4, "L", "", 8, ink2, "Date")
		p.text(margin+130, at+5.5, 40, 4, "L", "", 8, ink2, "Signature")
	}
	p.SetY(y + 26)
	// The contents were written before the parts: their pages are known now.
	for i, m := range p.later {
		if j := slices.IndexFunc(p.sections, func(s *mark) bool { return strings.HasSuffix(s.title, ". "+partNames[i]) }); j >= 0 {
			*m = *p.sections[j]
		}
	}
}
