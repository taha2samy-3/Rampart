package report

import (
	"fmt"
	"slices"
	"strings"

	"rampart/internal/domain"
)

const (
	// maxBroken is how many controls of one application are named with what is wrong. The others are counted.
	maxBroken = 15
	// maxIDs is how many ids of controls stand in one line. A benchmark has more than a hundred.
	maxIDs = 12
)

// The states of a control, in the order in which a bar has them.
var controlStates = []key{{fixed, "Met"}, {bands["medium"], "At risk"}, {red, "Not met"}, {rgb{0xd5, 0xda, 0xe3}, "Not known"}}

func countsOf(f *domain.ReportFramework) [4]int { return [4]int{f.Met, f.AtRisk, f.NotMet, f.Unknown} }

// share draws how many of all are in each state. A state with few of them is still wide enough to be seen.
func (p *page) share(x, y, w, h float64, ns [4]int) {
	const least, gap = 0.9, 0.4
	total, used := 0, 0
	for _, n := range ns {
		if total += n; n > 0 {
			used++
		}
	}
	room := w - float64(used)*least - float64(used-1)*gap
	for i, n := range ns {
		if n > 0 {
			l := least + room*float64(n)/float64(total)
			p.box(x, y, l, h, controlStates[i].c)
			x += l + gap
		}
	}
}

// stateTable has a row for each framework: ns are controls of one application, or applications.
func (p *page) stateTable(first string, names []cell, ns [][4]int) {
	p.legend(margin, p.GetY(), 8, controlStates...)
	p.space(5)
	t := p.table(col(first, 72, "L"), col("", 40, "L"), col("Met", 13, "R"), col("At risk", 15, "R"), col("Not met", 16, "R"), col("Not known", 18, "R"))
	for i, n := range ns {
		bar := cell{lines: []line{{tall: 4.2, bar: func(x, y, w float64) { p.share(x, y+0.6, w, 3, n) }}}}
		t.row(names[i], bar, amount(n[0], ink), amount(n[1], ink), amount(n[2], red), amount(n[3], ink))
	}
}

func frameworkCell(f *domain.ReportFramework) cell {
	return cell{lines: []line{{s: f.Name, style: "B", size: 9, c: ink}, {s: "Version " + f.Version, size: 8, c: ink2}}}
}

// standing is how many applications meet each framework, for a report about several of them.
func (p *page) standing() {
	type row struct {
		f  domain.ReportFramework
		ns [4]int
	}
	var rows []row
	for _, a := range p.d.ReportFacts.Applications {
		if a.Compliance == nil {
			continue
		}
		for _, f := range a.Compliance.Frameworks {
			i := slices.IndexFunc(rows, func(r row) bool { return r.f.ID == f.ID })
			if i < 0 {
				i, rows = len(rows), append(rows, row{f: f})
			}
			switch { // the worst decides, as on the page of an application
			case f.NotMet > 0:
				rows[i].ns[2]++
			case f.AtRisk > 0:
				rows[i].ns[1]++
			case f.Unknown > 0:
				rows[i].ns[3]++
			default:
				rows[i].ns[0]++
			}
		}
	}
	if len(rows) == 0 {
		return
	}
	p.heading("Compliance, in applications", 50)
	p.paragraph(9.5, ink2, "An application counts once for each framework: for a control that is not met, else for one at risk, else for one that nobody can say anything about. Part 4 has the controls.")
	p.space(2)
	names, ns := []cell{}, [][4]int{}
	for i := range rows {
		names, ns = append(names, frameworkCell(&rows[i].f)), append(ns, rows[i].ns)
	}
	p.stateTable("Framework", names, ns)
}

// frameworks is where one application stands: how many controls, which ones are broken and why, and what is missing to know the others.
func (p *page) frameworks(a *domain.ReportApplication) {
	c := a.Compliance
	if c == nil || len(c.Frameworks)+len(c.Unmet) == 0 {
		return
	}
	p.heading("Compliance, in controls", 45)
	if len(c.Scope) == 0 {
		p.paragraph(9.5, ink2, "The application does not say which frameworks it has to meet (complianceScope), so these are all that are for everybody.")
	} else {
		p.paragraph(9.5, ink2, "The application asks for "+list(c.Scope)+" (complianceScope).")
	}
	if len(c.Unmet) > 0 {
		p.paragraph(9.5, red, "No framework here is for "+list(c.Unmet)+", so nothing is said about it.")
	}
	p.space(2)
	names, ns, blind := []cell{}, [][4]int{}, []string{}
	type broken struct {
		f *domain.ReportFramework
		c domain.ReportControl
	}
	var all []broken
	omitted := 0
	var lacks []string
	of := map[string][]string{}
	for i := range c.Frameworks {
		f := &c.Frameworks[i]
		if f.Met+f.AtRisk+f.NotMet == 0 {
			blind = append(blind, f.Name+" "+f.Version)
		} else {
			names, ns = append(names, frameworkCell(f)), append(ns, countsOf(f))
		}
		var bad, risk []broken
		for _, ctrl := range f.Broken {
			if ctrl.AtRisk {
				risk = append(risk, broken{f, ctrl})
			} else {
				bad = append(bad, broken{f, ctrl})
			}
		}
		fwAll := append(bad, risk...)
		if len(fwAll) > maxBroken {
			omitted += len(fwAll) - maxBroken
			fwAll = fwAll[:maxBroken]
		}
		all = append(all, fwAll...)
		for _, m := range f.Missing {
			ids := strings.Join(m.Controls, ", ")
			if len(m.Controls) > maxIDs {
				ids = count(len(m.Controls), "control", "controls")
			}
			if _, ok := of[m.Why]; !ok {
				lacks = append(lacks, m.Why)
			}
			of[m.Why] = append(of[m.Why], f.Name+" "+f.Version+": "+ids)
		}
	}
	if len(ns) > 0 {
		p.stateTable("Framework", names, ns)
	}
	if len(blind) > 0 {
		p.space(1.5)
		p.paragraph(9.5, ink2, "Nothing can be said about any control of "+list(blind)+".")
	}

	if len(all) > 0 {
		p.space(3)
		t := p.table(col("Control", 66, "L"), col("Framework", 44, "L"), col("Why it is not met, or at risk", 64, "L"))
		for _, b := range all {
			state := line{s: "Not met", style: "B", size: 9, c: red}
			if b.c.AtRisk {
				state = line{s: "At risk", style: "B", size: 9, c: ink}
			}
			name := cell{lines: []line{{s: b.c.ID, style: "B", size: 9, c: ink}, {s: short(b.c.Name, maxText), size: 8.5, c: ink}}}
			t.row(name, soft(b.f.Name+" "+b.f.Version), cell{lines: []line{state, {s: short(b.c.Why, maxText), size: 8.5, c: ink2}}})
		}
		if omitted > 0 {
			p.space(1)
			p.need(6)
			p.flow(margin, p.GetY(), width, "L", "", 9.5, accent, number(omitted)+" more are in Rampart.", p.link("/applications/"+a.ID.String()+"?tab=compliance"), false)
			p.space(6)
		}
	}
	if len(lacks) > 0 {
		p.space(3)
		t := p.table(col("What is missing to know the others", 78, "L"), col("Controls", 96, "L"))
		for _, why := range lacks {
			c := cell{}
			for _, s := range of[why] {
				c.lines = append(c.lines, line{s: short(s, maxText), size: 8.5, c: ink2})
			}
			t.row(plain(short(why, maxText)), c)
		}
	}
}

// assets says which of the repositories, images and addresses of an application nothing has tested. A control can be met while one of them
// was never looked at: a scan of one of them is evidence for the application.
func (p *page) assets(a *domain.ReportApplication) {
	s := a.Assets
	if s == nil {
		return
	}
	p.heading("Assets that lack a test", 30)
	switch {
	case s.Total == 0:
		p.paragraph(9.5, ink2, "Rampart knows no asset of this application.")
		return
	case s.Lacking == 0:
		p.paragraph(9.5, ink2, fmt.Sprintf("None. In the last %d days each of its %s was tested for what an asset of its type needs.", domain.ReportAssetDays, count(s.Total, "asset", "assets")))
		return
	}
	p.paragraph(9.5, ink, fmt.Sprintf("%s of %s. The application can look fine while nobody has looked at these.", number(s.Lacking), count(s.Total, "asset", "assets")))
	p.space(2)
	t := p.table(col("Asset", 84, "L"), col("Type", 26, "L"), col("Last scan", 26, "L"), col(fmt.Sprintf("Not tested in %d days", domain.ReportAssetDays), 38, "L"))
	for _, g := range s.Gaps {
		last := colored("Never", red)
		if g.Last != nil {
			last = soft(day(*g.Last))
		}
		var ks []string
		for _, k := range g.Missing {
			ks = append(ks, kindName(k))
		}
		if len(ks) == 0 {
			ks = []string{"By any tool"}
		}
		t.row(plain(short(g.Name, maxText)), soft(assetType(g.Type)), last, plain(strings.Join(ks, ", ")))
	}
	if n := s.Lacking - len(s.Gaps); n > 0 {
		p.space(1)
		p.paragraph(9.5, ink2, number(n)+" more lack a test.")
	}
}

func assetType(t string) string {
	switch t {
	case "url":
		return "Address"
	case "sbom_project":
		return "List of packages"
	}
	return capital(strings.ReplaceAll(t, "_", " "))
}

// list joins names as a sentence does.
func list(names []string) string {
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}
