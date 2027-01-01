package report

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"rampart/internal/domain"
	"rampart/internal/risk"
)

const (
	// maxMatrix is how many applications the drawings compare; the table under them has all.
	maxMatrix = 25
	// maxPlaces is how many places a row names when one problem is in many.
	maxPlaces = 12
	// maxText is how much of a title is printed. A longer one is a whole log; it says so, and the rest is in Rampart.
	maxText = 400
)

func (p *page) scopeText() string {
	switch n := len(p.d.Applications); n {
	case 0:
		return "All applications (" + number(len(p.d.ReportFacts.Applications)) + ")"
	default:
		if n > 12 {
			return number(n) + " selected applications (listed in full below)"
		}
		return strings.Join(p.d.Applications, ", ")
	}
}

// first is the page for somebody who reads only one.
func (p *page) first() {
	d := p.d
	p.SetY(margin)
	if basic(p.title) {
		p.SetFont("display", "B", 26)
	} else {
		p.SetFont("wide", "B", 23)
	}
	p.color(ink)
	for _, l := range p.wrap(p.title, width) {
		y := p.GetY()
		p.put(margin, y, width, 11, "L", l, "")
		p.SetY(y + 11)
	}
	p.space(1)
	p.paragraph(13, ink2, d.Tenant)
	p.space(5)

	// What names the document, so that it can be found and told from another one.
	made := moment(d.To) + " UTC"
	by := "Rampart"
	if d.Version != "" {
		by += " " + d.Version
	}
	p.facts([][2]string{
		{"Covers", p.scopeText()}, {"Period", day(d.From) + " to " + day(d.To)},
		{"Made", made}, {"Made by", by},
		{"Reference", d.Reference}, {"Handling", "Confidential: it names weaknesses that are still open"},
	})
	if len(d.Applications) > 12 {
		p.space(1)
		p.paragraph(8.5, ink2, "Scope: "+strings.Join(d.Applications, ", "))
	}

	p.space(-3)
	p.section("Summary", 60)
	p.paragraph(11.5, ink, summary(d))
	p.space(5)
	p.numbers()

	p.heading("Open findings by day", 55)
	y := p.GetY()
	p.legend(margin+10, y, 8, bandKeys()...)
	p.area(margin, y+6, 112, 35, d.Trend)
	x := margin + 122.0
	p.text(x, y, 52, lead(8), "L", "", 8, ink2, "New and fixed")
	p.inAndOut(x-10, y+6, 62, 35, d.Trend)
	p.SetY(y + 47)
	p.legend(x, p.GetY()-0.5, 8, key{accent, "New (" + number(d.Changes.New) + ")"}, key{fixed, "Fixed (" + number(d.Changes.Fixed) + ")"})
	if d.Changes.Reopened > 0 {
		p.text(margin+10, p.GetY()-0.5, 100, lead(8), "L", "", 8, ink2, count(d.Changes.Reopened, "finding that was fixed came back.", "findings that were fixed came back."))
	}
	p.space(1)

	p.heading("Posture score", 50)
	p.posture()

	p.contents()
}

// facts are pairs of a name and a value, two in a row. A value goes on in as many lines as it needs.
func (p *page) facts(fs [][2]string) {
	const name = 25.0
	half := width / 2
	fs = slices.DeleteFunc(fs, func(f [2]string) bool { return f[1] == "" })
	for i := 0; i < len(fs); i += 2 {
		h := 0.0
		for _, f := range fs[i:min(i+2, len(fs))] {
			h = max(h, p.flow(0, 0, half-name-4, "L", "", 9, ink, f[1], "", true))
		}
		p.need(h + 1.6)
		y := p.GetY()
		for j, f := range fs[i:min(i+2, len(fs))] {
			x := margin + float64(j)*half
			p.flow(x, y, name-1, "L", "", 9, ink2, f[0], "", false)
			p.flow(x+name, y, half-name-4, "L", "", 9, ink, f[1], "", false)
		}
		p.SetY(y + h + 1.6)
	}
}

// numbers are what is open by band, as one bar and the count of each.
func (p *page) numbers() {
	d := p.d
	y := p.GetY()
	total := d.OpenTotal()
	if total == 0 {
		p.box(margin, y, width, 7, wash)
	} else {
		p.split(margin, y, width, 7, d.Open, total)
	}
	y += 9.5
	w := width / float64(len(domain.Bands))
	for i, b := range domain.Bands {
		x := margin + float64(i)*w
		p.box(x, y+2, 2.6, 2.6, bands[b])
		n := number(d.Open[b])
		p.text(x+4.2, y, w-24, 7, "L", "B", 15, ink, n)
		p.SetFont("text", "B", 15)
		p.text(x+6+p.GetStringWidth(n), y+1, 18, 6, "L", "", 9, ink2, capital(b))
	}
	p.SetY(y + 7)
}

// parts of the report, in the order in which they come.
var partNames = []string{"Summary", "Where the risk is", "What comes first", "Each application", "Plan and accepted risks", "How the numbers are made", "What standards ask for"}

// contents leaves room for the numbers of the pages, which are written when they are known.
func (p *page) contents() {
	p.heading("Contents", 22)
	y := p.GetY()
	h := lead(9) + 0.8
	for i, n := range partNames {
		x, row := margin, i
		if i >= 4 {
			x, row = margin+width/2+4, i-4
		}
		at := y + float64(row)*h
		p.text(x, at, 70, lead(9), "L", "", 9, ink, fmt.Sprintf("%d. %s", i+1, n))
		m := &mark{}
		p.places = append(p.places, place{p.PageNo(), x + 66, at, 14, lead(9), "R", 9, m})
		p.later = append(p.later, m)
	}
	p.SetY(y + 4*h)
}

// summary says the whole report in a few sentences. It says what is, and guesses nothing.
func summary(d *Data) string {
	total := d.OpenTotal()
	if total == 0 && d.Changes.New == 0 && d.Changes.Fixed == 0 && len(d.ReportFacts.Applications) == 0 {
		return "There is no application here yet, so there is nothing to report."
	}
	days := int(math.Round(d.To.Sub(d.From).Hours() / 24))
	s := count(total, "finding is", "findings are") + " open"
	switch diff := total - d.OpenBefore; {
	case diff < 0:
		s += fmt.Sprintf(", %s fewer than %d days ago.", number(-diff), days)
	case diff > 0:
		s += fmt.Sprintf(", %s more than %d days ago.", number(diff), days)
	default:
		s += fmt.Sprintf(", as many as %d days ago.", days)
	}
	if n := d.Open["critical"]; n > 0 {
		s += " " + count(n, "of them is critical.", "of them are critical.")
	} else if total > 0 {
		s += " None of them is critical."
	}
	if d.ExploitedTotal > 0 {
		s += " " + count(d.ExploitedTotal, "is known to be exploited.", "are known to be exploited.")
	}
	if d.OverdueTotal > 0 {
		s += " " + count(d.OverdueTotal, "is past its deadline.", "are past their deadline.")
	} else if total > 0 {
		s += " None is past its deadline."
	}
	if d.NotScanned > 0 {
		s += " " + count(d.NotScanned, "application was", "applications were") + " not scanned for 14 days, so what is in them is not known."
	}
	return s
}

// risks compares the applications.
func (p *page) risks() {
	d := p.d
	apps := d.ReportFacts.Applications
	p.part("Where the risk is")
	if len(apps) == 0 {
		p.paragraph(10, ink2, "There is no application.")
		return
	}
	if len(apps) == 1 { // the first page has its numbers, and part 4 the rest
		p.apps = append(p.apps, &mark{})
	} else {
		p.compare()
		p.matrix()
		p.standing()
	}

	p.heading("How long they have been open", 34)
	p.ages()

	p.heading("Deadlines", 26)
	p.deadlines()
}

// compare has a row for each application.
func (p *page) compare() {
	d, apps := p.d, p.d.ReportFacts.Applications
	p.paragraph(9.5, ink2, "The application with the highest score of an open finding comes first. The page is the one with its findings.")
	p.space(2)
	most := 0
	for _, a := range apps {
		most = max(most, domain.Total(a.Open))
	}
	t := p.table(col("Application", 45, "L"), col("Open findings", 35, "L"), col("Critical", 14, "R"), col("High", 12, "R"), col("Medium", 15, "R"),
		col("Low", 11, "R"), col("Late", 11, "R"), col("Last scan", 18, "R"), col("Page", 13, "R"))
	for i := range apps {
		a := &apps[i]
		name := cell{lines: []line{{s: a.Name, size: 9, style: "B", c: ink, url: p.link("/applications/" + a.ID.String())}}}
		if a.Team != "" {
			name.lines = append(name.lines, line{s: a.Team, size: 8, c: ink2})
		}
		bar := cell{lines: []line{{tall: 4.2, bar: func(x, y, w float64) { p.split(x, y+0.6, w, 3, a.Open, most) }}}}
		late := amount(a.SLABreached, red)
		last := colored("Never", red)
		if a.LastScan != nil {
			on := a.LastScan.UTC().Format("2 Jan")
			if a.LastScan.Before(d.To.AddDate(0, -11, 0)) {
				on = day(*a.LastScan)
			}
			last = soft(on)
			if a.LastScan.Before(d.To.AddDate(0, 0, -14)) {
				last = colored(on, red)
			}
		}
		m := &mark{}
		p.apps = append(p.apps, m)
		page := cell{to: m}
		if !a.Listed {
			page = soft("")
		}
		t.row(name, bar, amount(a.Open["critical"], ink), amount(a.Open["high"], ink), amount(a.Open["medium"], ink), amount(a.Open["low"], ink), late, last, page)
	}
}

func (p *page) link(path string) string {
	if p.d.Link == "" {
		return ""
	}
	return p.d.Link + path
}

// matrix is what was tested, for the applications that are compared.
func (p *page) matrix() {
	apps := p.d.ReportFacts.Applications
	kinds := []string{}
	for _, a := range apps {
		for _, k := range a.Kinds {
			if !slices.Contains(kinds, k.Kind) {
				kinds = append(kinds, k.Kind)
			}
		}
	}
	if len(kinds) == 0 {
		return
	}
	p.heading("What was tested", 40)
	p.paragraph(9.5, ink2, "A number is how many findings of that kind are open, in the colour of the worst one. A place that nothing tested is not a safe one.")
	p.space(2)
	const name = 48.0
	w := (width - name) / float64(len(kinds))
	cols := []column{col("Application", name, "L")}
	for _, k := range kinds {
		cols = append(cols, col(shortKind(k), w, "L"))
	}
	t := p.table(cols...)
	for _, a := range apps[:min(len(apps), maxMatrix)] {
		row := []cell{plain(a.Name)}
		for _, k := range kinds {
			i := slices.IndexFunc(a.Kinds, func(x domain.ReportKind) bool { return x.Kind == k })
			c := soft("Not tested")
			c.lines[0].size, c.lines[0].c = 8, grey
			if i >= 0 {
				switch a.Kinds[i].State {
				case domain.KindOpen:
					c = plain(number(domain.Total(a.Kinds[i].Open)))
					c.lines[0].style, c.band = "B", worst(a.Kinds[i].Open)
				case domain.KindClean:
					c = colored("None open", fixed)
					c.lines[0].size = 8
				case domain.KindUnsure:
					c = soft("Not certain")
					c.lines[0].size = 8
				}
			}
			row = append(row, c)
		}
		t.row(row...)
	}
	if len(apps) > maxMatrix {
		p.space(1)
		p.paragraph(9, ink2, fmt.Sprintf("The %d applications with the highest scores are here. The others are in part 4.", maxMatrix))
	}
}

func (p *page) ages() {
	names := []string{fmt.Sprintf("Up to %d days", domain.ReportAges[0]), fmt.Sprintf("%d to %d days", domain.ReportAges[0]+1, domain.ReportAges[1]),
		fmt.Sprintf("%d to %d days", domain.ReportAges[1]+1, domain.ReportAges[2]), fmt.Sprintf("More than %d days", domain.ReportAges[2])}
	most := 1
	for _, a := range p.d.Ages {
		most = max(most, domain.Total(a))
	}
	y := p.GetY()
	p.legend(margin+36, y, 8, bandKeys()...)
	y += 5.5
	for i, a := range p.d.Ages {
		n := domain.Total(a)
		p.text(margin, y, 34, 5, "L", "", 9, ink, names[i])
		full := width - 36 - 14
		p.split(margin+36, y+0.6, full, 3.8, a, most)
		p.text(margin+36+max(full*float64(n)/float64(most), 0)+1.5, y, 12, 5, "L", "", 9, ink, number(n))
		y += 6
	}
	p.SetY(y)
	if len(p.d.MTTR) > 0 {
		var s []string
		for _, m := range p.d.MTTR {
			s = append(s, fmt.Sprintf("%s for %s", daysOf(m.Days), m.Band))
		}
		p.space(1)
		p.paragraph(9.5, ink, "Mean time to repair, for what was fixed in the last 90 days: "+strings.Join(s, ", ")+".")
	}
}

func daysOf(d float64) string {
	if d < 1 {
		return "less than a day"
	}
	return count(int(math.Round(d)), "day", "days")
}

func (p *page) deadlines() {
	s := p.d.SLA
	if s.Adherence == nil {
		p.paragraph(9.5, ink2, "No finding with a deadline was fixed or became late in the last 90 days.")
		return
	}
	p.paragraph(9.5, ink, fmt.Sprintf("%d%% were kept in the last 90 days: %s of %s.", int(math.Floor(*s.Adherence*100)), number(s.Within), number(s.Within+s.Late+s.Breached)))
	total := float64(s.Within + s.Late + s.Breached)
	x, y := margin, p.GetY()+1.5
	for _, part := range []struct {
		n int
		c rgb
	}{{s.Within, fixed}, {s.Late, grey}, {s.Breached, red}} {
		w := width * float64(part.n) / total
		if part.n > 0 {
			p.box(x, y, max(w-0.5, 0.4), 4, part.c)
		}
		x += w
	}
	p.legend(margin, y+5.5, 8.5, key{fixed, "Fixed in time: " + number(s.Within)}, key{grey, "Fixed late: " + number(s.Late)}, key{red, "Still open and late: " + number(s.Breached)})
	p.SetY(y + 10)
}

// posture is the one place that says the posture score: where its points went, with the numbers of this report put into the formula.
func (p *page) posture() {
	d := p.d
	p.fall(d.Loss, d.Posture)
	p.space(1)
	w := risk.PostureWeights
	var partsDesc []string
	if d.OpenTotal() == 0 {
		partsDesc = append(partsDesc, "No open findings.")
	} else {
		var sum []string
		weighted := 0
		for _, b := range domain.Bands {
			if d.Open[b] > 0 {
				sum = append(sum, fmt.Sprintf("%s x %d", number(d.Open[b]), w[b]))
				weighted += d.Open[b] * w[b]
			}
		}
		assets := max(1, d.Assets)
		partsDesc = append(partsDesc, fmt.Sprintf("Open findings: critical %d points each, high %d, medium %d, low %d, shared among the assets, at most %d. Here (%s) / %s = %s.",
			w["critical"], w["high"], w["medium"], w["low"], risk.MaxOpenLoss, strings.Join(sum, " + "), count(assets, "asset", "assets"), number(weighted/assets)))
	}
	if d.SLA.Adherence != nil {
		partsDesc = append(partsDesc, fmt.Sprintf("Missed deadlines: %.1f%% of %d.", (1-*d.SLA.Adherence)*100, risk.MaxDeadlineLoss))
	}
	partsDesc = append(partsDesc, fmt.Sprintf("Not scanned for 14 days: %d for each application, at most %d.", risk.NotScannedLoss, risk.MaxNotScannedLoss))
	p.paragraph(8.5, ink2, "It goes from 0 to 1,000, and higher is better. "+strings.Join(partsDesc, " "))
}

// priorities are the lists of what to do first, with the points of each finding.
func (p *page) priorities() {
	d := p.d
	p.part("What comes first")
	p.paragraph(9.5, ink2, "The bar under a finding is its score, from 0 to 1,000. The lines on it are where medium, high and critical begin.")
	p.space(1)
	p.legend(margin, p.GetY(), 8.5, key{parts["severity"], "Severity"}, key{parts["threat"], "Threat"}, key{parts["context"], "What the application is"}, key{parts["reduction"], "Taken off by a protection"})
	p.space(5)
	p.list("Known to be exploited", d.Exploited, d.ExploitedTotal, "Attackers use these already.", "No open finding is in a catalogue of known exploited vulnerabilities.", "kev:true is:open")
	p.list("Past their deadline", d.Overdue, d.OverdueTotal, "The oldest deadline first.", "No open finding is past its deadline.", "sla:breached is:open")
	// What is in the lists above is not said twice.
	told := map[string]bool{}
	for _, f := range append(slices.Clone(d.Exploited), d.Overdue...) {
		told[f.ID.String()] = true
	}
	rest := slices.DeleteFunc(slices.Clone(d.Top), func(f domain.ReportFinding) bool { return told[f.ID.String()] })
	p.list("Highest scores of the others", rest, d.OpenTotal()-len(told), "What to look at next.", "Nothing else is open.", "is:open")
}

func (p *page) list(title string, fs []domain.ReportFinding, total int, about, none, query string) {
	p.heading(title, 30)
	if len(fs) == 0 {
		p.paragraph(9.5, ink2, none)
		return
	}
	p.paragraph(9.5, ink2, about)
	p.findings(fs, true)
	if shown := len(fs); total > shown {
		p.space(1)
		p.need(6)
		s := fmt.Sprintf("%s more. Each application has its own list in part 4.", number(total-shown))
		p.flow(margin, p.GetY(), width, "L", "", 9, accent, s, p.link("/findings?q="+escape(query+p.scope())), false)
		p.space(5)
	}
}

// scope is the filter for the applications that the report is limited to.
func (p *page) scope() string {
	if len(p.d.Applications) == 0 {
		return ""
	}
	ids := make([]string, 0, len(p.d.ReportFacts.Applications))
	for _, a := range p.d.ReportFacts.Applications {
		ids = append(ids, a.ID.String())
	}
	return " app:" + strings.Join(ids, ",")
}

// same is a problem and the places where it is.
type same struct {
	domain.ReportFinding
	places []string
	n      int
}

// together folds what one tool says about many places with the same words into one row: a rule that is broken in twelve files is one thing
// to repair, and twelve rows with the same words hide the others.
func together(fs []domain.ReportFinding) []same {
	at := map[string]int{}
	var out []same
	for _, f := range fs {
		// A deadline or a score of its own is a row of its own.
		due := ""
		if f.Due != nil {
			due = f.Due.UTC().Format(time.DateOnly)
		}
		k := strings.Join([]string{f.Application, f.Tool, f.Rule, f.CVE, f.Title, f.Package, f.Fixed, due, fmt.Sprint(f.Score, f.Paused)}, "\x00")
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, same{ReportFinding: f})
		}
		out[i].n++
		if f.Place != "" && !slices.Contains(out[i].places, f.Place) {
			out[i].places = append(out[i].places, f.Place)
		}
	}
	return out
}

func (p *page) findings(fs []domain.ReportFinding, app bool) {
	t := p.table(col("Score", 21, "L"), col("Finding", 97, "L"), col("Found by", 30, "L"), col("Fix by", 26, "R"))
	for _, f := range together(fs) {
		title := short(f.Title, maxText)
		what := cell{lines: []line{{s: title, size: 9.5, c: ink, url: p.link("/findings/" + f.ID.String())}}}
		add := func(s string) {
			if s != "" {
				what.lines = append(what.lines, line{s: s, size: 8, c: ink2})
			}
		}
		if app && len(p.d.ReportFacts.Applications) > 1 {
			add(f.Application)
		}
		var id []string
		if f.CVE != "" && !strings.Contains(f.Title, f.CVE) {
			id = append(id, f.CVE)
		}
		if f.Package != "" {
			id = append(id, short(f.Package, maxText))
		}
		switch {
		case f.Fixed != "":
			id = append(id, "repaired in "+f.Fixed)
		case f.Package != "":
			id = append(id, "no repaired version is known")
		}
		add(strings.Join(id, ", "))
		switch n := len(f.places); {
		case n == 1 && f.n == 1:
			add(f.places[0])
		case n > 0:
			s, named := count(f.n, "place", "places")+": "+short(f.places[0], maxText), 1
			for named < min(n, maxPlaces) && len(s)+len(f.places[named]) < maxCell-100 {
				s += ", " + f.places[named]
				named++
			}
			if n > named {
				s += fmt.Sprintf(", and %s more", number(n-named))
			}
			add(s)
		case f.n > 1:
			add(count(f.n, "time", "times"))
		}
		if len(f.Points) > 0 {
			what.lines = append(what.lines, line{tall: 4.2, bar: func(x, y, w float64) { p.points(x, y, w, &f.ReportFinding) }})
			add(pointsText(f.Points, f.Score))
		}
		score := cell{band: f.Band, lines: []line{{s: number(f.Score), style: "B", size: 11, c: ink}, {s: capital(f.Band), size: 8, c: ink2}}}
		by := cell{lines: []line{{s: f.Tool, size: 9, c: ink}}}
		if f.Rule != "" && f.Rule != f.CVE {
			by.lines = append(by.lines, line{s: short(f.Rule, maxText), size: 7.5, c: ink2})
		}
		if !f.FirstSeen.IsZero() {
			by.lines = append(by.lines, line{s: "Since " + day(f.FirstSeen), size: 8, c: ink2})
		}
		t.row(score, what, by, p.due(f.ReportFinding))
	}
}

func (p *page) due(f domain.ReportFinding) cell {
	switch {
	case f.Due == nil:
		return soft("No deadline")
	case f.Paused:
		return cell{lines: []line{{s: day(*f.Due), size: 9, c: ink2}, {s: "Paused", size: 8, c: ink2}}}
	case f.Due.Before(p.d.To):
		late := int(p.d.To.Sub(*f.Due).Hours() / 24)
		s := "Late today"
		if late > 0 {
			s = count(late, "day late", "days late")
		}
		return cell{lines: []line{{s: day(*f.Due), size: 9, c: red}, {s: s, size: 8, c: red}}}
	}
	left := int(math.Ceil(f.Due.Sub(p.d.To).Hours() / 24))
	return cell{lines: []line{{s: day(*f.Due), size: 9, c: ink}, {s: "In " + count(left, "day", "days"), size: 8, c: ink2}}}
}

// pointsText writes a score as a sum.
func pointsText(ps []domain.ReportPoints, score int) string {
	var b strings.Builder
	sum := 0
	for i, f := range ps {
		sum += f.Points
		n := f.Points
		switch {
		case i > 0 && n < 0:
			b.WriteString(" - ")
			n = -n
		case i > 0:
			b.WriteString(" + ")
		}
		fmt.Fprintf(&b, "%d %s", n, f.What)
	}
	fmt.Fprintf(&b, " = %s", number(sum))
	if sum != score && (sum > 1000 || sum < 0) {
		fmt.Fprintf(&b, ", counted as %s", number(score))
	}
	return b.String()
}

// part begins a numbered part. It has a page of its own unless there is a good part of this one left.
func (p *page) part(title string) { p.section(title, 100) }

// applications says everything about each one.
func (p *page) applications() {
	p.part("Each application")
	apps := p.d.ReportFacts.Applications
	if len(apps) == 0 {
		p.paragraph(10, ink2, "There is no application.")
		return
	}
	p.paragraph(9.5, ink2, "What it is, which tools scanned it and when, what of it nothing has tested, where it stands against each framework, and what is open in it.")
	left := 0
	for i := range apps {
		if !apps[i].Listed {
			left++
			continue
		}
		p.space(4)
		if i > 0 {
			p.space(5)
			p.need(125) // what it is, the drawing and the tools stay together
		}
		p.application(&apps[i], p.apps[i])
	}
	if left > 0 {
		p.space(6)
		p.paragraph(9.5, ink2, fmt.Sprintf("%s with lower scores are only in the table of part 2.", count(left, "application", "applications")))
	}
}

func (p *page) application(a *domain.ReportApplication, m *mark) {
	m.page, m.link = p.PageNo(), p.AddLink()
	p.SetLink(m.link, p.GetY(), -1)
	p.Bookmark(clean(a.Name), 1, p.GetY())
	name := clean(a.Name)
	if basic(name) {
		p.SetFont("display", "B", 14)
	} else {
		p.SetFont("wide", "B", 13)
	}
	p.color(ink)
	for _, l := range p.wrap(name, width) {
		y := p.GetY()
		p.put(margin, y, width, 7, "L", l, p.link("/applications/"+a.ID.String()))
		p.SetY(y + 7)
	}
	p.space(1.5)
	what := map[string]string{"repo": "Repository", "machine": "Machine"}[a.Type]
	where := a.Repository
	if a.Branch != "" {
		where += ", branch " + a.Branch
	}
	if a.Hostname != "" {
		where = a.Hostname
	}
	reach := "No"
	if a.InternetFacing {
		reach = "Yes"
	}
	team := cmp.Or(a.Team, "Nobody is named")
	posture := number(a.PostureScore) + " of 1,000"
	if a.LastScan == nil { // the best score there is, for something nobody has looked at
		posture = "Not known, nothing has scanned it"
	}
	if len(p.d.ReportFacts.Applications) == 1 { // the first page has it
		posture = ""
	}
	p.facts([][2]string{{"Team", team}, {"Importance", capital(a.Criticality)}, {cmp.Or(what, "Where"), where}, {"Internet-facing", reach}, {"Version", a.Version},
		{"Runs in", capital(a.Environment)}, {"Assets", number(a.AssetCount)}, {"Posture", posture}})
	p.space(3)

	total := domain.Total(a.Open)
	p.need(70)
	y := p.GetY()
	if len(a.Kinds) >= 3 {
		p.shape(margin+width/2-34, y+31, 21, a.Kinds)
	}
	if len(p.d.ReportFacts.Applications) > 1 {
		p.counts(a, y)
	}
	p.SetY(y + 62)

	p.heading("Where the data comes from", 24)
	if len(a.Sources) == 0 {
		p.paragraph(9.5, red, "No tool has reported about this application. That nothing is open here does not mean that nothing is wrong.")
	} else {
		p.sources(a)
	}

	p.assets(a)
	p.frameworks(a)

	p.heading("Open findings", 26)
	if total == 0 {
		p.paragraph(9.5, ink2, "Nothing is open.")
		return
	}
	if rest := total - len(a.Findings); rest > 0 {
		s := fmt.Sprintf("These have the highest scores. %s more are in Rampart.", number(rest))
		p.need(6)
		p.flow(margin, p.GetY(), width, "L", "", 9.5, accent, s, p.link("/findings?q="+escape("is:open app:"+a.ID.String())), false)
		p.space(6)
	}
	p.findings(a.Findings, false)
}

// counts are the open findings of one application, next to its drawing.
func (p *page) counts(a *domain.ReportApplication, y float64) {
	total := domain.Total(a.Open)
	x := margin + width - 46
	p.text(x, y+5, 46, 8, "L", "B", 20, ink, number(total))
	p.text(x, y+13, 46, 4.5, "L", "", 9, ink2, "open findings")
	at := y + 21
	for _, b := range domain.Bands {
		p.box(x, at+1.4, 2.4, 2.4, bands[b])
		p.text(x+4.2, at, 20, 5, "L", "", 9, ink, capital(b))
		p.text(x+24, at, 12, 5, "R", "B", 9, ink, number(a.Open[b]))
		at += 5.6
	}
	if a.SLABreached > 0 {
		p.text(x, at+1, 46, 5, "L", "", 9, red, number(a.SLABreached)+" past the deadline")
	}
}

// sources says which tool looked, what read its report, and how old the answer is.
func (p *page) sources(a *domain.ReportApplication) {
	t := p.table(col("Tool", 34, "L"), col("Looks for", 38, "L"), col("Report read by", 34, "L"), col("Last scan", 28, "L"), col("Runs", 12, "R"), col("Open", 13, "R"), col("Data is", 15, "R"))
	for _, s := range a.Sources {
		tool := cell{lines: []line{{s: s.Tool, style: "B", size: 9, c: ink}}}
		if s.Version != "" {
			tool.lines = append(tool.lines, line{s: "Version " + s.Version, size: 8, c: ink2})
		}
		var ks []string
		for _, k := range s.Kinds {
			ks = append(ks, kindName(k))
		}
		if len(ks) == 0 {
			ks = []string{"Not declared"}
		}
		if s.SBOM {
			ks = []string{"The list of packages (SBOM)"}
		}
		read := cell{lines: []line{{s: s.Parser + " parser", size: 9, c: ink}}}
		if s.Parser == "" { // an analyzer answers about the packages, and there is no report to read
			read.lines[0].s = "Asked about the SBOM"
		}
		if s.Source != "" {
			read.lines = append(read.lines, line{s: "From " + s.Source, size: 8, c: ink2})
		}
		// The report of a tool may not say when it ran; then the time at which it came in is what is known.
		at, note := s.Scanned, ""
		if at == nil {
			at, note = s.Received, "Time of arrival"
		}
		last, age := colored("Never read", red), soft("")
		if at != nil {
			last = cell{lines: []line{{s: day(*at), size: 9, c: ink}, {s: at.UTC().Format("15:04") + " UTC", size: 8, c: ink2}, {s: note, size: 8, c: ink2}}}
			n := int(p.d.To.Sub(*at).Hours() / 24)
			age = plain("Today")
			if n > 0 {
				age = plain(count(n, "day old", "days old"))
			}
			if n >= 14 {
				age.lines[0].c = red
			}
		}
		if s.Failed != nil {
			last.lines = append(last.lines, line{s: "Failed on " + day(*s.Failed) + ": " + short(s.Error, maxText), size: 8, c: red})
		}
		t.row(tool, soft(strings.Join(ks, ", ")), read, last, plain(number(s.Runs)), amount(s.Open, ink), age)
	}
	p.space(1)
	p.paragraph(8.5, ink2, fmt.Sprintf("Runs are those from %s to %s.", day(p.d.From), day(p.d.To)))
}

// plan is what was decided: what is to be done by when, and what is not going to be done.
func (p *page) plan() {
	d := p.d
	p.part("Plan and accepted risks")
	p.heading("Campaigns", 24)
	if len(d.Campaigns) == 0 {
		p.paragraph(9.5, ink2, "No campaign is running. Every finding has its own deadline, which is in the lists above.")
	} else {
		t := p.table(col("Campaign", 52, "L"), col("Progress", 46, "L"), col("Fixed", 16, "R"), col("Dismissed", 20, "R"), col("Left", 14, "R"), col("To be fixed by", 26, "R"))
		for _, g := range d.Campaigns {
			left := g.Progress.Open + g.Progress.InProgress
			name := cell{lines: []line{{s: g.Name, style: "B", size: 9, c: ink}}}
			if g.Owner != "" {
				name.lines = append(name.lines, line{s: g.Owner, size: 8, c: ink2})
			}
			bar := cell{lines: []line{{tall: 4.2, bar: func(x, y, w float64) {
				all := float64(max(1, left+g.Progress.Fixed+g.Progress.Dismissed))
				p.box(x, y+0.6, w, 3, wash)
				f, s := w*float64(g.Progress.Fixed)/all, w*float64(g.Progress.Dismissed)/all
				p.box(x, y+0.6, f, 3, fixed)
				p.box(x+f, y+0.6, s, 3, grey)
			}}}}
			due := soft(g.DueOn)
			if t, err := time.Parse(time.DateOnly, g.DueOn); err == nil {
				due = soft(day(t))
				if left > 0 && !d.To.Before(t.AddDate(0, 0, 1)) {
					due = cell{lines: []line{{s: day(t), size: 9, c: red}, {s: "Late", size: 8, c: red}}}
				}
			}
			t.row(name, bar, amount(g.Progress.Fixed, ink), amount(g.Progress.Dismissed, ink), amount(left, ink), due)
		}
	}
	p.heading("Accepted risks", 24)
	if len(d.Accepted) == 0 {
		p.paragraph(9.5, ink2, "No risk is accepted.")
		return
	}
	p.paragraph(9.5, ink2, "Somebody decided to live with these for a time. They are not counted as open.")
	t := p.table(col("Reason", 84, "L"), col("Findings", 19, "R"), col("Asked and approved by", 45, "L"), col("Ends", 26, "R"))
	for _, a := range d.Accepted {
		who := cell{lines: []line{{s: cmp.Or(a.Owner, "Nobody is named"), size: 9, c: ink}}}
		if a.Approver != "" {
			who.lines = append(who.lines, line{s: "Approved by " + a.Approver, size: 8, c: ink2})
		} else {
			who.lines = append(who.lines, line{s: "Approved without a second person", size: 8, c: ink2})
		}
		n := plain(number(a.Findings))
		n.lines = append(n.lines, line{s: capital(a.Worst), size: 8, c: ink2})
		ends := soft(day(a.Until))
		if left := a.Until.Sub(d.To).Hours() / 24; left < 14 {
			ends = cell{lines: []line{{s: day(a.Until), size: 9, c: red}, {s: "Ends soon", size: 8, c: red}}}
		}
		t.row(plain(a.Reason), n, who, ends)
	}
}
