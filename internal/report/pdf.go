package report

import (
	"bytes"
	"embed"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"codeberg.org/go-pdf/fpdf"

	"rampart/internal/domain"
)

//go:embed fonts/*.ttf
var fonts embed.FS

// The page is A4 with the same margin on every side; millimetres.
const (
	pageW, pageH = 210.0, 297.0
	margin       = 18.0
	width        = pageW - 2*margin
	bottom       = pageH - 20
	rowH         = 7.0
)

type rgb [3]int

// The colours are those of the web app on a light page (web/src/styles/tokens.css).
var (
	ink    = rgb{0x1b, 0x22, 0x33}
	ink2   = rgb{0x5b, 0x66, 0x79}
	rule   = rgb{0xd5, 0xda, 0xe3}
	accent = rgb{0x43, 0x53, 0xd6}
	fixed  = rgb{0x1a, 0xa1, 0x8a}
	grey   = rgb{0xa9, 0xb4, 0xc4}
	red    = rgb{0xb4, 0x23, 0x2a}
	bands  = map[string]rgb{"critical": red, "high": {0xd9, 0x62, 0x2b}, "medium": {0xc9, 0x9a, 0x1a}, "low": {0x6b, 0x7c, 0x93}}
)

type page struct {
	*fpdf.Fpdf
	d *Data
}

// Render makes the PDF.
func Render(d *Data) ([]byte, error) {
	p := &page{Fpdf: fpdf.New("P", "mm", "A4", ""), d: d}
	for _, f := range []struct{ family, style, file string }{
		{"text", "", "RedHatText-Regular"}, {"text", "B", "RedHatText-Bold"}, {"display", "B", "RedHatDisplay-Bold"},
		{"wide", "", "DejaVuSansCondensed"}, {"wide", "B", "DejaVuSansCondensed-Bold"},
	} {
		b, err := fonts.ReadFile("fonts/" + f.file + ".ttf")
		if err != nil {
			return nil, err
		}
		p.AddUTF8FontFromBytes(f.family, f.style, b)
	}
	title := d.Title
	if title == "" {
		title = "Security report"
	}
	title = clean(title)
	p.SetTitle(title+", "+clean(d.Tenant), true)
	p.SetCreator("Rampart", true)
	p.SetLang("en")
	p.SetCreationDate(d.To)
	p.SetModificationDate(d.To)
	p.SetMargins(margin, margin, margin)
	p.SetAutoPageBreak(false, 0)
	p.SetFooterFunc(func() {
		p.SetY(-13)
		p.text(margin, pageH-13, width-20, 4, "L", "", 8, ink2, title+", "+d.Tenant+". Made by Rampart on "+d.To.UTC().Format("2 January 2006, 15:04")+" UTC.")
		p.text(pageW-margin-20, pageH-13, 20, 4, "R", "", 8, ink2, strconv.Itoa(p.PageNo()))
	})
	p.AddPage()
	p.head(title)
	p.standing()
	p.trend()
	p.deadlines()
	p.findings("Known to be exploited", d.Exploited, d.ExploitedTotal, "Attackers use these already. They come first.",
		"No open finding is in a catalogue of known exploited vulnerabilities.", "kev:true is:open")
	p.findings("Past their deadline", d.Overdue, d.OverdueTotal, "The oldest deadline first.", "No open finding is past its deadline.", "sla:breached is:open")
	p.findings("Highest scores", d.Top, d.OpenTotal(), "What to look at next, by score.", "Nothing is open.", "is:open")
	p.applications()
	p.campaigns()
	p.notes()
	var out bytes.Buffer
	if err := p.Output(&out); err != nil {
		return nil, fmt.Errorf("report: %w", err)
	}
	return out.Bytes(), nil
}

// font picks the font that has the characters of s.
func (p *page) font(s, style string, size float64) {
	if basic(s) {
		p.SetFont("text", style, size)
	} else {
		p.SetFont("wide", style, size-0.5)
	}
}

func (p *page) color(c rgb) { p.SetTextColor(c[0], c[1], c[2]) }
func (p *page) fill(c rgb)  { p.SetFillColor(c[0], c[1], c[2]) }

// text writes one line in a box and cuts what does not fit. Where the page goes on is not moved by it.
func (p *page) text(x, y, w, h float64, align, style string, size float64, c rgb, s string) {
	p.linked(x, y, w, h, align, style, size, c, s, "")
}

func (p *page) linked(x, y, w, h float64, align, style string, size float64, c rgb, s, url string) {
	s = clean(s)
	p.font(s, style, size)
	p.color(c)
	if p.GetStringWidth(visual(s)) > w {
		rs := []rune(s)
		lo, hi := 0, len(rs)
		for lo < hi { // the longest start that fits
			mid := (lo + hi + 1) / 2
			if p.GetStringWidth(visual(strings.TrimRight(string(rs[:mid]), " ")+"…")) <= w {
				lo = mid
			} else {
				hi = mid - 1
			}
		}
		s = strings.TrimRight(string(rs[:lo]), " ") + "…"
	}
	p.SetCellMargin(0)
	on := p.GetY()
	p.SetXY(x, y)
	p.CellFormat(w, h, visual(s), "", 0, align+"M", false, 0, url)
	p.SetY(on)
}

// paragraph writes lines that are as wide as the page and goes on under them.
func (p *page) paragraph(size float64, c rgb, s string) {
	s = clean(s)
	p.font(s, "", size)
	p.color(c)
	p.SetCellMargin(0)
	h := size * 0.5
	for _, l := range p.wrap(s, width) {
		p.need(h)
		p.font(s, "", size)
		p.color(c)
		p.SetX(margin)
		p.CellFormat(width, h, visual(l), "", 1, "LM", false, 0, "")
	}
}

func (p *page) wrap(s string, w float64) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		next := strings.TrimSpace(line + " " + word)
		if line != "" && p.GetStringWidth(visual(next)) > w {
			lines, next = append(lines, line), word
		}
		line = next
	}
	return append(lines, line)
}

// need starts a new page when h does not fit on this one, and says whether it did.
func (p *page) need(h float64) bool {
	if p.GetY()+h <= bottom {
		return false
	}
	p.AddPage()
	p.SetY(margin)
	return true
}

func (p *page) section(title string, with float64) {
	p.SetY(p.GetY() + 9)
	p.need(8 + with)
	p.SetFont("display", "B", 13)
	p.color(ink)
	p.SetCellMargin(0)
	p.SetX(margin)
	p.CellFormat(width, 7, title, "", 1, "LM", false, 0, "")
	p.SetY(p.GetY() + 1)
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return number(n) + " " + many
}

// number writes 12345 as 12,345.
func number(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0 && s[i-1] != '-'; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func day(t time.Time) string { return t.UTC().Format("2 Jan 2006") }

func (p *page) head(title string) {
	d := p.d
	p.SetY(margin)
	if basic(title) {
		p.SetFont("display", "B", 24)
	} else {
		p.SetFont("wide", "B", 21)
	}
	p.color(ink)
	p.SetCellMargin(0)
	for _, l := range p.wrap(title, width) {
		p.SetX(margin)
		p.CellFormat(width, 10, visual(l), "", 1, "LM", false, 0, "")
	}
	y := p.GetY() + 1
	p.text(margin, y, width, 6, "L", "B", 11, ink, d.Tenant)
	scope := "All applications"
	switch n := len(d.Applications); {
	case n == 1:
		scope = d.Applications[0]
	case n > 1:
		scope = strings.Join(d.Applications, ", ")
	}
	p.text(margin, y+6, width, 5.5, "L", "", 10, ink2, scope)
	p.text(margin, y+11.5, width, 5.5, "L", "", 10, ink2, day(d.From)+" to "+day(d.To))
	p.SetY(y + 22)
	p.paragraph(12, ink, summary(d))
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

// standing is one bar of what is open, and under it the number of each band.
func (p *page) standing() {
	d := p.d
	p.section("What is open", 24)
	total := d.OpenTotal()
	y := p.GetY() + 1
	if total == 0 {
		p.fill(rule)
		p.Rect(margin, y, width, 6, "F")
	} else {
		// Each band that has findings is at least 1.5 mm wide, so a few among thousands can be seen.
		const least, gap = 1.5, 0.6
		used, rest := 0, 0.0
		for _, b := range domain.Bands {
			if d.Open[b] > 0 {
				used++
			}
		}
		room := width - float64(used)*least - float64(used-1)*gap
		x := margin
		for _, b := range domain.Bands {
			if d.Open[b] == 0 {
				continue
			}
			rest = least + room*float64(d.Open[b])/float64(total)
			p.fill(bands[b])
			p.Rect(x, y, rest, 6, "F")
			x += rest + gap
		}
	}
	y += 9
	col := width / 5
	for i, b := range domain.Bands {
		x := margin + float64(i)*col
		p.fill(bands[b])
		p.Rect(x, y+1.9, 2.4, 2.4, "F")
		p.text(x+4, y, col-6, 6, "L", "B", 13, ink, number(d.Open[b]))
		p.text(x+4, y+6, col-6, 4.5, "L", "", 9, ink2, strings.ToUpper(b[:1])+b[1:])
	}
	x := margin + 4*col
	p.text(x, y, col, 6, "R", "B", 13, ink, number(d.Posture))
	p.text(x, y+6, col, 4.5, "R", "", 9, ink2, "Posture score of 1,000")
	p.SetY(y + 12)
}

// step is a round distance between the lines of a chart with at most four of them.
func step(top int) int {
	for unit := 1; ; unit *= 10 {
		for _, m := range []int{1, 2, 5} {
			if unit*m*4 >= top {
				return unit * m
			}
		}
	}
}

func (p *page) trend() {
	d := p.d
	p.section("How it moved", 52)
	y, h, chart := p.GetY()+2, 40.0, width-52
	top := 0
	for _, t := range d.Trend {
		top = max(top, t.Open)
	}
	by := step(max(top, 4))
	lines := max(1, (top+by-1)/by)
	label := 11.0
	px := func(i int) float64 {
		return margin + label + (chart-label)*float64(i)/float64(max(1, len(d.Trend)-1))
	}
	py := func(n int) float64 { return y + h - h*float64(n)/float64(lines*by) }
	p.SetLineWidth(0.15)
	p.SetDrawColor(rule[0], rule[1], rule[2])
	for i := 0; i <= lines; i++ {
		ly := py(i * by)
		p.Line(margin+label, ly, margin+chart, ly)
		p.text(margin, ly-2, label-2, 4, "R", "", 7.5, ink2, number(i*by))
	}
	if n := len(d.Trend); n > 1 {
		p.SetDrawColor(accent[0], accent[1], accent[2])
		p.SetLineWidth(0.5)
		p.SetLineJoinStyle("round")
		for i := 1; i < n; i++ {
			p.Line(px(i-1), py(d.Trend[i-1].Open), px(i), py(d.Trend[i].Open))
		}
		p.fill(accent)
		p.Circle(px(n-1), py(d.Trend[n-1].Open), 0.9, "F")
		p.text(margin+label, y+h+1.5, 30, 4, "L", "", 7.5, ink2, d.Trend[0].Day.UTC().Format("2 Jan"))
		p.text(margin+chart-30, y+h+1.5, 30, 4, "R", "", 7.5, ink2, d.Trend[n-1].Day.UTC().Format("2 Jan"))
		p.text(margin+chart/2-20, y+h+1.5, 40, 4, "C", "", 7.5, ink2, "Open findings per day")
	}
	x := margin + chart + 10
	for i, r := range []struct {
		n    int
		what string
	}{{d.Changes.New, "new"}, {d.Changes.Reopened, "came back"}, {d.Changes.Fixed, "fixed"}} {
		p.text(x, y+float64(i)*13, 42, 6, "L", "B", 13, ink, number(r.n))
		p.text(x, y+float64(i)*13+6, 42, 4.5, "L", "", 9, ink2, r.what)
	}
	p.SetY(y + h + 6)
}

func (p *page) deadlines() {
	s := p.d.SLA
	p.section("Deadlines", 16)
	if s.Adherence == nil {
		p.paragraph(10, ink2, "No finding with a deadline was fixed or became late in the last 90 days.")
		return
	}
	p.paragraph(10, ink, fmt.Sprintf("%d%% met in the last 90 days: %s fixed in time, %s fixed late, %s open and late.",
		int(math.Floor(*s.Adherence*100)), number(s.Within), number(s.Late), number(s.Breached)))
	total := float64(s.Within + s.Late + s.Breached)
	x, y := margin, p.GetY()+2
	for _, part := range []struct {
		n int
		c rgb
	}{{s.Within, fixed}, {s.Late, grey}, {s.Breached, red}} {
		w := width * float64(part.n) / total
		p.fill(part.c)
		if part.n > 0 {
			p.Rect(x, y, max(w-0.6, 0.4), 3, "F")
		}
		x += w
	}
	p.SetY(y + 4)
}

type column struct {
	name  string
	w     float64
	align string
}

func (p *page) header(cols []column) {
	x, y := margin, p.GetY()
	for _, c := range cols {
		p.text(x, y, c.w-2, 6, c.align, "", 8.5, ink2, c.name)
		x += c.w
	}
	p.line(y + 6)
	p.SetY(y + 6)
}

func (p *page) line(y float64) {
	p.SetDrawColor(rule[0], rule[1], rule[2])
	p.SetLineWidth(0.15)
	p.Line(margin, y, margin+width, y)
}

// row makes room for a row of a table and repeats the header on a new page.
func (p *page) row(cols []column) (x, y float64) {
	if p.need(rowH) {
		p.header(cols)
	}
	y = p.GetY()
	p.line(y + rowH)
	p.SetY(y + rowH)
	return margin, y
}

// more says how many the list leaves out, and where all of them are.
func (p *page) more(shown, total int, what, query string) {
	if total <= shown {
		return
	}
	p.need(6)
	y := p.GetY() + 1
	s := fmt.Sprintf("%s more %s.", number(total-shown), what)
	url := ""
	if p.d.Link != "" && query != "" {
		s = fmt.Sprintf("%s more %s. Open the full list.", number(total-shown), what)
		url = p.d.Link + "/findings?q=" + escape(query)
	}
	c := ink2
	if url != "" {
		c = accent
	}
	p.linked(margin, y, width, 5, "L", "", 9, c, s, url)
	p.SetY(y + 5)
}

func (p *page) findings(title string, fs []domain.ReportFinding, total int, about, none, query string) {
	p.section(title, 22)
	if len(fs) == 0 {
		p.paragraph(10, ink2, none)
		return
	}
	p.paragraph(10, ink2, about)
	cols := []column{{"Finding", 96, "L"}, {"Application", 36, "L"}, {"Score", 18, "R"}, {"Deadline", 24, "R"}}
	p.header(cols)
	for _, f := range fs {
		x, y := p.row(cols)
		url := ""
		if p.d.Link != "" {
			url = p.d.Link + "/findings/" + f.ID.String()
		}
		c, ok := bands[f.Band]
		if !ok {
			c = bands["low"]
		}
		p.fill(c)
		p.Rect(x, y+2.4, 2.2, 2.2, "F")
		p.linked(x+4, y, cols[0].w-6, rowH, "L", "", 9.5, ink, f.Title, url)
		x += cols[0].w
		p.text(x, y, cols[1].w-2, rowH, "L", "", 9.5, ink2, f.Application)
		x += cols[1].w
		p.text(x, y, cols[2].w-2, rowH, "R", "", 9.5, ink, number(f.Score))
		x += cols[2].w
		due, dc := "None", ink2
		if f.Due != nil {
			due = day(*f.Due)
			if f.Due.Before(p.d.To) {
				dc = red
			}
		}
		p.text(x, y, cols[3].w-2, rowH, "R", "", 9.5, dc, due)
	}
	p.more(len(fs), total, "in Rampart", query+p.scope())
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

// maxApps is how many applications the table names; a report is for reading.
const maxApps = 60

func (p *page) applications() {
	apps := p.d.ReportFacts.Applications
	p.section("Applications", 22)
	if len(apps) == 0 {
		p.paragraph(10, ink2, "There is no application.")
		return
	}
	p.paragraph(10, ink2, "The highest score first.")
	cols := []column{{"Application", 60, "L"}, {"Critical", 17, "R"}, {"High", 17, "R"}, {"Medium", 17, "R"}, {"Low", 17, "R"}, {"Late", 17, "R"}, {"Last scan", 29, "R"}}
	p.header(cols)
	shown := apps[:min(len(apps), maxApps)]
	for _, a := range shown {
		x, y := p.row(cols)
		url := ""
		if p.d.Link != "" {
			url = p.d.Link + "/applications/" + a.ID.String()
		}
		p.linked(x, y, cols[0].w-2, rowH, "L", "", 9.5, ink, a.Name, url)
		x += cols[0].w
		for i, n := range []int{a.Open["critical"], a.Open["high"], a.Open["medium"], a.Open["low"], a.SLABreached} {
			c := ink
			switch {
			case n == 0:
				c = grey
			case i == 4:
				c = red
			}
			p.text(x, y, cols[i+1].w-2, rowH, "R", "", 9.5, c, number(n))
			x += cols[i+1].w
		}
		last, c := "Never", red
		if a.LastScan != nil {
			last, c = day(*a.LastScan), ink2
			if a.LastScan.Before(p.d.To.AddDate(0, 0, -14)) {
				c = red
			}
		}
		p.text(x, y, cols[6].w-2, rowH, "R", "", 9.5, c, last)
	}
	p.more(len(shown), len(apps), "applications", "")
}

func (p *page) campaigns() {
	if len(p.d.Campaigns) == 0 {
		return
	}
	p.section("Campaigns", 22)
	cols := []column{{"Campaign", 78, "L"}, {"Fixed", 18, "R"}, {"Dismissed", 22, "R"}, {"Left", 18, "R"}, {"To be fixed by", 38, "R"}}
	p.header(cols)
	for _, g := range p.d.Campaigns {
		x, y := p.row(cols)
		left := g.Progress.Open + g.Progress.InProgress
		p.text(x, y, cols[0].w-2, rowH, "L", "", 9.5, ink, g.Name)
		x += cols[0].w
		for i, n := range []int{g.Progress.Fixed, g.Progress.Dismissed, left} {
			p.text(x, y, cols[i+1].w-2, rowH, "R", "", 9.5, ink, number(n))
			x += cols[i+1].w
		}
		due, c := g.DueOn, ink2
		if t, err := time.Parse(time.DateOnly, g.DueOn); err == nil {
			due = day(t)
			if left > 0 && !p.d.To.Before(t.AddDate(0, 0, 1)) {
				due, c = due+", late", red
			}
		}
		p.text(x, y, cols[4].w-2, rowH, "R", "", 9.5, c, due)
	}
}

func (p *page) notes() {
	p.section("How to read this", 24)
	for _, s := range []string{
		"Open are the findings nobody has closed: new ones, those under investigation, and those known to affect us. Duplicates and accepted risks are not counted.",
		"The colour of a finding is the band of its risk score, which is made from the severity, whether it is exploited, and what the application is. It can differ from the severity that the tool gave.",
		"The posture score goes from 0 to 1,000, and higher is better. It falls with what is open for each asset, with missed deadlines, and with applications that are not scanned.",
		"All times are UTC. Days without a scan show what was known then.",
	} {
		p.paragraph(9, ink2, s)
		p.SetY(p.GetY() + 1.2)
	}
}

// escape writes a filter for an address. A browser reads a plus sign as a space only in some places, so a space is %20.
func escape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
