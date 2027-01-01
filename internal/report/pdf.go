package report

import (
	"bytes"
	"embed"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"codeberg.org/go-pdf/fpdf"
)

//go:embed fonts/*.ttf
var fonts embed.FS

// The page is A4 with the same margin on every side; millimetres.
const (
	pageW, pageH = 210.0, 297.0
	margin       = 18.0
	width        = pageW - 2*margin
	bottom       = pageH - 20
)

type rgb [3]int

// The colours are those of the web app on a light page (web/src/styles/tokens.css).
var (
	ink    = rgb{0x1b, 0x22, 0x33}
	ink2   = rgb{0x5b, 0x66, 0x79}
	rule   = rgb{0xd5, 0xda, 0xe3}
	wash   = rgb{0xf3, 0xf5, 0xf9}
	white  = rgb{0xff, 0xff, 0xff}
	accent = rgb{0x43, 0x53, 0xd6}
	fixed  = rgb{0x1a, 0xa1, 0x8a}
	grey   = rgb{0xa9, 0xb4, 0xc4}
	red    = rgb{0xb4, 0x23, 0x2a}
	bands  = map[string]rgb{"critical": red, "high": {0xd9, 0x62, 0x2b}, "medium": {0xc9, 0x9a, 0x1a}, "low": {0x6b, 0x7c, 0x93}}
	// parts are the parts of a score. They differ in how light they are, so they can be told apart without colour.
	parts = map[string]rgb{"severity": {0x2f, 0x3b, 0xa3}, "threat": {0xd0, 0x56, 0x8c}, "context": {0x86, 0xcf, 0xc0}, "reduction": {0xa9, 0xb4, 0xc4}}
)

// place is a spot on a page that is filled in at the end, when the numbers of the pages are known.
type place struct {
	page       int
	x, y, w, h float64
	align      string
	size       float64
	to         *mark
}

// mark is where a part of the report begins.
type mark struct {
	title string
	page  int
	link  int
}

type page struct {
	*fpdf.Fpdf
	d        *Data
	title    string
	sections []*mark
	places   []place
	later    []*mark // the parts, in the contents
	apps     []*mark
	number   int // of the part that was begun last
	seen     func(page int, x, y, w, h float64, s string)
}

// Render makes the PDF.
func Render(d *Data) ([]byte, error) { return render(d, nil) }

// render makes the PDF, and tells seen about every line of text and where it is, for the tests.
func render(d *Data, seen func(page int, x, y, w, h float64, s string)) ([]byte, error) {
	p := &page{Fpdf: fpdf.New("P", "mm", "A4", ""), d: d, seen: seen}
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
	p.title = clean(d.Title)
	if p.title == "" {
		p.title = "Security report"
	}
	p.SetTitle(p.title+", "+clean(d.Tenant), true)
	p.SetSubject("Open security findings from "+day(d.From)+" to "+day(d.To), true)
	p.SetCreator("Rampart", true)
	p.SetLang("en")
	p.SetCreationDate(d.To)
	p.SetModificationDate(d.To)
	p.SetMargins(margin, margin, margin)
	p.SetAutoPageBreak(false, 0)
	p.SetCellMargin(0)
	p.SetFooterFunc(func() {
		on := p.GetY()
		p.rule(pageH-16, margin, width)
		// Every page can be told from those of another report. Long names are on the first page; here the reference is enough.
		foot := strings.Trim(p.title+", "+clean(d.Tenant)+", "+d.Reference, ", ")
		if p.font(foot, "", 8); p.GetStringWidth(visual(foot)) > width-32 {
			foot = strings.Trim(d.Reference+", "+day(d.To), ", ")
		}
		p.text(margin, pageH-14, width-32, 4, "L", "", 8, ink2, foot)
		p.SetY(on)
	})
	p.AddPage()
	p.first()
	p.risks()
	p.priorities()
	p.applications()
	p.plan()
	p.method()
	p.standards()

	last := p.PageNo()
	for n := 1; n <= last; n++ {
		p.SetPage(n)
		p.text(pageW-margin-30, pageH-14, 30, 4, "R", "", 8, ink2, fmt.Sprintf("Page %d of %d", n, last))
	}
	for _, l := range p.places {
		p.SetPage(l.page)
		p.text(l.x, l.y, l.w, l.h, l.align, "", l.size, ink2, strconv.Itoa(l.to.page))
		p.Link(l.x, l.y, l.w, l.h, l.to.link)
	}
	p.SetPage(last)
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
func (p *page) draw(c rgb)  { p.SetDrawColor(c[0], c[1], c[2]) }

func (p *page) box(x, y, w, h float64, c rgb) {
	p.fill(c)
	p.Rect(x, y, w, h, "F")
}

func (p *page) rule(y, x, w float64) {
	p.draw(rule)
	p.SetLineWidth(0.15)
	p.Line(x, y, x+w, y)
}

// put writes one line, with the font that is set.
func (p *page) put(x, y, w, h float64, align, s, url string) {
	s = visual(s)
	if p.seen != nil {
		have := p.GetStringWidth(s)
		from := x
		switch align {
		case "R":
			from = x + w - have
		case "C":
			from = x + (w-have)/2
		}
		p.seen(p.PageNo(), from, y, have, h, s)
	}
	p.SetCellMargin(0)
	p.SetXY(x, y)
	p.CellFormat(w, h, s, "", 0, align+"M", false, 0, url)
}

// text writes one line in a box. It is for what is known to fit: words of the report itself, numbers and dates. A name that does not is
// made smaller, and never cut.
func (p *page) text(x, y, w, h float64, align, style string, size float64, c rgb, s string) {
	s = clean(s)
	p.font(s, style, size)
	if have := p.GetStringWidth(visual(s)); have > w {
		p.font(s, style, max(5, size*w/have*0.99))
	}
	p.color(c)
	on := p.GetY()
	p.put(x, y, w, h, align, s, "")
	p.SetY(on)
}

// maxCell is the most that one text of a table has. A row does not break over two pages, so it may not be higher than one: what is longer
// than this was not written to be read here, such as a whole log.
const maxCell = 900

// short leaves out the end of a text that is far too long, and says that there is more.
func short(s string, n int) string {
	if len(s) <= n { // no more runes than bytes
		return s
	}
	rs := []rune(s)
	if len(rs) <= n {
		return s
	}
	return strings.TrimSpace(string(rs[:n])) + " (the text goes on in Rampart)"
}

// lead is the height of a line of text.
func lead(size float64) float64 { return size * 0.3528 * 1.36 }

// flow writes text in a column and gives the height that it took. With dry it only measures.
func (p *page) flow(x, y, w float64, align, style string, size float64, c rgb, s, url string, dry bool) float64 {
	s = clean(short(s, maxCell))
	p.font(s, style, size)
	lines, h := p.wrap(s, w), lead(size)
	if dry {
		return h * float64(len(lines))
	}
	p.color(c)
	on := p.GetY()
	for i, l := range lines {
		p.put(x, y+float64(i)*h, w, h, align, l, url)
	}
	p.SetY(on)
	return h * float64(len(lines))
}

// paragraph writes text over the width of the page and goes on under it.
func (p *page) paragraph(size float64, c rgb, s string) { p.column(margin, width, size, c, s) }

func (p *page) column(x, w, size float64, c rgb, s string) {
	s = clean(s)
	p.font(s, "", size)
	h := lead(size)
	lines := p.wrap(s, w)
	for i, l := range lines {
		// Neither the first line nor the last one stands alone on a page.
		if i == 0 {
			p.need(h * float64(min(2, len(lines))))
		} else if i == len(lines)-2 {
			p.need(2 * h)
		} else {
			p.need(h)
		}
		p.font(s, "", size)
		p.color(c)
		y := p.GetY()
		p.put(x, y, w, h, "L", l, "")
		p.SetY(y + h)
	}
}

// wrap breaks text into lines that fit, with the font that is set. A word that is wider than the column, such as a path or a digest, goes
// on in the next line: after a sign that ends a part of it when there is one.
func (p *page) wrap(s string, w float64) []string {
	fits := func(s string) bool { return p.GetStringWidth(visual(s)) <= w }
	var lines []string
	line := ""
	for _, word := range strings.Fields(s) {
		next := word
		if line != "" {
			next = line + " " + word
		}
		if fits(next) {
			line = next
			continue
		}
		if line != "" {
			lines, line = append(lines, line), ""
		}
		for rs := []rune(word); ; {
			if fits(string(rs)) {
				line = string(rs)
				break
			}
			n := 1
			for n < len(rs) && fits(string(rs[:n+1])) {
				n++
			}
			for i := n; i > n/2; i-- {
				if r := rs[i-1]; !unicode.IsLetter(r) && !unicode.IsDigit(r) {
					n = i
					break
				}
			}
			lines, rs = append(lines, string(rs[:n])), rs[n:]
		}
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

// section begins a numbered part. with is what has to be on the same page as its title.
func (p *page) section(title string, with float64) *mark {
	p.space(11)
	p.need(9 + with)
	p.number++
	m := &mark{title: fmt.Sprintf("%d. %s", p.number, title), page: p.PageNo(), link: p.AddLink()}
	p.SetLink(m.link, p.GetY(), -1)
	p.Bookmark(m.title, 0, p.GetY())
	p.sections = append(p.sections, m)
	p.SetFont("display", "B", 16)
	p.color(ink)
	y := p.GetY()
	p.put(margin, y, width, 8, "L", m.title, "")
	p.SetY(y + 9.5)
	return m
}

// heading begins a smaller part.
func (p *page) heading(title string, with float64) {
	p.SetY(p.GetY() + 6)
	p.need(6 + with)
	p.SetFont("display", "B", 11.5)
	p.color(ink)
	y := p.GetY()
	p.put(margin, y, width, 5.5, "L", title, "")
	p.SetY(y + 6.3)
}

func (p *page) space(h float64) { p.SetY(p.GetY() + h) }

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

func moment(t time.Time) string { return t.UTC().Format("2 Jan 2006, 15:04") }

func capital(s string) string {
	if s == "" {
		return s
	}
	r, size := utf8.DecodeRuneInString(s)
	if r == utf8.RuneError && size == 0 {
		return s
	}
	return string(unicode.ToUpper(r)) + s[size:]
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
