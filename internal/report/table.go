package report

// column is a column of a table.
type column struct {
	name  string
	w     float64
	align string
	gap   float64 // to the next column; the last one ends at the margin
}

func col(name string, w float64, align string) column { return column{name: name, w: w, align: align} }

// line is a piece of text in a cell; every piece begins on a line of its own and goes on in as many lines as it needs.
type line struct {
	s     string
	style string
	size  float64
	c     rgb
	url   string
	// bar is drawn instead of text, tall millimetres high.
	bar  func(x, y, w float64)
	tall float64
}

// cell is a cell of a table. A cell with a band has the colour of it on its left.
type cell struct {
	lines []line
	band  string
	to    *mark // the number of its page, filled in at the end
}

const (
	cellGap = 3.0 // between columns
	rowPad  = 1.7
)

func plain(s string) cell { return cell{lines: []line{{s: s, size: 9, c: ink}}} }
func soft(s string) cell  { return cell{lines: []line{{s: s, size: 9, c: ink2}}} }

func colored(s string, c rgb) cell { return cell{lines: []line{{s: s, size: 9, c: c}}} }

// amount is a number in a table; none is less visible than some.
func amount(n int, c rgb) cell {
	if n == 0 {
		c = grey
	}
	return colored(number(n), c)
}

func (p *page) cell(c column, x, y float64, ce cell, dry bool) float64 {
	w, top := c.w-c.gap, y
	if ce.band != "" {
		if !dry && len(ce.lines) > 0 {
			p.box(x, y+lead(ce.lines[0].size)/2-1.2, 2.4, 2.4, bandColor(ce.band))
		}
		x, w = x+4.2, w-4.2
	}
	for _, l := range ce.lines {
		if l.bar != nil {
			if !dry {
				l.bar(x, y, w)
			}
			y += l.tall
			continue
		}
		if l.s != "" {
			y += p.flow(x, y, w, c.align, l.style, l.size, l.c, l.s, l.url, dry)
		}
	}
	return y - top
}

// table draws rows that are as high as their text, and repeats the names of the columns on every page.
type table struct {
	p    *page
	cols []column
}

func (p *page) table(cols ...column) *table {
	for i := range cols[:len(cols)-1] {
		cols[i].gap = cellGap
	}
	t := &table{p, cols}
	p.need(18)
	t.header()
	return t
}

func (t *table) header() {
	p := t.p
	y, h := p.GetY(), 0.0
	for _, c := range t.cols {
		h = max(h, p.flow(0, 0, c.w-c.gap, c.align, "", 8, ink2, c.name, "", true))
	}
	x := margin
	for _, c := range t.cols {
		at := y + 1 + h - p.flow(0, 0, c.w-c.gap, c.align, "", 8, ink2, c.name, "", true)
		p.flow(x, at, c.w-c.gap, c.align, "", 8, ink2, c.name, "", false)
		x += c.w
	}
	p.draw(ink2)
	p.SetLineWidth(0.25)
	p.Line(margin, y+h+2, margin+width, y+h+2)
	p.SetY(y + h + 2)
}

func (t *table) row(cells ...cell) {
	p, h := t.p, 0.0
	for i, c := range t.cols {
		h = max(h, p.cell(c, 0, 0, cells[i], true))
	}
	h += 2 * rowPad
	if p.need(h) {
		t.header()
	}
	x, y := margin, p.GetY()
	for i, c := range t.cols {
		if m := cells[i].to; m != nil {
			p.places = append(p.places, place{p.PageNo(), x, y + rowPad, c.w - c.gap, lead(9), c.align, 9, m})
		} else {
			p.cell(c, x, y+rowPad, cells[i], false)
		}
		x += c.w
	}
	p.rule(y+h, margin, width)
	p.SetY(y + h)
}

func bandColor(band string) rgb {
	if c, ok := bands[band]; ok {
		return c
	}
	return bands["low"]
}
