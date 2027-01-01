package report

import (
	"math"
	"strings"
	"time"

	"codeberg.org/go-pdf/fpdf"

	"rampart/internal/domain"
)

// split draws the bands of open next to each other in a bar of w, as long as their share of full. A band with few findings is still wide
// enough to be seen.
func (p *page) split(x, y, w, h float64, open map[string]int, full int) {
	total := domain.Total(open)
	if total == 0 || full == 0 {
		return
	}
	const least, gap = 0.9, 0.4
	used := 0
	for _, b := range domain.Bands {
		if open[b] > 0 {
			used++
		}
	}
	room := max(0, w*float64(total)/float64(full)-float64(used)*least-float64(used-1)*gap)
	for _, b := range domain.Bands {
		if open[b] > 0 {
			l := least + room*float64(open[b])/float64(total)
			p.box(x, y, l, h, bands[b])
			x += l + gap
		}
	}
}

// legend names colours in one line and gives where it ends.
func (p *page) legend(x, y float64, size float64, items ...struct {
	c    rgb
	name string
}) float64 {
	for _, i := range items {
		p.box(x, y+lead(size)/2-1.1, 2.2, 2.2, i.c)
		p.font(i.name, "", size)
		w := p.GetStringWidth(i.name) + 0.5
		p.text(x+3.4, y, w, lead(size), "L", "", size, ink2, i.name)
		x += 3.4 + w + 5
	}
	return x
}

type key = struct {
	c    rgb
	name string
}

func bandKeys() []key {
	var ks []key
	for _, b := range domain.Bands {
		ks = append(ks, key{bands[b], capital(b)})
	}
	return ks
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

// area draws the open findings of each day, one band on the other with the worst at the bottom, where it is read best.
func (p *page) area(x, y, w, h float64, days []domain.BandTrendPoint) {
	const label = 10.0
	top := 0
	for _, t := range days {
		top = max(top, t.Critical+t.High+t.Medium+t.Low)
	}
	by := step(max(top, 4))
	lines := max(1, (top+by-1)/by)
	py := func(n int) float64 { return y + h - h*float64(n)/float64(lines*by) }
	px := func(i int) float64 { return x + label + (w-label)*float64(i)/float64(max(1, len(days)-1)) }
	for i := 0; i <= lines; i++ {
		p.rule(py(i*by), x+label, w-label)
		p.text(x, py(i*by)-2, label-2, 4, "R", "", 7.5, ink2, number(i*by))
	}
	if len(days) < 2 {
		return
	}
	below := make([]int, len(days))
	for _, band := range domain.Bands {
		var up, down []fpdf.PointType
		some := false
		for i, t := range days {
			n := map[string]int{"critical": t.Critical, "high": t.High, "medium": t.Medium, "low": t.Low}[band]
			some = some || n > 0
			down = append(down, fpdf.PointType{X: px(i), Y: py(below[i])})
			below[i] += n
			up = append(up, fpdf.PointType{X: px(i), Y: py(below[i])})
		}
		if !some {
			continue
		}
		edge := append([]fpdf.PointType{}, up...)
		for i := len(down) - 1; i >= 0; i-- {
			up = append(up, down[i])
		}
		p.fill(bands[band])
		p.Polygon(up, "F")
		// A white line between the bands.
		p.draw(white)
		p.SetLineWidth(0.3)
		for i := 1; i < len(edge); i++ {
			p.Line(edge[i-1].X, edge[i-1].Y, edge[i].X, edge[i].Y)
		}
	}
	p.dates(x+label, y+h+1.2, w-label, days)
}

func (p *page) dates(x, y, w float64, days []domain.BandTrendPoint) {
	for i, a := range []string{"L", "C", "R"} {
		t, err := time.Parse(time.DateOnly, days[i*(len(days)-1)/2].Day)
		if err == nil {
			p.text(x+float64(i)*(w/3), y, w/3, 4, a, "", 7.5, ink2, t.Format("2 Jan"))
		}
	}
}

// inAndOut draws what came above a line and what was fixed below it: by day, and by week when there are too many days.
func (p *page) inAndOut(x, y, w, h float64, days []domain.BandTrendPoint) {
	const label = 10.0
	per := 1
	if len(days) > 45 {
		per = 7
	}
	type bar struct{ in, out int }
	var bars []bar
	for i := len(days); i > 0; i -= per { // the last one is whole, the first one may not be
		var b bar
		for _, t := range days[max(0, i-per):i] {
			b.in, b.out = b.in+t.New, b.out+t.Fixed
		}
		bars = append([]bar{b}, bars...)
	}
	in, out := 0, 0
	for _, b := range bars {
		in, out = max(in, b.in), max(out, b.out)
	}
	if in+out == 0 {
		p.text(x, y+h/2-2, w, 4, "C", "", 9, ink2, "Nothing came and nothing was fixed in this time.")
		return
	}
	unit := h / float64(in+out)
	zero := y + unit*float64(in)
	each := (w - label) / float64(len(bars))
	for i, b := range bars {
		bx := x + label + float64(i)*each
		if b.in > 0 {
			p.box(bx+each*0.15, zero-unit*float64(b.in), each*0.7, unit*float64(b.in)-0.15, accent)
		}
		if b.out > 0 {
			p.box(bx+each*0.15, zero+0.15, each*0.7, unit*float64(b.out)-0.15, fixed)
		}
	}
	p.draw(ink2)
	p.SetLineWidth(0.2)
	p.Line(x+label, zero, x+w, zero)
	if in > 0 {
		p.text(x, y-2, label-2, 4, "R", "", 7.5, ink2, number(in))
	}
	if unit*float64(min(in, out)) > 3 || in == 0 || out == 0 {
		p.text(x, zero-2, label-2, 4, "R", "", 7.5, ink2, "0")
	}
	if out > 0 {
		p.text(x, y+h-2, label-2, 4, "R", "", 7.5, ink2, number(out))
	}
	p.dates(x+label, y+h+1.2, w-label, days)
}

// points draws a score as a bar of its parts, on a line from 0 to 1,000 with a mark where each band begins.
func (p *page) points(x, y, w float64, f *domain.ReportFinding) {
	const h = 2.2
	p.box(x, y+0.6, w, h, wash)
	at := x
	for _, g := range []string{"severity", "threat", "context"} {
		for _, f := range f.Points {
			if f.Group != g || f.Points <= 0 {
				continue
			}
			l := min(w*float64(f.Points)/1000, x+w-at)
			if l > 0.25 {
				p.box(at, y+0.6, l-0.25, h, parts[g])
			}
			at += max(l, 0)
		}
	}
	// Compute unclipped positive and reduction totals so reductions bring the bar endpoint to the stored score.
	posTotal, redTotal := 0, 0
	for _, pt := range f.Points {
		if pt.Points > 0 {
			posTotal += pt.Points
		} else if pt.Points < 0 {
			redTotal += -pt.Points
		}
	}
	net := max(0, min(1000, posTotal-redTotal))
	// What takes points off covers the region from net back up to min(1000, posTotal).
	if redTotal > 0 {
		netX := x + w*float64(net)/1000
		endX := x + w*float64(min(1000, posTotal))/1000
		if endX > netX {
			p.box(netX, y+0.6, endX-netX, h, parts["reduction"])
		}
	}
	p.draw(ink)
	p.SetLineWidth(0.2)
	for _, b := range []string{"critical", "high", "medium"} {
		if from := p.d.Risk.Bands[b]; from > 0 {
			bx := x + w*float64(from)/1000
			p.Line(bx, y+0.1, bx, y+0.6+h+0.5)
		}
	}
}

// shape draws what was tested, one side for each kind of testing, always in the same order: the drawing of the application's page (D258).
// A side has the colour of its worst open finding, or green with a tick when a tool looked and nothing is open; an outline with a question
// mark when that is not certain; and dashes when nothing tested it.
func (p *page) shape(cx, cy, outer float64, kinds []domain.ReportKind) {
	n := len(kinds)
	if n < 3 {
		return
	}
	inner, gap := outer*0.63, outer*0.034
	turn := 2 * math.Pi / float64(n)
	corner := func(i int, end, q float64) fpdf.PointType {
		a, r, side := (float64(i)+end/2)*turn, q/math.Cos(turn/2), float64(i)*turn
		return fpdf.PointType{X: cx + r*math.Sin(a) - end*gap*math.Cos(side), Y: cy - r*math.Cos(a) - end*gap*math.Sin(side)}
	}
	tested := 0
	for i, k := range kinds {
		pts := []fpdf.PointType{corner(i, -1, outer), corner(i, 1, outer), corner(i, 1, inner), corner(i, -1, inner)}
		a := float64(i) * turn
		mx, my := cx+(outer+inner)/2*math.Sin(a), cy-(outer+inner)/2*math.Cos(a)
		c := fixed
		if k.State == domain.KindOpen {
			c = bandColor(worst(k.Open))
		}
		p.SetLineWidth(0.3)
		p.SetLineJoinStyle("round")
		switch k.State {
		case domain.KindOpen, domain.KindClean:
			tested++
			p.fill(c)
			p.draw(c)
			p.Polygon(pts, "FD")
			p.fill(white)
			p.Circle(mx, my, outer*0.135, "F")
		case domain.KindUnsure:
			p.fill(rgb{0xe3, 0xf4, 0xf1})
			p.draw(fixed)
			p.Polygon(pts, "FD")
		default:
			p.draw(grey)
			p.SetDashPattern([]float64{0.9, 0.9}, 0)
			p.Polygon(pts, "D")
			p.SetDashPattern([]float64{}, 0)
		}
		words := "Not tested"
		switch k.State {
		case domain.KindOpen:
			t := domain.Total(k.Open)
			words = number(t) + " open"
			p.text(mx-outer*0.12, my-2, outer*0.24, 4, "C", "B", 8, ink, number(t))
		case domain.KindClean:
			words = "Nothing open"
			p.draw(fixed)
			p.SetLineWidth(0.55)
			p.Line(mx-1.1, my+0.1, mx-0.3, my+0.9)
			p.Line(mx-0.3, my+0.9, mx+1.2, my-0.9)
		case domain.KindUnsure:
			words = "Not certain"
			p.text(mx-2, my-2, 4, 4, "C", "B", 9, ink, "?")
		}
		sin, cos := math.Sin(a), math.Cos(a)
		lx, ly := cx+(outer+3)*sin, cy-(outer+4)*cos-3.5
		const lw = 34.0
		align := "C"
		switch {
		case sin > 0.25:
			align = "L"
		case sin < -0.25:
			align, lx = "R", lx-lw
		default:
			lx -= lw / 2
		}
		p.text(lx, ly, lw, 3.6, align, "B", 8, ink, kindName(k.Kind))
		p.text(lx, ly+3.6, lw, 3.4, align, "", 7.5, ink2, words)
	}
	p.text(cx-inner, cy-4.2, 2*inner, 6, "C", "B", 14, ink, number(tested)+" of "+number(n))
	p.text(cx-inner, cy+1.6, 2*inner, 3.6, "C", "", 7.5, ink2, "tested")
}

func worst(open map[string]int) string {
	for _, b := range domain.Bands {
		if open[b] > 0 {
			return b
		}
	}
	return "low"
}

// kindName is what a kind of testing is called in the app.
func kindName(kind string) string {
	switch kind {
	case "sast":
		return "Source code"
	case "sca":
		return "Dependencies"
	case "secret", "secrets":
		return "Secrets"
	case "iac":
		return "Infrastructure code"
	case "container":
		return "Container images"
	case "dast":
		return "Running application"
	case "cspm", "compliance":
		return "Cloud and cluster"
	}
	return capital(strings.ReplaceAll(kind, "_", " "))
}

// shortKind is the name in a narrow column.
func shortKind(kind string) string {
	switch kind {
	case "sast":
		return "Code"
	case "sca":
		return "Packages"
	case "iac":
		return "Infra code"
	case "container":
		return "Images"
	case "dast":
		return "Running app"
	case "cspm", "compliance":
		return "Cloud"
	}
	return kindName(kind)
}

// fall draws how the posture score comes from 1,000 points: what each part takes off, one under the other.
func (p *page) fall(loss domain.PostureLoss, score int) {
	const name, num, h = 44.0, 18.0, 5.0
	w := width - name - num
	x, y := margin+name, p.GetY()+1
	rows := []struct {
		what   string
		from   int
		points int
		c      rgb
	}{
		{"Start", 0, 1000, grey},
		{"Open findings", 1000 - loss.OpenFindings, loss.OpenFindings, red},
		{"Missed deadlines", 1000 - loss.OpenFindings - loss.Deadlines, loss.Deadlines, red},
		{"Applications not scanned", score, loss.NotScanned, red},
		{"Posture score", 0, score, accent},
	}
	for i, r := range rows {
		style, value := "", "-"+number(r.points)
		if i == 0 || i == len(rows)-1 {
			value = number(r.points)
		} else if r.points == 0 {
			value = "0"
		}
		if i == len(rows)-1 {
			style = "B"
		}
		p.text(margin, y, name-2, h, "L", style, 9, ink, r.what)
		p.box(x, y+0.7, w, h-1.4, wash)
		if r.points > 0 {
			p.box(x+w*float64(r.from)/1000, y+0.7, max(0.4, w*float64(r.points)/1000), h-1.4, r.c)
		}
		p.text(x+w, y, num, h, "R", style, 9, ink, value)
		y += h + 1
	}
	p.SetY(y)
}
