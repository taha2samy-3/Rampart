package domain

import (
	"fmt"
	"math"
	"strconv"
	"strings"
)

// CVSS v4.0 scoring, ported from FIRST's reference calculator (FIRSTdotorg/cvss-v4-calculator, cvss_score.js and
// metrics.js, BSD-2-Clause; see NOTICE). The tables are generated into cvss4_tables.go by hack/cvss4/tables.py, and
// testdata holds the scores the reference itself gives for every base vector and for 2,000 vectors with threat,
// environmental and supplemental metrics (hack/cvss4/gen.js), so a difference from FIRST fails a test.

// cvss4Metrics lists every CVSS v4.0 metric and its allowed values, in the specification's order (metrics.js).
var cvss4Metrics = []struct {
	key    string
	values []string
}{
	{"AV", []string{"N", "A", "L", "P"}}, {"AC", []string{"L", "H"}}, {"AT", []string{"N", "P"}},
	{"PR", []string{"N", "L", "H"}}, {"UI", []string{"N", "P", "A"}},
	{"VC", []string{"H", "L", "N"}}, {"VI", []string{"H", "L", "N"}}, {"VA", []string{"H", "L", "N"}},
	{"SC", []string{"H", "L", "N"}}, {"SI", []string{"H", "L", "N"}}, {"SA", []string{"H", "L", "N"}},
	{"E", []string{"X", "A", "P", "U"}},
	{"CR", []string{"X", "H", "M", "L"}}, {"IR", []string{"X", "H", "M", "L"}}, {"AR", []string{"X", "H", "M", "L"}},
	{"MAV", []string{"X", "N", "A", "L", "P"}}, {"MAC", []string{"X", "L", "H"}}, {"MAT", []string{"X", "N", "P"}},
	{"MPR", []string{"X", "N", "L", "H"}}, {"MUI", []string{"X", "N", "P", "A"}},
	{"MVC", []string{"X", "H", "L", "N"}}, {"MVI", []string{"X", "H", "L", "N"}}, {"MVA", []string{"X", "H", "L", "N"}},
	{"MSC", []string{"X", "H", "L", "N"}}, {"MSI", []string{"X", "S", "H", "L", "N"}}, {"MSA", []string{"X", "S", "H", "L", "N"}},
	{"S", []string{"X", "N", "P"}}, {"AU", []string{"X", "N", "Y"}}, {"R", []string{"X", "A", "U", "I"}},
	{"V", []string{"X", "D", "C"}}, {"RE", []string{"X", "L", "M", "H"}},
	{"U", []string{"X", "Clear", "Green", "Amber", "Red"}},
}

// cvss4BaseMetrics are the eleven metrics a v4.0 vector must state.
var cvss4BaseMetrics = []string{"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}

// parseCVSS4 reads a "CVSS:4.0/..." vector. Every base metric is required, each metric at most once, and only the
// values of the specification are accepted; a metric not stated is X (Not Defined).
func parseCVSS4(vector string) (map[string]string, error) {
	body, ok := strings.CutPrefix(vector, "CVSS:4.0/")
	if !ok {
		return nil, fmt.Errorf("cvss 4.0: vector must start with CVSS:4.0/")
	}
	allowed := make(map[string][]string, len(cvss4Metrics))
	order := make(map[string]int, len(cvss4Metrics))
	for i, m := range cvss4Metrics {
		allowed[m.key] = m.values
		order[m.key] = i
	}
	sel := make(map[string]string, len(cvss4Metrics))
	lastIdx := -1
	for _, part := range strings.Split(body, "/") {
		k, v, ok := strings.Cut(part, ":")
		if !ok || k == "" || v == "" {
			return nil, fmt.Errorf("cvss 4.0: malformed metric %q", part)
		}
		vals, known := allowed[k]
		if !known {
			return nil, fmt.Errorf("cvss 4.0: unknown metric %q", k)
		}
		if _, dup := sel[k]; dup {
			return nil, fmt.Errorf("cvss 4.0: duplicate metric %q", k)
		}
		if idx := order[k]; idx < lastIdx {
			return nil, fmt.Errorf("cvss 4.0: metric %q is out of order", k)
		} else {
			lastIdx = idx
		}
		valid := false
		for _, a := range vals {
			if a == v {
				valid = true
				break
			}
		}
		if !valid {
			return nil, fmt.Errorf("cvss 4.0: invalid %s %q", k, v)
		}
		sel[k] = v
	}
	for _, k := range cvss4BaseMetrics {
		if _, ok := sel[k]; !ok {
			return nil, fmt.Errorf("cvss 4.0: missing base metric %s", k)
		}
	}
	for _, m := range cvss4Metrics {
		if _, ok := sel[m.key]; !ok {
			sel[m.key] = "X"
		}
	}
	return sel, nil
}

// cvss4Effective is m() of the reference: the value a metric takes for scoring. E:X counts as A, CR/IR/AR:X as H,
// and a modified (M*) metric other than X replaces its base metric.
func cvss4Effective(sel map[string]string, metric string) string {
	v := sel[metric]
	switch {
	case metric == "E" && v == "X":
		return "A"
	case (metric == "CR" || metric == "IR" || metric == "AR") && v == "X":
		return "H"
	}
	if mv, ok := sel["M"+metric]; ok && mv != "X" {
		return mv
	}
	return v
}

// cvss4MacroVector is macroVector() of the reference: the six EQ levels, as a string such as "001100".
func cvss4MacroVector(sel map[string]string) string {
	m := func(k string) string { return cvss4Effective(sel, k) }
	var eq1, eq2, eq3, eq4, eq5, eq6 int
	switch {
	case m("AV") == "N" && m("PR") == "N" && m("UI") == "N":
		eq1 = 0
	case (m("AV") == "N" || m("PR") == "N" || m("UI") == "N") && m("AV") != "P":
		eq1 = 1
	default:
		eq1 = 2
	}
	if m("AC") != "L" || m("AT") != "N" {
		eq2 = 1
	}
	switch {
	case m("VC") == "H" && m("VI") == "H":
		eq3 = 0
	case m("VC") == "H" || m("VI") == "H" || m("VA") == "H":
		eq3 = 1
	default:
		eq3 = 2
	}
	switch {
	case m("MSI") == "S" || m("MSA") == "S":
		eq4 = 0
	case m("SC") == "H" || m("SI") == "H" || m("SA") == "H":
		eq4 = 1
	default:
		eq4 = 2
	}
	switch m("E") {
	case "A":
		eq5 = 0
	case "P":
		eq5 = 1
	case "U":
		eq5 = 2
	}
	if (m("CR") != "H" || m("VC") != "H") && (m("IR") != "H" || m("VI") != "H") && (m("AR") != "H" || m("VA") != "H") {
		eq6 = 1
	}
	return fmt.Sprintf("%d%d%d%d%d%d", eq1, eq2, eq3, eq4, eq5, eq6)
}

var cvss4Levels = map[string]map[string]float64{
	"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
	"PR": {"N": 0.0, "L": 0.1, "H": 0.2},
	"UI": {"N": 0.0, "P": 0.1, "A": 0.2},
	"AC": {"L": 0.0, "H": 0.1},
	"AT": {"N": 0.0, "P": 0.1},
	"VC": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VI": {"H": 0.0, "L": 0.1, "N": 0.2},
	"VA": {"H": 0.0, "L": 0.1, "N": 0.2},
	"SC": {"H": 0.1, "L": 0.2, "N": 0.3},
	"SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
	"CR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"IR": {"H": 0.0, "M": 0.1, "L": 0.2},
	"AR": {"H": 0.0, "M": 0.1, "L": 0.2},
}

// cvss4DistanceOrder is the order the reference sums severity distances in, so the floating point result is the same.
var cvss4DistanceOrder = []string{"AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR"}

// cvss4Score is cvss_score() of the reference.
func cvss4Score(sel map[string]string) float64 {
	m := func(k string) string { return cvss4Effective(sel, k) }
	if m("VC") == "N" && m("VI") == "N" && m("VA") == "N" && m("SC") == "N" && m("SI") == "N" && m("SA") == "N" {
		return 0
	}
	macro := cvss4MacroVector(sel)
	value := cvss4Lookup[macro]
	eq := make([]int, 6)
	for i := range eq {
		eq[i] = int(macro[i] - '0')
	}
	key := func(e ...int) string {
		var b strings.Builder
		for _, x := range e {
			b.WriteString(strconv.Itoa(x))
		}
		return b.String()
	}
	lookup := func(k string) (float64, bool) { v, ok := cvss4Lookup[k]; return v, ok }
	eq1, eq2, eq3, eq4, eq5, eq6 := eq[0], eq[1], eq[2], eq[3], eq[4], eq[5]

	lower1, ok1 := lookup(key(eq1+1, eq2, eq3, eq4, eq5, eq6))
	lower2, ok2 := lookup(key(eq1, eq2+1, eq3, eq4, eq5, eq6))
	var lower36 float64
	var ok36 bool
	switch {
	case eq3 == 1 && eq6 == 1, eq3 == 0 && eq6 == 1:
		lower36, ok36 = lookup(key(eq1, eq2, eq3+1, eq4, eq5, eq6))
	case eq3 == 1 && eq6 == 0:
		lower36, ok36 = lookup(key(eq1, eq2, eq3, eq4, eq5, eq6+1))
	case eq3 == 0 && eq6 == 0:
		// Two paths; the reference takes the left one only when it is strictly higher (a missing score compares false).
		left, okL := lookup(key(eq1, eq2, eq3, eq4, eq5, eq6+1))
		right, okR := lookup(key(eq1, eq2, eq3+1, eq4, eq5, eq6))
		if okL && okR && left > right {
			lower36, ok36 = left, true
		} else {
			lower36, ok36 = right, okR
		}
	default:
		lower36, ok36 = lookup(key(eq1, eq2, eq3+1, eq4, eq5, eq6+1))
	}
	lower4, ok4 := lookup(key(eq1, eq2, eq3, eq4+1, eq5, eq6))
	lower5, ok5 := lookup(key(eq1, eq2, eq3, eq4, eq5+1, eq6))

	// The highest-severity vectors of this MacroVector, composed in the reference's order.
	var maxVectors []string
	for _, a := range cvss4MaxComposed.eq1[eq1] {
		for _, b := range cvss4MaxComposed.eq2[eq2] {
			for _, c := range cvss4MaxComposed.eq3[eq3][eq6] {
				for _, d := range cvss4MaxComposed.eq4[eq4] {
					for _, e := range cvss4MaxComposed.eq5[eq5] {
						maxVectors = append(maxVectors, a+b+c+d+e)
					}
				}
			}
		}
	}
	// The first max vector no metric of the scored vector exceeds. As in the reference, when none qualifies the
	// distances of the last one tried are kept.
	dist := map[string]float64{}
	for _, mv := range maxVectors {
		maxSel := map[string]string{}
		for _, p := range strings.Split(strings.TrimSuffix(mv, "/"), "/") {
			k, v, _ := strings.Cut(p, ":")
			maxSel[k] = v
		}
		negative := false
		for _, k := range cvss4DistanceOrder {
			dist[k] = cvss4Levels[k][m(k)] - cvss4Levels[k][maxSel[k]]
			if dist[k] < 0 {
				negative = true
			}
		}
		if !negative {
			break
		}
	}
	cur1 := dist["AV"] + dist["PR"] + dist["UI"]
	cur2 := dist["AC"] + dist["AT"]
	cur36 := dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"]
	cur4 := dist["SC"] + dist["SI"] + dist["SA"]

	const step = 0.1
	max1 := cvss4MaxSeverity.eq1[eq1] * step
	max2 := cvss4MaxSeverity.eq2[eq2] * step
	max36 := cvss4MaxSeverity.eq3eq6[eq3][eq6] * step
	max4 := cvss4MaxSeverity.eq4[eq4] * step

	n := 0
	var n1, n2, n36, n4, n5 float64
	if ok1 {
		n++
		n1 = (value - lower1) * (cur1 / max1)
	}
	if ok2 {
		n++
		n2 = (value - lower2) * (cur2 / max2)
	}
	if ok36 {
		n++
		n36 = (value - lower36) * (cur36 / max36)
	}
	if ok4 {
		n++
		n4 = (value - lower4) * (cur4 / max4)
	}
	if ok5 {
		n++
		n5 = (value - lower5) * 0 // EQ5's proportion is always 0
	}
	mean := 0.0
	if n > 0 {
		mean = (n1 + n2 + n36 + n4 + n5) / float64(n)
	}
	value -= mean
	value = math.Max(0, math.Min(10, value))
	return math.Floor(value*10+0.5) / 10 // JavaScript's Math.round
}

// scoreCVSS4 validates a CVSS v4.0 vector and computes its score with FIRST's method (CVSS-B, CVSS-BT, CVSS-BE or
// CVSS-BTE, depending on the metrics it states).
func scoreCVSS4(vector string) (CVSSResult, error) {
	sel, err := parseCVSS4(vector)
	if err != nil {
		return CVSSResult{}, err
	}
	score := cvss4Score(sel)
	return CVSSResult{Version: "4.0", Score: score, Severity: cvss3Severity(score), Vector: vector}, nil
}
