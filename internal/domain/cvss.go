package domain

import (
	"fmt"
	"math"
	"strings"
)

// CVSSResult holds the parsed version, computed base score (0.0–10.0), severity rating, and normalized vector (D4).
type CVSSResult struct {
	Version  string  `json:"version"`  // "2.0", "3.0", "3.1", or "4.0"
	Score    float64 `json:"score"`    // 0.0 - 10.0 rounded to 1 decimal place
	Severity string  `json:"severity"` // "none", "low", "medium", "high", "critical"
	Vector   string  `json:"vector"`
}

// ParseAndScoreCVSS parses, validates, and computes the base score for a CVSS v2.0, v3.0, v3.1, or v4.0 vector string.
func ParseAndScoreCVSS(raw string) (CVSSResult, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return CVSSResult{}, fmt.Errorf("cvss: empty vector")
	}
	switch {
	case strings.HasPrefix(v, "CVSS:3.1/"):
		return scoreCVSS3("3.1", v)
	case strings.HasPrefix(v, "CVSS:3.0/"):
		return scoreCVSS3("3.0", v)
	case strings.HasPrefix(v, "CVSS:4.0/"):
		return scoreCVSS4(v)
	case strings.HasPrefix(v, "CVSS:2.0/"):
		return scoreCVSS2(strings.TrimPrefix(v, "CVSS:2.0/"), v)
	case strings.HasPrefix(v, "AV:") || strings.HasPrefix(v, "(AV:"):
		clean := strings.TrimSuffix(strings.TrimPrefix(v, "("), ")")
		return scoreCVSS2(clean, clean)
	default:
		return CVSSResult{}, fmt.Errorf("cvss: unsupported or invalid vector prefix %q", v)
	}
}

func parseMetrics(body string) (map[string]string, error) {
	parts := strings.Split(body, "/")
	m := make(map[string]string, len(parts))
	for _, p := range parts {
		k, val, ok := strings.Cut(p, ":")
		if !ok || k == "" || val == "" {
			return nil, fmt.Errorf("cvss: malformed metric %q", p)
		}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("cvss: duplicate metric %q", k)
		}
		m[k] = val
	}
	return m, nil
}

// cvssRoundUp implements the FIRST.org CVSS v3.1 Roundup function (integer arithmetic to avoid IEEE-754 drift).
func cvssRoundUp(input float64) float64 {
	intInput := int(math.Round(input * 100000))
	if intInput%10000 == 0 {
		return float64(intInput) / 100000.0
	}
	return (math.Floor(float64(intInput)/10000.0) + 1.0) / 10.0
}

func cvss3Severity(score float64) string {
	switch {
	case score == 0:
		return "none"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}

func cvss2Severity(score float64) string {
	switch {
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	default:
		return "high"
	}
}

func scoreCVSS3(ver, vector string) (CVSSResult, error) {
	m, err := parseMetrics(strings.TrimPrefix(vector, "CVSS:"+ver+"/"))
	if err != nil {
		return CVSSResult{}, err
	}
	avMap := map[string]float64{"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
	acMap := map[string]float64{"L": 0.77, "H": 0.44}
	uiMap := map[string]float64{"N": 0.85, "R": 0.62}
	ciaMap := map[string]float64{"H": 0.56, "L": 0.22, "N": 0.0}

	av, ok := avMap[m["AV"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid AV %q", ver, m["AV"])
	}
	ac, ok := acMap[m["AC"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid AC %q", ver, m["AC"])
	}
	ui, ok := uiMap[m["UI"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid UI %q", ver, m["UI"])
	}
	scope := m["S"]
	if scope != "U" && scope != "C" {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid S %q", ver, scope)
	}
	var prMap map[string]float64
	if scope == "U" {
		prMap = map[string]float64{"N": 0.85, "L": 0.62, "H": 0.27}
	} else {
		prMap = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.50}
	}
	pr, ok := prMap[m["PR"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid PR %q", ver, m["PR"])
	}
	c, ok := ciaMap[m["C"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid C %q", ver, m["C"])
	}
	i, ok := ciaMap[m["I"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid I %q", ver, m["I"])
	}
	a, ok := ciaMap[m["A"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss %s: invalid A %q", ver, m["A"])
	}

	cvss3Optional := map[string]map[string]bool{
		"E":   {"X": true, "U": true, "P": true, "F": true, "H": true},
		"RL":  {"X": true, "O": true, "T": true, "W": true, "U": true},
		"RC":  {"X": true, "U": true, "R": true, "C": true},
		"CR":  {"X": true, "L": true, "M": true, "H": true},
		"IR":  {"X": true, "L": true, "M": true, "H": true},
		"AR":  {"X": true, "L": true, "M": true, "H": true},
		"MAV": {"X": true, "N": true, "A": true, "L": true, "P": true},
		"MAC": {"X": true, "L": true, "H": true},
		"MPR": {"X": true, "N": true, "L": true, "H": true},
		"MUI": {"X": true, "N": true, "R": true},
		"MS":  {"X": true, "U": true, "C": true},
		"MC":  {"X": true, "N": true, "L": true, "H": true},
		"MI":  {"X": true, "N": true, "L": true, "H": true},
		"MA":  {"X": true, "N": true, "L": true, "H": true},
	}
	baseKeys := map[string]bool{"AV": true, "AC": true, "PR": true, "UI": true, "S": true, "C": true, "I": true, "A": true}
	for k, val := range m {
		if baseKeys[k] {
			continue
		}
		allowed, known := cvss3Optional[k]
		if !known {
			return CVSSResult{}, fmt.Errorf("cvss %s: unknown metric %q", ver, k)
		}
		if !allowed[val] {
			return CVSSResult{}, fmt.Errorf("cvss %s: invalid %s %q", ver, k, val)
		}
	}

	iss := 1.0 - ((1.0 - c) * (1.0 - i) * (1.0 - a))
	var impact float64
	if scope == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * av * ac * pr * ui

	var score float64
	if impact <= 0 {
		score = 0
	} else if scope == "U" {
		score = cvssRoundUp(math.Min(impact+exploitability, 10.0))
	} else {
		score = cvssRoundUp(math.Min(1.08*(impact+exploitability), 10.0))
	}

	return CVSSResult{
		Version:  ver,
		Score:    score,
		Severity: cvss3Severity(score),
		Vector:   vector,
	}, nil
}

func scoreCVSS2(body, vector string) (CVSSResult, error) {
	m, err := parseMetrics(body)
	if err != nil {
		return CVSSResult{}, err
	}
	avMap := map[string]float64{"L": 0.395, "A": 0.646, "N": 1.0}
	acMap := map[string]float64{"H": 0.35, "M": 0.61, "L": 0.71}
	auMap := map[string]float64{"M": 0.45, "S": 0.56, "N": 0.704}
	ciaMap := map[string]float64{"N": 0.0, "P": 0.275, "C": 0.660}

	av, ok := avMap[m["AV"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss 2.0: invalid AV %q", m["AV"])
	}
	ac, ok := acMap[m["AC"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss 2.0: invalid AC %q", m["AC"])
	}
	au, ok := auMap[m["Au"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss 2.0: invalid Au %q", m["Au"])
	}
	c, ok := ciaMap[m["C"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss 2.0: invalid C %q", m["C"])
	}
	i, ok := ciaMap[m["I"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss 2.0: invalid I %q", m["I"])
	}
	a, ok := ciaMap[m["A"]]
	if !ok {
		return CVSSResult{}, fmt.Errorf("cvss 2.0: invalid A %q", m["A"])
	}

	cvss2Optional := map[string]map[string]bool{
		"E":   {"U": true, "POC": true, "F": true, "H": true, "ND": true},
		"RL":  {"OF": true, "TF": true, "W": true, "U": true, "ND": true},
		"RC":  {"UC": true, "UR": true, "C": true, "ND": true},
		"CDP": {"N": true, "L": true, "LM": true, "MH": true, "H": true, "ND": true},
		"TD":  {"N": true, "L": true, "M": true, "H": true, "ND": true},
		"CR":  {"L": true, "M": true, "H": true, "ND": true},
		"IR":  {"L": true, "M": true, "H": true, "ND": true},
		"AR":  {"L": true, "M": true, "H": true, "ND": true},
	}
	baseKeys := map[string]bool{"AV": true, "AC": true, "Au": true, "C": true, "I": true, "A": true}
	for k, val := range m {
		if baseKeys[k] {
			continue
		}
		allowed, known := cvss2Optional[k]
		if !known {
			return CVSSResult{}, fmt.Errorf("cvss 2.0: unknown metric %q", k)
		}
		if !allowed[val] {
			return CVSSResult{}, fmt.Errorf("cvss 2.0: invalid %s %q", k, val)
		}
	}

	impact := 10.41 * (1.0 - (1.0-c)*(1.0-i)*(1.0-a))
	exploitability := 20.0 * av * ac * au
	fImpact := 0.0
	if impact != 0 {
		fImpact = 1.176
	}
	raw := ((0.6 * impact) + (0.4 * exploitability) - 1.5) * fImpact
	score := math.Round(math.Max(0, math.Min(10.0, raw))*10.0) / 10.0
	return CVSSResult{
		Version:  "2.0",
		Score:    score,
		Severity: cvss2Severity(score),
		Vector:   vector,
	}, nil
}
