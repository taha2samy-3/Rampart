package query

import (
	"strings"
	"time"

	"rampart/internal/compliance"
	"rampart/internal/domain"
)

// CategoryCoverage is one kind of scan on the application page: which scanners ran it, when last, and what it
// left open (docs/16 D101). It answers what the "radar" of other ASPMs answers, which kinds of testing an
// application has and which it lacks, as a row a reader can read exactly.
type CategoryCoverage struct {
	Category string         `json:"category"`
	Scanners []string       `json:"scanners"`
	LastScan *time.Time     `json:"last_scan,omitempty"`
	Open     map[string]int `json:"open"`
	// Unconfirmed: something ran that can check this kind, and nothing shows that it did. Every scanner counted here also checks
	// other kinds, its report does not say which it looked for, and it never found one of this kind in this application. None found
	// is then not a clean result (docs/16 D258).
	Unconfirmed bool `json:"unconfirmed,omitempty"`
}

// scanCoverage is compliance.ScanCoverage as the API gives it.
func scanCoverage(d domain.AppDetail, findingFamilies map[string][]string) []CategoryCoverage {
	rows := compliance.ScanCoverage(d, findingFamilies)
	out := make([]CategoryCoverage, len(rows))
	for i, r := range rows {
		out[i] = CategoryCoverage(r)
	}
	return out
}

func containsStr(xs []string, x string) bool {
	for _, v := range xs {
		if strings.EqualFold(v, x) {
			return true
		}
	}
	return false
}
