package domain

import (
	"time"

	"github.com/google/uuid"
)

// ReportFacts are the numbers and the lists of a security report (D241), for all the applications of a tenant or for some.
type ReportFacts struct {
	Open       map[string]int // by band
	OpenBefore int            // at the start of the period
	Changes    Changes
	Posture    int
	SLA        SLAStanding
	Trend      []TrendPoint
	// Exploited are open findings in a catalogue of known exploited vulnerabilities, the worst first.
	Exploited      []ReportFinding
	ExploitedTotal int
	Overdue        []ReportFinding
	OverdueTotal   int
	Top            []ReportFinding
	Applications   []AppSummary
	Campaigns      []FindingGroup // not closed
	// NotScanned is how many applications had no scan for 14 days.
	NotScanned int
}

// OpenTotal is how many findings are open.
func (f *ReportFacts) OpenTotal() int {
	n := 0
	for _, c := range f.Open {
		n += c
	}
	return n
}

// ReportFinding is a line about one finding.
type ReportFinding struct {
	ID          uuid.UUID
	Title       string
	Band        string
	Score       int
	Application string
	Due         *time.Time
}

// Report is a report that was made and kept.
type Report struct {
	ID uuid.UUID `json:"id"`
	// Source is the ScheduledReport it was made for, as namespace/name.
	Source       string    `json:"source"`
	Title        string    `json:"title"`
	DueAt        time.Time `json:"due_at"`
	From         time.Time `json:"from"`
	To           time.Time `json:"to"`
	Applications []string  `json:"applications,omitempty"`
	Connectors   []string  `json:"connectors"`
	Size         int       `json:"size"`
	// Error says what stopped it: an application that is not there, or a connector.
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}
