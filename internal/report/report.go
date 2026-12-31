// Package report makes the security report of a tenant as a PDF, and reads the resource that says when it is made and who gets it (D241).
package report

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"rampart/internal/cron"
	"rampart/internal/domain"
	"rampart/internal/risk"
)

// Kind is the stored kind of a ScheduledReport.
const Kind = "scheduled_report"

const (
	DefaultDays = 30
	MinDays     = 7
	MaxDays     = 180
	maxNames    = 200 // applications of one report
	maxSenders  = 10
	maxTitle    = 120
)

// Spec is the spec of a ScheduledReport.
type Spec struct {
	// Title is on the report and in the subject of the message. Empty: "Security report".
	Title string `json:"title,omitempty"`
	// Schedule is a five-field cron expression, in UTC.
	Schedule string `json:"schedule"`
	// Days is how far the report looks back.
	Days int `json:"days,omitempty"`
	// Applications are the names of those it is about. Empty: every application of the tenant.
	Applications []string `json:"applications,omitempty"`
	// Connectors send it. An email connector sends the file; the others send a message with a link to it.
	Connectors []string `json:"connectors"`
	Suspend    bool     `json:"suspend,omitempty"`
}

// Parse reads and checks a spec. What is not known is refused: it would be a promise that nothing keeps.
func Parse(raw []byte) (*Spec, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var sp Spec
	if err := dec.Decode(&sp); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("spec: something follows it")
	}
	sp.Title = strings.TrimSpace(sp.Title)
	if utf8.RuneCountInString(sp.Title) > maxTitle {
		return nil, fmt.Errorf("spec.title: at most %d characters", maxTitle)
	}
	sched, err := cron.Parse(sp.Schedule)
	if err != nil {
		return nil, fmt.Errorf("spec.schedule: %w", err)
	}
	// Reports are read by people. One that comes more often than daily is a mistake in the expression, such as "* 8 * * 1".
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := sched.Next(from)
	if first.IsZero() {
		return nil, fmt.Errorf("spec.schedule: %q is on no day", sp.Schedule)
	}
	for range 40 {
		next := sched.Next(first)
		if next.IsZero() {
			break
		}
		if next.Sub(first) < 24*time.Hour {
			return nil, fmt.Errorf("spec.schedule: %q comes more than once a day", sp.Schedule)
		}
		first = next
	}
	if sp.Days == 0 {
		sp.Days = DefaultDays
	}
	if sp.Days < MinDays || sp.Days > MaxDays {
		return nil, fmt.Errorf("spec.days: %d to %d", MinDays, MaxDays)
	}
	if len(sp.Applications) > maxNames {
		return nil, fmt.Errorf("spec.applications: at most %d; leave it out for all of them", maxNames)
	}
	if len(sp.Connectors) == 0 || len(sp.Connectors) > maxSenders {
		return nil, fmt.Errorf("spec.connectors: name 1 to %d connectors; without one nobody gets the report", maxSenders)
	}
	for field, names := range map[string][]string{"applications": sp.Applications, "connectors": sp.Connectors} {
		for i, n := range names {
			if strings.TrimSpace(n) == "" {
				return nil, fmt.Errorf("spec.%s: a name is empty", field)
			}
			if slices.Contains(names[:i], n) {
				return nil, fmt.Errorf("spec.%s: %s is there twice", field, n)
			}
		}
	}
	return &sp, nil
}

// Due is the last time the schedule came between since and now, and false when it did not come. What was missed while no server ran is one
// report and not many: they would all say what is true now.
func (s *Spec) Due(since, now time.Time) (time.Time, bool) {
	sched, err := cron.Parse(s.Schedule)
	if err != nil {
		return time.Time{}, false
	}
	// No further back than a year and a day: the rarest schedule comes once a year.
	if oldest := now.AddDate(-1, 0, -1); since.Before(oldest) {
		since = oldest
	}
	var due time.Time
	for t := sched.Next(since); !t.IsZero() && !t.After(now); t = sched.Next(t) {
		due = t
	}
	return due, !due.IsZero()
}

// Next is when the schedule comes next, or the zero time.
func (s *Spec) Next(now time.Time) time.Time {
	sched, err := cron.Parse(s.Schedule)
	if err != nil || s.Suspend {
		return time.Time{}
	}
	return sched.Next(now)
}

// Data is what a report says. Everything in it is read one after the other, in one go.
type Data struct {
	Title  string
	Tenant string
	// Applications are the names it is limited to; empty is all of them.
	Applications []string
	From, To     time.Time
	// Link is the address of the web app, without a slash at the end. Empty: the report has no links.
	Link string
	// Reference names this one report, so that a decision can point to it. Version is the version of Rampart that made it.
	Reference, Version string
	// Risk and SLA are the policies in force, which the pages about the method are written from. Customised: somebody changed the risk policy.
	Risk       risk.Description
	SLAPolicy  domain.SLAPolicy
	Customised bool

	domain.ReportFacts
}
