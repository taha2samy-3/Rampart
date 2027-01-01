package automation

import (
	"time"

	"github.com/google/uuid"
)

// Results counts the last result of a policy on each finding it matched.
type Results struct {
	Simulated       int        `json:"simulated"`
	Applied         int        `json:"applied"`
	NothingToChange int        `json:"nothing_to_change"`
	Refused         int        `json:"refused"`
	Error           int        `json:"error"`
	LastMatchAt     *time.Time `json:"last_match_at,omitempty"`
}

// Add counts n findings with an outcome, the last of them at last.
func (r *Results) Add(outcome string, n int, last time.Time) {
	switch outcome {
	case OutcomeSimulated:
		r.Simulated += n
	case OutcomeApplied:
		r.Applied += n
	case OutcomeNothing:
		r.NothingToChange += n
	case OutcomeRefused:
		r.Refused += n
	case OutcomeError:
		r.Error += n
	}
	if r.LastMatchAt == nil || last.After(*r.LastMatchAt) {
		r.LastMatchAt = &last
	}
}

// Outcomes are the results a match can have.
var Outcomes = []string{OutcomeSimulated, OutcomeApplied, OutcomeNothing, OutcomeRefused, OutcomeError}

// MatchedFinding is a finding that a policy matched, with what came of it.
type MatchedFinding struct {
	FindingID   uuid.UUID `json:"finding_id"`
	Title       string    `json:"title"`
	Severity    string    `json:"severity"`
	State       string    `json:"state"`
	Application string    `json:"application,omitempty"`
	Mode        string    `json:"mode"`
	Outcome     string    `json:"outcome"`
	Detail      string    `json:"detail,omitempty"`
	MatchedAt   time.Time `json:"matched_at"`
}

// Announced is a finding in the message of a policy (D230).
type Announced struct {
	FindingID   uuid.UUID
	Title       string
	Severity    string
	Application string
}

// Position is where a page of matches ended.
type Position struct {
	At        time.Time `json:"at"`
	FindingID uuid.UUID `json:"id"`
}
