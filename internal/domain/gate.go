package domain

import (
	"time"

	"github.com/google/uuid"
)

// GateOutcome is how the CI gate decided a build (D26, D266).
type GateOutcome string

const (
	GatePassed    GateOutcome = "passed"
	GateBlocked   GateOutcome = "blocked"    // a new or reactivated finding refuses the build
	GateRunFailed GateOutcome = "run_failed" // a declared report could not be processed
	GateNotRead   GateOutcome = "not_read"   // what the runs found could not be read (D265)
	GateTimedOut  GateOutcome = "timed_out"  // a declared report did not arrive in time
)

// Valid reports whether o is one of the outcomes.
func (o GateOutcome) Valid() bool {
	switch o {
	case GatePassed, GateBlocked, GateRunFailed, GateNotRead, GateTimedOut:
		return true
	}
	return false
}

// MaxGateBlocking is how many blocking findings a stored verdict lists. BlockingCount says how many there were.
const MaxGateBlocking = 50

// GateVerdict is one stored answer of the CI gate.
type GateVerdict struct {
	ID             uuid.UUID         `json:"id"`
	TenantID       uuid.UUID         `json:"-"`
	ScanSourceID   uuid.UUID         `json:"scan_source_id"`
	Commit         string            `json:"commit,omitempty"`
	ImageDigest    string            `json:"image_digest,omitempty"`
	Repository     string            `json:"repository,omitempty"`
	Branch         string            `json:"branch,omitempty"`
	PipelineURL    string            `json:"pipeline_url,omitempty"`
	ApplicationIDs []uuid.UUID       `json:"-"`
	Applications   []GateApplication `json:"applications"`
	Runs           []uuid.UUID       `json:"runs"`
	Expected       []string          `json:"expected"`
	FailOn         Severity          `json:"fail_on"`
	Outcome        GateOutcome       `json:"outcome"`
	Reasons        []string          `json:"reasons"`
	New            int               `json:"new"`
	Fixed          int               `json:"fixed"`
	Existing       int               `json:"existing"`
	BlockingCount  int               `json:"blocking_count"`
	Blocking       []GateBlocking    `json:"blocking"`
	Asked          int               `json:"asked"` // how many times the pipeline was given this result
	CreatedAt      time.Time         `json:"created_at"`
	AskedAt        time.Time         `json:"asked_at"`
}

// GateApplication names an application that a build reported on.
type GateApplication struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
}

// GateBlocking is a finding that refused a build, as it was then.
type GateBlocking struct {
	Key      string    `json:"key"`
	Title    string    `json:"title,omitempty"`
	Severity Severity  `json:"severity"`
	Path     string    `json:"path,omitempty"`
	Run      uuid.UUID `json:"run"`
	Policy   string    `json:"policy,omitempty"` // the automation policy that blocks it (D230)
	Reason   string    `json:"reason,omitempty"`
	// FindingID is set when the finding is in the inventory now: one of a pull request is there only once it is merged.
	FindingID *uuid.UUID `json:"finding_id,omitempty"`
}
