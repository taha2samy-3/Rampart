// Package exception holds the exceptions of a tenant: a risk that is accepted for every finding a condition matches, until a
// date (docs/01 E7, docs/16 D231). An exception is a resource; the decision it leads to is a risk acceptance, so approval,
// expiry, the paused deadline and the reminders are the same as for one a person asks for.
package exception

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/automation"
	"rampart/internal/domain"
	"rampart/internal/risk"
)

// Kind is the kind an exception is stored under.
const Kind = "exception"

// How many findings an exception may take. The limit guards against a condition that matches more than its author meant.
const (
	DefaultMaxFindings = 100
	MaxFindingsLimit   = 1000
)

// ErrException is a spec that cannot be used.
var ErrException = errors.New("exception")

// Spec is the spec of an Exception.
type Spec struct {
	Condition       string `json:"condition"`
	Justification   string `json:"justification"`
	ImpactStatement string `json:"impactStatement,omitempty"`
	// Owner is the e-mail of the member of the tenant who answers for the risk. They count as the one who asks for it.
	Owner              string    `json:"owner"`
	ExpiresAt          time.Time `json:"expiresAt"`
	OnExpiry           string    `json:"onExpiry,omitempty"`
	RestartSLAOnExpiry bool      `json:"restartSlaOnExpiry,omitempty"`
	MaxFindings        int       `json:"maxFindings,omitempty"`
}

// Exception is a spec that was checked, with its condition compiled.
type Exception struct {
	Spec Spec
	cond *automation.Condition
	hash string
}

// Parse reads and checks a spec, and fills in what it leaves out. Whether the date is still to come, and whether the
// tenant allows one that far, is judged when the acceptance is asked for: a spec does not turn invalid with time.
func Parse(raw []byte) (*Exception, error) {
	refuse := func(format string, a ...any) (*Exception, error) {
		return nil, fmt.Errorf("%w: "+format, append([]any{ErrException}, a...)...)
	}
	var s Spec
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil {
		return refuse("%v", err)
	}
	s.Justification, s.ImpactStatement = strings.TrimSpace(s.Justification), strings.TrimSpace(s.ImpactStatement)
	s.Owner = strings.ToLower(strings.TrimSpace(s.Owner))
	switch {
	case s.Justification == "":
		return refuse("justification is required: why is this risk acceptable?")
	case len(s.Justification) > domain.MaxNote || len(s.ImpactStatement) > domain.MaxNote:
		return refuse("the justification and the impact statement are at most %d characters", domain.MaxNote)
	case !strings.Contains(s.Owner, "@") || len(s.Owner) > 254:
		return refuse("owner must be the e-mail of a member of the tenant")
	case s.ExpiresAt.IsZero():
		return refuse("expiresAt is required: an exception has to end")
	case s.MaxFindings < 0 || s.MaxFindings > MaxFindingsLimit:
		return refuse("maxFindings must be between 1 and %d", MaxFindingsLimit)
	}
	switch s.OnExpiry {
	case "":
		s.OnExpiry = domain.OnExpiryReactivate
	case domain.OnExpiryReactivate, domain.OnExpiryNotifyOnly:
	default:
		return refuse("onExpiry must be %s or %s", domain.OnExpiryReactivate, domain.OnExpiryNotifyOnly)
	}
	if s.MaxFindings == 0 {
		s.MaxFindings = DefaultMaxFindings
	}
	s.ExpiresAt = s.ExpiresAt.UTC()
	cond, err := automation.Compile(s.Condition)
	if err != nil {
		return refuse("%v", err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		return refuse("%v", err)
	}
	sum := sha256.Sum256(b)
	return &Exception{Spec: s, cond: cond, hash: hex.EncodeToString(sum[:])}, nil
}

// Hash names what the exception says. A decision holds for one hash: a changed exception is a new request.
func (e *Exception) Hash() string { return e.hash }

// Covers evaluates the condition on a finding. One whose risk is accepted is judged as it was before, so that a condition
// which reads the state does not stop matching the finding because the exception took it.
func (e *Exception) Covers(f *domain.Finding, app risk.AppInput, now time.Time) (bool, error) {
	v := automation.FindingOf(f, now)
	if f.State == domain.StateRiskAccepted {
		v.State = string(domain.StateOpen)
		if f.PreviousState.IsActive() {
			v.State = string(f.PreviousState)
		}
	}
	return e.cond.Match(v, app)
}

// Ref names an exception in the timeline and in the API.
func Ref(namespace, name string) string { return namespace + "/" + name }

// Actor is who the timeline says accepted or released a finding.
func Actor(ref string) string { return "exception:" + ref }

// State is how far the server is with an exception.
type State struct {
	Namespace string
	Name      string
	// SpecHash is the spec that was looked at.
	SpecHash string
	// AcceptanceID is the risk acceptance it led to. None while a Problem stands in the way.
	AcceptanceID *uuid.UUID
	Problem      string
	// CheckedAt is when all the findings were last compared with the condition. None asks for it now.
	CheckedAt *time.Time

	// Of the acceptance, when it is read.
	Status       domain.RiskAcceptanceStatus
	Approver     string
	DecisionNote string
	DecidedAt    *time.Time
	// Findings is how many findings it took, or would take once approved; Held is how many of them it still holds.
	Findings int
	Held     int
}

// Ref names the exception.
func (s State) Ref() string { return Ref(s.Namespace, s.Name) }

// Live reports whether the acceptance waits for a decision or is in force.
func (s State) Live() bool {
	return s.AcceptanceID != nil && (s.Status == domain.AcceptancePending || s.Status == domain.AcceptanceApproved)
}

// InForce is an exception whose risk acceptance is approved and not over. Acceptance names the findings it took so far.
type InForce struct {
	Ref        string
	Exception  *Exception
	Acceptance *domain.RiskAcceptance
}

// Room is how many more findings it may take.
func (x *InForce) Room() int { return x.Exception.Spec.MaxFindings - len(x.Acceptance.FindingIDs) }

// Pick returns the first exception that covers an active finding and has room for it, or nil. over are the exceptions that
// would have taken it and are full. A condition that cannot be decided covers nothing.
func Pick(in []*InForce, f *domain.Finding, app risk.AppInput, now time.Time) (pick *InForce, over []*InForce) {
	if !f.State.IsActive() {
		return nil, nil
	}
	for _, x := range in {
		if hit, err := x.Exception.Covers(f, app, now); err != nil || !hit {
			continue
		}
		if x.Room() > 0 {
			return x, over
		}
		over = append(over, x)
	}
	return nil, over
}
