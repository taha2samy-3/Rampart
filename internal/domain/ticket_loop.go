package domain

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The states of a ticket as Rampart knows it (docs/58, D281).
const (
	TicketOpen     = "open"
	TicketClosed   = "closed"
	TicketMissing  = "missing"  // deleted on the platform, or not visible to the token any more. It is not made again by itself.
	TicketReplaced = "replaced" // closed, and another ticket goes on in its place
	TicketKept     = "kept"     // a person decided that Rampart leaves it as it is
)

// Why a reservation was not acted on. The text is kept with the reservation and shown, and it decides whether the finding may ask again.
const (
	// TicketSkipNotOpen: the finding was not open when its turn came. When it comes back it asks again.
	TicketSkipNotOpen = "the finding is no longer open"
	// TicketSkipBefore: the finding was there before tickets were asked for in its band. Only a person asks for one.
	TicketSkipBefore = "it was open before tickets were asked for"
	// TicketSkipUnlinked: a person took the finding off its ticket. Only a person has another one opened.
	TicketSkipUnlinked = "it was taken off its ticket"
)

// ErrTrackerCannot is what a tracker answers for an operation that it does not have.
var ErrTrackerCannot = errors.New("the tracker has no such operation")

// TicketReopener is a Tracker that can open a closed ticket again.
type TicketReopener interface {
	Reopen(ctx context.Context, ticketRef string) error
}

// TicketIssuer is a Tracker that can open a ticket under a label of the caller's choice. The label is what finds the ticket again when the
// answer was lost.
type TicketIssuer interface {
	CreateIssueAs(ctx context.Context, finding *Finding, appName, label string) (ticketID, ticketURL string, err error)
}

// How a tracker does.
const (
	TrackerWorking     = "working"
	TrackerPaused      = "paused"      // somebody has to do something: a refused token, an unknown project, a missing secret
	TrackerUnreachable = "unreachable" // no answer, or an error of the platform's own. It passes by itself.
	TrackerBusy        = "busy"        // the platform asked to wait
)

// TrackerHealth says whether a tracker can be used, and when it is tried again. While it cannot, its tickets wait and lose no attempt.
type TrackerHealth struct {
	State     string     `json:"state"`
	Message   string     `json:"message,omitempty"`
	Since     *time.Time `json:"since,omitempty"`
	Tries     int        `json:"tries,omitempty"`
	NextTryAt *time.Time `json:"next_try_at,omitempty"`
	Told      bool       `json:"-"`
	// NeedsCreate: it answers, and refuses to open tickets. Only a ticket that is opened shows that it works again.
	NeedsCreate bool `json:"-"`
}

// Works says whether the tracker can be used.
func (h TrackerHealth) Works() bool { return h.State == "" || h.State == TrackerWorking }

// TrackerState is a tracker of a tenant as the loop left it.
type TrackerState struct {
	Connector string        `json:"connector"`
	Active    bool          `json:"active"`
	Band      string        `json:"band,omitempty"`
	StartedAt *time.Time    `json:"started_at,omitempty"`
	Health    TrackerHealth `json:"health"`
	// Held is how many tickets were not as they should be when Rampart began to follow them. A person decides about them.
	Held int `json:"held"`
	// Before is how many open findings get no ticket because they were there before.
	Before int `json:"before"`
	// The way back (D287): when the platform was last asked how the tickets are, and when it last sent a webhook. CannotRead: its container has no
	// such operation, so what people do there is not seen.
	LastReadAt *time.Time `json:"last_read_at,omitempty"`
	CannotRead bool       `json:"cannot_read,omitempty"`
	// What a person can do with its tickets from Rampart (D292).
	CanFind     bool       `json:"can_find,omitempty"`
	CanAssign   bool       `json:"can_assign,omitempty"`
	LastHookAt  *time.Time `json:"last_hook_at,omitempty"`
	HookError   string     `json:"hook_error,omitempty"`
	HookErrorAt *time.Time `json:"hook_error_at,omitempty"`
}

// TicketSync is what Rampart is trying to do to a ticket that is not as it should be.
type TicketSync struct {
	For      string // TicketOpen or TicketClosed
	Attempts int
	NextAt   *time.Time
	Error    string
	Told     bool
	Called   bool
	GivenUp  bool
}

// TicketWork is a ticket that is not as it should be.
type TicketWork struct {
	TenantID  uuid.UUID
	ID        uuid.UUID
	Connector string
	Ref       string
	URL       string
	Want      string // TicketOpen or TicketClosed
	Lost      bool   // another ticket was asked for in its place, the answer was lost, and nobody needs one any more
	Why       string // what the comment says, when it is not only that the finding is open again
	Sync      TicketSync
	Findings  []TicketFinding
}

// TicketFinding is a finding of a ticket and where it stands.
type TicketFinding struct {
	ID    uuid.UUID
	State FindingState
}

// TicketBand gives the band from which on a policy asks for tickets. Without one it is critical.
func (p ConnectorTicketingPolicy) TicketBand() Severity {
	return TicketBandOf(p.MinBand)
}

// TicketBandOf reads a band. What it does not know is critical, the narrowest.
func TicketBandOf(s string) Severity {
	b := Severity(strings.ToLower(strings.TrimSpace(s)))
	if b.Rank() <= SeverityInfo.Rank() {
		return SeverityCritical
	}
	return b
}

// TicketBands gives the bands from this one up, as they are stored.
func TicketBands(from Severity) []string {
	var out []string
	for _, b := range []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow} {
		if b.Rank() >= from.Rank() {
			out = append(out, string(b))
		}
	}
	return out
}

// WantsTicket says whether a finding is open and in the band: by its severity or by its risk (D66).
func (f *Finding) WantsTicket(from Severity) bool {
	return f.State.IsActive() && max(f.Severity.Rank(), f.RiskBand.Rank()) >= from.Rank()
}
