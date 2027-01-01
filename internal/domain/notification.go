package domain

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// Notification kinds (docs/16 D45).
const (
	NotifySLABreached       = "sla_breached"
	NotifySLADueSoon        = "sla_due_soon"
	NotifyAcceptanceEnding  = "acceptance_expiring"
	NotifyAcceptanceEnded   = "acceptance_expired"
	NotifyCloseHeld         = "close_held"
	NotifyAcceptanceAsked   = "acceptance_requested" // a risk acceptance waits for somebody to decide (D251)
	NotifyAcceptanceDecided = "acceptance_decided"   // to who asked: it was approved, rejected or revoked (D251)
	NotifyAttestationEnding = "attestation_expiring" // a manual control's attestation ends in 14 days, then in 1 day (D123)
	NotifyFeedSync          = "feed_sync"            // a feed sync round finished, every feed well
	NotifyFeedSyncFailed    = "feed_sync_failed"     // a feed sync round finished with at least one feed failing
	NotifyTaskFailing       = "task_failing"         // a scheduled task went wrong three times in a row (D267)
	NotifyTaskRecovered     = "task_recovered"       // and it works again
	NotifySourceSilent      = "source_silent"        // a tool stopped reporting on an application for longer than its source allows (D267)
	NotifyAnalyzerError     = "analyzer_error"       // an analyzer failed on an SBOM through every retry; its findings are kept
	NotifyCampaign          = "campaign"             // a campaign started, ends within 7 days, then within 1 day, or is late (D240)
	NotifyReport            = "report"               // a scheduled report was made, or could not be (D241)
	NotifyAutomation        = "automation_policy"    // an automation policy matched findings and asks to tell people (D230)
)

// The events of an ingest run that connectors send and the in-app list does not have (D69).
const (
	EventFindingCreated = "finding_created" // a new finding, or the digest of a run
	EventDigest         = "digest"          // one message for a run with more than 20 new findings (D25)
)

// ConnectorEvents are the events a connector's spec.routing.events may name (D249): what the notification router is
// given. finding_created takes the digest of a large run too, which is the same news in one message.
var ConnectorEvents = []string{
	EventFindingCreated, EventDigest, NotifyCloseHeld, NotifySLADueSoon, NotifySLABreached, NotifyAcceptanceAsked,
	NotifyAcceptanceEnding, NotifyAcceptanceEnded, NotifyAttestationEnding, NotifyCampaign, NotifyAutomation,
	NotifyFeedSync, NotifyFeedSyncFailed, NotifyTaskFailing, NotifyTaskRecovered, NotifySourceSilent,
}

// NotificationRecipient is how a notification names its one recipient: the same "user:<e-mail>" the API names the
// caller by, lower case, so a list compares them exactly.
func NotificationRecipient(email string) string {
	return "user:" + strings.ToLower(strings.TrimSpace(email))
}

// Notification is one message to the people of a tenant: what a sweep found, with a link to where to act.
type Notification struct {
	ID       uuid.UUID `json:"id"`
	TenantID uuid.UUID `json:"-"`
	Kind     string    `json:"kind"`
	Title    string    `json:"title"`
	Body     string    `json:"body,omitempty"`
	Link     string    `json:"link,omitempty"` // an in-app path
	// Recipient is the one member it is for ("user:<e-mail>", lower case), as for a mention; empty is everyone (D188).
	Recipient string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
	Unread    bool      `json:"unread"`
}

// DueSoon is a finding whose deadline falls within the warning window and that was not warned about yet.
type DueSoon struct {
	ID    uuid.UUID
	Title string
	Band  string
	Due   time.Time
}

// ExpiringAcceptance is an approved risk acceptance that ends soon; DaysLeft is the threshold announced (14 or 1).
type ExpiringAcceptance struct {
	ID            uuid.UUID
	Justification string
	Owner         string
	ExpiresAt     time.Time
	Findings      int
	DaysLeft      int
}

// AccessBinding is a role on an application, hierarchy subtree, or tenant for a person, group or token (docs/04, docs/16 D8, D48).
type AccessBinding struct {
	ID           uuid.UUID `json:"id"`
	Subject      string    `json:"subject"`                // an e-mail, the subject of a token, or the name of a group
	SubjectKind  string    `json:"subject_kind,omitempty"` // user | group | serviceaccount
	ExactSubject bool      `json:"-"`                      // true when the binding named an explicit IdP subject (case-sensitive, no email fallback)
	IdP          string    `json:"idp,omitempty"`
	Role         string    `json:"role"` // viewer | triager | maintainer | owner | admin | custom:<name>
	// Extends is the built-in role under a CustomRole, and Permissions what the role allows in all (D234).
	Extends     string      `json:"extends,omitempty"`
	Permissions Permissions `json:"-"`
	// Problem says why the role gives nothing, when it does not.
	Problem         string    `json:"problem,omitempty"`
	ApplicationID   uuid.UUID `json:"application_id,omitzero"`
	ApplicationName string    `json:"application_name,omitempty"`
	HierarchyPath   string    `json:"hierarchy_path,omitempty"` // prefix for hierarchy subtree
	TenantScope     bool      `json:"tenant_scope,omitempty"`   // true for tenant-wide role
	ManagedBy       string    `json:"managed_by"`
	// Resource is the AccessBinding (namespace/name) or ClusterAccessBinding (name) that grants it, when one does (D213).
	Resource  string    `json:"resource,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// BaseRole is the built-in role that is held: the role itself, or the one a CustomRole extends. Empty when there is none.
func (b AccessBinding) BaseRole() string {
	if strings.HasPrefix(b.Role, CustomRolePrefix) {
		return b.Extends
	}
	return b.Role
}

// Resolve fills in what the role allows.
func (b *AccessBinding) Resolve(roles CustomRoles) {
	base, set, problem := roles.Resolve(b.Role)
	b.Permissions, b.Problem = set, problem
	if base != b.Role {
		b.Extends = base
	}
}

// ExpiringAttestation is the current attestation of a control that ends soon; DaysLeft is the threshold announced (14 or 1).
type ExpiringAttestation struct {
	FrameworkID string
	ControlID   string
	Application string // the application's name; empty for an attestation of the whole tenant
	Owner       string // who renews it; the person who made it when none was named
	ExpiresAt   time.Time
	DaysLeft    int
}
