package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

// TrackerKindExternal is the kind under which ClusterExternalTracker and ExternalTracker
// resources are stored in cluster_policy and policy_object (mirrors AnalyzerKindExternal).
const TrackerKindExternal = "external_tracker"

// DefaultTrackerTimeout bounds external tracker gRPC calls when the CRD leaves timeoutSeconds unset.
const DefaultTrackerTimeout = 30 * time.Second

// MaxTrackerTimeout prevents unbounded hung RPCs against an unreachable tracker container.
const MaxTrackerTimeout = 5 * time.Minute

// ExternalTrackerSpec defines the gRPC microservice endpoint for a ClusterExternalTracker or ExternalTracker CRD.
type ExternalTrackerSpec struct {
	Enabled  *bool  `json:"enabled,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	Endpoint string `json:"endpoint,omitempty"`
	Service  struct {
		Name      string `json:"name,omitempty"`
		Namespace string `json:"namespace,omitempty"`
		Port      int    `json:"port,omitempty"`
	} `json:"service,omitempty"`
	TimeoutSeconds int `json:"timeoutSeconds,omitempty"`
	TLS            struct {
		Insecure    *bool           `json:"insecure,omitempty"`
		CASecretRef json.RawMessage `json:"caSecretRef,omitempty"`
	} `json:"tls,omitempty"`
	Auth struct {
		SecretRef json.RawMessage `json:"secretRef,omitempty"`
	} `json:"auth,omitempty"`
}

// ParseExternalTrackerSpec validates an external tracker CRD spec.
// When tenantScoped is true (namespaced ExternalTracker), arbitrary endpoints are rejected
// to prevent SSRF: only an in-cluster Kubernetes Service may be targeted. Which namespace that Service may be in is
// checked by ParseTenantExternalTrackerSpec, which knows the resource's own namespace.
// What the server cannot honour is refused with its reason, not stored and ignored (as ParseExternalAnalyzerSpec does):
// a tls.caSecretRef or auth.secretRef the server does not read would give the owner a connection other than the one asked for.
func ParseExternalTrackerSpec(raw []byte, tenantScoped bool) (ExternalTrackerSpec, error) {
	var s ExternalTrackerSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("spec is not a valid external tracker spec: %w", err)
	}
	switch strings.ToLower(strings.TrimSpace(s.Protocol)) {
	case "", "grpc":
		s.Protocol = "grpc"
	case "http":
		return s, fmt.Errorf("protocol http is not implemented for external trackers: use grpc")
	default:
		return s, fmt.Errorf("protocol %q is not valid (use grpc)", s.Protocol)
	}

	hasEndpoint := strings.TrimSpace(s.Endpoint) != ""
	hasService := s.Service.Name != "" || s.Service.Port != 0 || s.Service.Namespace != ""
	switch {
	case hasEndpoint && hasService:
		return s, fmt.Errorf("name the tracker by endpoint or by service, not both")
	case !hasEndpoint && !hasService:
		return s, fmt.Errorf("the tracker has no address: set service (name and port) or endpoint (host:port)")
	case hasEndpoint:
		if tenantScoped {
			return s, fmt.Errorf("a namespaced ExternalTracker may name a service, not an endpoint: use ClusterExternalTracker for external endpoints")
		}
		host, port, err := net.SplitHostPort(strings.TrimSpace(s.Endpoint))
		if err != nil || host == "" {
			return s, fmt.Errorf("endpoint %q is not host:port", s.Endpoint)
		}
		if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
			return s, fmt.Errorf("endpoint %q has no valid port", s.Endpoint)
		}
	default:
		if !dnsLabel.MatchString(s.Service.Name) {
			return s, fmt.Errorf("service.name %q is not a Kubernetes name (lower-case letters, digits and -)", s.Service.Name)
		}
		if s.Service.Namespace != "" && !dnsLabel.MatchString(s.Service.Namespace) {
			return s, fmt.Errorf("service.namespace %q is not a Kubernetes name", s.Service.Namespace)
		}
		if s.Service.Port < 1 || s.Service.Port > 65535 {
			return s, fmt.Errorf("service.port %d is not a valid port", s.Service.Port)
		}
	}

	if s.TimeoutSeconds < 0 || time.Duration(s.TimeoutSeconds)*time.Second > MaxTrackerTimeout {
		return s, fmt.Errorf("timeoutSeconds %d is outside 0 to %d", s.TimeoutSeconds, int(MaxTrackerTimeout/time.Second))
	}
	if len(s.TLS.CASecretRef) > 0 && string(s.TLS.CASecretRef) != "null" {
		return s, fmt.Errorf("tls.caSecretRef is not supported yet: the server cannot read a Secret, so a private CA cannot be trusted")
	}
	if len(s.Auth.SecretRef) > 0 && string(s.Auth.SecretRef) != "null" {
		return s, fmt.Errorf("auth.secretRef is not supported yet: the server cannot read a Secret, so the tracker would be called without the credential")
	}
	return s, nil
}

// ParseTenantExternalTrackerSpec checks the spec of a namespaced ExternalTracker that lives in namespace: on top of
// ParseExternalTrackerSpec(raw, true), the Service it names must be in its own namespace (service.namespace empty or equal).
// A tenant naming another namespace's Service would have the server call, with the tenant's credentials, a container
// the tenant does not own.
func ParseTenantExternalTrackerSpec(raw []byte, namespace string) (ExternalTrackerSpec, error) {
	s, err := ParseExternalTrackerSpec(raw, true)
	if err != nil {
		return s, err
	}
	return s, serviceInOwnNamespace("ExternalTracker", s.Service.Namespace, namespace)
}

// serviceInOwnNamespace refuses a namespaced resource whose namespace is empty or whose Service is in another namespace.
func serviceInOwnNamespace(kind, serviceNamespace, resourceNamespace string) error {
	if strings.TrimSpace(resourceNamespace) == "" {
		return fmt.Errorf("resource namespace is required for a namespaced %s", kind)
	}
	if serviceNamespace == "" || serviceNamespace == resourceNamespace {
		return nil
	}
	return fmt.Errorf("service.namespace %q is not this %s's namespace %q: a namespaced %s may name a Service only in its own namespace (use a Cluster%s for another namespace)",
		serviceNamespace, kind, resourceNamespace, kind, kind)
}

// IsEnabled is true unless enabled is explicitly false.
func (s ExternalTrackerSpec) IsEnabled() bool { return s.Enabled == nil || *s.Enabled }

// UseTLS is true unless the spec says tls.insecure: true. The tracker carries the tenant's tracker credentials
// (a Jira token, a GitHub PAT) in every call, so clear text must be asked for, never the default.
func (s ExternalTrackerSpec) UseTLS() bool { return s.TLS.Insecure == nil || !*s.TLS.Insecure }

// Timeout returns the configured call timeout or DefaultTrackerTimeout.
func (s ExternalTrackerSpec) Timeout() time.Duration {
	if s.TimeoutSeconds > 0 {
		return time.Duration(s.TimeoutSeconds) * time.Second
	}
	return DefaultTrackerTimeout
}

// Target resolves the dial target for this tracker service or endpoint.
func (s ExternalTrackerSpec) Target(defaultNamespace string) string {
	if e := strings.TrimSpace(s.Endpoint); e != "" {
		return e
	}
	ns := s.Service.Namespace
	if ns == "" {
		ns = defaultNamespace
	}
	if ns == "" {
		ns = "default"
	}
	return fmt.Sprintf("%s.%s.svc.cluster.local:%d", s.Service.Name, ns, s.Service.Port)
}

// ExternalTrackerRef identifies a ClusterExternalTracker or namespaced ExternalTracker resource.
type ExternalTrackerRef struct {
	Scope     string `json:"scope,omitempty"` // "cluster" | "tenant"
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name"`
}

// ExternalTrackerConnectorConfig configures a tenant ticketing binding backed by an external tracker container.
type ExternalTrackerConnectorConfig struct {
	TrackerRef       ExternalTrackerRef      `json:"trackerRef"`
	Provider         string                  `json:"provider,omitempty"`
	DefaultProject   string                  `json:"defaultProject,omitempty"`
	AccountID        string                  `json:"accountId,omitempty"`
	Config           json.RawMessage         `json:"config,omitempty"`
	Secrets          map[string]SecretKeyRef `json:"secrets,omitempty"`
	TwoWaySync       bool                    `json:"twoWaySync,omitempty"`
	WebhookSecretRef SecretKeyRef            `json:"webhookSecretRef,omitempty"`
	StatusMapping    JiraStatusMapping       `json:"statusMapping,omitempty"`
	CustomFields     map[string]string       `json:"customFields,omitempty"`
}

// StoredTrackerObject is a persisted ClusterExternalTracker or ExternalTracker record.
type StoredTrackerObject struct {
	Kind      string    `json:"kind"`   // TrackerKindExternal
	Origin    string    `json:"origin"` // "cluster" or "tenant"
	Namespace string    `json:"namespace,omitempty"`
	Name      string    `json:"name"`
	Spec      []byte    `json:"spec"`
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// TrackerStore provides access to ClusterExternalTracker and ExternalTracker definitions visible to a tenant.
type TrackerStore interface {
	ListTrackers(ctx context.Context, tenantID uuid.UUID) ([]StoredTrackerObject, error)
	GetTracker(ctx context.Context, tenantID uuid.UUID, scope, namespace, name string) (StoredTrackerObject, bool, error)
}

// TrackerEvent records health probes, credential checks, or delivery outcomes for a tracker container.
type TrackerEvent struct {
	ID        uuid.UUID         `json:"id"`
	Scope     string            `json:"scope"` // "cluster" or "tenant"
	Namespace string            `json:"namespace"`
	Name      string            `json:"name"`
	Event     string            `json:"event"`   // "test" | "check"
	Outcome   string            `json:"outcome"` // "succeeded" | "failed"
	Message   string            `json:"message"`
	Detail    map[string]string `json:"detail,omitempty"`
	Duration  time.Duration     `json:"-"`
	Actor     string            `json:"actor,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
}

// TrackerEvents persists and retrieves recent tracker container test events per tenant.
type TrackerEvents interface {
	RecordTrackerEvent(ctx context.Context, tenantID uuid.UUID, ev TrackerEvent) error
	ListTrackerEvents(ctx context.Context, tenantID uuid.UUID, scope, namespace, name string, limit int) ([]TrackerEvent, error)
}

// TicketSummary represents an opened ticket linked to findings for the Ticketing queue view.
type TicketSummary struct {
	ID           uuid.UUID `json:"id"`
	Connector    string    `json:"connector"`
	ExternalRef  string    `json:"external_ref"`
	URL          string    `json:"url,omitempty"`
	State        string    `json:"state"`
	FindingCount int       `json:"finding_count"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
	// Wanted is what Rampart is trying to make of the ticket, open or closed. It is left out while the ticket is as it should be.
	Wanted  string `json:"wanted,omitempty"`
	Error   string `json:"error,omitempty"`
	GivenUp bool   `json:"given_up,omitempty"`
	// Held: the ticket was not as it should be when Rampart began to follow it, and waits for a person.
	Held bool `json:"held,omitempty"`
	// Seen is how far the ticket is on its platform: todo, doing or done. It is left out until it was read (D287).
	Seen       string     `json:"seen,omitempty"`
	SeenStatus string     `json:"seen_status,omitempty"` // the name of its status there
	SeenReason string     `json:"seen_reason,omitempty"` // why it is done: fixed, wont_do, false_positive, not_affected, duplicate or other
	SeenBy     string     `json:"seen_by,omitempty"`     // who closed it
	Assignee   string     `json:"assignee,omitempty"`
	SeenAt     *time.Time `json:"seen_at,omitempty"`
	// Answer is what Rampart answered to a person who closed or reopened it: waiting, requested, asked, back, stopped or left.
	Answer     string `json:"answer,omitempty"`
	AnswerNote string `json:"answer_note,omitempty"`
	// CanAssign: its tracker can give it to somebody from here (D292).
	CanAssign bool `json:"can_assign,omitempty"`
}

// TicketOutboxItem represents a reserved or failed ticket creation entry in action_ledger.
type TicketOutboxItem struct {
	FindingID     uuid.UUID `json:"finding_id"`
	FindingTitle  string    `json:"finding_title,omitempty"`
	Severity      string    `json:"severity,omitempty"`
	Status        string    `json:"status"`
	Attempts      int       `json:"attempts"`
	NextAttemptAt time.Time `json:"next_attempt_at"`
	LastError     string    `json:"last_error,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// TicketQueueReader reads opened tickets and pending/failed outbox entries for a tenant.
type TicketQueueReader interface {
	ListTickets(ctx context.Context, tenantID uuid.UUID, limit int) ([]TicketSummary, error)
	ListTicketOutbox(ctx context.Context, tenantID uuid.UUID, limit int) ([]TicketOutboxItem, error)
	FindingTicketQueue(ctx context.Context, tenantID, findingID uuid.UUID) (FindingTickets, error)
	// AskForTickets has tickets opened for these findings because a person wants them, whatever the policy of the tracker says about them. It gives
	// those that will get one: a finding that is not open, has a ticket or waits for one is left out. ErrNoSuchTracker: the tenant uses no tracker.
	AskForTickets(ctx context.Context, tenantID uuid.UUID, findings []uuid.UUID, by string) ([]uuid.UUID, error)
}

// FindingTickets is what is known about the ticket of one finding.
type FindingTickets struct {
	Tickets []TicketSummary   `json:"tickets"` // the newest first
	Waiting *TicketOutboxItem `json:"waiting,omitempty"`
	// Connection is the tracker the tenant uses. Without one no ticket can be asked for.
	Connection string `json:"connection,omitempty"`
	// Before: it has no ticket because it was open before tickets were asked for.
	Before bool `json:"before,omitempty"`
	// CanLink: the tracker can find a ticket that is on its platform already, so one can be linked (D292).
	CanLink bool `json:"can_link,omitempty"`
}

// TicketRetrier puts a failed finding-ticket outbox entry back to reserved so the next sweep retries it.
type TicketRetrier interface {
	RetryFailedTicket(ctx context.Context, tenantID, findingID uuid.UUID) (bool, error)
}
