package domain

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"
)

// TicketTrackerKind is the kind name for TicketTracker custom resources (docs/49 section 3).
const TicketTrackerKind = "TicketTracker"

// TicketTrackerTwoWaySync configures inbound webhook synchronization for a TicketTracker binding.
type TicketTrackerTwoWaySync struct {
	Enabled    bool   `json:"enabled,omitempty"`
	WebhookURL string `json:"webhookUrl,omitempty"`
}

// TicketTrackerSpec defines a tenant-scoped binding to a ClusterExternalTracker or ExternalTracker container.
type TicketTrackerSpec struct {
	Enabled              *bool                     `json:"enabled,omitempty"`
	TrackerRef           ExternalTrackerRef        `json:"trackerRef"`
	CredentialsSecretRef SecretKeyRef              `json:"credentialsSecretRef,omitempty"`
	WebhookSecretRef     SecretKeyRef              `json:"webhookSecretRef,omitempty"`
	Secrets              map[string]SecretKeyRef   `json:"secrets,omitempty"`
	DefaultProject       string                    `json:"defaultProject,omitempty"`
	Config               json.RawMessage           `json:"config,omitempty"`
	Ticketing            *ConnectorTicketingPolicy `json:"ticketing,omitempty"`
	TwoWaySync           *TicketTrackerTwoWaySync  `json:"twoWaySync,omitempty"`
	Mappings             *TicketMappings           `json:"mappings,omitempty"`
}

// TicketTracker is a persisted tenant TicketTracker resource.
type TicketTracker struct {
	ID         uuid.UUID         `json:"id"`
	TenantID   uuid.UUID         `json:"tenant_id,omitzero"`
	Namespace  string            `json:"namespace,omitempty"`
	Name       string            `json:"name"`
	Generation int64             `json:"generation"`
	Enabled    bool              `json:"enabled"`
	Spec       TicketTrackerSpec `json:"spec"`
	Status     ConnectorStatus   `json:"status,omitempty"`
	CreatedAt  time.Time         `json:"created_at,omitzero"`
	UpdatedAt  time.Time         `json:"updated_at,omitzero"`
}

// WebhookPath is where the platform sends its webhooks, or "" while the resource takes none.
func (t TicketTracker) WebhookPath() string {
	if !t.Enabled || t.Spec.TwoWaySync == nil || !t.Spec.TwoWaySync.Enabled {
		return ""
	}
	return TrackerHookPath(t.ID.String())
}

// TicketTrackerStore persists and lists tenant TicketTracker bindings.
type TicketTrackerStore interface {
	SaveTicketTracker(ctx context.Context, tt TicketTracker) error
	DeleteTicketTracker(ctx context.Context, tenantID uuid.UUID, namespace, name string) error
	ListTicketTrackers(ctx context.Context, tenantID uuid.UUID) ([]TicketTracker, error)
	GetTicketTracker(ctx context.Context, tenantID uuid.UUID, namespace, name string) (*TicketTracker, error)
}

// TicketTrackerSecretStorageKey returns the secret_material key for a TicketTracker secret slot, scoped by namespace
// so identically named trackers in two namespaces of the same tenant never share credentials (H23).
func TicketTrackerSecretStorageKey(namespace, name, slot string) string {
	return "ticket-tracker:" + namespace + ":" + name + ":" + slot
}

// LegacyTicketTrackerSecretStorageKey is where versions before schema 121 stored it, without the namespace. It is read only until the operator
// has stored the secret under its new key, and only when one tracker of the tenant has the name (D294).
func LegacyTicketTrackerSecretStorageKey(name, slot string) string {
	return "ticket-tracker:" + name + ":" + slot
}

// ParseTicketTrackerSpec validates a TicketTracker spec and normalizes trackerRef.scope.
func ParseTicketTrackerSpec(raw []byte, namespace string) (TicketTrackerSpec, error) {
	var s TicketTrackerSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("spec is not a valid TicketTracker spec: %w", err)
	}
	if strings.TrimSpace(s.TrackerRef.Name) == "" {
		return s, fmt.Errorf("trackerRef.name is required")
	}
	switch strings.ToLower(strings.TrimSpace(s.TrackerRef.Scope)) {
	case "", "cluster":
		s.TrackerRef.Scope = "cluster"
	case "tenant", "namespaced":
		s.TrackerRef.Scope = "tenant"
		if strings.TrimSpace(s.TrackerRef.Namespace) == "" {
			s.TrackerRef.Namespace = namespace
		}
		if namespace != "" && s.TrackerRef.Namespace != namespace {
			return s, fmt.Errorf("a tenant-scoped trackerRef may only target namespace %q, not %q", namespace, s.TrackerRef.Namespace)
		}
	default:
		return s, fmt.Errorf("trackerRef.scope %q is not valid (use cluster or tenant)", s.TrackerRef.Scope)
	}

	if s.Ticketing != nil {
		if err := validateTicketingPolicy(s.Ticketing); err != nil {
			return s, err
		}
	}
	if m := s.Mappings; m != nil {
		for kind, values := range map[string]map[string]string{MapPerson: m.People, MapTeam: m.Teams, MapSeverity: m.Severities} {
			for source, target := range values {
				if err := CheckMapping(TrackerMapping{Kind: kind, Source: MappingKey(kind, source), Target: target}); err != nil {
					return s, fmt.Errorf("mappings: %s %q: %w", kind, source, err)
				}
			}
		}
	}
	if s.TwoWaySync != nil && strings.TrimSpace(s.TwoWaySync.WebhookURL) != "" {
		u, err := url.Parse(strings.TrimSpace(s.TwoWaySync.WebhookURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return s, fmt.Errorf("twoWaySync.webhookUrl %q must be a valid http or https URL", s.TwoWaySync.WebhookURL)
		}
	}
	return s, nil
}

func validateTicketingPolicy(p *ConnectorTicketingPolicy) error {
	switch strings.ToLower(strings.TrimSpace(p.MinBand)) {
	case "", "low", "medium", "high", "critical":
	default:
		return fmt.Errorf("ticketing.minBand %q is not valid (use low, medium, high, or critical)", p.MinBand)
	}
	if p.MaxPerHour < 0 {
		return fmt.Errorf("ticketing.maxPerHour must be >= 0, got %d", p.MaxPerHour)
	}
	return nil
}
