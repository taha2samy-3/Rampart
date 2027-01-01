package connectors

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/integrations/declarative"
	trackerclient "rampart/internal/tracker/client"
)

// coreJiraFields are the fields a connector's customFields may not replace.
var coreJiraFields = map[string]bool{"project": true, "issuetype": true, "summary": true, "description": true, "labels": true, "reporter": true}

// truncateRunes cuts s to n runes, never in the middle of one (the findings of an Arabic-speaking team are not ASCII).
func truncateRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n <= 1 {
		return string(r[:n])
	}
	return string(r[:n-1]) + "…"
}

// renderCustomField fills the placeholders docs/04 documents (`{{ finding.risk_score }}`). A value that is exactly
// one placeholder keeps its type: the score is a number, as Jira's number fields want.
func renderCustomField(v string, f *domain.Finding, appName string) any {
	t := strings.TrimSpace(v)
	if !strings.HasPrefix(t, "{{") || !strings.HasSuffix(t, "}}") || strings.Count(t, "{{") != 1 {
		return strings.NewReplacer(
			"{{ finding.severity }}", strings.ToLower(string(f.Severity)),
			"{{ finding.title }}", f.Title,
			"{{ finding.id }}", f.ID.String(),
			"{{ finding.rule_id }}", f.RuleID,
			"{{ app.name }}", appName,
		).Replace(v)
	}
	switch strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(t, "{{"), "}}")) {
	case "finding.risk_score":
		return f.RiskScore
	case "finding.severity":
		return strings.ToLower(string(f.Severity))
	case "finding.id":
		return f.ID.String()
	case "finding.title":
		return f.Title
	case "finding.rule_id":
		return f.RuleID
	case "app.name":
		return appName
	}
	return v
}

// Tracker defines operations for creating and verifying issues in external trackers (Milestone 3.2, D23, D66).
type Tracker = domain.Tracker

// TrackerResolver finds the active tracker for a tenant.
type TrackerResolver = domain.TrackerResolver

// DefaultTrackerResolver resolves trackers from registered Connectors in store.
type DefaultTrackerResolver struct {
	store          domainConnectorStore
	secretResolver SecretResolver
	client         *SafeClient
	publicURL      string
	dialTracker    func(cfg trackerclient.DialConfig) (*trackerclient.Client, error)
	conns          *TrackerConnections // one gRPC connection per external tracker, closed by Close
}

type domainConnectorStore interface {
	ListConnectors(ctx context.Context, tenantID uuid.UUID, types ...domain.ConnectorType) ([]domain.Connector, error)
}

// NewDefaultTrackerResolver builds a DefaultTrackerResolver.
func NewDefaultTrackerResolver(st domainConnectorStore, secretResolver SecretResolver, client *SafeClient, publicURL string) *DefaultTrackerResolver {
	if client == nil {
		client = NewSafeClient()
	}
	return &DefaultTrackerResolver{
		store:          st,
		secretResolver: secretResolver,
		client:         client,
		publicURL:      publicURL,
		dialTracker:    trackerclient.Dial,
		conns:          NewTrackerConnections(),
	}
}

// Connections is the resolver's gRPC connection cache, for the inbound webhook handler to share.
func (r *DefaultTrackerResolver) Connections() *TrackerConnections { return r.conns }

// Close closes every external tracker connection the resolver keeps. The server calls it at shutdown.
func (r *DefaultTrackerResolver) Close() error {
	if r.conns == nil {
		return nil
	}
	return r.conns.Close()
}

// SetTrackerDialer overrides the gRPC dialer used when resolving externalTracker containers (for tests).
func (r *DefaultTrackerResolver) SetTrackerDialer(fn func(cfg trackerclient.DialConfig) (*trackerclient.Client, error)) {
	if fn != nil {
		r.dialTracker = fn
	}
}

// ResolveTracker returns the tracker of the tenant that has ticketing.onCritical enabled (D70 B3).
// If multiple connectors have onCritical enabled, it returns an error; if none, it returns nil.
func (r *DefaultTrackerResolver) ResolveTracker(ctx context.Context, tenantID uuid.UUID) (Tracker, error) {
	if r.store == nil {
		return nil, nil
	}

	slug := r.tenantSlug(ctx, tenantID)

	if tts, ok := r.store.(domain.TicketTrackerStore); ok {
		ttList, err := tts.ListTicketTrackers(ctx, tenantID)
		if err != nil {
			return nil, err
		}
		var ttCand *domain.TicketTracker
		var ttCount int
		for i := range ttList {
			tt := &ttList[i]
			if !tt.Enabled || (tt.Spec.Enabled != nil && !*tt.Spec.Enabled) {
				continue
			}
			if tt.Spec.Ticketing != nil && tt.Spec.Ticketing.OnCritical {
				ttCount++
				if ttCand == nil {
					ttCand = tt
				}
			}
		}
		if ttCount > 1 {
			return nil, fmt.Errorf("multiple TicketTrackers have onCritical ticketing enabled; exactly one tracker must have onCritical: true")
		}
		if ttCand != nil {
			return r.resolveTicketTracker(ctx, tenantID, slug, *ttCand)
		}
	}

	connectors, err := r.store.ListConnectors(ctx, tenantID)
	if err != nil {
		return nil, err
	}

	var candidate *domain.Connector
	var candidateSpec *declarative.Spec
	var candidatesCount int
	for i := range connectors {
		conn := &connectors[i]
		var pluginSpec *declarative.Spec
		switch conn.Type {
		case domain.ConnectorTypeJira, domain.ConnectorTypeGitHub, domain.ConnectorTypeExternalTracker:
		case domain.ConnectorTypePlugin:
			// A plugin connector is a tracker only when its package is one (D189); a notifier package is the router's.
			spec, isTracker, perr := pluginTrackerSpec(ctx, r.store, tenantID, *conn)
			if perr != nil && !isTracker {
				if conn.Spec.Ticketing != nil && conn.Spec.Ticketing.OnCritical {
					return nil, perr
				}
				continue
			}
			if !isTracker {
				continue
			}
			if perr != nil && conn.Spec.Ticketing != nil && conn.Spec.Ticketing.OnCritical {
				return nil, perr
			}
			pluginSpec = spec
		default:
			continue
		}
		if c := conn.GetCondition("Connected"); c != nil && c.Status == "False" {
			continue
		}
		// D70 B3: Choose connector that has onCritical: true
		if conn.Spec.Ticketing != nil && conn.Spec.Ticketing.OnCritical {
			candidatesCount++
			if candidate == nil {
				candidate, candidateSpec = conn, pluginSpec
			}
		}
	}

	if candidatesCount > 1 {
		return nil, fmt.Errorf("multiple connectors have onCritical ticketing enabled; exactly one tracker must have onCritical: true")
	}

	if candidate == nil {
		return nil, nil
	}

	conn := *candidate
	switch conn.Type {
	case domain.ConnectorTypeJira, domain.ConnectorTypeGitHub:
		return nil, fmt.Errorf("connector %q: built-in %s tracker was removed in Slice 6; migrate to ExternalTracker + TicketTracker", conn.Name, conn.Type)

	case domain.ConnectorTypeExternalTracker:
		return r.resolveExternalTracker(ctx, tenantID, slug, conn)

	case domain.ConnectorTypePlugin:
		return r.resolvePluginTracker(ctx, tenantID, slug, conn, candidateSpec)
	}

	return nil, nil
}

// tenantSlug is the name of the tenant in links, or empty.
func (r *DefaultTrackerResolver) tenantSlug(ctx context.Context, tenantID uuid.UUID) string {
	if ts, ok := r.store.(interface {
		GetTenant(ctx context.Context, id uuid.UUID) (*domain.Tenant, error)
	}); ok {
		if t, err := ts.GetTenant(ctx, tenantID); err == nil && t != nil {
			return t.Slug
		}
	}
	return ""
}

func (r *DefaultTrackerResolver) resolveTicketTracker(ctx context.Context, tenantID uuid.UUID, slug string, tt domain.TicketTracker) (Tracker, error) {
	cfg := domain.ExternalTrackerConnectorConfig{
		TrackerRef:       tt.Spec.TrackerRef,
		DefaultProject:   tt.Spec.DefaultProject,
		Config:           tt.Spec.Config,
		Secrets:          tt.Spec.Secrets,
		WebhookSecretRef: tt.Spec.WebhookSecretRef,
	}
	if tt.Spec.TwoWaySync != nil {
		cfg.TwoWaySync = tt.Spec.TwoWaySync.Enabled
	}
	secrets := make(map[string]string, len(tt.Spec.Secrets)+2)
	readSlot := func(slot string, ref domain.SecretKeyRef) error {
		if ref.Name == "" {
			return nil
		}
		if r.secretResolver == nil {
			return fmt.Errorf("ticketTracker %q: no secret resolver for secret %q", tt.Name, slot)
		}
		b, serr := r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.TicketTrackerSecretStorageKey(tt.Namespace, tt.Name, slot))
		if (serr != nil || len(b) == 0) && r.onlyOneNamed(ctx, tenantID, tt.Name) {
			b, serr = r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.LegacyTicketTrackerSecretStorageKey(tt.Name, slot))
		}
		if serr != nil || len(b) == 0 {
			return fmt.Errorf("ticketTracker %q: secret %q (%s) could not be read", tt.Name, slot, ref.Name)
		}
		secrets[slot] = string(b)
		return nil
	}
	if err := readSlot("credentials", tt.Spec.CredentialsSecretRef); err != nil {
		return nil, err
	}
	if err := readSlot("webhook", tt.Spec.WebhookSecretRef); err != nil {
		return nil, err
	}
	for secName, ref := range tt.Spec.Secrets {
		if err := readSlot(secName, ref); err != nil {
			return nil, err
		}
	}
	return r.dialExternalTracker(ctx, tenantID, slug, "ticketTracker", tt.Name, cfg, secrets, tt.Status.AcceptedFields, tt.Spec.Ticketing, tt.Spec.Mappings)
}

// onlyOneNamed says whether no other TicketTracker of the tenant has this name. Only then does a secret that was stored without the namespace
// belong to it for certain.
func (r *DefaultTrackerResolver) onlyOneNamed(ctx context.Context, tenantID uuid.UUID, name string) bool {
	tts, ok := r.store.(domain.TicketTrackerStore)
	if !ok {
		return false
	}
	list, err := tts.ListTicketTrackers(ctx, tenantID)
	n := 0
	for _, tt := range list {
		if tt.Name == name {
			n++
		}
	}
	return err == nil && n == 1
}

func (r *DefaultTrackerResolver) resolveExternalTracker(ctx context.Context, tenantID uuid.UUID, slug string, conn domain.Connector) (Tracker, error) {
	if conn.Spec.ExternalTracker == nil {
		return nil, errors.New("externalTracker config is nil")
	}
	cfg := *conn.Spec.ExternalTracker
	secrets := make(map[string]string, len(cfg.Secrets))
	for secName, ref := range cfg.Secrets {
		if r.secretResolver == nil {
			return nil, fmt.Errorf("connector %q: no secret resolver for secret %q", conn.Name, secName)
		}
		b, serr := r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.ConnectorSecretStorageKey(conn.Name, secName))
		if serr != nil || len(b) == 0 {
			return nil, fmt.Errorf("connector %q: secret %q (%s) could not be read", conn.Name, secName, ref.Name)
		}
		secrets[secName] = string(b)
	}
	if key := conn.WebhookSecretStorageKey(); key != "" && r.secretResolver != nil {
		// Only webhooks need it. Without it they are refused, and tickets are opened all the same.
		if b, err := r.secretResolver.GetSecretMaterial(ctx, tenantID, key); err == nil && len(b) > 0 {
			secrets["webhook"] = string(b)
		}
	}
	return r.dialExternalTracker(ctx, tenantID, slug, "connector", conn.Name, cfg, secrets, conn.Status.AcceptedFields, conn.Spec.Ticketing, nil)
}

func (r *DefaultTrackerResolver) dialExternalTracker(
	ctx context.Context,
	tenantID uuid.UUID,
	slug, kindLabel, name string,
	cfg domain.ExternalTrackerConnectorConfig,
	secrets map[string]string,
	acceptedFields []string,
	ticketing *domain.ConnectorTicketingPolicy,
	named *domain.TicketMappings,
) (Tracker, error) {
	ts, ok := r.store.(domain.TrackerStore)
	if !ok {
		return nil, fmt.Errorf("%s %q: store does not support external tracker lookup", kindLabel, name)
	}
	scope := strings.ToLower(strings.TrimSpace(cfg.TrackerRef.Scope))
	if scope == "" {
		scope = "cluster"
	}
	obj, found, err := ts.GetTracker(ctx, tenantID, scope, cfg.TrackerRef.Namespace, cfg.TrackerRef.Name)
	if err != nil {
		return nil, fmt.Errorf("%s %q: lookup external tracker %q: %w", kindLabel, name, cfg.TrackerRef.Name, err)
	}
	if !found {
		return nil, fmt.Errorf("%s %q: referenced external tracker %q (%s) not found", kindLabel, name, cfg.TrackerRef.Name, scope)
	}
	if obj.Error != "" {
		return nil, fmt.Errorf("%s %q: external tracker %q was refused: %s", kindLabel, name, cfg.TrackerRef.Name, obj.Error)
	}
	spec, err := parseStoredTracker(obj)
	if err != nil {
		return nil, fmt.Errorf("%s %q: invalid external tracker spec %q: %w", kindLabel, name, cfg.TrackerRef.Name, err)
	}
	if !spec.IsEnabled() {
		return nil, fmt.Errorf("%s %q: external tracker %q is disabled", kindLabel, name, cfg.TrackerRef.Name)
	}

	if r.conns == nil { // a resolver built as a literal (tests)
		r.conns = NewTrackerConnections()
	}
	// One connection per tracker, reused by every pending ticket and every tenant bound to it (docs/51 step 1.4).
	cli, err := r.conns.Client(trackerIdentity(obj), trackerclient.DialConfig{
		Target:  spec.Target(obj.Namespace),
		Secure:  spec.UseTLS(),
		Timeout: spec.Timeout(),
	}, r.dialTracker)
	if err != nil {
		return nil, fmt.Errorf("%s %q: dial external tracker %q: %w", kindLabel, name, cfg.TrackerRef.Name, err)
	}
	t, err := NewGrpcTracker(cfg, cli, secrets, r.publicURL)
	if err != nil {
		return nil, err
	}
	t.shared = true // the connection belongs to r.conns: CloseClient leaves it open
	t.SetTenantSlug(slug)
	t.SetConnectorName(name)
	t.SetAcceptedFields(acceptedFields)
	if ticketing != nil {
		t.SetTicketingPolicy(*ticketing)
	}
	var chosen []domain.TrackerMapping
	if ms, ok := r.store.(domain.TrackerMappings); ok {
		// Without them a ticket could go to the wrong project or person, so the tracker is not used until they can be read.
		if chosen, err = ms.ListTrackerMappings(ctx, tenantID, name); err != nil {
			return nil, fmt.Errorf("%s %q: reading what was chosen on its screen: %w", kindLabel, name, err)
		}
	}
	t.setMappings(named, chosen)
	return t, nil
}
