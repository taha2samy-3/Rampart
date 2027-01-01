package connectors

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"rampart/internal/domain"
	"rampart/internal/integrations/declarative"
	"rampart/internal/store"
)

// pluginTrackerSpec reads a plugin connector's package; ok is false when the package is not a tracker (a notifier
// plugin is the router's, not the resolver's).
func pluginTrackerSpec(ctx context.Context, st any, tenantID uuid.UUID, conn domain.Connector) (*declarative.Spec, bool, error) {
	if conn.Spec.Plugin == nil {
		return nil, false, nil
	}
	pkgs, ok := st.(domain.IntegrationPackages)
	if !ok {
		return nil, false, nil
	}
	rec, err := pkgs.GetIntegrationPackage(ctx, tenantID, conn.Spec.Plugin.Name)
	if errors.Is(err, store.ErrNotFound) || (err == nil && rec == nil) {
		return nil, false, nil // no such package: the operator reports it on the connector
	}
	if err != nil {
		return nil, false, fmt.Errorf("connector %q: loading IntegrationPackage %q: %w", conn.Name, conn.Spec.Plugin.Name, err)
	}
	spec, err := declarative.Parse(rec.Spec)
	if err != nil || spec.Kind != "tracker" {
		return nil, false, nil
	}
	if rec.Error != "" {
		return spec, true, fmt.Errorf("connector %q: IntegrationPackage %q does not validate: %s", conn.Name, rec.Name, rec.Error)
	}
	return spec, true, nil
}

// resolvePluginTracker builds a declarative tracker (D189) for a plugin connector: the package's requests, with the
// connector's config and secrets, sent through the SSRF-safe client scoped to the tenant.
func (r *DefaultTrackerResolver) resolvePluginTracker(ctx context.Context, tenantID uuid.UUID, slug string, conn domain.Connector, spec *declarative.Spec) (Tracker, error) {
	cfg, err := spec.ValidateConfig(conn.Spec.Plugin.Config)
	if err != nil {
		return nil, fmt.Errorf("connector %q: %w", conn.Name, err)
	}
	secrets := map[string]string{}
	for _, n := range spec.SecretNames() {
		if r.secretResolver == nil {
			return nil, fmt.Errorf("connector %q: no secret resolver for secret %q", conn.Name, n)
		}
		b, serr := r.secretResolver.GetSecretMaterial(ctx, tenantID, domain.ConnectorSecretStorageKey(conn.Name, n))
		if serr != nil || len(b) == 0 {
			return nil, fmt.Errorf("connector %q: secret %q could not be read", conn.Name, n)
		}
		secrets[n] = string(b)
	}
	t, err := declarative.NewTracker(conn.Name, spec, cfg, secrets, r.client.Scoped(tenantID, conn.Type))
	if err != nil {
		return nil, fmt.Errorf("connector %q: %w", conn.Name, err)
	}
	pt := &PluginTracker{Tracker: t, policy: domain.ConnectorTicketingPolicy{}, publicURL: strings.TrimRight(strings.TrimSpace(r.publicURL), "/"), tenantSlug: slug, secretVals: secretValues(secrets)}
	if conn.Spec.Ticketing != nil {
		pt.policy = *conn.Spec.Ticketing
	}
	return pt, nil
}

// PluginTracker is a declarative tracker with what Rampart adds to every ticket: the link back to the finding, the
// label that finds it again, the project the ticketing policy names, and the hourly cap.
type PluginTracker struct {
	*declarative.Tracker
	policy     domain.ConnectorTicketingPolicy
	publicURL  string
	tenantSlug string
	secretVals []string
}

// SecretValues returns bound secret values so error sanitizers can redact them.
func (p *PluginTracker) SecretValues() []string { return p.secretVals }

// MaxPerHour is the ticketing policy's hourly cap, 0 for none.
func (p *PluginTracker) MaxPerHour() int { return p.policy.MaxPerHour }

// TicketingPolicy is the policy of the connector.
func (p *PluginTracker) TicketingPolicy() domain.ConnectorTicketingPolicy { return p.policy }

// CreateIssue opens a ticket for a finding with the link, label and project filled in.
func (p *PluginTracker) CreateIssue(ctx context.Context, f *domain.Finding, appName string) (string, string, error) {
	label := ""
	if f != nil {
		label = FindingLabel(f.ID)
	}
	return p.CreateIssueAs(ctx, f, appName, label)
}

// CreateIssueAs opens a ticket under a label of the caller's choice.
func (p *PluginTracker) CreateIssueAs(ctx context.Context, f *domain.Finding, appName, label string) (string, string, error) {
	project := strings.TrimSpace(p.policy.Project)
	if q := strings.TrimSpace(p.policy.Projects[appName]); appName != "" && q != "" {
		project = q
	}
	return p.CreateWith(ctx, declarative.IssueValues(ticketText(f), appName, project, findingLink(p.publicURL, p.tenantSlug, f), label))
}
