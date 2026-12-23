package ingest

import (
	"context"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/automation"
	"rampart/internal/domain"
	"rampart/internal/risk"
)

// automationStore keeps the automation policies and what they did (PostgreSQL; the in-memory store has none).
type automationStore interface {
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	EnforcedAutomation(ctx context.Context, tenantID uuid.UUID, findings []uuid.UUID) (map[automation.Key]bool, error)
	RecordAutomationMatches(ctx context.Context, tenantID uuid.UUID, matches []automation.Match) error
	IsTenantMemberEmail(ctx context.Context, tenantID uuid.UUID, email string) (bool, error)
	GetApplication(ctx context.Context, tenantID, id uuid.UUID) (*domain.Application, error)
}

// automationPolicies are the policies in force for a tenant, in the order they run.
func automationPolicies(ctx context.Context, st automationStore, tenantID uuid.UUID) ([]automation.Named, error) {
	objs, err := st.ListPoliciesByKind(ctx, tenantID, automation.Kind)
	if err != nil {
		return nil, fmt.Errorf("ingest: reading automation policies: %w", err)
	}
	var out []automation.Named
	for _, o := range objs {
		if !o.InForce {
			continue
		}
		n := automation.Named{Ref: o.Namespace + "/" + o.Name}
		if o.Origin == "cluster" {
			n.Ref = "cluster:" + o.Name
		}
		if n.Policy, err = automation.Parse(o.Spec); err != nil { // stored by a version that accepted it
			slog.WarnContext(ctx, "an automation policy in force cannot be read; it is not run", "policy", n.Ref, "err", err)
			continue
		}
		if !n.Policy.Spec.IsEnabled() {
			continue
		}
		if owner := strings.TrimSpace(n.Policy.Spec.Actions.SetOwner); owner != "" { // as for a person (D59)
			member, err := st.IsTenantMemberEmail(ctx, tenantID, owner)
			if err != nil {
				return nil, fmt.Errorf("ingest: checking the owner of automation policy %s: %w", n.Ref, err)
			}
			if !member {
				n.Refuse = "the owner must be a member of this tenant: " + owner + " is not"
			}
		}
		out = append(out, n)
	}
	automation.Sort(out)
	return out, nil
}

// afterPolicies is what the CI gate sees of the new findings once the policies ran: one that a policy decided is not new
// work, as a decision that a person made, and one whose severity a policy set is judged by that severity.
func afterPolicies(fresh []*domain.IngestRunResult, items []automation.Item, decided map[uuid.UUID]bool) []*domain.IngestRunResult {
	byKey := make(map[string]*domain.Finding, len(items))
	for _, it := range items {
		byKey[it.Finding.FindingKey] = it.Finding
	}
	return slices.DeleteFunc(fresh, func(r *domain.IngestRunResult) bool {
		f := byKey[r.FindingKey]
		if f == nil {
			return false
		}
		if f.SeverityOverrideReason != nil {
			r.Severity = f.Severity
		}
		return decided[f.ID]
	})
}

// previewAutomation applies the enforced policies to the new findings of a pull request, which are never stored: only
// the CI gate sees them, and it must answer as it will once the change is merged. Nothing is recorded.
func (e *Engine) previewAutomation(ctx context.Context, st Store, tenantID, applicationID uuid.UUID, fresh []*domain.Finding) (items []automation.Item, decided map[uuid.UUID]bool, err error) {
	as, ok := st.(automationStore)
	if !ok || len(fresh) == 0 {
		return nil, nil, nil
	}
	policies, err := automationPolicies(ctx, as, tenantID)
	if err != nil {
		return nil, nil, err
	}
	policies = slices.DeleteFunc(policies, func(n automation.Named) bool { return n.Policy.Spec.Mode != automation.ModeEnforce })
	if len(policies) == 0 {
		return nil, nil, nil
	}
	if e.scorer != nil {
		if err := e.scorer.ScoreBatch(ctx, tenantID, applicationID, fresh); err != nil {
			return nil, nil, fmt.Errorf("ingest: scoring for the automation policies failed: %w", err)
		}
	}
	app, err := automationApp(ctx, as, tenantID, applicationID)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range fresh {
		items = append(items, automation.Item{Finding: f, Trigger: automation.TriggerCreated})
	}
	res := automation.Run(policies, items, app, time.Now().UTC(), func(string, uuid.UUID) bool { return false })
	return items, res.Decided, nil
}

// automationApp is what a condition reads of the application.
func automationApp(ctx context.Context, st automationStore, tenantID, applicationID uuid.UUID) (risk.AppInput, error) {
	var app *domain.Application
	if applicationID != uuid.Nil {
		var err error
		if app, err = st.GetApplication(ctx, tenantID, applicationID); err != nil {
			return risk.AppInput{}, fmt.Errorf("ingest: reading the application for the automation policies: %w", err)
		}
	}
	return risk.AppInputOf(app), nil
}

// runAutomation runs the automation policies on the findings this batch created or changed, after they are stored and
// in the same transaction (D228). A change is written the way a person's decision is. It returns the findings a policy
// decided.
func (e *Engine) runAutomation(ctx context.Context, st Store, tenantID, applicationID uuid.UUID, items []automation.Item) (map[uuid.UUID]bool, error) {
	as, ok := st.(automationStore)
	if !ok || len(items) == 0 {
		return nil, nil
	}
	policies, err := automationPolicies(ctx, as, tenantID)
	if err != nil || len(policies) == 0 {
		return nil, err
	}
	app, err := automationApp(ctx, as, tenantID, applicationID)
	if err != nil {
		return nil, err
	}
	ids := make([]uuid.UUID, len(items))
	severities := make(map[uuid.UUID]domain.Severity, len(items))
	for i, it := range items {
		ids[i] = it.Finding.ID
		severities[it.Finding.ID] = it.Finding.Severity
	}
	enforced, err := as.EnforcedAutomation(ctx, tenantID, ids)
	if err != nil {
		return nil, fmt.Errorf("ingest: reading what the automation policies did: %w", err)
	}
	res := automation.Run(policies, items, app, time.Now().UTC(), func(ref string, finding uuid.UUID) bool {
		return enforced[automation.Key{PolicyRef: ref, FindingID: finding}]
	})
	var rescore []*domain.Finding
	for _, it := range items {
		if f := it.Finding; len(res.Events[f.ID]) > 0 && f.Severity != severities[f.ID] {
			rescore = append(rescore, f)
		}
	}
	if e.scorer != nil && len(rescore) > 0 {
		if err := e.scorer.ScoreBatch(ctx, tenantID, applicationID, rescore); err != nil {
			return nil, fmt.Errorf("ingest: scoring after the automation policies failed: %w", err)
		}
	}
	for _, it := range items {
		if events := res.Events[it.Finding.ID]; len(events) > 0 {
			if err := st.UpdateFindingTriage(ctx, tenantID, it.Finding, it.Finding.Version, events); err != nil {
				return nil, fmt.Errorf("ingest: storing what the automation policies did: %w", err)
			}
		}
	}
	if err := as.RecordAutomationMatches(ctx, tenantID, res.Matches); err != nil {
		return nil, fmt.Errorf("ingest: recording the automation matches: %w", err)
	}
	return res.Decided, nil
}
