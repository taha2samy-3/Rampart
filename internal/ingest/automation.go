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
	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/exception"
	"rampart/internal/risk"
	"rampart/internal/workflow"
)

// automationStore keeps the automation policies and what they did (PostgreSQL; the in-memory store has none).
type automationStore interface {
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	AnnounceAutomation(ctx context.Context, tenantID, batch uuid.UUID, stale time.Time, message func(ref string, findings []automation.Announced) *domain.Notification) (map[string]*domain.Notification, error)
	LockFindings(ctx context.Context, tenantID uuid.UUID, ids []uuid.UUID) ([]*domain.Finding, error)
	EnforcedAutomation(ctx context.Context, tenantID uuid.UUID, findings []uuid.UUID) (map[automation.Key]bool, error)
	RecordAutomationMatches(ctx context.Context, tenantID, batch uuid.UUID, matches []automation.Match) error
	IsTenantMemberEmail(ctx context.Context, tenantID uuid.UUID, email string) (bool, error)
	ListConnectors(ctx context.Context, tenantID uuid.UUID, connType ...domain.ConnectorType) ([]domain.Connector, error)
	GetApplication(ctx context.Context, tenantID, id uuid.UUID) (*domain.Application, error)
}

// automationPolicies are the policies in force for a tenant, in the order they run.
func automationPolicies(ctx context.Context, st automationStore, tenantID uuid.UUID) ([]automation.Named, error) {
	objs, err := st.ListPoliciesByKind(ctx, tenantID, automation.Kind)
	if err != nil {
		return nil, fmt.Errorf("ingest: reading automation policies: %w", err)
	}
	var out []automation.Named
	var notifiers map[string]bool // read once, and only when a policy names a connector
	for _, o := range objs {
		if !o.InForce {
			continue
		}
		n := automation.Named{Ref: automation.Ref(o.Origin, o.Namespace, o.Name)}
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
		if a := n.Policy.Spec.Actions.Notify; a != nil && len(a.Connectors) > 0 && n.Refuse == "" {
			if notifiers == nil {
				list, err := st.ListConnectors(ctx, tenantID)
				if err != nil {
					return nil, fmt.Errorf("ingest: reading the connectors of automation policy %s: %w", n.Ref, err)
				}
				notifiers = map[string]bool{}
				for _, c := range list {
					notifiers[c.Name] = connectors.IsNotifier(c)
				}
			}
			for _, c := range a.Connectors {
				if sends, exists := notifiers[c]; !exists {
					n.Refuse = "this tenant has no connector " + c
				} else if !sends {
					n.Refuse = "the connector " + c + " does not send messages"
				}
			}
		}
		out = append(out, n)
	}
	automation.Sort(out)
	return out, nil
}

// afterPolicies is what the CI gate sees of the new findings once the exceptions and the policies ran: one that either decided is
// not new work, as a decision that a person made, one whose severity a policy set is judged by that severity, and one for which a
// policy fails the gate carries the reason.
func afterPolicies(fresh []*domain.IngestRunResult, items []automation.Item, res automation.Result, accepted map[uuid.UUID]bool) []*domain.IngestRunResult {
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
		b := res.Blocked[f.ID]
		r.GatePolicy, r.GateReason = b.PolicyRef, b.Reason
		return res.Decided[f.ID] || accepted[f.ID]
	})
}

// holdExceptions returns the exceptions in force of a tenant, and keeps them so until the transaction ends (D231).
func holdExceptions(ctx context.Context, st Store, tenantID uuid.UUID) ([]*exception.InForce, error) {
	es, ok := st.(workflow.ExceptionStore)
	if !ok {
		return nil, nil
	}
	in, err := es.HoldExceptions(ctx, tenantID, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("ingest: reading the exceptions: %w", err)
	}
	return in, nil
}

// coverFindings puts the findings of a batch under the exceptions in force that match them, before the policies run: a
// risk that was accepted is a decision, and a policy does not replace it. It returns the findings it accepted.
func (e *Engine) coverFindings(ctx context.Context, st Store, tenantID uuid.UUID, in []*exception.InForce, items []automation.Item) (map[uuid.UUID]bool, error) {
	if len(in) == 0 || len(items) == 0 {
		return nil, nil
	}
	findings := make([]*domain.Finding, len(items))
	for i, it := range items {
		findings[i] = it.Finding
	}
	svc := workflow.New(st)
	if e.scorer != nil {
		svc.SetScorer(e.scorer)
	}
	accepted, _, err := svc.CoverFindings(ctx, st.(workflow.ExceptionStore), tenantID, in, findings, time.Now().UTC())
	if err != nil {
		return nil, fmt.Errorf("ingest: putting findings under an exception: %w", err)
	}
	return accepted, nil
}

// previewAutomation applies the exceptions and the enforced policies to the new findings of a pull request, which are never
// stored: only the CI gate sees them, and it must answer as it will once the change is merged. Nothing is recorded, and
// nobody is told.
func (e *Engine) previewAutomation(ctx context.Context, st Store, tenantID, applicationID uuid.UUID, items []automation.Item) (res automation.Result, accepted map[uuid.UUID]bool, err error) {
	as, ok := st.(automationStore)
	if !ok || len(items) == 0 {
		return res, nil, nil
	}
	exceptions, err := holdExceptions(ctx, st, tenantID)
	if err != nil {
		return res, nil, err
	}
	policies, err := automationPolicies(ctx, as, tenantID)
	if err != nil {
		return res, nil, err
	}
	policies = slices.DeleteFunc(policies, func(n automation.Named) bool { return n.Policy.Spec.Mode != automation.ModeEnforce })
	if len(policies) == 0 && len(exceptions) == 0 {
		return res, nil, nil
	}
	fresh := make([]*domain.Finding, len(items))
	for i, it := range items {
		fresh[i] = it.Finding
	}
	if e.scorer != nil {
		if err := e.scorer.ScoreBatch(ctx, tenantID, applicationID, fresh); err != nil {
			return res, nil, fmt.Errorf("ingest: scoring for the automation policies failed: %w", err)
		}
	}
	app, err := automationApp(ctx, as, tenantID, applicationID)
	if err != nil {
		return res, nil, err
	}
	now := time.Now().UTC()
	accepted = map[uuid.UUID]bool{}
	for _, f := range fresh {
		if x, _ := exception.Pick(exceptions, f, app, now); x != nil {
			x.Acceptance.FindingIDs = append(x.Acceptance.FindingIDs, f.ID)
			f.PreviousState, f.State = f.State, domain.StateRiskAccepted
			accepted[f.ID] = true
		}
	}
	return automation.Run(policies, items, app, now, func(string, uuid.UUID) bool { return false }), accepted, nil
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
// in the same transaction (D228). A change is written the way a person's decision is. A match that people are to be told
// about is recorded under batch, and announceAutomation tells them once the transaction is over (D230).
func (e *Engine) runAutomation(ctx context.Context, st Store, tenantID, applicationID, batch uuid.UUID, items []automation.Item) (res automation.Result, err error) {
	as, ok := st.(automationStore)
	if !ok || len(items) == 0 {
		return res, nil
	}
	policies, err := automationPolicies(ctx, as, tenantID)
	if err != nil || len(policies) == 0 {
		return res, err
	}
	app, err := automationApp(ctx, as, tenantID, applicationID)
	if err != nil {
		return res, err
	}
	ids := make([]uuid.UUID, len(items))
	severities := make(map[uuid.UUID]domain.Severity, len(items))
	for i, it := range items {
		ids[i] = it.Finding.ID
		severities[it.Finding.ID] = it.Finding.Severity
	}
	enforced, err := as.EnforcedAutomation(ctx, tenantID, ids)
	if err != nil {
		return res, fmt.Errorf("ingest: reading what the automation policies did: %w", err)
	}
	res = automation.Run(policies, items, app, time.Now().UTC(), func(ref string, finding uuid.UUID) bool {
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
			return res, fmt.Errorf("ingest: scoring after the automation policies failed: %w", err)
		}
	}
	for _, it := range items {
		if events := res.Events[it.Finding.ID]; len(events) > 0 {
			if err := st.UpdateFindingTriage(ctx, tenantID, it.Finding, it.Finding.Version, events); err != nil {
				return res, fmt.Errorf("ingest: storing what the automation policies did: %w", err)
			}
		}
	}
	if err := as.RecordAutomationMatches(ctx, tenantID, batch, res.Matches); err != nil {
		return res, fmt.Errorf("ingest: recording the automation matches: %w", err)
	}
	return res, nil
}

// announceStale is how long the matches of a run that never finished wait before another one tells people about them.
const announceStale = time.Hour

// maxAnnounced is how many findings a message names. The rest are counted, and the link leads to them.
const maxAnnounced = 5

// announceAutomation tells people about what the policies matched in a batch: one message for each policy that asks for
// it, in Rampart and with the connectors. A failure is logged and does not fail the run: the matches still wait, and the
// next run of the tenant tells about them.
func (p *Processor) announceAutomation(ctx context.Context, tenantID, batch uuid.UUID) {
	as, ok := p.store.(automationStore)
	if !ok {
		return
	}
	policies, err := automationPolicies(ctx, as, tenantID)
	if err != nil {
		p.logger.WarnContext(ctx, "the automation policies could not be read to tell people about their matches", "tenant", tenantID, "error", err)
		return
	}
	asks := map[string]*automation.Notify{}
	for _, n := range policies {
		if a := n.Policy.Spec.Actions.Notify; a != nil {
			asks[n.Ref] = a
		}
	}
	if len(asks) == 0 {
		return
	}
	now := time.Now().UTC()
	type addressed struct{ severity, app string }
	to := map[string]addressed{}
	sent, err := as.AnnounceAutomation(ctx, tenantID, batch, now.Add(-announceStale), func(ref string, findings []automation.Announced) *domain.Notification {
		ask := asks[ref]
		if ask == nil {
			return nil // it no longer asks for it
		}
		app := findings[0].Application
		if slices.ContainsFunc(findings, func(f automation.Announced) bool { return f.Application != app }) {
			app = ""
		}
		to[ref] = addressed{findings[0].Severity, app}
		return policyMessage(ref, ask.Message, findings, now)
	})
	if err != nil {
		p.logger.WarnContext(ctx, "the matches of the automation policies could not be announced; the next run tries again", "tenant", tenantID, "error", err)
		return
	}
	if p.router == nil {
		return
	}
	for ref, n := range sent {
		for _, err := range p.router.RoutePolicyNotification(ctx, tenantID, n, to[ref].severity, to[ref].app, asks[ref].Connectors) {
			p.logger.WarnContext(ctx, "the message of an automation policy was not sent", "policy", ref, "tenant", tenantID, "error", err)
		}
	}
}

// policyMessage says which findings a policy matched, the most severe first.
func policyMessage(ref, text string, findings []automation.Announced, now time.Time) *domain.Notification {
	n := &domain.Notification{Kind: domain.NotifyAutomation, CreatedAt: now, Link: "/policies",
		Title: fmt.Sprintf("%d findings match the policy %s", len(findings), ref)}
	if len(findings) == 1 {
		n.Title, n.Link = "A finding matches the policy "+ref, "/findings/"+findings[0].FindingID.String()
	}
	var lines []string
	if text = strings.TrimSpace(text); text != "" {
		lines = append(lines, text)
	}
	for i, f := range findings {
		if i == maxAnnounced {
			lines = append(lines, fmt.Sprintf("and %d more", len(findings)-i))
			break
		}
		line := f.Severity + ": " + f.Title
		if f.Application != "" {
			line += " (" + f.Application + ")"
		}
		lines = append(lines, line)
	}
	n.Body = strings.Join(lines, "\n")
	return n
}

// breachChunk is how many findings of a sweep are read at once.
const breachChunk = 500

// OnBreach runs the policies with the trigger finding.sla_breached on findings whose deadline passed, in the transaction of
// st that marked them. tell is called after that transaction: it sends the messages.
func (p *Processor) OnBreach(ctx context.Context, st Store, tenantID uuid.UUID, ids []uuid.UUID) (tell func(), err error) {
	tell = func() {}
	as, ok := st.(automationStore)
	if !ok || len(ids) == 0 {
		return tell, nil
	}
	policies, err := automationPolicies(ctx, as, tenantID)
	if err != nil || !slices.ContainsFunc(policies, func(n automation.Named) bool { return n.Policy.On(automation.TriggerBreached) }) {
		return tell, err
	}
	batch := domain.NewID()
	for chunk := range slices.Chunk(ids, breachChunk) {
		findings, err := as.LockFindings(ctx, tenantID, chunk)
		if err != nil {
			return tell, fmt.Errorf("ingest: reading the findings past their deadline: %w", err)
		}
		byApp := map[uuid.UUID][]automation.Item{}
		for _, f := range findings {
			byApp[f.ApplicationID] = append(byApp[f.ApplicationID], automation.Item{Finding: f, Trigger: automation.TriggerBreached})
		}
		for app, items := range byApp {
			if _, err := p.engine.runAutomation(ctx, st, tenantID, app, batch, items); err != nil {
				return tell, err
			}
		}
	}
	return func() { p.announceAutomation(ctx, tenantID, batch) }, nil
}
