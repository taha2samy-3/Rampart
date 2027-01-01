package analysis

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/componentpolicy"
	"rampart/internal/domain"
	"rampart/internal/jobs"
	"rampart/internal/license"
	"rampart/internal/registry"
	"rampart/internal/risk"
	"rampart/internal/store"
)

// PolicyStore is what evaluating component policies needs beside Store (docs/54 W5, D202). A store without it has no
// component policies.
type PolicyStore interface {
	domain.LicenseGroupStore
	ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
	GetApplication(ctx context.Context, tenantID, id uuid.UUID) (*domain.Application, error)
	LatestPackages(ctx context.Context, tenantID, sbomID uuid.UUID) (map[string]registry.Known, error)
	VersionDates(ctx context.Context, tenantID, sbomID uuid.UUID) (map[store.PackageVersion]time.Time, error)
	ListDuePolicySBOMs(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, digest string, completedBefore, failedBefore time.Time, staleAfter time.Duration, limit int) ([]uuid.UUID, error)
	EvaluatedPolicies(ctx context.Context, tenantID uuid.UUID) ([]domain.AnalyzerRef, error)
	ForgetPolicy(ctx context.Context, tenantID uuid.UUID, ref domain.AnalyzerRef, digest string) (bool, error)
}

var _ PolicyStore = (*store.PostgresStore)(nil)

// retiredDigest is the digest of a policy that was removed or switched off: it matches nothing, so its findings close.
const retiredDigest = "retired"

// policyEntry is a component policy as stored. policy is nil when no spec that compiles is in force.
type policyEntry struct {
	ref    domain.AnalyzerRef
	spec   json.RawMessage
	policy *componentpolicy.Policy
}

func (p policyEntry) active() bool { return p.policy != nil && p.policy.Spec.IsEnabled() }

// retired says that the policy was switched off. One whose spec cannot be read is not: its findings stay.
func (p policyEntry) retired() bool { return p.policy != nil && !p.policy.Spec.IsEnabled() }

func (s *Service) componentPolicies(ctx context.Context, tenantID uuid.UUID) ([]policyEntry, error) {
	if s.policies == nil {
		return nil, nil
	}
	objs, err := s.policies.ListPoliciesByKind(ctx, tenantID, componentpolicy.Kind)
	if err != nil {
		return nil, fmt.Errorf("listing the component policies: %w", err)
	}
	out := make([]policyEntry, 0, len(objs))
	for _, o := range objs {
		e := policyEntry{ref: domain.AnalyzerRef{Kind: domain.AnalyzerKindPolicy, Scope: o.Origin, Namespace: o.Namespace, Name: o.Name}, spec: o.Spec}
		if o.InForce {
			if e.policy, err = componentpolicy.Parse(o.Spec); err != nil {
				s.log.Warn("component policy: the spec in force does not compile; its findings are kept", "policy", e.ref.Key(), "error", err)
			}
		}
		out = append(out, e)
	}
	return out, nil
}

// policyFacts are the tenant's settings every policy reads: a change of one makes every SBOM due.
type policyFacts struct {
	groups   []license.Group
	internal []string
}

func (s *Service) policyFacts(ctx context.Context, tenantID uuid.UUID) (policyFacts, error) {
	var f policyFacts
	stored, err := s.policies.ListLicenseGroups(ctx, tenantID)
	if err != nil {
		return f, fmt.Errorf("listing the licence groups: %w", err)
	}
	f.groups = domain.LicenseGroupsInForce(stored)
	if f.internal, err = s.store.TenantInternalPackages(ctx, tenantID); err != nil {
		return f, fmt.Errorf("reading the tenant's internal packages: %w", err)
	}
	return f, nil
}

// digest names what a policy is evaluated with.
func (f policyFacts) digest(spec json.RawMessage) string {
	groups := append([]license.Group(nil), f.groups...)
	sort.Slice(groups, func(i, j int) bool { return groups[i].Key < groups[j].Key })
	internal := append([]string(nil), f.internal...)
	sort.Strings(internal)
	b, _ := json.Marshal([]any{string(spec), groups, internal}) // strings and slices of strings: it cannot fail
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// sweepPolicies queues the evaluations that are due, and returns how many: an SBOM never evaluated by a policy, one
// evaluated before the policy, the licence groups or the internal packages changed, and one evaluated longer ago than
// MaxAge (the latest versions may have moved). A policy that is gone or switched off is evaluated once more as one that
// matches nothing, which closes its findings, and is then forgotten.
func (s *Service) sweepPolicies(ctx context.Context, tenantID uuid.UUID, now time.Time, budget int) int {
	if s.policies == nil || budget <= 0 {
		return 0
	}
	warn := func(msg string, err error) {
		s.log.Warn("component policy sweep: "+msg, "tenant", tenantID, "error", err)
	}
	policies, err := s.componentPolicies(ctx, tenantID)
	if err != nil {
		warn("listing failed", err)
		return 0
	}
	evaluated, err := s.policies.EvaluatedPolicies(ctx, tenantID)
	if err != nil {
		warn("listing the evaluated policies failed", err)
		return 0
	}
	if len(policies) == 0 && len(evaluated) == 0 {
		return 0
	}
	facts, err := s.policyFacts(ctx, tenantID)
	if err != nil {
		warn("reading the settings failed", err)
		return 0
	}

	queued := 0
	enqueue := func(ref domain.AnalyzerRef, digest string, completedBefore time.Time) (due int) {
		ids, err := s.policies.ListDuePolicySBOMs(ctx, tenantID, ref, digest, completedBefore, now.Add(-s.cfg.FailedRetryAfter), s.cfg.StaleAfter, budget-queued)
		if err != nil {
			warn("finding the SBOMs that are due failed", err)
			return -1
		}
		for _, id := range ids {
			ok, err := s.enqueueOne(ctx, tenantID, id, ref, domain.TriggerScheduled)
			if err != nil {
				warn("queueing failed", err)
				break
			}
			if ok {
				queued++
			}
		}
		return len(ids)
	}
	kept := map[domain.AnalyzerRef]bool{}
	for _, p := range policies {
		kept[p.ref] = !p.retired()
		if p.active() && queued < budget {
			enqueue(p.ref, facts.digest(p.spec), now.Add(-s.cfg.MaxAge))
		}
	}
	for _, ref := range evaluated {
		if kept[ref] || queued >= budget {
			continue
		}
		if enqueue(ref, retiredDigest, time.Time{}) == 0 {
			if _, err := s.policies.ForgetPolicy(ctx, tenantID, ref, retiredDigest); err != nil {
				warn("forgetting a policy that is gone failed", err)
			}
		}
	}
	return queued
}

// runPolicy evaluates one component policy on one SBOM and merges the matches, as Run does for an analyzer.
func (s *Service) runPolicy(ctx context.Context, args jobs.AnalyzeSBOMArgs, attempt, maxAttempts int) error {
	if s.policies == nil {
		return &jobs.PermanentError{Code: "no_policy_store", Err: fmt.Errorf("this server keeps no component policies")}
	}
	ref := args.Ref()
	policies, err := s.componentPolicies(ctx, args.TenantID)
	if err != nil {
		return err
	}
	facts, err := s.policyFacts(ctx, args.TenantID)
	if err != nil {
		return err
	}
	rec := domain.SBOMAnalysis{TenantID: args.TenantID, SBOMID: args.SBOMID, Analyzer: ref, Trigger: domain.AnalysisTrigger(args.Trigger), Attempts: attempt, InputDigest: retiredDigest}
	settle := func(state domain.AnalysisState, why string) error {
		now := s.now()
		rec.State, rec.Error, rec.FinishedAt = state, why, &now
		saved, err := s.saveOwn(ctx, rec, args)
		if err != nil {
			return err
		}
		if !saved {
			s.log.Warn("analysis: skipping policy settle because the analysis belongs to another job", "sbom", args.SBOMID, "policy", ref.Name)
		}
		return nil
	}
	var policy *componentpolicy.Policy // nil: gone or switched off, so nothing matches
	for _, p := range policies {
		switch {
		case p.ref != ref || p.retired():
		case !p.active():
			rec.InputDigest = facts.digest(p.spec)
			return settle(domain.AnalysisNotApplicable, "no spec of the policy that compiles is in force")
		default:
			policy, rec.InputDigest = p.policy, facts.digest(p.spec)
		}
	}
	// The same SBOM was evaluated before with something else, or the policy is gone: whatever closes now closes because a
	// person changed the rules, so the guard against a broken report (D22) has nothing to guard.
	before, err := s.store.GetSBOMAnalysis(ctx, args.TenantID, args.SBOMID, ref)
	if err != nil && !isNotFound(err) {
		return s.failedPreStart(ctx, rec, args, attempt, maxAttempts, "policy", err)
	}
	rulesChanged := policy == nil || before != nil && before.InputDigest != "" && before.InputDigest != rec.InputDigest

	sbom, comps, src, moot, err := s.subject(ctx, args)
	if err != nil {
		return s.failedPreStart(ctx, rec, args, attempt, maxAttempts, "policy", err)
	}
	if moot != "" {
		return settle(domain.AnalysisCancelled, moot)
	}
	started := s.now().Truncate(time.Microsecond)
	rec.State, rec.StartedAt, rec.Components = domain.AnalysisRunning, &started, len(comps)
	running := rec
	if before != nil {
		running.InputDigest = before.InputDigest // until the merge is done, a retry must still see what was there before
	}
	saved, err := s.saveOwn(ctx, running, args)
	if err != nil {
		return err
	}
	if !saved {
		s.log.Warn("analysis: skipping policy run because the analysis belongs to another job", "sbom", args.SBOMID, "policy", ref.Name)
		return nil
	}
	fail := func(stage string, cause error) error {
		if before != nil && attempt < maxAttempts {
			rec.InputDigest = before.InputDigest
		}
		return s.failed(ctx, rec, args, attempt, maxAttempts, started, stage, cause)
	}

	var found []domain.RawFinding
	if policy != nil {
		var app *domain.Application
		if src.ApplicationID != uuid.Nil {
			if app, err = s.policies.GetApplication(ctx, args.TenantID, src.ApplicationID); err != nil && !isNotFound(err) {
				return fail("policy", fmt.Errorf("reading the application: %w", err))
			}
		}
		latest, err := s.policies.LatestPackages(ctx, args.TenantID, sbom.ID)
		if err != nil {
			return fail("policy", fmt.Errorf("reading the latest versions: %w", err))
		}
		dates, err := s.policies.VersionDates(ctx, args.TenantID, sbom.ID)
		if err != nil {
			return fail("policy", fmt.Errorf("reading the dates of the versions: %w", err))
		}
		ages := func(c domain.SBOMComponent) int64 {
			at, ok := dates[store.PackageVersion{PurlBase: c.PurlBase, Version: c.Version}]
			if !ok {
				return componentpolicy.UnknownAge
			}
			return max(0, int64(s.now().Sub(at)/(24*time.Hour)))
		}
		if found, err = violations(policy, ref, comps, facts, latest, ages, risk.AppInputOf(app)); err != nil {
			maxAttempts = attempt // the same condition on the same component fails the same way
			return &jobs.PermanentError{Code: "policy_error", Err: fail("policy", err)}
		}
	}
	rec.Findings = len(found)
	owned, oerr := s.checkRunningOwner(ctx, args.TenantID, args.SBOMID, ref, started)
	if oerr != nil {
		return fail("merge", oerr)
	}
	if !owned {
		s.log.Warn("analysis: skipping policy merge because claim was replaced by a newer attempt", "sbom", args.SBOMID, "policy", ref.Name)
		return nil
	}
	res, run, err := s.merge(ctx, src, sbom, ref, found, rulesChanged)
	if err != nil {
		return fail("merge", err)
	}
	rec.Created, rec.Closed = res.Stats.Created, res.Stats.Closed
	finished := s.now()
	rec.State, rec.FinishedAt = domain.AnalysisCompleted, &finished
	ctx, cancel := detached(ctx) // the findings are merged: a deadline that passes now must not leave the row running
	defer cancel()
	saved, err = s.saveFenced(ctx, rec, started)
	if err != nil {
		return err
	}
	if !saved {
		s.log.Warn("analysis: skipping policy completion write because claim was replaced by a newer attempt", "sbom", args.SBOMID, "policy", ref.Name)
		return nil
	}
	msg := fmt.Sprintf("Evaluated %d components: %d %s, %d new, %d no longer matching", rec.Components, rec.Findings, plural(rec.Findings, "match", "matches"), rec.Created, rec.Closed)
	if policy == nil {
		msg = fmt.Sprintf("The policy was removed or switched off: %d %s closed", rec.Closed, plural(rec.Closed, "finding", "findings"))
	}
	detail := map[string]string{"sbom": args.SBOMID.String(), "trigger": args.Trigger, "components": fmt.Sprint(rec.Components), "findings": fmt.Sprint(rec.Findings),
		"created": fmt.Sprint(rec.Created), "closed": fmt.Sprint(rec.Closed), "run": run.ID.String(), "attempt": fmt.Sprintf("%d of %d", attempt, maxAttempts)}
	if res.Reason == "close_held" {
		msg += "; a close of findings is held for confirmation"
		detail["close_held"] = "true"
	}
	s.event(ctx, args.TenantID, ref, "succeeded", msg, detail, finished.Sub(started), "")
	return nil
}

// violations returns a finding for every component the policy matches.
func violations(p *componentpolicy.Policy, ref domain.AnalyzerRef, comps []domain.SBOMComponent, facts policyFacts, latest map[string]registry.Known, ages func(domain.SBOMComponent) int64, app risk.AppInput) ([]domain.RawFinding, error) {
	internal := domain.NewInternalMatcher(facts.internal)
	severity := p.Spec.EffectiveSeverity()
	title := p.Spec.Title
	if title == "" {
		title = "Component policy " + ref.Key()
	}
	var out []domain.RawFinding
	for _, c := range comps {
		lic := license.Normalize(c.Licenses)
		known := latest[c.PurlBase]
		in := componentpolicy.Component{
			Purl: c.Purl, PurlBase: c.PurlBase, Type: c.Type, Name: c.Name, Version: c.Version,
			License: strings.Join(c.Licenses, ", "), Licenses: lic.IDs, LicenseExpression: lic.Expression, LicenseGroups: lic.Groups(facts.groups),
			Direct: c.Direct, Scope: c.Scope, Hashes: c.Hashes, Supplier: c.Supplier, CPE: c.CPE, Internal: internal.Internal(c),
			LatestVersion: known.Latest, Outdated: registry.Outdated(known.Ecosystem, c.Version, known.Latest),
			AgeDays: ages(c),
		}
		hit, err := p.Match(in, app)
		if err != nil {
			return nil, fmt.Errorf("the condition could not be decided for %s: %w", strings.TrimSpace(c.Name+" "+c.Version), err)
		}
		if !hit {
			continue
		}
		attrs := map[string]any{"policy": ref.Key(), "mode": p.Spec.Mode}
		for k, v := range map[string]string{"license": in.License, "license_groups": strings.Join(in.LicenseGroups, ", "), "latest_version": in.LatestVersion, "outdated": in.Outdated} {
			if v != "" {
				attrs[k] = v
			}
		}
		desc := "The component matches the condition of the policy: " + p.Spec.Condition
		if p.Spec.Description != "" {
			desc = p.Spec.Description + "\n\n" + desc
		}
		out = append(out, domain.RawFinding{
			RuleID: ref.Key(), RuleName: ref.Key(), RuleDescription: p.Spec.Description, ScannerFamily: ref.Family(),
			Category: domain.FindingCategory(p.Spec.Category), ToolSeverity: string(severity), Severity: severity,
			Title: strings.TrimSpace(title + ": " + strings.TrimSpace(c.Name+" "+c.Version)), Description: desc, Attributes: attrs,
			Location: domain.Location{Package: &domain.PackageLocation{Purl: c.Purl, PurlBase: c.PurlBase, ComponentName: c.Name, InstalledVersion: c.Version}},
		})
	}
	return out, nil
}
