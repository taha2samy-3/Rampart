package analysis_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analysis"
	"rampart/internal/componentpolicy"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
	"rampart/internal/store"
)

// A component policy on the real database: the sweep of the system role finds what is due, the application role
// evaluates it, a change of the policy, of a licence group or of the internal packages makes the SBOM due again, and a
// policy that is removed closes its findings and is forgotten (D202).
func TestComponentPolicyLifecycle_OnPostgreSQL(t *testing.T) {
	e := newPGEnv(t)
	suffix := uuid.NewString()[:8]
	ns, name := "team-"+suffix, "p-"+suffix
	ref := domain.AnalyzerRef{Kind: domain.AnalyzerKindPolicy, Scope: "tenant", Namespace: ns, Name: name}
	proc := ingest.NewProcessor(e.app, nil, objectstore.NewMemory(), nil)
	sweeper := analysis.New(e.sys, proc, e.q, e.app, analysis.Config{MaxInFlight: 100000}, nil)

	gen := int64(0)
	set := func(kind, name, spec string) {
		t.Helper()
		gen++
		if err := e.sys.SaveTenantPolicy(e.ctx, e.tenant, kind, apply.PolicyObject{Namespace: ns, Name: name, Spec: []byte(spec), Generation: gen}); err != nil {
			t.Fatal(err)
		}
	}
	// Other tests share the database, so only this policy's jobs are run.
	sweep := func() (n int) {
		t.Helper()
		e.q.jobs = nil
		if _, err := sweeper.Sweep(e.ctx); err != nil {
			t.Fatal(err)
		}
		for _, j := range e.q.jobs {
			if j.TenantID != e.tenant || j.Ref() != ref {
				continue
			}
			n++
			if err := e.svc.Run(e.ctx, j, 1, jobs.AnalysisMaxAttempts); err != nil {
				t.Fatal(err)
			}
		}
		return n
	}
	count := func() (open, fixed int) {
		t.Helper()
		fs, err := e.app.ListFindings(e.ctx, e.tenant)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range fs {
			switch {
			case f.RuleScannerFamily != ref.Family():
			case f.State == domain.StateFixed:
				fixed++
			default:
				open++
			}
		}
		return open, fixed
	}
	step := func(what string, jobs, open, fixed int) {
		t.Helper()
		n := sweep()
		if o, f := count(); n != jobs || o != open || f != fixed {
			t.Fatalf("%s: %d evaluations, %d open, %d fixed; want %d, %d, %d", what, n, o, f, jobs, open, fixed)
		}
	}

	now := time.Now().UTC()
	if err := e.sys.SavePackageLatest(e.ctx, e.tenant, store.PackageLatest{PurlBase: "pkg:npm/lib1", Ecosystem: "npm", LatestVersion: "2.0.0", FetchedAt: now, ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if got, err := e.app.LatestPackages(e.ctx, e.tenant, e.sbom); err != nil || len(got) != 1 || got["pkg:npm/lib1"].Latest != "2.0.0" || got["pkg:npm/lib1"].Ecosystem != "npm" {
		t.Fatalf("latest packages %v %v", got, err)
	}

	step("no policy", 0, 0, 0)
	set(componentpolicy.Kind, name, `{"mode":"enforce","severity":"high","condition":"component.outdated == 'major' && app.criticality == 'high'"}`)
	step("first evaluation", 1, 1, 0)
	step("nothing changed", 0, 1, 0)
	set(componentpolicy.Kind, name, `{"mode":"enforce","severity":"high","condition":"component.outdated == 'major' && app.criticality == 'high'"}`)
	step("the same spec applied again", 0, 1, 0)
	set(componentpolicy.Kind, name, `{"mode":"enforce","severity":"high","condition":"component.internal"}`)
	step("another condition", 1, 0, 1)
	if err := e.sys.SaveTenantInternalPackages(e.ctx, e.tenant, []string{"pkg:npm/lib0"}); err != nil {
		t.Fatal(err)
	}
	step("the internal packages changed", 1, 1, 1)
	set("license_group", "g-"+suffix, `{"licenses":["GPL-3.0-only"]}`)
	step("a licence group changed", 1, 1, 1)

	rec, err := e.app.GetSBOMAnalysis(e.ctx, e.tenant, e.sbom, ref)
	if err != nil || rec.State != domain.AnalysisCompleted || len(rec.InputDigest) != 64 || rec.Findings != 1 {
		t.Fatalf("record %+v %v", rec, err)
	}
	if evs, err := e.app.ListAnalyzerEvents(e.ctx, e.tenant, ref.Kind, ref.Scope, ref.Namespace, ref.Name, 10); err != nil || len(evs) == 0 || evs[0].Outcome != "succeeded" {
		t.Fatalf("events %+v %v", evs, err)
	}
	if refs, err := e.app.EvaluatedPolicies(e.ctx, uuid.New()); err != nil || len(refs) != 0 {
		t.Fatalf("another tenant sees %v %v", refs, err)
	}

	if done, err := e.sys.ForgetPolicy(e.ctx, e.tenant, ref, "retired"); err != nil || done {
		t.Fatalf("a policy with findings to close was forgotten: %v %v", done, err)
	}
	if err := e.sys.DeleteTenantPolicy(context.Background(), e.tenant, componentpolicy.Kind, ns, name); err != nil {
		t.Fatal(err)
	}
	step("removed", 1, 0, 2)
	step("and forgotten", 0, 0, 2)
	if refs, err := e.app.EvaluatedPolicies(e.ctx, e.tenant); err != nil || len(refs) != 0 {
		t.Fatalf("still recorded: %v %v", refs, err)
	}
}
