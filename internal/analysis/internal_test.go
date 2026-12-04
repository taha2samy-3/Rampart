package analysis_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/analysis"
	"rampart/internal/analyzer/matcher"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/objectstore"
)

// internalSBOM replaces the env's SBOM by one with two internal packages (an npm scope and a Maven group) and one public.
func (e *env) internalSBOM(patterns ...string) {
	e.t.Helper()
	if err := e.st.CreateTenant(e.ctx, &domain.Tenant{ID: e.tenant, Slug: "acme", DisplayName: "Acme", InternalPackages: patterns}); err != nil {
		e.t.Fatal(err)
	}
	asset := domain.NewID()
	run := &domain.IngestRun{ID: domain.NewID(), TenantID: e.tenant, ScanSourceID: e.source, ApplicationID: e.app, AssetID: asset, Track: "main",
		Format: "cyclonedx", Status: domain.RunCompleted, CreatedAt: e.now}
	if err := e.st.CreateIngestRun(e.ctx, run); err != nil {
		e.t.Fatal(err)
	}
	b := &domain.SBOM{ID: domain.NewID(), TenantID: e.tenant, AssetID: asset, IngestRunID: run.ID, Track: "main", Format: "cyclonedx", CreatedAt: e.now, ComponentCount: 3}
	comps := []domain.SBOMComponent{
		{SBOMID: b.ID, Ref: "ui", Name: "@acme/ui", Version: "1.0.0", Purl: "pkg:npm/%40acme/ui@1.0.0", PurlBase: "pkg:npm/%40acme/ui"},
		{SBOMID: b.ID, Ref: "billing", Name: "billing", Version: "2.0.0", Purl: "pkg:maven/com.acme/billing@2.0.0", PurlBase: "pkg:maven/com.acme/billing"},
		{SBOMID: b.ID, Ref: "lodash", Name: "lodash", Version: "4.17.20", Purl: "pkg:npm/lodash@4.17.20", PurlBase: "pkg:npm/lodash"},
	}
	if err := e.st.SaveSBOM(e.ctx, b, comps); err != nil {
		e.t.Fatal(err)
	}
	e.sbom = b
}

// docs/54 W7, D160: a component that matches the tenant's internalPackages is never sent to an external analyzer, and the
// analysis says how many were kept back.
func TestAnInternalPackageIsNeverSentToAnExternalAnalyzer(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	e.internalSBOM("pkg:npm/@acme/*", "pkg:maven/com.acme/*")
	ref := e.analyzer("sonatype", spec("sonatype"))

	if err := e.run(ref, 1); err != nil {
		t.Fatalf("Run: %v", err)
	}
	f := e.svcs["sonatype"]
	if f.calls != 1 || len(f.got) != 1 || f.got[0].Purl != "pkg:npm/lodash@4.17.20" {
		t.Fatalf("sent %d components (%v), want only the public one", len(f.got), f.got)
	}
	for _, c := range f.got {
		if strings.Contains(c.Purl, "acme") {
			t.Fatalf("an internal package left the cluster: %s", c.Purl)
		}
	}
	ev := e.lastEvent(ref)
	if ev.Outcome != "succeeded" || ev.Detail["internal_skipped"] != "2" || !strings.Contains(ev.Message, "2 internal packages were not sent") {
		t.Fatalf("event: %s %v", ev.Message, ev.Detail)
	}
}

// With no internal packages listed, everything is sent as before, and the count says 0.
func TestWithoutInternalPackagesEveryComponentIsSent(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	e.internalSBOM()
	ref := e.analyzer("sonatype", spec("sonatype"))
	if err := e.run(ref, 1); err != nil {
		t.Fatal(err)
	}
	if f := e.svcs["sonatype"]; len(f.got) != 3 {
		t.Fatalf("sent %d components, want 3", len(f.got))
	}
	if ev := e.lastEvent(ref); ev.Detail["internal_skipped"] != "0" {
		t.Fatalf("detail: %v", ev.Detail)
	}
}

// The built-in matcher runs in the cluster, so it still looks at internal packages: an internal package can carry a
// public advisory (a fork, a vendored copy).
func TestTheBuiltInMatcherStillSeesInternalPackages(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	e.internalSBOM("pkg:maven/com.acme/*")
	e.st.SaveClusterAnalyzer(domain.AnalyzerKindSBOM, "default", []byte(matcherSpec), "")
	e.st.SetAdvisories([]matcher.Advisory{{ID: "CVE-2024-9999", PurlBase: "pkg:maven/com.acme/billing", Introduced: "0", Fixed: "3.0.0", RangeType: "ECOSYSTEM", Ecosystem: "Maven"}})
	ref := domain.AnalyzerRef{Kind: "sbom", Scope: "cluster", Name: "default"}
	if err := e.run(ref, 1); err != nil {
		t.Fatal(err)
	}
	if st := e.states("analyzer:default"); st["CVE-2024-9999"] != domain.StateOpen {
		t.Fatalf("findings: %v", st)
	}
	if _, ok := e.lastEvent(ref).Detail["internal_skipped"]; ok {
		t.Error("the matcher sends nothing out, so it reports no internal count")
	}
}

// brokenTenants is a store whose tenant list cannot be read.
type brokenTenants struct{ *ingest.MemoryStore }

func (brokenTenants) TenantInternalPackages(context.Context, uuid.UUID) ([]string, error) {
	return nil, errors.New("database is down")
}

// When the list cannot be read, the external analyzer is not called: sending everything would leak what the list hides.
func TestAnUnreadableInternalListStopsTheCall(t *testing.T) {
	e := newEnv(t, analysis.Config{})
	e.internalSBOM("pkg:npm/@acme/*")
	ref := e.analyzer("sonatype", spec("sonatype"))
	proc := ingest.NewProcessor(e.st, nil, objectstore.NewMemory(), nil)
	svc := analysis.New(brokenTenants{e.st}, proc, e.q, e.st, analysis.Config{}, nil)
	svc.SetClock(func() time.Time { return e.now })
	svc.SetDialer(func(string, bool) (analysis.ExternalAnalyzer, error) { return e.svcs["sonatype"], nil })
	e.svc = svc

	if err := e.run(ref, 1); err == nil || !strings.Contains(err.Error(), "internal packages") {
		t.Fatalf("Run: %v", err)
	}
	if f := e.svcs["sonatype"]; f.calls != 0 {
		t.Fatalf("the analyzer was called %d times", f.calls)
	}
}
