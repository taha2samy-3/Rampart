package apply_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
)

func TestApplyDeclarativeResources(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)

	// 1. Apply Tenant
	tenantJSON := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "Tenant",
		"metadata": {
			"name": "acme"
		},
		"spec": {
			"displayName": "Acme Corporation",
			"namespaces": ["acme"]
		}
	}`)

	msg, err := applier.ApplyDocument(ctx, tenantJSON)
	if err != nil {
		t.Fatalf("failed to apply tenant: %v", err)
	}
	if !strings.Contains(msg, "tenant.rampart.aspm.dev/acme configured") {
		t.Errorf("unexpected tenant response: %s", msg)
	}

	// 2. Apply Application
	appJSON := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "Application",
		"metadata": {
			"name": "checkout-service",
			"namespace": "acme"
		},
		"spec": {
			"displayName": "Checkout Microservice",
			"businessCriticality": "critical",
			"internetFacing": true
		}
	}`)

	msgApp, err := applier.ApplyDocument(ctx, appJSON)
	if err != nil {
		t.Fatalf("failed to apply application: %v", err)
	}
	if !strings.Contains(msgApp, "checkout-service configured") {
		t.Errorf("unexpected app response: %s", msgApp)
	}

	// 3. Apply ScanSource
	sourceJSON := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "ScanSource",
		"metadata": {
			"name": "ci-semgrep",
			"namespace": "acme"
		},
		"spec": {
			"applicationRef": {"name": "checkout-service"},
			"scannerFamily": "semgrep",
			"type": "reportUpload"
		}
	}`)

	msgSource, err := applier.ApplyDocument(ctx, sourceJSON)
	if err != nil {
		t.Fatalf("failed to apply scan source: %v", err)
	}
	if !strings.Contains(msgSource, "ci-semgrep configured") {
		t.Errorf("unexpected source response: %s", msgSource)
	}
}

func TestApplyScanSource_WithTrustRules(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)

	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["acme"]}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Application","metadata":{"name":"checkout-service","namespace":"acme"},"spec":{"name":"Checkout"}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")

	// 1. Valid TrustRule with both IDs
	validSource := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "ScanSource",
		"metadata": {"name": "gh-source", "namespace": "acme"},
		"spec": {
			"applicationRef": {"name": "checkout-service"},
			"scannerFamily": "semgrep",
			"type": "reportUpload",
			"trustRules": [
				{
					"issuer": "https://token.actions.githubusercontent.com",
					"provider": "github",
					"repositoryId": "123456",
					"repositoryOwnerId": "654321",
					"repository": "acme/repo"
				}
			]
		}
	}`)
	msg, err := applier.ApplyDocument(ctx, validSource)
	if err != nil {
		t.Fatalf("apply valid scan source with trust rules failed: %v", err)
	}
	if !strings.Contains(msg, "gh-source configured") {
		t.Fatalf("unexpected message: %s", msg)
	}

	rules, err := store.ListTrustRules(ctx, tn.ID)
	if err != nil || len(rules) != 1 {
		t.Fatalf("expected 1 stored trust rule, got %d (err: %v)", len(rules), err)
	}
	if rules[0].Rule.RepositoryID != "123456" || rules[0].Rule.RepositoryOwnerID != "654321" {
		t.Fatalf("unexpected stored rule: %+v", rules[0].Rule)
	}

	// 2. Invalid TrustRule missing repositoryOwnerId is rejected
	invalidSource := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "ScanSource",
		"metadata": {"name": "gh-invalid", "namespace": "acme"},
		"spec": {
			"applicationRef": {"name": "checkout-service"},
			"scannerFamily": "semgrep",
			"type": "reportUpload",
			"trustRules": [
				{
					"issuer": "https://token.actions.githubusercontent.com",
					"provider": "github",
					"repositoryId": "123456"
				}
			]
		}
	}`)
	_, err = applier.ApplyDocument(ctx, invalidSource)
	if err == nil {
		t.Fatal("expected error for trust rule missing repositoryOwnerId, got nil")
	}
	if !strings.Contains(err.Error(), "both repositoryId and repositoryOwnerId") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestApplySLAPolicy(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["team-a"]}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")

	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"SLAPolicy","metadata":{"name":"default","namespace":"team-a"},"spec":{"caps":{"maxDays":30}}}`)); err != nil {
		t.Fatalf("a valid policy: %v", err)
	}
	if p, ok := store.SLAPolicy(tn.ID, "team-a", "default"); !ok || p.Error != "" {
		t.Fatalf("stored: %+v %v", p, ok)
	}

	// An invalid one is stored with its reason, and the command fails so a pipeline notices.
	_, err := applier.ApplyDocument(ctx, []byte(`{"kind":"SLAPolicy","metadata":{"name":"default","namespace":"team-a"},"spec":{"startFrom":"verified"}}`))
	if err == nil || !strings.Contains(err.Error(), "not supported yet") {
		t.Fatalf("an invalid policy must fail with its reason, got %v", err)
	}
	if p, _ := store.SLAPolicy(tn.ID, "team-a", "default"); p.Error == "" {
		t.Fatal("the reason must be stored")
	}

	// No tenant owns the namespace.
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"SLAPolicy","metadata":{"name":"x","namespace":"nobody"},"spec":{}}`)); err == nil || !strings.Contains(err.Error(), "TenantNotFound") {
		t.Fatalf("no tenant: %v", err)
	}
}

func TestApplyIdentityProvider(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)

	// Create tenant
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["acme-ns"]}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")

	// Apply IdentityProvider
	idpYAML := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "IdentityProvider",
		"metadata": {
			"name": "okta-corp",
			"namespace": "acme-ns"
		},
		"spec": {
			"displayName": "Okta Corporate",
			"type": "oidc",
			"login": {
				"emailDomains": ["acme.org"]
			},
			"oidc": {
				"issuer": "https://auth.acme.org",
				"clientId": "client-id-xyz"
			}
		}
	}`)
	msg, err := applier.ApplyDocument(ctx, idpYAML)
	if err != nil {
		t.Fatalf("failed to apply identity provider: %v", err)
	}
	if !strings.Contains(msg, "identityprovider.rampart.aspm.dev/okta-corp configured") {
		t.Errorf("unexpected idp response: %s", msg)
	}

	saved, err := store.GetIdentityProvider(ctx, &tn.ID, "okta-corp")
	if err != nil || saved == nil {
		t.Fatalf("idp not found in store: %v", err)
	}
	if saved.DisplayName != "Okta Corporate" || saved.Spec.OIDC.Issuer != "https://auth.acme.org" {
		t.Errorf("mismatched idp fields: %+v", saved)
	}

	// Apply ClusterIdentityProvider
	clusterIdpYAML := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "ClusterIdentityProvider",
		"metadata": {
			"name": "cluster-github"
		},
		"spec": {
			"displayName": "GitHub Enterprise",
			"type": "oidc",
			"allowedTenants": ["acme"],
			"oidc": {
				"issuer": "https://github.com/login/oauth",
				"clientId": "gh-client-id"
			}
		}
	}`)
	msgCluster, err := applier.ApplyDocument(ctx, clusterIdpYAML)
	if err != nil {
		t.Fatalf("failed to apply cluster identity provider: %v", err)
	}
	if !strings.Contains(msgCluster, "clusteridentityprovider.rampart.aspm.dev/cluster-github configured") {
		t.Errorf("unexpected cluster idp response: %s", msgCluster)
	}

	savedCluster, err := store.GetIdentityProvider(ctx, nil, "cluster-github")
	if err != nil || savedCluster == nil {
		t.Fatalf("cluster idp not found in store: %v", err)
	}
	if !savedCluster.IsTenantAllowed("acme") {
		t.Errorf("acme tenant should be allowed")
	}
}

func TestApplyIdentityProvider_PreservesApprovedDomains(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)

	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["acme-ns"]}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")

	// 1. Initial apply
	initialYAML := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "IdentityProvider",
		"metadata": {"name": "okta", "namespace": "acme-ns"},
		"spec": {
			"type": "oidc",
			"login": {"emailDomains": ["acme.org"]},
			"oidc": {"issuer": "https://auth.acme.org", "clientId": "id1"}
		}
	}`)
	if _, err := applier.ApplyDocument(ctx, initialYAML); err != nil {
		t.Fatal(err)
	}

	// 2. Approve acme.org domain
	idp, err := store.GetIdentityProvider(ctx, &tn.ID, "okta")
	if err != nil || idp == nil {
		t.Fatal(err)
	}
	if err := idp.ApproveDomain("acme.org", time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	_ = store.SaveIdentityProvider(ctx, &tn.ID, *idp)

	// 3. Re-apply with additional domain "subsidiary.com"
	updateYAML := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "IdentityProvider",
		"metadata": {"name": "okta", "namespace": "acme-ns"},
		"spec": {
			"displayName": "Okta v2",
			"type": "oidc",
			"login": {"emailDomains": ["acme.org", "subsidiary.com"]},
			"oidc": {"issuer": "https://auth.acme.org", "clientId": "id1"}
		}
	}`)
	if _, err := applier.ApplyDocument(ctx, updateYAML); err != nil {
		t.Fatal(err)
	}

	// 4. Verify acme.org is still approved, and subsidiary.com is unapproved
	updated, err := store.GetIdentityProvider(ctx, &tn.ID, "okta")
	if err != nil || updated == nil {
		t.Fatal(err)
	}
	if updated.DisplayName != "Okta v2" {
		t.Errorf("expected updated display name, got %s", updated.DisplayName)
	}
	if len(updated.Status.Domains) != 2 {
		t.Fatalf("expected 2 domains, got %+v", updated.Status.Domains)
	}
	for _, d := range updated.Status.Domains {
		if d.Domain == "acme.org" && !d.Approved {
			t.Errorf("acme.org approval must NOT be overwritten on re-apply (D27)")
		}
		if d.Domain == "subsidiary.com" && d.Approved {
			t.Errorf("new domain subsidiary.com must start as unapproved")
		}
	}
}

func TestApply_Connector(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)

	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["acme-ns"]}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")

	// 1. Apply ExternalTracker connector
	extYAML := []byte(`{
		"apiVersion": "rampart.aspm.dev/v1alpha1",
		"kind": "Connector",
		"metadata": {"name": "jira-sec", "namespace": "acme-ns"},
		"spec": {
			"type": "externalTracker",
			"externalTracker": {
				"trackerRef": {"scope": "cluster", "name": "jira-tracker"},
				"defaultProject": "SEC"
			}
		}
	}`)
	msg, err := applier.ApplyDocument(ctx, extYAML)
	if err != nil {
		t.Fatalf("unexpected error applying connector: %v", err)
	}
	if !strings.Contains(msg, "connector.rampart.aspm.dev/jira-sec configured") {
		t.Errorf("unexpected success message: %s", msg)
	}

	conn, err := store.GetConnector(ctx, tn.ID, "jira-sec")
	if err != nil || conn == nil {
		t.Fatalf("expected connector in store, got err: %v, conn: %v", err, conn)
	}
	if conn.Type != domain.ConnectorTypeExternalTracker || conn.Spec.ExternalTracker.DefaultProject != "SEC" {
		t.Errorf("unexpected connector in store: %+v", conn)
	}
	if conn.Status.WebhookURL != "" || conn.ID == uuid.Nil {
		t.Errorf("unexpected webhook URL %q or missing id %s", conn.Status.WebhookURL, conn.ID)
	}
}

// D224: a setting of ingestionPolicy that cannot be applied is refused, and so is a spec that cannot be read. The error of
// reading it was ignored, so closeOldFindings: "no" was the same as not saying anything.
func TestApplyScanSource_RefusesAPolicyThatWouldDoNothing(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["acme"]}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Application","metadata":{"name":"checkout-service","namespace":"acme"},"spec":{"name":"Checkout"}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")
	src := func(policy string) []byte {
		return []byte(`{"kind":"ScanSource","metadata":{"name":"ci","namespace":"acme"},"spec":{"ingestionPolicy":` + policy + `}}`)
	}
	if _, err := applier.ApplyDocument(ctx, src(`{"closeOldFindings":false,"doNotReactivate":true,"fieldMerge":"keep","minimumSeverity":"high","closeScope":"asset","maxReportBytes":1000,"acceptedFormats":["sarif"]}`)); err != nil {
		t.Fatal(err)
	}
	for want, policy := range map[string]string{
		"minimumSeverity":              `{"minimumSeverity":"severe"}`,
		"application is not supported": `{"closeScope":"application"}`,
		"fieldMerge":                   `{"fieldMerge":"merge"}`,
		"maxReportBytes":               `{"maxReportBytes":0}`,
		"acceptedFormats":              `{"acceptedFormats":[""]}`,
		"invalid ScanSource spec":      `{"closeOldFindings":"no"}`,
	} {
		if _, err := applier.ApplyDocument(ctx, src(policy)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error with %q", policy, err, want)
		}
	}
	if p := store.ScanSourcePolicy(tn.ID, "ci"); p == nil || p.ClosesOldFindings() || p.Merge() != "keep" {
		t.Errorf("a refused change leaves the last valid policy in force: %+v", p)
	}
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":"acme"}}`)); err == nil || !strings.Contains(err.Error(), "invalid Tenant spec") {
		t.Errorf("a tenant's spec that cannot be read is refused: %v", err)
	}
	// No spec at all is still a source, or a tenant, with the defaults.
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"bare"}}`)); err != nil {
		t.Errorf("a tenant without a spec: %v", err)
	}
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"ScanSource","metadata":{"name":"bare","namespace":"acme"}}`)); err != nil {
		t.Errorf("a source without a spec: %v", err)
	}
}

// docs/04: a ScanSource lists trackedRefs beside ingestionPolicy. It was in the design and nowhere in the code, so every
// branch but main, master and release/* was ephemeral and its findings and SBOM never reached the inventory.
func TestApplyScanSource_TrackedRefs(t *testing.T) {
	ctx := context.Background()
	store := apply.NewMemoryConfigStore()
	applier := apply.NewApplier(store)
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["acme"]}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Application","metadata":{"name":"checkout-service","namespace":"acme"},"spec":{"name":"Checkout"}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := store.GetTenantBySlug(ctx, "acme")
	src := func(spec string) []byte {
		return []byte(`{"kind":"ScanSource","metadata":{"name":"ci","namespace":"acme"},"spec":` + spec + `}`)
	}

	// Beside ingestionPolicy, and it keeps the rest of the policy.
	if _, err := applier.ApplyDocument(ctx, src(`{"scannerFamily":"semgrep","trackedRefs":["main","develop","staging","release/*"],"ingestionPolicy":{"minimumSeverity":"low"}}`)); err != nil {
		t.Fatal(err)
	}
	p := store.ScanSourcePolicy(tn.ID, "ci")
	if p == nil || strings.Join(p.TrackedRefs, ",") != "main,develop,staging,release/*" || p.MinimumSeverity != "low" {
		t.Fatalf("trackedRefs must be stored with the policy, and the policy kept: %+v", p)
	}
	// Alone, with no ingestionPolicy.
	if _, err := applier.ApplyDocument(ctx, src(`{"scannerFamily":"semgrep","trackedRefs":["*"]}`)); err != nil {
		t.Fatal(err)
	}
	if p := store.ScanSourcePolicy(tn.ID, "ci"); p == nil || len(p.TrackedRefs) != 1 || p.TrackedRefs[0] != "*" {
		t.Fatalf("trackedRefs alone: %+v", p)
	}
	// A list that cannot mean what the author meant is refused, and names the field.
	for name, refs := range map[string]string{
		"empty name":        `[""]`,
		"a space":           `["my branch"]`,
		"a middle wildcard": `["re*lease"]`,
		"too many":          `[` + strings.TrimSuffix(strings.Repeat(`"b",`, 51), ",") + `]`,
	} {
		if _, err := applier.ApplyDocument(ctx, src(`{"scannerFamily":"semgrep","trackedRefs":`+refs+`}`)); err == nil || !strings.Contains(err.Error(), "trackedRefs") {
			t.Errorf("%s: must be refused, naming trackedRefs: %v", name, err)
		}
	}
}

type recordingScanSourceStore struct {
	*apply.MemoryConfigStore
	saved *domain.ScanSource
}

func (r *recordingScanSourceStore) SaveScanSourceRecord(ctx context.Context, src *domain.ScanSource) (uuid.UUID, error) {
	cp := *src
	r.saved = &cp
	return r.MemoryConfigStore.SaveScanSourceRecord(ctx, src)
}

func TestApplyScanSource_ApplicationRefResolution(t *testing.T) {
	ctx := context.Background()
	base := apply.NewMemoryConfigStore()
	rec := &recordingScanSourceStore{MemoryConfigStore: base}
	applier := apply.NewApplier(rec)

	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Tenant","metadata":{"name":"acme"},"spec":{"namespaces":["acme"]}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Application","metadata":{"name":"checkout","namespace":"acme"},"spec":{"name":"Checkout","type":"repo","repository":"https://github.com/acme/shared","branch":"main"}}`)); err != nil {
		t.Fatal(err)
	}
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"Application","metadata":{"name":"billing","namespace":"acme"},"spec":{"name":"Billing","type":"repo","repository":"https://github.com/acme/shared","branch":"main"}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := base.GetTenantBySlug(ctx, "acme")
	wantApp, err := base.FindApplicationByRef(ctx, tn.ID, domain.ApplicationRef{Name: "checkout"})
	if err != nil || wantApp == nil {
		t.Fatalf("find checkout: %v %v", wantApp, err)
	}

	// Reference-only ScanSource (no type, no categories) must validate, resolve, and persist ApplicationID.
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"ScanSource","metadata":{"name":"ref-only","namespace":"acme"},"spec":{"applicationRef":{"name":"checkout"}}}`)); err != nil {
		t.Fatalf("ref-only apply failed: %v", err)
	}
	if rec.saved == nil || rec.saved.ApplicationID != wantApp.ID {
		t.Fatalf("expected ApplicationID=%s, got %+v", wantApp.ID, rec.saved)
	}

	// Missing applicationRef must be rejected.
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"ScanSource","metadata":{"name":"missing-ref","namespace":"acme"},"spec":{"applicationRef":{"name":"does-not-exist"}}}`)); err == nil {
		t.Fatal("expected error for missing applicationRef")
	}

	// Ambiguous applicationRef must be rejected.
	if _, err := applier.ApplyDocument(ctx, []byte(`{"kind":"ScanSource","metadata":{"name":"ambig-ref","namespace":"acme"},"spec":{"applicationRef":{"repository":"https://github.com/acme/shared"}}}`)); !errors.Is(err, domain.ErrAmbiguousApplicationRef) {
		t.Fatalf("expected ErrAmbiguousApplicationRef error, got %v", err)
	}
}

// An approval of a version before D294 stays listed as one to give again, and lets nobody in, however often the same file is applied.
func TestApplyDocument_AnApprovalOfAnEarlierVersion(t *testing.T) {
	ctx := context.Background()
	st := apply.NewMemoryConfigStore()
	a := apply.NewApplier(st)
	if _, err := a.ApplyDocument(ctx, []byte(`{"apiVersion":"rampart.aspm.dev/v1alpha1","kind":"Tenant","metadata":{"name":"acme"},"spec":{"displayName":"Acme","namespaces":["acme-ns"]}}`)); err != nil {
		t.Fatal(err)
	}
	tn, _ := st.GetTenantBySlug(ctx, "acme")
	doc := func(issuer string) []byte {
		return []byte(`{"apiVersion":"rampart.aspm.dev/v1alpha1","kind":"IdentityProvider","metadata":{"name":"okta","namespace":"acme-ns"},"spec":{"type":"oidc",` +
			`"login":{"emailDomains":["acme.org"]},"oidc":{"issuer":"` + issuer + `","clientId":"id1"}}}`)
	}
	read := func() *domain.IdentityProvider {
		t.Helper()
		idp, err := st.GetIdentityProvider(ctx, &tn.ID, "okta")
		if err != nil || idp == nil {
			t.Fatal(err)
		}
		return idp
	}
	if _, err := a.ApplyDocument(ctx, doc("https://one.example")); err != nil {
		t.Fatal(err)
	}
	idp := read()
	idp.Status.Domains = []domain.DomainClaimStatus{{Domain: "acme.org", Approved: true}}
	_ = st.SaveIdentityProvider(ctx, &tn.ID, *idp)
	for range 2 {
		if _, err := a.ApplyDocument(ctx, doc("https://one.example")); err != nil {
			t.Fatal(err)
		}
		if got := read(); got.IsDomainApproved("acme.org") || len(got.NeedsReapproval()) != 1 {
			t.Fatalf("%+v", got.Status.Domains)
		}
	}
	if _, err := a.ApplyDocument(ctx, doc("https://two.example")); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.IsDomainApproved("acme.org") || len(got.NeedsReapproval()) != 0 {
		t.Errorf("another issuer: %+v", got.Status.Domains)
	}
}
