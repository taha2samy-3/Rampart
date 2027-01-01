package apply

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"rampart/internal/automation"
	"rampart/internal/componentpolicy"
	"rampart/internal/integrations/declarative"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"gopkg.in/yaml.v3"
	"rampart/internal/compliance"
	"rampart/internal/crosstool"
	"rampart/internal/domain"
	"rampart/internal/exception"
	"rampart/internal/report"
	"rampart/internal/risk"
)

var (
	ErrUnsupportedKind = errors.New("apply: unsupported resource kind")
	ErrInvalidYAML     = errors.New("apply: invalid resource definition")
	// ErrNamespaceOwned is returned when a namespace is already listed by another Tenant (D20).
	ErrNamespaceOwned = errors.New("apply: namespace is owned by another tenant")
)

// ResourceHeader captures generic Kubernetes/Rampart CRD metadata.
type ResourceHeader struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec json.RawMessage `json:"spec"`
}

// ConfigStore abstracts storage of reconciled configuration entities.
type ConfigStore interface {
	SaveTenant(ctx context.Context, tenant domain.Tenant) error
	GetTenantBySlug(ctx context.Context, slug string) (*domain.Tenant, error)
	// SaveTenantInternalPackages replaces the internal package patterns of a tenant (Tenant.spec.internalPackages,
	// docs/54 W7). It is apart from SaveTenant so that a path that saves a tenant without the list (the default tenant at
	// start) cannot clear it.
	SaveTenantInternalPackages(ctx context.Context, tenantID uuid.UUID, patterns []string) error
	// SaveTenantQuotas replaces the quotas of a tenant (Tenant.spec.quotas, D233), apart from SaveTenant for the same reason.
	SaveTenantQuotas(ctx context.Context, tenantID uuid.UUID, q domain.TenantQuotas) error
	// ClaimNamespace binds a namespace to a tenant (D20). It fails with ErrNamespaceOwned when
	// another tenant already owns it.
	ClaimNamespace(ctx context.Context, tenantID uuid.UUID, namespace string) error
	// GetTenantByNamespace returns the tenant that owns the namespace, or nil (D20).
	GetTenantByNamespace(ctx context.Context, namespace string) (*domain.Tenant, error)
	SaveApplication(ctx context.Context, app domain.Application) error
	GetApplicationBySlug(ctx context.Context, tenantID uuid.UUID, slug string) (*domain.Application, error)
	FindApplicationByRef(ctx context.Context, tenantID uuid.UUID, ref domain.ApplicationRef) (*domain.Application, error)
	SaveScanSource(ctx context.Context, tenantID uuid.UUID, name string, scannerFamily string, policy *domain.IngestionPolicy) (uuid.UUID, error)
	SaveScanSourceRecord(ctx context.Context, src *domain.ScanSource) (uuid.UUID, error)
	// SaveSLAPolicy stores an SLAPolicy of a tenant. A spec that failed validation is stored with its error, so
	// the object's status can say why it is not applied (docs/16 D41).
	SaveSLAPolicy(ctx context.Context, tenantID uuid.UUID, p PolicyObject) error
	// SaveRiskPolicy stores a RiskPolicy of a tenant the same way (D62).
	SaveRiskPolicy(ctx context.Context, tenantID uuid.UUID, p PolicyObject) error
	// SaveClusterPolicy stores a ClusterRiskPolicy (kind "risk") or ClusterSLAPolicy (kind "sla") (D62).
	SaveClusterPolicy(ctx context.Context, kind string, p PolicyObject) error
	// SaveTenantPolicy stores a tenant policy object of any kind ("sla", "risk", "compliance"), with the rule of
	// SaveSLAPolicy: an invalid spec is kept with its reason and the last valid one stays in force (D41, D102).
	SaveTenantPolicy(ctx context.Context, tenantID uuid.UUID, kind string, p PolicyObject) error
	// SaveIdentityProvider stores a tenant-scoped or cluster-scoped (tenantID == nil) IdentityProvider (D8, D27, D64).
	SaveIdentityProvider(ctx context.Context, tenantID *uuid.UUID, idp domain.IdentityProvider) error
	GetIdentityProvider(ctx context.Context, tenantID *uuid.UUID, name string) (*domain.IdentityProvider, error)
	DeleteIdentityProvider(ctx context.Context, tenantID *uuid.UUID, name string) error
	SaveConnector(ctx context.Context, tenantID uuid.UUID, conn domain.Connector) error
	GetConnector(ctx context.Context, tenantID uuid.UUID, name string) (*domain.Connector, error)
	DeleteConnector(ctx context.Context, tenantID uuid.UUID, name string) error
	UpdateConnectorStatus(ctx context.Context, tenantID uuid.UUID, name string, status domain.ConnectorStatus) error
	Finalizer
}

// Finalizer is what deleting a custom resource asks of the store (docs/16 D21, D49). Every method can be called
// again after a failure: the operator retries a finalizer until it succeeds.
type Finalizer interface {
	// OrphanApplication keeps the application and its findings and marks it as no longer managed by a resource.
	OrphanApplication(ctx context.Context, tenantID uuid.UUID, slug string) error
	// DisableScanSource disables the source, revokes the tokens bound to it and removes its secret material.
	// History is kept. It returns how many tokens it revoked.
	DisableScanSource(ctx context.Context, tenantID uuid.UUID, name string) (int, error)
	// DeleteSLAPolicy removes the policy; the due dates of the tenant are recomputed against what is left.
	DeleteSLAPolicy(ctx context.Context, tenantID uuid.UUID, namespace, name string) error
	// DeleteRiskPolicy removes the policy; the tenant is re-scored against what is left.
	DeleteRiskPolicy(ctx context.Context, tenantID uuid.UUID, namespace, name string) error
	// DeleteClusterPolicy removes a cluster policy; every tenant is re-scored against what is left.
	DeleteClusterPolicy(ctx context.Context, kind, name string) error
	// DeleteTenantPolicy removes a tenant policy object of any kind (D102).
	DeleteTenantPolicy(ctx context.Context, tenantID uuid.UUID, kind, namespace, name string) error
	// TenantHasData says whether the tenant has applications, assets, findings or ingest runs.
	TenantHasData(ctx context.Context, tenantID uuid.UUID) (bool, error)
	// PurgeTenant deletes the tenant and everything that belongs to it.
	PurgeTenant(ctx context.Context, tenantID uuid.UUID) error
}

// ValidateFramework checks a ComplianceFramework or ClusterComplianceFramework (D102): the spec must parse, and its
// name must not be the id of a built-in framework, which it would otherwise shadow.
func ValidateFramework(name string, spec []byte) error {
	if _, builtIn := compliance.Get(name); builtIn {
		return fmt.Errorf("%w: the name %q is the id of a built-in framework; choose another name", compliance.ErrInvalidFramework, name)
	}
	_, err := compliance.ParseFrameworkSpec(spec)
	return err
}

// ValidateParser checks a ClusterParser resource spec (docs/29). Its name may not start with sbom-: that is how a
// ClusterSBOMParser is named, and the two are kept in one table.
func ValidateParser(name string, spec []byte) error {
	if strings.HasPrefix(name, domain.SBOMParserNamePrefix) {
		return fmt.Errorf("%w: name %q: names starting with %q are for ClusterSBOMParser, which reads an SBOM format", declarative.ErrInvalid, name, domain.SBOMParserNamePrefix)
	}
	return declarative.ValidateParserSpec(name, spec)
}

// ValidateTenantParser checks a namespaced Parser: the same, and only a runtime a tenant may use (docs/34 F14).
func ValidateTenantParser(name string, spec []byte) error {
	return declarative.ValidateTenantParserSpec(name, spec)
}

// PolicyObject is a policy as the control plane hands it to the store.
type PolicyObject struct {
	Namespace  string
	Name       string
	Spec       []byte
	Generation int64
	// Error is why the spec was refused; empty when it is valid.
	Error string
}

// Applier turns declarative resources into active configuration (normative D3).
type Applier struct {
	store ConfigStore
}

// NewApplier creates a new config applier.
func NewApplier(store ConfigStore) *Applier {
	return &Applier{store: store}
}

// ApplyDocument parses and reconciles a single JSON/YAML resource definition.
func (a *Applier) ApplyDocument(ctx context.Context, raw []byte) (string, error) {
	var generic map[string]any
	if err := yaml.Unmarshal(raw, &generic); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidYAML, err)
	}

	jsonBytes, err := json.Marshal(generic)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidYAML, err)
	}

	var header ResourceHeader
	if err := json.Unmarshal(jsonBytes, &header); err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalidYAML, err)
	}

	if header.Metadata.Name == "" {
		return "", fmt.Errorf("%w: metadata.name is required", ErrInvalidYAML)
	}

	lk := strings.ToLower(header.Kind)
	switch lk {
	case "tenant":
		var spec struct {
			DisplayName      string              `json:"displayName"`
			Namespaces       []string            `json:"namespaces"`
			InternalPackages []string            `json:"internalPackages"`
			Quotas           domain.TenantQuotas `json:"quotas"`
		}
		if len(header.Spec) > 0 {
			if err := json.Unmarshal(header.Spec, &spec); err != nil {
				return "", fmt.Errorf("apply: invalid Tenant spec: %w", err)
			}
		}
		if err := domain.ValidateInternalPackages(spec.InternalPackages); err != nil {
			return "", fmt.Errorf("apply: tenant %q: %w", header.Metadata.Name, err)
		}
		if err := spec.Quotas.Validate(); err != nil {
			return "", fmt.Errorf("apply: tenant %q: %w", header.Metadata.Name, err)
		}
		displayName := spec.DisplayName
		if displayName == "" {
			displayName = header.Metadata.Name
		}

		// Check if tenant exists
		existing, _ := a.store.GetTenantBySlug(ctx, header.Metadata.Name)
		tenantID := domain.NewID()
		if existing != nil {
			tenantID = existing.ID
		}

		t := domain.Tenant{
			ID:           tenantID,
			Slug:         header.Metadata.Name,
			DisplayName:  displayName,
			K8sNamespace: header.Metadata.Namespace,
			CreatedAt:    time.Now().UTC(),
		}
		if err := a.store.SaveTenant(ctx, t); err != nil {
			return "", err
		}
		if err := a.store.SaveTenantInternalPackages(ctx, t.ID, spec.InternalPackages); err != nil {
			return "", err
		}
		if err := a.store.SaveTenantQuotas(ctx, t.ID, spec.Quotas); err != nil {
			return "", err
		}
		if syncer, ok := a.store.(interface {
			SyncTenantNamespaces(ctx context.Context, tenantID uuid.UUID, namespaces []string) error
		}); ok {
			if err := syncer.SyncTenantNamespaces(ctx, t.ID, spec.Namespaces); err != nil {
				return "", fmt.Errorf("apply: tenant %q cannot sync namespaces: %w", t.Slug, err)
			}
		} else {
			for _, ns := range spec.Namespaces {
				if err := a.store.ClaimNamespace(ctx, t.ID, ns); err != nil {
					return "", fmt.Errorf("apply: tenant %q cannot claim namespace %q: %w", t.Slug, ns, err)
				}
			}
		}
		return fmt.Sprintf("tenant.rampart.aspm.dev/%s configured", t.Slug), nil

	case "slapolicy":
		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		obj := PolicyObject{Namespace: namespace, Name: header.Metadata.Name, Spec: header.Spec}
		if _, err := risk.ParseSLAPolicy(header.Spec); err != nil {
			obj.Error = err.Error()
		}
		if err := a.store.SaveSLAPolicy(ctx, tenant.ID, obj); err != nil {
			return "", err
		}
		if obj.Error != "" {
			return "", fmt.Errorf("apply: slapolicy %q was stored but is not applied: %s", header.Metadata.Name, obj.Error)
		}
		return fmt.Sprintf("slapolicy.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "riskpolicy":
		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		obj := PolicyObject{Namespace: namespace, Name: header.Metadata.Name, Spec: header.Spec}
		if _, err := risk.ParseRiskPolicySpec(header.Spec); err != nil {
			obj.Error = err.Error()
		}
		if err := a.store.SaveRiskPolicy(ctx, tenant.ID, obj); err != nil {
			return "", err
		}
		if obj.Error != "" {
			return "", fmt.Errorf("apply: riskpolicy %q was stored but is not applied: %s", header.Metadata.Name, obj.Error)
		}
		return fmt.Sprintf("riskpolicy.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "complianceframework":
		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		obj := PolicyObject{Namespace: namespace, Name: header.Metadata.Name, Spec: header.Spec}
		if err := ValidateFramework(header.Metadata.Name, header.Spec); err != nil {
			obj.Error = err.Error()
		}
		if err := a.store.SaveTenantPolicy(ctx, tenant.ID, "compliance", obj); err != nil {
			return "", err
		}
		if obj.Error != "" {
			return "", fmt.Errorf("apply: complianceframework %q was stored but is not applied: %s", header.Metadata.Name, obj.Error)
		}
		return fmt.Sprintf("complianceframework.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "parser":
		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		obj := PolicyObject{Namespace: namespace, Name: header.Metadata.Name, Spec: header.Spec}
		if err := ValidateTenantParser(header.Metadata.Name, header.Spec); err != nil {
			obj.Error = err.Error()
		}
		if err := a.store.SaveTenantPolicy(ctx, tenant.ID, "parser", obj); err != nil {
			return "", err
		}
		if obj.Error != "" {
			return "", fmt.Errorf("apply: parser %q was stored but is not applied: %s", header.Metadata.Name, obj.Error)
		}
		return fmt.Sprintf("parser.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "licensegroup", "packageregistry", "componentpolicy", "automationpolicy", "deduppolicy", "scheduledreport", "retentionpolicy", "exception", "customrole", "reportingest", "accessbinding": // D158, D161, D163, A3, D213
		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		var kind string
		var parse func([]byte) error
		switch lk {
		case "packageregistry":
			kind, parse = domain.PackageRegistryKind, func(b []byte) error { _, err := domain.ParseAppliedPackageRegistrySpec(b); return err }
		case "automationpolicy": // D228
			kind, parse = automation.Kind, func(b []byte) error { _, err := automation.Parse(b); return err }
		case "deduppolicy": // D237
			kind, parse = crosstool.Kind, func(b []byte) error { _, err := crosstool.Parse(b); return err }
		case "scheduledreport": // D241
			kind, parse = report.Kind, func(b []byte) error { _, err := report.Parse(b); return err }
		case "retentionpolicy": // D244
			kind, parse = domain.RetentionPolicyKind, func(b []byte) error { _, err := domain.ParseRetentionSpec(b, false); return err }
		case "customrole": // D234
			kind, parse = domain.CustomRoleKind, func(b []byte) error { _, err := domain.ParseCustomRoleSpec(b); return err }
		case "exception": // D231
			kind, parse = exception.Kind, func(b []byte) error { _, err := exception.Parse(b); return err }
		case "componentpolicy":
			kind, parse = componentpolicy.Kind, func(b []byte) error { _, err := componentpolicy.Parse(b); return err }
		case "accessbinding":
			kind, parse = domain.AccessBindingKind, func(b []byte) error { _, err := domain.ParseAccessBindingSpec(b); return err }
		case "reportingest":
			kind, parse = domain.ReportIngestKind, func(b []byte) error { _, err := domain.ParseReportIngestSpec(b); return err }
		default:
			kind, parse = domain.LicenseGroupKind, func(b []byte) error { _, err := domain.ParseLicenseGroupSpec(b); return err }
		}
		obj := PolicyObject{Namespace: namespace, Name: header.Metadata.Name, Spec: header.Spec}
		if err := parse(header.Spec); err != nil {
			obj.Error = err.Error()
		}
		if err := a.store.SaveTenantPolicy(ctx, tenant.ID, kind, obj); err != nil {
			return "", err
		}
		if obj.Error != "" {
			return "", fmt.Errorf("apply: %s %q was stored but is not applied: %s", lk, header.Metadata.Name, obj.Error)
		}
		if err := RetireAppliedBindings(ctx, a.store, kind, tenant.ID, header.Spec); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s.rampart.aspm.dev/%s configured", lk, header.Metadata.Name), nil

	case "externalanalyzer", "sbomanalyzer", "externaltracker": // D143: one tenant's analyzer or tracker container
		namespace := defaultNamespace(header.Metadata.Namespace)
		// A namespaced analyzer or tracker may name a Service only in its own namespace (docs/51 step 1.4).
		kind, parse := domain.AnalyzerKindExternal, func(b []byte) error { _, err := domain.ParseTenantExternalAnalyzerSpec(b, namespace); return err }
		if lk == "sbomanalyzer" {
			kind, parse = domain.AnalyzerKindSBOM, func(b []byte) error { _, err := domain.ParseSBOMAnalyzerSpec(b); return err }
		}
		if lk == "externaltracker" {
			kind, parse = domain.TrackerKindExternal, func(b []byte) error { _, err := domain.ParseTenantExternalTrackerSpec(b, namespace); return err }
		}
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		obj := PolicyObject{Namespace: namespace, Name: header.Metadata.Name, Spec: header.Spec}
		if err := parse(header.Spec); err != nil {
			obj.Error = err.Error()
		}
		if err := a.store.SaveTenantPolicy(ctx, tenant.ID, kind, obj); err != nil {
			return "", err
		}
		if obj.Error != "" {
			return "", fmt.Errorf("apply: %s %q was stored but is not applied: %s", lk, header.Metadata.Name, obj.Error)
		}
		return fmt.Sprintf("%s.rampart.aspm.dev/%s configured", lk, header.Metadata.Name), nil

	case "hierarchynode": // D244
		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		spec, err := domain.ParseHierarchyNodeSpec(header.Metadata.Name, header.Spec)
		if err != nil {
			return "", fmt.Errorf("apply: hierarchynode %q: %w", header.Metadata.Name, err)
		}
		hs, ok := a.store.(domain.HierarchyStore)
		if !ok {
			return "", fmt.Errorf("apply: store does not support HierarchyNode")
		}
		if _, err := hs.SaveHierarchyNode(ctx, tenant.ID, domain.HierarchyResource{Namespace: namespace, Name: header.Metadata.Name, Spec: *spec}); err != nil {
			return "", fmt.Errorf("apply: hierarchynode %q: %w", header.Metadata.Name, err)
		}
		return fmt.Sprintf("hierarchynode.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "tickettracker":
		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}
		spec, err := domain.ParseTicketTrackerSpec(header.Spec, namespace)
		if err != nil {
			return "", fmt.Errorf("apply: tickettracker %q: %w", header.Metadata.Name, err)
		}
		ts, ok := a.store.(domain.TicketTrackerStore)
		if !ok {
			return "", fmt.Errorf("apply: store does not support TicketTracker")
		}
		enabled := true
		if spec.Enabled != nil {
			enabled = *spec.Enabled
		}
		if err := ts.SaveTicketTracker(ctx, domain.TicketTracker{
			TenantID:  tenant.ID,
			Namespace: namespace,
			Name:      header.Metadata.Name,
			Enabled:   enabled,
			Spec:      spec,
		}); err != nil {
			return "", err
		}
		return fmt.Sprintf("tickettracker.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "clusterriskpolicy", "clusterslapolicy", "clusterfeedmirror", "clusterfeed", "clustercomplianceframework", "clusterparser", "clustersbomparser", "clusterexternalanalyzer", "clustersbomanalyzer", "clusterexternaltracker", "clusterlicensegroup", "clusteraccessbinding", "clusterpackageregistry", "clustercomponentpolicy", "clusterautomationpolicy", "clusterdeduppolicy", "clusterretentionpolicy", "clusterscansource":
		kind, parse := "risk", func(b []byte) error { _, err := risk.ParseRiskPolicySpec(b); return err }
		if lk == "clustercomplianceframework" { // D102: a framework every tenant sees
			name := header.Metadata.Name
			kind, parse = "compliance", func(b []byte) error { return ValidateFramework(name, b) }
		}
		if lk == "clusterparser" { // docs/29: cluster-wide report parser
			name := header.Metadata.Name
			kind, parse = "parser", func(b []byte) error { return ValidateParser(name, b) }
		}
		shape := func(b []byte) []byte { return b }
		if lk == "clustersbomparser" { // docs/29: cluster-wide SBOM reader, kept as the whole resource
			name := header.Metadata.Name
			kind, parse = "parser", func(b []byte) error { return domain.ValidateClusterSBOMParserSpec(name, b) }
			shape = func(b []byte) []byte { return domain.StoredSBOMParser(name, b) }
		}
		if lk == "clusterexternalanalyzer" { // D143: an analyzer every tenant may use
			kind, parse = domain.AnalyzerKindExternal, func(b []byte) error { _, err := domain.ParseExternalAnalyzerSpec(b, false); return err }
		}
		if lk == "clustersbomanalyzer" {
			kind, parse = domain.AnalyzerKindSBOM, func(b []byte) error { _, err := domain.ParseSBOMAnalyzerSpec(b); return err }
		}
		if lk == "clusterexternaltracker" {
			kind, parse = domain.TrackerKindExternal, func(b []byte) error { _, err := domain.ParseExternalTrackerSpec(b, false); return err }
		}
		if lk == "clusteraccessbinding" { // D213: a role on whole tenants
			kind, parse = domain.AccessBindingKind, func(b []byte) error { _, err := domain.ParseClusterAccessBindingSpec(b); return err }
		}
		if lk == "clusterlicensegroup" { // D158: a licence group every tenant sees
			kind, parse = domain.LicenseGroupKind, func(b []byte) error { _, err := domain.ParseLicenseGroupSpec(b); return err }
		}
		if lk == "clusterpackageregistry" {
			kind, parse = domain.PackageRegistryKind, func(b []byte) error { _, err := domain.ParseClusterPackageRegistrySpec(b); return err }
		}
		if lk == "clusterscansource" { // D236
			kind, parse = domain.ClusterScanSourceKind, func(b []byte) error { _, err := domain.ParseClusterScanSourceSpec(b); return err }
		}
		if lk == "clusterautomationpolicy" { // D228
			kind, parse = automation.Kind, func(b []byte) error { _, err := automation.Parse(b); return err }
		}
		if lk == "clusterretentionpolicy" { // D244
			kind, parse = domain.RetentionPolicyKind, func(b []byte) error { _, err := domain.ParseRetentionSpec(b, true); return err }
		}
		if lk == "clusterdeduppolicy" { // D237
			kind, parse = crosstool.Kind, func(b []byte) error { _, err := crosstool.Parse(b); return err }
		}
		if lk == "clustercomponentpolicy" {
			kind, parse = componentpolicy.Kind, func(b []byte) error { _, err := componentpolicy.Parse(b); return err }
		}
		if lk == "clusterslapolicy" {
			kind, parse = "sla", func(b []byte) error { _, err := risk.ParseSLAPolicy(b); return err }
		}
		if lk == "clusterfeedmirror" || lk == "clusterfeed" { // D86: where the feeds are read from; kept with the cluster-wide configuration
			kind, parse = "feeds", func(b []byte) error { _, err := domain.ParseFeedMirrorSpec(b); return err }
		}
		obj := PolicyObject{Name: header.Metadata.Name, Spec: shape(header.Spec)}
		if err := parse(header.Spec); err != nil {
			obj.Error = err.Error()
		}
		if err := a.store.SaveClusterPolicy(ctx, kind, obj); err != nil {
			return "", err
		}
		if obj.Error != "" {
			return "", fmt.Errorf("apply: %s %q was stored but is not applied: %s", lk, header.Metadata.Name, obj.Error)
		}
		if err := RetireAppliedBindings(ctx, a.store, kind, uuid.Nil, header.Spec); err != nil {
			return "", err
		}
		return fmt.Sprintf("%s.rampart.aspm.dev/%s configured", lk, header.Metadata.Name), nil

	case "application":
		var spec domain.ApplicationSpec
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return "", fmt.Errorf("apply: application %q: %w", header.Metadata.Name, err)
		}

		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}

		existing, _ := a.store.GetApplicationBySlug(ctx, tenant.ID, header.Metadata.Name)
		appID := domain.NewID()
		if existing != nil {
			appID = existing.ID
		}

		app, err := spec.ToApplication(appID, tenant.ID, header.Metadata.Name)
		if err != nil {
			return "", fmt.Errorf("apply: application %q: %w", header.Metadata.Name, err)
		}
		app.CreatedAt = time.Now().UTC()

		if err := a.store.SaveApplication(ctx, app); err != nil {
			return "", err
		}
		return fmt.Sprintf("application.rampart.aspm.dev/%s configured", app.Slug), nil

	case "scansource":
		var spec struct {
			ApplicationRef  domain.ApplicationRef   `json:"applicationRef"`
			ScannerFamily   string                  `json:"scannerFamily"`
			Type            string                  `json:"type"`
			Categories      []string                `json:"categories"`
			IngestionPolicy *domain.IngestionPolicy `json:"ingestionPolicy"`
			TrackedRefs     []string                `json:"trackedRefs"`
			TrustRules      []domain.TrustRule      `json:"trustRules"`
			Auth            domain.AuthSpec         `json:"auth"`
		}
		if len(header.Spec) > 0 { // a source without a spec takes the defaults; one that cannot be read is refused (D224)
			if err := json.Unmarshal(header.Spec, &spec); err != nil {
				return "", fmt.Errorf("apply: invalid ScanSource spec: %w", err)
			}
		}

		namespace := defaultNamespace(header.Metadata.Namespace)
		tenant, err := a.store.GetTenantByNamespace(ctx, namespace)
		if err != nil || tenant == nil {
			return "", fmt.Errorf("apply: no tenant owns namespace %q (TenantNotFound)", namespace)
		}

		if err := domain.ValidateTrackedRefs(spec.TrackedRefs); err != nil {
			return "", fmt.Errorf("apply: invalid %w", err)
		}
		spec.IngestionPolicy = domain.WithTrackedRefs(spec.IngestionPolicy, spec.TrackedRefs)
		if spec.IngestionPolicy != nil {
			if err := spec.IngestionPolicy.Validate(); err != nil {
				return "", fmt.Errorf("apply: invalid ingestionPolicy: %w", err)
			}
		}

		for _, tr := range spec.TrustRules {
			if err := tr.Validate(); err != nil {
				return "", fmt.Errorf("apply: invalid trustRule: %w", err)
			}
		}
		// The federations become trust rules here as in the operator (docs/51 step 1.3): one mapping, D55.
		rules := append([]domain.TrustRule(nil), spec.TrustRules...)
		for _, fed := range spec.Auth.AllFederations() {
			if err := fed.Validate(); err != nil {
				return "", fmt.Errorf("apply: invalid auth: %w", err)
			}
			rules = append(rules, fed.TrustRule())
		}

		hasRef := spec.ApplicationRef.Name != "" ||
			spec.ApplicationRef.Repository != "" ||
			(spec.ApplicationRef.Selector != nil && len(spec.ApplicationRef.Selector.MatchLabels) > 0)
		var appID uuid.UUID
		if hasRef {
			if err := spec.ApplicationRef.Validate(); err != nil {
				return "", fmt.Errorf("apply: invalid ScanSource: %w", err)
			}
			app, err := a.store.FindApplicationByRef(ctx, tenant.ID, spec.ApplicationRef)
			if err != nil {
				return "", fmt.Errorf("apply: resolving ScanSource applicationRef: %w", err)
			}
			if app == nil {
				return "", fmt.Errorf("apply: no matching application found for applicationRef in tenant %q", tenant.Slug)
			}
			appID = app.ID
		}

		var id uuid.UUID
		if len(spec.Categories) > 0 || strings.TrimSpace(spec.Type) != "" || hasRef {
			cats := spec.Categories
			if len(cats) == 0 {
				cats = []string{"all"}
			}
			src := &domain.ScanSource{
				TenantID:        tenant.ID,
				Name:            header.Metadata.Name,
				ApplicationID:   appID,
				ApplicationRef:  spec.ApplicationRef,
				ScannerFamily:   spec.ScannerFamily,
				Type:            spec.Type,
				Categories:      cats,
				IngestionPolicy: spec.IngestionPolicy,
				Auth:            spec.Auth,
			}
			for _, cat := range src.Categories {
				if cat != "all" && !domain.FindingCategory(cat).IsValid() {
					return "", fmt.Errorf("apply: invalid ScanSource category %q", cat)
				}
			}
			id, err = a.store.SaveScanSourceRecord(ctx, src)
		} else {
			id, err = a.store.SaveScanSource(ctx, tenant.ID, header.Metadata.Name, spec.ScannerFamily, spec.IngestionPolicy)
		}
		if err != nil {
			return "", err
		}

		// Replaced every time, with an empty list too, so a removed rule stops working.
		trSaver, ok := a.store.(interface {
			SaveTrustRules(ctx context.Context, tenantID, scanSourceID uuid.UUID, rules []domain.TrustRule) error
		})
		if !ok && len(rules) > 0 {
			return "", fmt.Errorf("apply: store does not support trust rules")
		}
		if ok {
			if err := trSaver.SaveTrustRules(ctx, tenant.ID, id, rules); err != nil {
				return "", fmt.Errorf("apply: failed to save trust rules: %w", err)
			}
		}
		return fmt.Sprintf("scansource.rampart.aspm.dev/%s configured (id=%s)", header.Metadata.Name, id), nil

	case "identityprovider":
		tenant, err := a.store.GetTenantByNamespace(ctx, header.Metadata.Namespace)
		if err != nil {
			return "", err
		}
		if tenant == nil {
			return "", fmt.Errorf("apply: no tenant lists namespace %q", header.Metadata.Namespace)
		}
		var spec domain.IdentityProviderSpec
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return "", fmt.Errorf("apply: invalid identityprovider spec: %w", err)
		}
		if spec.OIDC != nil && strings.TrimSpace(spec.OIDC.ClientSecret) != "" {
			return "", fmt.Errorf("apply: inline oidc.clientSecret is not allowed; use oidc.clientSecretRef with the operator")
		}
		displayName := spec.DisplayName
		if displayName == "" {
			displayName = header.Metadata.Name
		}
		idp := domain.IdentityProvider{
			TenantID:    &tenant.ID,
			Namespace:   header.Metadata.Namespace,
			Name:        header.Metadata.Name,
			DisplayName: displayName,
			Type:        spec.Type,
			Spec:        spec,
			Status: domain.IdentityProviderStatus{
				RedirectURI: fmt.Sprintf("/auth/oidc/%s/callback", header.Metadata.Name),
			},
		}
		if err := idp.Validate(); err != nil {
			return "", fmt.Errorf("apply: identityprovider validation failed: %w", err)
		}

		// Preserve existing domain approvals only when the trust configuration fingerprint matches (D27, H53).
		currentFP := idp.TrustFingerprint()
		existing, _ := a.store.GetIdentityProvider(ctx, &tenant.ID, header.Metadata.Name)
		existingApproved := make(map[string]domain.DomainClaimStatus)
		if existing != nil && existing.TrustFingerprint() == currentFP {
			for _, d := range existing.Status.Domains {
				clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d.Domain), "@"))
				// One from before approvals had a fingerprint is kept as it is: it lets nobody in, and `rampart admin approve-domain --list`
				// still names it as one to confirm (D294).
				if d.Approved && (d.TrustFingerprint == currentFP || d.TrustFingerprint == "") {
					existingApproved[clean] = d
				}
			}
		}

		for _, d := range spec.Login.EmailDomains {
			clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
			if prev, ok := existingApproved[clean]; ok {
				idp.Status.Domains = append(idp.Status.Domains, prev)
			} else {
				idp.Status.Domains = append(idp.Status.Domains, domain.DomainClaimStatus{
					Domain:   clean,
					Approved: false, // Requires platform admin approval per D27
				})
			}
		}
		if err := a.store.SaveIdentityProvider(ctx, &tenant.ID, idp); err != nil {
			return "", err
		}
		return fmt.Sprintf("identityprovider.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "clusteridentityprovider":
		var spec domain.IdentityProviderSpec
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return "", fmt.Errorf("apply: invalid clusteridentityprovider spec: %w", err)
		}
		if spec.OIDC != nil && strings.TrimSpace(spec.OIDC.ClientSecret) != "" {
			return "", fmt.Errorf("apply: inline oidc.clientSecret is not allowed; use oidc.clientSecretRef with the operator")
		}
		displayName := spec.DisplayName
		if displayName == "" {
			displayName = header.Metadata.Name
		}
		idp := domain.IdentityProvider{
			TenantID:    nil,
			Name:        header.Metadata.Name,
			DisplayName: displayName,
			Type:        spec.Type,
			Spec:        spec,
			Status: domain.IdentityProviderStatus{
				RedirectURI: fmt.Sprintf("/auth/oidc/%s/callback", header.Metadata.Name),
			},
		}
		if err := idp.Validate(); err != nil {
			return "", fmt.Errorf("apply: clusteridentityprovider validation failed: %w", err)
		}
		if err := a.store.SaveIdentityProvider(ctx, nil, idp); err != nil {
			return "", err
		}
		return fmt.Sprintf("clusteridentityprovider.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "connector":
		tenant, err := a.store.GetTenantByNamespace(ctx, header.Metadata.Namespace)
		if err != nil {
			return "", err
		}
		if tenant == nil {
			return "", fmt.Errorf("apply: no tenant lists namespace %q", header.Metadata.Namespace)
		}
		var spec domain.ConnectorSpec
		if err := json.Unmarshal(header.Spec, &spec); err != nil {
			return "", fmt.Errorf("apply: invalid connector spec: %w", err)
		}
		conn := domain.Connector{
			TenantID:  tenant.ID,
			Namespace: header.Metadata.Namespace,
			Name:      header.Metadata.Name,
			Type:      spec.Type,
			Spec:      spec,
		}
		if err := conn.Validate(); err != nil {
			return "", fmt.Errorf("apply: connector validation failed: %w", err)
		}

		// Preserve existing status/conditions and the row id if already present (the webhook URL names the id, D78)
		existing, _ := a.store.GetConnector(ctx, tenant.ID, header.Metadata.Name)
		if existing != nil {
			conn.ID = existing.ID
			conn.Status = existing.Status
		}
		if conn.ID == uuid.Nil {
			conn.ID = domain.NewID()
		}
		conn.Status.WebhookURL = domain.InboundWebhookPath(conn)

		if err := a.store.SaveConnector(ctx, tenant.ID, conn); err != nil {
			return "", err
		}
		return fmt.Sprintf("connector.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	case "integrationpackage":
		// D94: as the operator does; a package that does not validate is refused here instead of stored.
		tenant, err := a.store.GetTenantByNamespace(ctx, header.Metadata.Namespace)
		if err != nil {
			return "", err
		}
		if tenant == nil {
			return "", fmt.Errorf("apply: no tenant lists namespace %q", header.Metadata.Namespace)
		}
		spec, err := declarative.Parse(header.Spec)
		if err != nil {
			return "", fmt.Errorf("apply: %w", err)
		}
		if spec.Kind == "parser" && !declarative.TenantParserRuntimes[spec.Runtime] {
			return "", fmt.Errorf("apply: %w: runtime %q is for cluster-scoped parsers (ClusterParser), which the platform administrator installs; a tenant's IntegrationPackage parser uses mapping", declarative.ErrInvalid, spec.Runtime)
		}
		pkgs, ok := a.store.(domain.IntegrationPackages)
		if !ok {
			return "", fmt.Errorf("apply: the store does not keep integration packages")
		}
		if err := pkgs.SaveIntegrationPackage(ctx, domain.IntegrationPackageRecord{TenantID: tenant.ID, Name: header.Metadata.Name,
			Kind: spec.Kind, Runtime: spec.Runtime, Version: spec.Version, Spec: header.Spec}); err != nil {
			return "", err
		}
		return fmt.Sprintf("integrationpackage.rampart.aspm.dev/%s configured", header.Metadata.Name), nil

	default:
		return "", fmt.Errorf("%w: %s", ErrUnsupportedKind, header.Kind)
	}
}

// ApplyMultiDocument decodes and applies one or more YAML or JSON resource definitions in sequence.
func (a *Applier) ApplyMultiDocument(ctx context.Context, raw []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var list []json.RawMessage
		if err := json.Unmarshal(trimmed, &list); err == nil {
			var results []string
			for _, item := range list {
				res, err := a.ApplyDocument(ctx, item)
				if err != nil {
					return results, err
				}
				results = append(results, res)
			}
			return results, nil
		}
	}

	docs := bytes.Split(raw, []byte("\n---"))
	var results []string
	for _, doc := range docs {
		doc = bytes.TrimSpace(doc)
		if len(doc) == 0 {
			continue
		}
		res, err := a.ApplyDocument(ctx, doc)
		if err != nil {
			return results, err
		}
		results = append(results, res)
	}
	return results, nil
}

// defaultNamespace is the namespace of a resource applied without one (file mode).
func defaultNamespace(ns string) string {
	if ns == "" {
		return "default"
	}
	return ns
}

// RetireAppliedBindings removes the rows that "rampart apply" wrote before D213 for the subjects a binding resource now
// names: applied again, the resource alone says what they hold, so taking a subject out of it takes the role away. It does
// nothing for another kind, or for a store that has no such rows. tenantID is uuid.Nil for a ClusterAccessBinding.
func RetireAppliedBindings(ctx context.Context, st any, kind string, tenantID uuid.UUID, spec []byte) error {
	rows, ok := st.(interface {
		RetireAppliedBindings(ctx context.Context, tenantID uuid.UUID, subjects []string) error
	})
	if kind != domain.AccessBindingKind || !ok {
		return nil
	}
	var who struct {
		Subjects []domain.BindingSubject `json:"subjects"`
	}
	if err := json.Unmarshal(spec, &who); err != nil {
		return err
	}
	names := make([]string, 0, len(who.Subjects))
	for _, s := range who.Subjects {
		names = append(names, s.ID())
	}
	tenants := []uuid.UUID{tenantID}
	if tenantID == uuid.Nil {
		lister, ok := st.(interface {
			ListTenantIDs(ctx context.Context) ([]uuid.UUID, error)
		})
		if !ok {
			return nil
		}
		var err error
		if tenants, err = lister.ListTenantIDs(ctx); err != nil {
			return err
		}
	}
	for _, id := range tenants {
		if err := rows.RetireAppliedBindings(ctx, id, names); err != nil {
			return err
		}
	}
	return nil
}

// MemoryConfigStore provides an in-memory implementation of ConfigStore.
type MemoryConfigStore struct {
	domain.PackageMap  // installed IntegrationPackages (D94)
	mu                 sync.RWMutex
	orphaned           map[string]bool
	disabled           map[string]bool
	withData           map[uuid.UUID]bool
	purged             map[uuid.UUID]bool
	tenants            map[string]domain.Tenant
	applications       map[string]domain.Application
	scanSources        map[string]uuid.UUID
	scanSourcePolicies map[string]*domain.IngestionPolicy
	namespaces         map[string]uuid.UUID
	policies           map[string]PolicyObject
	idps               map[string]domain.IdentityProvider
	connectors         map[string]domain.Connector
	trustRules         map[uuid.UUID][]domain.TrustRuleRecord
	trackerEvents      map[string][]domain.TrackerEvent
	ticketTrackers     map[string]domain.TicketTracker
}

// NewMemoryConfigStore creates a new in-memory config store.
func NewMemoryConfigStore() *MemoryConfigStore {
	return &MemoryConfigStore{
		tenants:        make(map[string]domain.Tenant),
		applications:   make(map[string]domain.Application),
		scanSources:    make(map[string]uuid.UUID),
		namespaces:     make(map[string]uuid.UUID),
		policies:       make(map[string]PolicyObject),
		idps:           make(map[string]domain.IdentityProvider),
		connectors:     make(map[string]domain.Connector),
		trustRules:     make(map[uuid.UUID][]domain.TrustRuleRecord),
		trackerEvents:  make(map[string][]domain.TrackerEvent),
		ticketTrackers: make(map[string]domain.TicketTracker),
		orphaned:       make(map[string]bool),
		disabled:       make(map[string]bool),
		withData:       make(map[uuid.UUID]bool),
		purged:         make(map[uuid.UUID]bool),
	}
}

// OrphanApplication implements Finalizer.
func (m *MemoryConfigStore) OrphanApplication(ctx context.Context, tenantID uuid.UUID, slug string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.orphaned[tenantID.String()+":"+slug] = true
	return nil
}

// DisableScanSource implements Finalizer.
func (m *MemoryConfigStore) DisableScanSource(ctx context.Context, tenantID uuid.UUID, name string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.disabled[tenantID.String()+":"+name] = true
	return 0, nil
}

// DeleteSLAPolicy implements Finalizer.
func (m *MemoryConfigStore) DeleteSLAPolicy(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.policies, tenantID.String()+":"+namespace+":"+name)
	return nil
}

// DeleteRiskPolicy implements Finalizer.
func (m *MemoryConfigStore) DeleteRiskPolicy(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.policies, "risk:"+tenantID.String()+":"+namespace+":"+name)
	return nil
}

// DeleteIdentityProvider implements ConfigStore and Finalizer.
func (m *MemoryConfigStore) DeleteIdentityProvider(ctx context.Context, tenantID *uuid.UUID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := "cluster:" + name
	if tenantID != nil {
		key = "tenant:" + tenantID.String() + ":" + name
	}
	delete(m.idps, key)
	return nil
}

// SaveIdentityProvider implements ConfigStore.
func (m *MemoryConfigStore) SaveIdentityProvider(ctx context.Context, tenantID *uuid.UUID, idp domain.IdentityProvider) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := "cluster:" + idp.Name
	if tenantID != nil {
		key = "tenant:" + tenantID.String() + ":" + idp.Name
	}
	m.idps[key] = idp
	return nil
}

// GetIdentityProvider implements ConfigStore.
func (m *MemoryConfigStore) GetIdentityProvider(ctx context.Context, tenantID *uuid.UUID, name string) (*domain.IdentityProvider, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if tenantID != nil {
		if idp, ok := m.idps["tenant:"+tenantID.String()+":"+name]; ok {
			return &idp, nil
		}
	}
	if idp, ok := m.idps["cluster:"+name]; ok {
		return &idp, nil
	}
	return nil, nil
}

// SaveConnector implements ConfigStore.
func (m *MemoryConfigStore) SaveConnector(ctx context.Context, tenantID uuid.UUID, conn domain.Connector) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connectors[tenantID.String()+":"+conn.Name] = conn
	return nil
}

// GetConnector implements ConfigStore.
func (m *MemoryConfigStore) GetConnector(ctx context.Context, tenantID uuid.UUID, name string) (*domain.Connector, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if conn, ok := m.connectors[tenantID.String()+":"+name]; ok {
		return &conn, nil
	}
	return nil, nil
}

// DeleteConnector implements ConfigStore.
func (m *MemoryConfigStore) DeleteConnector(ctx context.Context, tenantID uuid.UUID, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.connectors, tenantID.String()+":"+name)
	return nil
}

// UpdateConnectorStatus implements ConfigStore.
func (m *MemoryConfigStore) UpdateConnectorStatus(ctx context.Context, tenantID uuid.UUID, name string, status domain.ConnectorStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := tenantID.String() + ":" + name
	if conn, ok := m.connectors[key]; ok {
		conn.Status = status
		conn.UpdatedAt = time.Now().UTC()
		m.connectors[key] = conn
	}
	return nil
}

// DeleteClusterPolicy implements Finalizer.
func (m *MemoryConfigStore) DeleteClusterPolicy(ctx context.Context, kind, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.policies, "cluster:"+kind+":"+name)
	return nil
}

// TenantHasData implements Finalizer.
func (m *MemoryConfigStore) TenantHasData(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.withData[tenantID], nil
}

// PurgeTenant implements Finalizer.
func (m *MemoryConfigStore) PurgeTenant(ctx context.Context, tenantID uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.purged[tenantID] = true
	for slug, t := range m.tenants {
		if t.ID == tenantID {
			delete(m.tenants, slug)
		}
	}
	return nil
}

// PurgeTenantIfEmpty atomically checks for data and deletes the tenant in memory (H21).
func (m *MemoryConfigStore) PurgeTenantIfEmpty(ctx context.Context, tenantID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.withData[tenantID] {
		return false, nil
	}
	m.purged[tenantID] = true
	for slug, t := range m.tenants {
		if t.ID == tenantID {
			delete(m.tenants, slug)
		}
	}
	return true, nil
}

// SetHasData makes TenantHasData answer true for a tenant, for tests.
func (m *MemoryConfigStore) SetHasData(tenantID uuid.UUID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.withData[tenantID] = true
}

// Orphaned, Disabled and Purged tell what the finalizers did, for tests.
func (m *MemoryConfigStore) Orphaned(tenantID uuid.UUID, slug string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.orphaned[tenantID.String()+":"+slug]
}
func (m *MemoryConfigStore) Disabled(tenantID uuid.UUID, name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.disabled[tenantID.String()+":"+name]
}
func (m *MemoryConfigStore) Purged(tenantID uuid.UUID) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.purged[tenantID]
}

// SaveSLAPolicy stores an SLAPolicy.
func (m *MemoryConfigStore) SaveSLAPolicy(ctx context.Context, tenantID uuid.UUID, p PolicyObject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies[tenantID.String()+":"+p.Namespace+":"+p.Name] = p
	return nil
}

// SaveRiskPolicy implements ConfigStore.
func (m *MemoryConfigStore) SaveRiskPolicy(ctx context.Context, tenantID uuid.UUID, p PolicyObject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies["risk:"+tenantID.String()+":"+p.Namespace+":"+p.Name] = p
	return nil
}

// SaveTenantPolicy implements ConfigStore. Keys: an SLAPolicy as SaveSLAPolicy, any other kind
// "<kind>:<tenant>:<ns>:<name>".
func (m *MemoryConfigStore) SaveTenantPolicy(ctx context.Context, tenantID uuid.UUID, kind string, p PolicyObject) error {
	if kind == "sla" {
		return m.SaveSLAPolicy(ctx, tenantID, p)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies[kind+":"+tenantID.String()+":"+p.Namespace+":"+p.Name] = p
	return nil
}

// DeleteTenantPolicy implements Finalizer.
func (m *MemoryConfigStore) DeleteTenantPolicy(ctx context.Context, tenantID uuid.UUID, kind, namespace, name string) error {
	if kind == "sla" {
		return m.DeleteSLAPolicy(ctx, tenantID, namespace, name)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.policies, kind+":"+tenantID.String()+":"+namespace+":"+name)
	return nil
}

// SaveClusterPolicy implements ConfigStore.
func (m *MemoryConfigStore) SaveClusterPolicy(ctx context.Context, kind string, p PolicyObject) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies["cluster:"+kind+":"+p.Name] = p
	return nil
}

// Policy returns a stored risk or cluster policy by its key ("risk:<tenant>:<ns>:<name>", "cluster:<kind>:<name>"),
// for tests.
func (m *MemoryConfigStore) Policy(key string) (PolicyObject, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.policies[key]
	return p, ok
}

// SLAPolicy returns a stored policy, for tests.
func (m *MemoryConfigStore) SLAPolicy(tenantID uuid.UUID, namespace, name string) (PolicyObject, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.policies[tenantID.String()+":"+namespace+":"+name]
	return p, ok
}

// ListParsers returns cluster-scoped and tenant-scoped parsers.
func (m *MemoryConfigStore) ListParsers(ctx context.Context, tenantID uuid.UUID) ([]domain.StoredParserObject, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []domain.StoredParserObject
	for k, p := range m.policies {
		if strings.HasPrefix(k, "cluster:parser:") {
			out = append(out, domain.StoredParserObject{
				Origin: "cluster",
				Name:   p.Name,
				Spec:   p.Spec,
				Error:  p.Error,
			})
		} else if strings.HasPrefix(k, "parser:"+tenantID.String()+":") {
			out = append(out, domain.StoredParserObject{
				Origin: "tenant",
				Name:   p.Name,
				Spec:   p.Spec,
				Error:  p.Error,
			})
		}
	}
	return out, nil
}

// ListAnalyzers returns the cluster's analyzers and the tenant's own, for tests and the in-memory server.
func (m *MemoryConfigStore) ListAnalyzers(ctx context.Context, tenantID uuid.UUID) ([]domain.StoredAnalyzerObject, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []domain.StoredAnalyzerObject
	for k, p := range m.policies {
		for _, kind := range []string{domain.AnalyzerKindExternal, domain.AnalyzerKindSBOM} {
			switch {
			case strings.HasPrefix(k, "cluster:"+kind+":"):
				out = append(out, domain.StoredAnalyzerObject{Kind: kind, Origin: "cluster", Name: p.Name, Spec: p.Spec, Error: p.Error})
			case strings.HasPrefix(k, kind+":"+tenantID.String()+":"):
				out = append(out, domain.StoredAnalyzerObject{Kind: kind, Origin: "tenant", Namespace: p.Namespace, Name: p.Name, Spec: p.Spec, Error: p.Error})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Origin != b.Origin {
			return a.Origin < b.Origin
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	return out, nil
}

// ListTrackers returns cluster and tenant external tracker container definitions visible to tenantID.
func (m *MemoryConfigStore) ListTrackers(ctx context.Context, tenantID uuid.UUID) ([]domain.StoredTrackerObject, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []domain.StoredTrackerObject
	for k, p := range m.policies {
		switch {
		case strings.HasPrefix(k, "cluster:"+domain.TrackerKindExternal+":"):
			out = append(out, domain.StoredTrackerObject{Kind: domain.TrackerKindExternal, Origin: "cluster", Name: p.Name, Spec: p.Spec, Error: p.Error})
		case strings.HasPrefix(k, domain.TrackerKindExternal+":"+tenantID.String()+":"):
			out = append(out, domain.StoredTrackerObject{Kind: domain.TrackerKindExternal, Origin: "tenant", Namespace: p.Namespace, Name: p.Name, Spec: p.Spec, Error: p.Error})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Origin != b.Origin {
			return a.Origin < b.Origin
		}
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	return out, nil
}

// ListLicenseGroups returns the cluster's licence groups and the tenant's own (D158).
func (m *MemoryConfigStore) ListLicenseGroups(_ context.Context, tenantID uuid.UUID) ([]domain.StoredLicenseGroup, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []domain.StoredLicenseGroup
	for k, p := range m.policies {
		switch {
		case strings.HasPrefix(k, "cluster:"+domain.LicenseGroupKind+":"):
			out = append(out, domain.StoredLicenseGroup{Origin: "cluster", Name: p.Name, Spec: p.Spec, InForce: p.Error == "", Error: p.Error})
		case strings.HasPrefix(k, domain.LicenseGroupKind+":"+tenantID.String()+":"):
			out = append(out, domain.StoredLicenseGroup{Origin: "tenant", Namespace: p.Namespace, Name: p.Name, Spec: p.Spec, InForce: p.Error == "", Error: p.Error})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Origin != out[j].Origin {
			return out[i].Origin < out[j].Origin
		}
		return out[i].Key() < out[j].Key()
	})
	return out, nil
}

// GetTracker looks up a cluster or tenant external tracker definition.
func (m *MemoryConfigStore) GetTracker(ctx context.Context, tenantID uuid.UUID, scope, namespace, name string) (domain.StoredTrackerObject, bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if scope == "tenant" {
		if p, ok := m.policies[domain.TrackerKindExternal+":"+tenantID.String()+":"+namespace+":"+name]; ok {
			return domain.StoredTrackerObject{Kind: domain.TrackerKindExternal, Origin: "tenant", Namespace: p.Namespace, Name: p.Name, Spec: p.Spec, Error: p.Error}, true, nil
		}
		return domain.StoredTrackerObject{}, false, nil
	}
	if p, ok := m.policies["cluster:"+domain.TrackerKindExternal+":"+name]; ok {
		return domain.StoredTrackerObject{Kind: domain.TrackerKindExternal, Origin: "cluster", Name: p.Name, Spec: p.Spec, Error: p.Error}, true, nil
	}
	return domain.StoredTrackerObject{}, false, nil
}

// RecordTrackerEvent records a tracker health/check event in memory (keeping up to 200 per tracker).
func (m *MemoryConfigStore) RecordTrackerEvent(_ context.Context, tenantID uuid.UUID, ev domain.TrackerEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if ev.ID == uuid.Nil {
		ev.ID = domain.NewID()
	}
	k := tenantID.String() + ":" + ev.Scope + ":" + ev.Namespace + ":" + ev.Name
	list := append([]domain.TrackerEvent{ev}, m.trackerEvents[k]...)
	if len(list) > 200 {
		list = list[:200]
	}
	m.trackerEvents[k] = list
	return nil
}

// ListTrackerEvents returns recent events for a tracker container in memory, newest first.
func (m *MemoryConfigStore) ListTrackerEvents(_ context.Context, tenantID uuid.UUID, scope, namespace, name string, limit int) ([]domain.TrackerEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	k := tenantID.String() + ":" + scope + ":" + namespace + ":" + name
	list := m.trackerEvents[k]
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]domain.TrackerEvent, len(list))
	copy(out, list)
	return out, nil
}

func (m *MemoryConfigStore) SaveTenant(ctx context.Context, tenant domain.Tenant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if prev, ok := m.tenants[tenant.Slug]; ok {
		tenant.InternalPackages = prev.InternalPackages // written by SaveTenantInternalPackages only, as in PostgreSQL
		tenant.Quotas = prev.Quotas
	}
	m.tenants[tenant.Slug] = tenant
	return nil
}

// SaveTenantQuotas implements ConfigStore.
func (m *MemoryConfigStore) SaveTenantQuotas(ctx context.Context, tenantID uuid.UUID, q domain.TenantQuotas) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for slug, t := range m.tenants {
		if t.ID == tenantID {
			t.Quotas = q
			m.tenants[slug] = t
			return nil
		}
	}
	return fmt.Errorf("apply: no tenant %s", tenantID)
}

// SaveTenantInternalPackages implements ConfigStore.
func (m *MemoryConfigStore) SaveTenantInternalPackages(ctx context.Context, tenantID uuid.UUID, patterns []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for slug, t := range m.tenants {
		if t.ID == tenantID {
			t.InternalPackages = append([]string(nil), patterns...)
			m.tenants[slug] = t
			return nil
		}
	}
	return fmt.Errorf("apply: no tenant %s", tenantID)
}

func (m *MemoryConfigStore) GetTenantBySlug(ctx context.Context, slug string) (*domain.Tenant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tenants[slug]
	if !ok {
		return nil, nil
	}
	return &t, nil
}

func (m *MemoryConfigStore) SaveApplication(ctx context.Context, app domain.Application) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := app.TenantID.String() + ":" + app.Slug
	m.applications[key] = app
	return nil
}

func (m *MemoryConfigStore) GetApplicationBySlug(ctx context.Context, tenantID uuid.UUID, slug string) (*domain.Application, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	key := tenantID.String() + ":" + slug
	app, ok := m.applications[key]
	if !ok {
		return nil, nil
	}
	return &app, nil
}

func (m *MemoryConfigStore) FindApplicationByRef(ctx context.Context, tenantID uuid.UUID, ref domain.ApplicationRef) (*domain.Application, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// 1. By Name / Slug
	if strings.TrimSpace(ref.Name) != "" {
		key := tenantID.String() + ":" + ref.Name
		if app, ok := m.applications[key]; ok {
			return &app, nil
		}
		for _, app := range m.applications {
			if app.TenantID == tenantID && (strings.EqualFold(app.Slug, ref.Name) || strings.EqualFold(app.Name, ref.Name)) {
				return &app, nil
			}
		}
	}

	// 2. By Repository
	if strings.TrimSpace(ref.Repository) != "" {
		targetRepo := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(ref.Repository)), ".git")
		var match *domain.Application
		for _, app := range m.applications {
			if app.TenantID == tenantID {
				appRepo := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(app.Repository)), ".git")
				if appRepo != "" && appRepo == targetRepo {
					if match != nil {
						return nil, fmt.Errorf("%w: repository %q", domain.ErrAmbiguousApplicationRef, ref.Repository)
					}
					cp := app
					match = &cp
				}
			}
		}
		if match != nil {
			return match, nil
		}
	}

	// 3. By Selector (matchLabels)
	if ref.Selector != nil && len(ref.Selector.MatchLabels) > 0 {
		var match *domain.Application
		for _, app := range m.applications {
			if app.TenantID != tenantID {
				continue
			}
			matched := true
			for k, v := range ref.Selector.MatchLabels {
				labelMatched := false
				tagFormat1 := k + "=" + v
				tagFormat2 := k + ":" + v
				for _, tag := range app.Tags {
					if tag == tagFormat1 || tag == tagFormat2 || (k == "app" && tag == v) {
						labelMatched = true
						break
					}
				}
				if !labelMatched && app.Attributes != nil {
					if val, ok := app.Attributes[k]; ok && fmt.Sprint(val) == v {
						labelMatched = true
					}
				}
				if !labelMatched {
					matched = false
					break
				}
			}
			if matched {
				if match != nil {
					return nil, fmt.Errorf("%w: selector", domain.ErrAmbiguousApplicationRef)
				}
				cp := app
				match = &cp
			}
		}
		if match != nil {
			return match, nil
		}
	}

	return nil, nil
}

func (m *MemoryConfigStore) SaveScanSource(ctx context.Context, tenantID uuid.UUID, name string, scannerFamily string, policy *domain.IngestionPolicy) (uuid.UUID, error) {
	return m.SaveScanSourceRecord(ctx, &domain.ScanSource{
		TenantID:        tenantID,
		Name:            name,
		ScannerFamily:   scannerFamily,
		Type:            scannerFamily,
		Categories:      []string{"all"},
		IngestionPolicy: policy,
	})
}

func (m *MemoryConfigStore) SaveScanSourceRecord(ctx context.Context, src *domain.ScanSource) (uuid.UUID, error) {
	if src == nil {
		return uuid.Nil, errors.New("scansource cannot be nil")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	key := src.TenantID.String() + ":" + src.Name
	id, ok := m.scanSources[key]
	if !ok {
		if src.ID != uuid.Nil {
			id = src.ID
		} else {
			id = domain.NewID()
		}
		m.scanSources[key] = id
	}
	if m.scanSourcePolicies == nil {
		m.scanSourcePolicies = map[string]*domain.IngestionPolicy{}
	}
	m.scanSourcePolicies[key] = src.IngestionPolicy
	return id, nil
}

// ScanSourcePolicy is the ingestion policy last saved for a ScanSource (tests and the in-memory path).
func (m *MemoryConfigStore) ScanSourcePolicy(tenantID uuid.UUID, name string) *domain.IngestionPolicy {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.scanSourcePolicies[tenantID.String()+":"+name]
}

func (m *MemoryConfigStore) SaveTrustRules(ctx context.Context, tenantID, scanSourceID uuid.UUID, rules []domain.TrustRule) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.trustRules == nil {
		m.trustRules = make(map[uuid.UUID][]domain.TrustRuleRecord)
	}
	var kept []domain.TrustRuleRecord
	for _, tr := range m.trustRules[tenantID] {
		if tr.ScanSourceID != scanSourceID {
			kept = append(kept, tr)
		}
	}
	for _, r := range rules {
		kept = append(kept, domain.TrustRuleRecord{
			ID:           domain.NewID(),
			TenantID:     tenantID,
			ScanSourceID: scanSourceID,
			Rule:         r,
			CreatedAt:    time.Now().UTC(),
		})
	}
	m.trustRules[tenantID] = kept
	return nil
}

func (m *MemoryConfigStore) ListTrustRules(ctx context.Context, tenantID uuid.UUID) ([]domain.TrustRuleRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	res := make([]domain.TrustRuleRecord, len(m.trustRules[tenantID]))
	copy(res, m.trustRules[tenantID])
	return res, nil
}

// Ensure interface compatibility
var _ = io.Reader(bytes.NewBuffer(nil))

func (m *MemoryConfigStore) ClaimNamespace(ctx context.Context, tenantID uuid.UUID, namespace string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if owner, ok := m.namespaces[namespace]; ok && owner != tenantID {
		return ErrNamespaceOwned
	}
	m.namespaces[namespace] = tenantID
	return nil
}

// SyncTenantNamespaces atomically sets the namespaces owned by tenantID in memory (H22).
func (m *MemoryConfigStore) SyncTenantNamespaces(ctx context.Context, tenantID uuid.UUID, namespaces []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, ns := range namespaces {
		if owner, ok := m.namespaces[ns]; ok && owner != tenantID {
			return ErrNamespaceOwned
		}
	}
	for ns, owner := range m.namespaces {
		if owner == tenantID {
			delete(m.namespaces, ns)
		}
	}
	for _, ns := range namespaces {
		m.namespaces[ns] = tenantID
	}
	return nil
}

func (m *MemoryConfigStore) GetTenantByNamespace(ctx context.Context, namespace string) (*domain.Tenant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	owner, ok := m.namespaces[namespace]
	if !ok {
		return nil, nil
	}
	for _, t := range m.tenants {
		if t.ID == owner {
			cp := t
			return &cp, nil
		}
	}
	return nil, nil
}

func (m *MemoryConfigStore) SaveTicketTracker(_ context.Context, tt domain.TicketTracker) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if tt.ID == uuid.Nil {
		tt.ID = domain.NewID()
	}
	m.ticketTrackers[tt.TenantID.String()+":"+tt.Namespace+":"+tt.Name] = tt
	return nil
}

func (m *MemoryConfigStore) DeleteTicketTracker(_ context.Context, tenantID uuid.UUID, namespace, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.ticketTrackers, tenantID.String()+":"+namespace+":"+name)
	return nil
}

func (m *MemoryConfigStore) ListTicketTrackers(_ context.Context, tenantID uuid.UUID) ([]domain.TicketTracker, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	prefix := tenantID.String() + ":"
	var out []domain.TicketTracker
	for k, tt := range m.ticketTrackers {
		if strings.HasPrefix(k, prefix) {
			out = append(out, tt)
		}
	}
	return out, nil
}

func (m *MemoryConfigStore) GetTicketTracker(_ context.Context, tenantID uuid.UUID, namespace, name string) (*domain.TicketTracker, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if tt, ok := m.ticketTrackers[tenantID.String()+":"+namespace+":"+name]; ok {
		cp := tt
		return &cp, nil
	}
	return nil, nil
}

// ListClusterPolicies lists the cluster policy objects of a given kind.
func (m *MemoryConfigStore) ListClusterPolicies(_ context.Context, kind string) ([]domain.StoredPolicyObject, error) {
	return m.listPolicies(uuid.Nil, kind), nil
}

// ListPoliciesByKind lists cluster and tenant policy objects of a given kind. Without a tenant it refuses, as PostgreSQL does.
func (m *MemoryConfigStore) ListPoliciesByKind(_ context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error) {
	if tenantID == uuid.Nil {
		return nil, domain.ErrInvalidTenantID
	}
	return m.listPolicies(tenantID, kind), nil
}

func (m *MemoryConfigStore) listPolicies(tenantID uuid.UUID, kind string) []domain.StoredPolicyObject {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []domain.StoredPolicyObject
	for k, p := range m.policies {
		switch {
		case strings.HasPrefix(k, "cluster:"+kind+":"):
			out = append(out, domain.StoredPolicyObject{Origin: "cluster", Name: p.Name, Spec: p.Spec, InForce: p.Error == "", Error: p.Error})
		case strings.HasPrefix(k, kind+":"+tenantID.String()+":"):
			out = append(out, domain.StoredPolicyObject{Origin: "tenant", Namespace: p.Namespace, Name: p.Name, Spec: p.Spec, InForce: p.Error == "", Error: p.Error})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Origin != out[j].Origin {
			return out[i].Origin < out[j].Origin
		}
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].Name < out[j].Name
	})
	return out
}
