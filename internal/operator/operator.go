package operator

import (
	"context"
	"fmt"
	"log/slog"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
)

// Operator manages Rampart Kubernetes reconciliation loops.
type Operator struct {
	logger         *slog.Logger
	tenants        *TenantReconciler
	apps           *ApplicationReconciler
	scanSources    *ScanSourceReconciler
	slaPolicies    *SLAPolicyReconciler
	idps           *IdentityProviderReconciler
	clusterIdps    *ClusterIdentityProviderReconciler
	connectors     *ConnectorReconciler
	packages       *IntegrationPackageReconciler
	clusterParsers *PolicyReconciler
	clusterSBOMs   *PolicyReconciler
	extAnalyzers   *PolicyReconciler
	clusterExtAn   *PolicyReconciler
	sbomAnalyzers  *PolicyReconciler
	clusterSBOMAn  *PolicyReconciler
	extTrackers    *PolicyReconciler
	clusterExtTr   *PolicyReconciler
	ticketTrackers *TicketTrackerReconciler
	licenseGroups  *PolicyReconciler
	clusterLicGr   *PolicyReconciler
	pkgRegistries  *PolicyReconciler
	clusterPkgReg  *PolicyReconciler
	autoPolicies   *PolicyReconciler
	clusterAutoPol *PolicyReconciler
	dedup          *PolicyReconciler
	reports        *PolicyReconciler
	retention      *PolicyReconciler
	clusterRet     *PolicyReconciler
	hierarchy      *HierarchyNodeReconciler
	clusterDedup   *PolicyReconciler
	clusterScans   *PolicyReconciler
	compPolicies   *PolicyReconciler
	clusterCompPol *PolicyReconciler
	reportIngests  *PolicyReconciler
	exceptions     *PolicyReconciler
	customRoles    *PolicyReconciler
}

// NewOperator creates a new Rampart operator instance.
func NewOperator(store apply.ConfigStore, secrets SecretProvider, secretStore SecretMaterialStore, logger *slog.Logger) *Operator {
	return NewOperatorWithAllowlist(store, secrets, secretStore, nil, logger)
}

// NewOperatorWithAllowlist creates a new Rampart operator instance with administrator SSRF allowlist for in-cluster/on-prem destinations.
func NewOperatorWithAllowlist(store apply.ConfigStore, secrets SecretProvider, secretStore SecretMaterialStore, allowlist *domain.PlatformSSRFAllowlist, logger *slog.Logger) *Operator {
	if logger == nil {
		logger = slog.Default()
	}
	return &Operator{
		logger:         logger,
		tenants:        NewTenantReconciler(store),
		apps:           NewApplicationReconciler(store),
		scanSources:    NewScanSourceReconciler(store, secrets, secretStore),
		slaPolicies:    NewSLAPolicyReconciler(store),
		idps:           NewIdentityProviderReconciler(store, secrets, sealerOf(secretStore)),
		clusterIdps:    NewClusterIdentityProviderReconciler(store, secrets, sealerOf(secretStore)),
		connectors:     NewConnectorReconciler(store, secrets, secretStore, allowlist),
		packages:       NewIntegrationPackageReconciler(store),
		clusterParsers: NewClusterParserReconciler(store),
		clusterSBOMs:   NewClusterSBOMParserReconciler(store),
		extAnalyzers:   NewExternalAnalyzerReconciler(store),
		clusterExtAn:   NewClusterExternalAnalyzerReconciler(store),
		sbomAnalyzers:  NewSBOMAnalyzerReconciler(store),
		clusterSBOMAn:  NewClusterSBOMAnalyzerReconciler(store),
		extTrackers:    NewExternalTrackerReconciler(store),
		clusterExtTr:   NewClusterExternalTrackerReconciler(store),
		ticketTrackers: NewTicketTrackerReconciler(store, secrets, secretStore),
		licenseGroups:  NewLicenseGroupReconciler(store),
		clusterLicGr:   NewClusterLicenseGroupReconciler(store),
		pkgRegistries:  NewPackageRegistryReconciler(store, secrets, secretStore),
		clusterPkgReg:  NewClusterPackageRegistryReconciler(store),
		exceptions:     NewExceptionReconciler(store),
		customRoles:    NewCustomRoleReconciler(store),
		autoPolicies:   NewAutomationPolicyReconciler(store),
		clusterAutoPol: NewClusterAutomationPolicyReconciler(store),
		dedup:          NewDedupPolicyReconciler(store),
		reports:        NewScheduledReportReconciler(store),
		retention:      NewRetentionPolicyReconciler(store),
		clusterRet:     NewClusterRetentionPolicyReconciler(store),
		hierarchy:      NewHierarchyNodeReconciler(store),
		clusterDedup:   NewClusterDedupPolicyReconciler(store),
		clusterScans:   NewClusterScanSourceReconciler(store),
		compPolicies:   NewComponentPolicyReconciler(store),
		clusterCompPol: NewClusterComponentPolicyReconciler(store),
		reportIngests:  NewReportIngestReconciler(store),
	}
}

// ReconcileTenant reconciles a Tenant CR.
func (op *Operator) ReconcileTenant(ctx context.Context, cr *TenantCR) (*TenantStatus, error) {
	op.logger.Debug("reconciling tenant", "slug", cr.Metadata.Name)
	return op.tenants.Reconcile(ctx, cr)
}

// ReconcileApplication reconciles an Application CR.
func (op *Operator) ReconcileApplication(ctx context.Context, cr *ApplicationCR) (*ApplicationStatus, error) {
	op.logger.Debug("reconciling application", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.apps.Reconcile(ctx, cr)
}

// ReconcileScanSource reconciles a ScanSource CR.
func (op *Operator) ReconcileScanSource(ctx context.Context, cr *ScanSourceCR) (*ScanSourceStatus, error) {
	op.logger.Debug("reconciling scan source", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.scanSources.Reconcile(ctx, cr)
}

// ReconcileSLAPolicy reconciles an SLAPolicy CR.
func (op *Operator) ReconcileSLAPolicy(ctx context.Context, cr *SLAPolicyCR) (*SLAPolicyStatus, error) {
	op.logger.Debug("reconciling sla policy", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.slaPolicies.Reconcile(ctx, cr)
}

// ReconcileIdentityProvider reconciles an IdentityProvider CR.
func (op *Operator) ReconcileIdentityProvider(ctx context.Context, cr *IdentityProviderCR) (*IdentityProviderStatus, error) {
	op.logger.Debug("reconciling identity provider", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.idps.Reconcile(ctx, cr)
}

// ReconcileClusterIdentityProvider reconciles a ClusterIdentityProvider CR.
func (op *Operator) ReconcileClusterIdentityProvider(ctx context.Context, cr *ClusterIdentityProviderCR) (*IdentityProviderStatus, error) {
	op.logger.Debug("reconciling cluster identity provider", "name", cr.Metadata.Name)
	return op.clusterIdps.Reconcile(ctx, cr)
}

// sealerOf is the store's sealer, when it can seal (the encrypting store does).
func sealerOf(st SecretMaterialStore) SecretSealer {
	if s, ok := st.(SecretSealer); ok && s != nil {
		if es, ok := s.(*EncryptingSecretStore); ok && es == nil {
			return nil
		}
		return s
	}
	return nil
}

// SetOwnNamespace is Rampart's own namespace, where the Secrets of cluster-wide identity providers are (D198)
// and which no Tenant resource may claim.
func (op *Operator) SetOwnNamespace(ns string) {
	if op.clusterIdps != nil {
		op.clusterIdps.namespace = ns
	}
	if op.tenants != nil {
		op.tenants.ownNamespace = ns
	}
}

// FinalizeIdentityProvider removes the provider when its resource is deleted.
func (op *Operator) FinalizeIdentityProvider(ctx context.Context, cr *IdentityProviderCR) (*IdentityProviderStatus, bool, error) {
	return op.idps.Finalize(ctx, cr)
}

// FinalizeClusterIdentityProvider removes the cluster-wide provider when its resource is deleted.
func (op *Operator) FinalizeClusterIdentityProvider(ctx context.Context, cr *ClusterIdentityProviderCR) (*IdentityProviderStatus, bool, error) {
	return op.clusterIdps.Finalize(ctx, cr)
}

// SetConnectorChecker configures an active connectivity checker for connector verification.
func (op *Operator) SetConnectorChecker(checker ConnectorChecker) {
	if op.connectors != nil {
		op.connectors.SetChecker(checker)
	}
}

// SetPublicURL configures the base public URL for connector webhook endpoints.
func (op *Operator) SetPublicURL(u string) {
	if op.connectors != nil {
		op.connectors.SetPublicURL(u)
	}
}

// ReconcileConnector reconciles a Connector CR.
func (op *Operator) ReconcileConnector(ctx context.Context, cr *ConnectorCR) (*ConnectorStatus, error) {
	op.logger.Debug("reconciling connector", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.connectors.Reconcile(ctx, cr)
}

// FinalizeConnector finalizes a Connector CR upon deletion.
func (op *Operator) FinalizeConnector(ctx context.Context, cr *ConnectorCR) (*ConnectorStatus, bool, error) {
	op.logger.Debug("finalizing connector", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.connectors.Finalize(ctx, cr)
}

// Start runs background watchers or loops if enabled (D6 operator.mode).
func (op *Operator) Start(ctx context.Context) error {
	op.logger.Info("rampart operator started")
	<-ctx.Done()
	op.logger.Info("rampart operator stopped")
	return nil
}

// MockSecretProvider implements SecretProvider for testing and local environments.
type MockSecretProvider struct {
	Secrets map[string][]byte
}

func NewMockSecretProvider() *MockSecretProvider {
	return &MockSecretProvider{
		Secrets: make(map[string][]byte),
	}
}

func (m *MockSecretProvider) GetSecret(ctx context.Context, namespace, name, key string) ([]byte, error) {
	lookupKey := fmt.Sprintf("%s/%s:%s", namespace, name, key)
	if val, ok := m.Secrets[lookupKey]; ok {
		return val, nil
	}
	return nil, fmt.Errorf("secret %q not found", lookupKey)
}

// ReconcileIntegrationPackage installs an IntegrationPackage (D94).
func (op *Operator) ReconcileIntegrationPackage(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling integration package", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.packages.Reconcile(ctx, cr)
}

// ReconcileParser installs a Parser CR.
func (op *Operator) ReconcileParser(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling parser", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.packages.Reconcile(ctx, cr)
}

// ReconcileClusterParser installs a ClusterParser CR.
func (op *Operator) ReconcileClusterParser(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling cluster parser", "name", cr.Metadata.Name)
	return op.clusterParsers.Reconcile(ctx, cr)
}

// ReconcileClusterSBOMParser installs a ClusterSBOMParser CR.
func (op *Operator) ReconcileClusterSBOMParser(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling cluster SBOM parser", "name", cr.Metadata.Name)
	return op.clusterSBOMs.Reconcile(ctx, cr)
}

// ReconcileExternalAnalyzer installs an ExternalAnalyzer CR (one tenant's).
func (op *Operator) ReconcileExternalAnalyzer(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling external analyzer", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.extAnalyzers.Reconcile(ctx, cr)
}

// ReconcileClusterExternalAnalyzer installs a ClusterExternalAnalyzer CR.
func (op *Operator) ReconcileClusterExternalAnalyzer(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling cluster external analyzer", "name", cr.Metadata.Name)
	return op.clusterExtAn.Reconcile(ctx, cr)
}

// ReconcileSBOMAnalyzer installs an SBOMAnalyzer CR (one tenant's).
func (op *Operator) ReconcileSBOMAnalyzer(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling SBOM analyzer", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.sbomAnalyzers.Reconcile(ctx, cr)
}

// ReconcileClusterSBOMAnalyzer installs a ClusterSBOMAnalyzer CR.
func (op *Operator) ReconcileClusterSBOMAnalyzer(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling cluster SBOM analyzer", "name", cr.Metadata.Name)
	return op.clusterSBOMAn.Reconcile(ctx, cr)
}

// ReconcileExternalTracker installs an ExternalTracker CR (tenant-scoped).
func (op *Operator) ReconcileExternalTracker(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling external tracker", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.extTrackers.Reconcile(ctx, cr)
}

// ReconcileLicenseGroup installs a LicenseGroup CR (tenant-scoped).
func (op *Operator) ReconcileLicenseGroup(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling licence group", "name", cr.Metadata.Name, "namespace", cr.Metadata.Namespace)
	return op.licenseGroups.Reconcile(ctx, cr)
}

// FinalizeLicenseGroup removes a LicenseGroup.
func (op *Operator) FinalizeLicenseGroup(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.licenseGroups.Finalize(ctx, cr)
}

// ReconcileClusterLicenseGroup installs a ClusterLicenseGroup CR.
func (op *Operator) ReconcileClusterLicenseGroup(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling cluster licence group", "name", cr.Metadata.Name)
	return op.clusterLicGr.Reconcile(ctx, cr)
}

// FinalizeClusterLicenseGroup removes a ClusterLicenseGroup.
func (op *Operator) FinalizeClusterLicenseGroup(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.clusterLicGr.Finalize(ctx, cr)
}

// ReconcileClusterExternalTracker installs a ClusterExternalTracker CR.
func (op *Operator) ReconcileClusterExternalTracker(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling cluster external tracker", "name", cr.Metadata.Name)
	return op.clusterExtTr.Reconcile(ctx, cr)
}

// ReconcileTicketTracker installs a TicketTracker CR (tenant-scoped).
func (op *Operator) ReconcileTicketTracker(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	op.logger.Debug("reconciling ticket tracker", "name", cr.Metadata.Name)
	return op.ticketTrackers.Reconcile(ctx, cr)
}

// FinalizeTicketTracker removes a TicketTracker CR.
func (op *Operator) FinalizeTicketTracker(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.ticketTrackers.Finalize(ctx, cr)
}

func (op *Operator) ReconcilePackageRegistry(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.pkgRegistries.Reconcile(ctx, cr)
}
func (op *Operator) FinalizePackageRegistry(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.pkgRegistries.Finalize(ctx, cr)
}
func (op *Operator) ReconcileClusterPackageRegistry(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.clusterPkgReg.Reconcile(ctx, cr)
}
func (op *Operator) FinalizeClusterPackageRegistry(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.clusterPkgReg.Finalize(ctx, cr)
}

// ReconcileCustomRole reconciles a CustomRole (D234).
func (op *Operator) ReconcileCustomRole(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.customRoles.Reconcile(ctx, cr)
}

func (op *Operator) ReconcileException(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.exceptions.Reconcile(ctx, cr)
}
func (op *Operator) FinalizeException(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.exceptions.Finalize(ctx, cr)
}
func (op *Operator) ReconcileAutomationPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.autoPolicies.Reconcile(ctx, cr)
}
func (op *Operator) FinalizeAutomationPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.autoPolicies.Finalize(ctx, cr)
}
func (op *Operator) ReconcileClusterAutomationPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.clusterAutoPol.Reconcile(ctx, cr)
}
func (op *Operator) ReconcileClusterScanSource(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.clusterScans.Reconcile(ctx, cr)
}

// FinalizeClusterScanSource stops the reading. What it found stays.
func (op *Operator) FinalizeClusterScanSource(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.clusterScans.Finalize(ctx, cr)
}

func (op *Operator) FinalizeClusterAutomationPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.clusterAutoPol.Finalize(ctx, cr)
}
func (op *Operator) ReconcileDedupPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.dedup.Reconcile(ctx, cr)
}

// FinalizeDedupPolicy removes the policy; the sweep gives back what it put aside.
func (op *Operator) FinalizeDedupPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.dedup.Finalize(ctx, cr)
}

// ReconcileScheduledReport syncs a ScheduledReport (D241); the server makes the report when it is due.
func (op *Operator) ReconcileScheduledReport(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.reports.Reconcile(ctx, cr)
}

// FinalizeScheduledReport removes the schedule. The reports that were made stay.
func (op *Operator) FinalizeScheduledReport(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.reports.Finalize(ctx, cr)
}

func (op *Operator) ReconcileClusterDedupPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.clusterDedup.Reconcile(ctx, cr)
}
func (op *Operator) FinalizeClusterDedupPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.clusterDedup.Finalize(ctx, cr)
}
func (op *Operator) ReconcileComponentPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.compPolicies.Reconcile(ctx, cr)
}
func (op *Operator) FinalizeComponentPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.compPolicies.Finalize(ctx, cr)
}
func (op *Operator) ReconcileClusterComponentPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.clusterCompPol.Reconcile(ctx, cr)
}
func (op *Operator) FinalizeClusterComponentPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.clusterCompPol.Finalize(ctx, cr)
}
func (op *Operator) ReconcileReportIngest(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.reportIngests.Reconcile(ctx, cr)
}
func (op *Operator) FinalizeReportIngest(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.reportIngests.Finalize(ctx, cr)
}

// ReconcileRetentionPolicy syncs a RetentionPolicy (D244).
func (op *Operator) ReconcileRetentionPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.retention.Reconcile(ctx, cr)
}

// FinalizeRetentionPolicy removes the policy: the periods of the platform hold again from the next sweep.
func (op *Operator) FinalizeRetentionPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.retention.Finalize(ctx, cr)
}

// ReconcileClusterRetentionPolicy syncs a ClusterRetentionPolicy.
func (op *Operator) ReconcileClusterRetentionPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	return op.clusterRet.Reconcile(ctx, cr)
}

// FinalizeClusterRetentionPolicy removes the policy: the periods of the configuration hold again.
func (op *Operator) FinalizeClusterRetentionPolicy(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	return op.clusterRet.Finalize(ctx, cr)
}

// ReconcileHierarchyNode syncs a HierarchyNode (D244).
func (op *Operator) ReconcileHierarchyNode(ctx context.Context, cr *HierarchyNodeCR) (*HierarchyNodeStatus, error) {
	return op.hierarchy.Reconcile(ctx, cr)
}

// FinalizeHierarchyNode leaves the node without a resource.
func (op *Operator) FinalizeHierarchyNode(ctx context.Context, cr *HierarchyNodeCR) (*HierarchyNodeStatus, bool, error) {
	return op.hierarchy.Finalize(ctx, cr)
}
