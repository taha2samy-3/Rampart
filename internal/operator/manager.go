package operator

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/manager"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"rampart/internal/config/apply"
	"rampart/internal/domain"
)

// Group and version of the Rampart custom resources.
const (
	Group   = "rampart.aspm.dev"
	Version = "v1alpha1"
)

var (
	gvkTenant      = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "Tenant"}
	gvkApplication = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "Application"}
	gvkScanSource  = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ScanSource"}
	gvkSLAPolicy   = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "SLAPolicy"}
	gvkConnector   = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "Connector"}

	gvkIdentityProvider        = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "IdentityProvider"}
	gvkClusterIdentityProvider = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterIdentityProvider"}
	// D62: risk policies and the cluster-wide defaults.
	gvkRiskPolicy        = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "RiskPolicy"}
	gvkClusterRiskPolicy = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterRiskPolicy"}
	gvkClusterSLAPolicy  = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterSLAPolicy"}
	gvkClusterFeed       = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterFeed"}
	// D94: tier-1 integrations installed as data in a tenant namespace.
	gvkIntegrationPackage = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "IntegrationPackage"}
	gvkParser             = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "Parser"}
	// D102: user-defined compliance frameworks, for one tenant or for every tenant.
	gvkComplianceFramework        = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ComplianceFramework"}
	gvkClusterComplianceFramework = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterComplianceFramework"}
	gvkClusterParser              = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterParser"}
	gvkClusterSBOMParser          = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterSBOMParser"}
	// D143: the analyzers: services Rampart calls (external) and the matcher inside the server (SBOM).
	gvkExternalAnalyzer        = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ExternalAnalyzer"}
	gvkClusterExternalAnalyzer = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterExternalAnalyzer"}
	gvkSBOMAnalyzer            = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "SBOMAnalyzer"}
	gvkClusterSBOMAnalyzer     = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterSBOMAnalyzer"}
	gvkExternalTracker         = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ExternalTracker"}
	gvkClusterExternalTracker  = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterExternalTracker"}
	gvkTicketTracker           = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "TicketTracker"}
	// D158: licence groups, for one tenant or for every tenant.
	gvkAccessBinding           = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "AccessBinding"}
	gvkClusterAccessBinding    = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterAccessBinding"}
	gvkLicenseGroup            = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "LicenseGroup"}
	gvkClusterLicenseGroup     = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterLicenseGroup"}
	gvkPackageRegistry         = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "PackageRegistry"}
	gvkClusterPackageRegistry  = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterPackageRegistry"}
	gvkCustomRole              = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "CustomRole"}
	gvkException               = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "Exception"}
	gvkAutomationPolicy        = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "AutomationPolicy"}
	gvkScheduledReport         = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ScheduledReport"}
	gvkRetentionPolicy         = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "RetentionPolicy"} // D244
	gvkClusterRetentionPolicy  = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterRetentionPolicy"}
	gvkHierarchyNode           = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "HierarchyNode"}
	gvkDedupPolicy             = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "DedupPolicy"}
	gvkClusterDedupPolicy      = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterDedupPolicy"}
	gvkClusterAutomationPolicy = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterAutomationPolicy"}
	gvkComponentPolicy         = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ComponentPolicy"}
	gvkClusterComponentPolicy  = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterComponentPolicy"}
	gvkClusterScanSource       = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ClusterScanSource"}
	gvkReportIngest            = schema.GroupVersionKind{Group: Group, Version: Version, Kind: "ReportIngest"}
)

// ManagerConfig configures the operator process (D1, D3, D6 operator.*).
type ManagerConfig struct {
	// REST is the cluster to reconcile: the in-cluster config or an explicit kubeconfig. The
	// caller never passes a developer's default kubeconfig (see targets.operatorRESTConfig).
	REST        *rest.Config
	Store       apply.ConfigStore
	SecretStore SecretMaterialStore // encrypts before storing (EncryptingSecretStore)
	Logger      *slog.Logger

	// LeaderElectionNamespace is where the Lease lives; empty disables leader election
	// (single process, or tests).
	LeaderElectionNamespace string

	// SkipNameValidation lets several managers run in one process (tests).
	SkipNameValidation bool

	// RetryInterval is how soon a resource that is not Ready is looked at again (default 30 s).
	RetryInterval time.Duration

	// SecretInterval is how soon a Secret that a resource names is read again. A new token changes only the Secret, and the operator may not
	// watch those (D1). Zero: every minute for a TicketTracker, and every 15 minutes for the others, some of which call somebody each time (D289).
	SecretInterval time.Duration

	// SecretReaderClusterRole is bound in every tenant namespace so the operator can read the
	// Secrets that CRs reference, and nowhere else (D1). Empty skips the binding.
	SecretReaderClusterRole string
	ServiceAccountName      string
	ServiceAccountNamespace string

	// SSRFAllowlist defines administrator-configured network ranges and hosts allowed for in-cluster/on-prem connectors (D69).
	SSRFAllowlist *domain.PlatformSSRFAllowlist

	// ConnectorChecker performs active connectivity and authentication checks for connectors (D69).
	ConnectorChecker ConnectorChecker

	// PublicURL is the base URL used to construct inbound webhook endpoints in status.
	PublicURL string
}

// NewManager builds a controller-runtime manager with the Rampart controllers.
func NewManager(cfg ManagerConfig) (manager.Manager, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	scheme := runtime.NewScheme()
	if err := clientgoscheme.AddToScheme(scheme); err != nil {
		return nil, err
	}
	opts := manager.Options{
		Scheme:  scheme,
		Metrics: metricsserver.Options{BindAddress: "0"}, // the ops port already serves /metrics (D6)
		// Health is the ops port's job too.
		HealthProbeBindAddress:  "0",
		LeaderElection:          cfg.LeaderElectionNamespace != "",
		LeaderElectionID:        "rampart-operator." + Group,
		LeaderElectionNamespace: cfg.LeaderElectionNamespace,
		// A replica that stops gives the Lease up at once, so a rolling update hands over without waiting for it to
		// expire. Safe here: every leader-only task runs in this manager, and Start returns only once they stopped.
		LeaderElectionReleaseOnCancel: true,
		Logger:                        slogr(cfg.Logger),
	}
	if cfg.SkipNameValidation {
		skip := true
		opts.Controller.SkipNameValidation = &skip
	}
	// The libraries under controller-runtime log through its global logger, not the manager's. Unset, their messages are lost and
	// a stack trace that looks like a crash is printed.
	ctrl.SetLogger(opts.Logger)
	mgr, err := ctrl.NewManager(cfg.REST, opts)
	if err != nil {
		return nil, fmt.Errorf("operator: creating manager: %w", err)
	}
	logger := cfg.Logger

	var secrets SecretProvider
	if cfg.SecretStore != nil {
		// The API reader is uncached: a cached Secret client would need list/watch on Secrets in
		// every namespace, which D1 forbids. GET by name in a tenant namespace is all we need.
		secrets = &apiSecretProvider{reader: mgr.GetAPIReader()}
	}
	op := NewOperatorWithAllowlist(cfg.Store, secrets, cfg.SecretStore, cfg.SSRFAllowlist, logger)
	if cfg.ConnectorChecker != nil {
		op.SetConnectorChecker(cfg.ConnectorChecker)
	}
	if cfg.PublicURL != "" {
		op.SetPublicURL(cfg.PublicURL)
	}
	// A ClusterIdentityProvider's Secrets are in Rampart's own namespace (D198).
	op.SetOwnNamespace(firstSet(cfg.ServiceAccountNamespace, cfg.LeaderElectionNamespace))
	k := &kube{c: mgr.GetClient(), reader: mgr.GetAPIReader(), cfg: cfg, logger: logger}

	tenants := &cr[TenantCR, TenantStatus]{k: k, gvk: gvkTenant, reconcile: func(ctx context.Context, c *TenantCR) (*TenantStatus, error) {
		st, err := op.ReconcileTenant(ctx, c)
		if err == nil && st.GetCondition("Ready") != nil && st.GetCondition("Ready").Status == "True" {
			if kerr := k.ensureTenantNamespaces(ctx, c); kerr != nil {
				st.SetCondition("Ready", "False", "NamespaceError", kerr.Error())
			}
		}
		return st, err
	}, status: func(c *TenantCR) *TenantStatus { return &c.Status }, finalize: op.FinalizeTenant}
	apps := &cr[ApplicationCR, ApplicationStatus]{k: k, gvk: gvkApplication, reconcile: func(ctx context.Context, c *ApplicationCR) (*ApplicationStatus, error) {
		return op.ReconcileApplication(ctx, c)
	}, status: func(c *ApplicationCR) *ApplicationStatus { return &c.Status }, finalize: op.FinalizeApplication}
	sources := &cr[ScanSourceCR, ScanSourceStatus]{k: k, gvk: gvkScanSource, reconcile: func(ctx context.Context, c *ScanSourceCR) (*ScanSourceStatus, error) {
		return op.ReconcileScanSource(ctx, c)
	}, status: func(c *ScanSourceCR) *ScanSourceStatus { return &c.Status }, finalize: op.FinalizeScanSource,
		periodicRequeue: k.secretInterval(15 * time.Minute)}

	slaPolicies := &cr[SLAPolicyCR, SLAPolicyStatus]{k: k, gvk: gvkSLAPolicy, reconcile: func(ctx context.Context, c *SLAPolicyCR) (*SLAPolicyStatus, error) {
		return op.ReconcileSLAPolicy(ctx, c)
	}, status: func(c *SLAPolicyCR) *SLAPolicyStatus { return &c.Status }, finalize: op.FinalizeSLAPolicy}

	connectors := &cr[ConnectorCR, ConnectorStatus]{k: k, gvk: gvkConnector, reconcile: func(ctx context.Context, c *ConnectorCR) (*ConnectorStatus, error) {
		return op.ReconcileConnector(ctx, c)
	}, status: func(c *ConnectorCR) *ConnectorStatus { return &c.Status }, finalize: op.FinalizeConnector,
		periodicRequeue: k.secretInterval(15 * time.Minute)}

	// Identity providers were reconciled by nothing until D198: the CRDs were installed and the resources ignored.
	idps := &cr[IdentityProviderCR, IdentityProviderStatus]{k: k, gvk: gvkIdentityProvider, reconcile: op.ReconcileIdentityProvider,
		status: func(c *IdentityProviderCR) *IdentityProviderStatus { return &c.Status }, finalize: op.FinalizeIdentityProvider,
		periodicRequeue: k.secretInterval(15 * time.Minute)}
	clusterIdps := &cr[ClusterIdentityProviderCR, IdentityProviderStatus]{k: k, gvk: gvkClusterIdentityProvider, reconcile: op.ReconcileClusterIdentityProvider,
		status: func(c *ClusterIdentityProviderCR) *IdentityProviderStatus { return &c.Status }, finalize: op.FinalizeClusterIdentityProvider,
		periodicRequeue: k.secretInterval(15 * time.Minute)}

	policyCR := func(gvk schema.GroupVersionKind, r *PolicyReconciler) *cr[PolicyCR, PolicyStatus] {
		return &cr[PolicyCR, PolicyStatus]{k: k, gvk: gvk, reconcile: r.Reconcile, status: func(c *PolicyCR) *PolicyStatus { return &c.Status }, finalize: r.Finalize}
	}
	riskPolicies := policyCR(gvkRiskPolicy, NewRiskPolicyReconciler(cfg.Store))
	clusterRisk := policyCR(gvkClusterRiskPolicy, NewClusterRiskPolicyReconciler(cfg.Store))
	clusterSLA := policyCR(gvkClusterSLAPolicy, NewClusterSLAPolicyReconciler(cfg.Store))
	clusterFeed := policyCR(gvkClusterFeed, NewClusterFeedReconciler(cfg.Store))
	frameworks := policyCR(gvkComplianceFramework, NewComplianceFrameworkReconciler(cfg.Store))
	clusterFrameworks := policyCR(gvkClusterComplianceFramework, NewClusterComplianceFrameworkReconciler(cfg.Store))
	clusterParsers := policyCR(gvkClusterParser, NewClusterParserReconciler(cfg.Store))
	clusterSBOMs := policyCR(gvkClusterSBOMParser, NewClusterSBOMParserReconciler(cfg.Store))
	externalAnalyzers := policyCR(gvkExternalAnalyzer, NewExternalAnalyzerReconciler(cfg.Store))
	clusterExternalAnalyzers := policyCR(gvkClusterExternalAnalyzer, NewClusterExternalAnalyzerReconciler(cfg.Store))
	sbomAnalyzers := policyCR(gvkSBOMAnalyzer, NewSBOMAnalyzerReconciler(cfg.Store))
	clusterSBOMAnalyzers := policyCR(gvkClusterSBOMAnalyzer, NewClusterSBOMAnalyzerReconciler(cfg.Store))
	externalTrackers := policyCR(gvkExternalTracker, NewExternalTrackerReconciler(cfg.Store))
	clusterExternalTrackers := policyCR(gvkClusterExternalTracker, NewClusterExternalTrackerReconciler(cfg.Store))
	ticketTrackers := &cr[PolicyCR, PolicyStatus]{k: k, gvk: gvkTicketTracker, reconcile: op.ReconcileTicketTracker, status: func(c *PolicyCR) *PolicyStatus { return &c.Status }, finalize: op.FinalizeTicketTracker,
		periodicRequeue: k.secretInterval(time.Minute)} // its tickets wait while the token is an old one
	licenseGroups := policyCR(gvkLicenseGroup, NewLicenseGroupReconciler(cfg.Store))
	clusterLicenseGroups := policyCR(gvkClusterLicenseGroup, NewClusterLicenseGroupReconciler(cfg.Store))
	accessBindings := policyCR(gvkAccessBinding, NewAccessBindingReconciler(cfg.Store))
	accessBindings.periodicRequeue = 5 * time.Minute // a CustomRole it names may come, or go, after it (D234)
	clusterAccessBindings := policyCR(gvkClusterAccessBinding, NewClusterAccessBindingReconciler(cfg.Store))
	packageRegistries := policyCR(gvkPackageRegistry, NewPackageRegistryReconciler(cfg.Store, secrets, cfg.SecretStore))
	packageRegistries.periodicRequeue = k.secretInterval(15 * time.Minute)
	clusterPackageRegistries := policyCR(gvkClusterPackageRegistry, NewClusterPackageRegistryReconciler(cfg.Store))
	customRoles := policyCR(gvkCustomRole, NewCustomRoleReconciler(cfg.Store))
	exceptions := policyCR(gvkException, NewExceptionReconciler(cfg.Store))
	exceptions.periodicRequeue = 5 * time.Minute // how many findings it holds, and that it ended, are not changes of the resource
	automationPolicies := policyCR(gvkAutomationPolicy, NewAutomationPolicyReconciler(cfg.Store))
	scheduledReports := policyCR(gvkScheduledReport, NewScheduledReportReconciler(cfg.Store))
	retentionPolicies := policyCR(gvkRetentionPolicy, NewRetentionPolicyReconciler(cfg.Store))
	clusterRetentionPolicies := policyCR(gvkClusterRetentionPolicy, NewClusterRetentionPolicyReconciler(cfg.Store))
	for _, c := range []*cr[PolicyCR, PolicyStatus]{retentionPolicies, clusterRetentionPolicies} {
		c.periodicRequeue = 5 * time.Minute // another policy of the level may come before it, or go
	}
	hierarchyNodes := &cr[HierarchyNodeCR, HierarchyNodeStatus]{k: k, gvk: gvkHierarchyNode, reconcile: op.ReconcileHierarchyNode,
		status: func(c *HierarchyNodeCR) *HierarchyNodeStatus { return &c.Status }, finalize: op.FinalizeHierarchyNode,
		periodicRequeue: 5 * time.Minute} // its applications and their risk are no change of the resource
	dedupPolicies := policyCR(gvkDedupPolicy, NewDedupPolicyReconciler(cfg.Store))
	clusterDedupPolicies := policyCR(gvkClusterDedupPolicy, NewClusterDedupPolicyReconciler(cfg.Store))
	clusterAutomationPolicies := policyCR(gvkClusterAutomationPolicy, NewClusterAutomationPolicyReconciler(cfg.Store))
	clusterScanSources := policyCR(gvkClusterScanSource, NewClusterScanSourceReconciler(cfg.Store))
	clusterScanSources.periodicRequeue = time.Minute // what the collector finds is no change of the resource
	componentPolicies := policyCR(gvkComponentPolicy, NewComponentPolicyReconciler(cfg.Store))
	clusterComponentPolicies := policyCR(gvkClusterComponentPolicy, NewClusterComponentPolicyReconciler(cfg.Store))
	reportIngests := policyCR(gvkReportIngest, NewReportIngestReconciler(cfg.Store))
	pkgR := NewIntegrationPackageReconciler(cfg.Store)
	packages := &cr[PolicyCR, PolicyStatus]{k: k, gvk: gvkIntegrationPackage, reconcile: pkgR.Reconcile, status: func(c *PolicyCR) *PolicyStatus { return &c.Status }, finalize: pkgR.Finalize}
	parsers := policyCR(gvkParser, NewParserReconciler(cfg.Store))

	gen := builder.WithPredicates(predicate.GenerationChangedPredicate{}) // status writes do not retrigger
	// Cluster policies belong to no namespace and wait for no tenant.
	for name, c := range map[string]struct {
		gvk schema.GroupVersionKind
		r   reconcile.Reconciler
	}{"clusterriskpolicy": {gvkClusterRiskPolicy, clusterRisk}, "clusterslapolicy": {gvkClusterSLAPolicy, clusterSLA},
		"clusterfeed": {gvkClusterFeed, clusterFeed}, "clustercomplianceframework": {gvkClusterComplianceFramework, clusterFrameworks},
		"clusterparser": {gvkClusterParser, clusterParsers}, "clustersbomparser": {gvkClusterSBOMParser, clusterSBOMs},
		"clusterexternalanalyzer": {gvkClusterExternalAnalyzer, clusterExternalAnalyzers}, "clustersbomanalyzer": {gvkClusterSBOMAnalyzer, clusterSBOMAnalyzers},
		"clusterexternaltracker":  {gvkClusterExternalTracker, clusterExternalTrackers},
		"clusteraccessbinding":    {gvkClusterAccessBinding, clusterAccessBindings},
		"clusterlicensegroup":     {gvkClusterLicenseGroup, clusterLicenseGroups},
		"clusterpackageregistry":  {gvkClusterPackageRegistry, clusterPackageRegistries},
		"clusterdeduppolicy":      {gvkClusterDedupPolicy, clusterDedupPolicies},
		"clusterretentionpolicy":  {gvkClusterRetentionPolicy, clusterRetentionPolicies},
		"clusterautomationpolicy": {gvkClusterAutomationPolicy, clusterAutomationPolicies},
		"clusterscansource":       {gvkClusterScanSource, clusterScanSources},
		"clustercomponentpolicy":  {gvkClusterComponentPolicy, clusterComponentPolicies},
		"clusteridentityprovider": {gvkClusterIdentityProvider, clusterIdps}} {
		if err := ctrl.NewControllerManagedBy(mgr).Named(name).For(newObj(c.gvk), gen).Complete(c.r); err != nil {
			return nil, err
		}
	}
	if err := ctrl.NewControllerManagedBy(mgr).Named("tenant").For(newObj(gvkTenant), gen).Complete(tenants); err != nil {
		return nil, err
	}
	// A Tenant appearing or changing its namespaces can make waiting Applications and ScanSources
	// ready, so it requeues the resources in the namespaces it lists (D17, D20).
	for name, c := range map[string]struct {
		gvk schema.GroupVersionKind
		r   reconcile.Reconciler
	}{"application": {gvkApplication, apps}, "scansource": {gvkScanSource, sources}, "slapolicy": {gvkSLAPolicy, slaPolicies}, "riskpolicy": {gvkRiskPolicy, riskPolicies}, "connector": {gvkConnector, connectors}, "integrationpackage": {gvkIntegrationPackage, packages},
		"complianceframework": {gvkComplianceFramework, frameworks}, "parser": {gvkParser, parsers},
		"externalanalyzer": {gvkExternalAnalyzer, externalAnalyzers}, "sbomanalyzer": {gvkSBOMAnalyzer, sbomAnalyzers},
		"externaltracker": {gvkExternalTracker, externalTrackers}, "tickettracker": {gvkTicketTracker, ticketTrackers}, "licensegroup": {gvkLicenseGroup, licenseGroups},
		"packageregistry": {gvkPackageRegistry, packageRegistries}, "componentpolicy": {gvkComponentPolicy, componentPolicies}, "automationpolicy": {gvkAutomationPolicy, automationPolicies}, "deduppolicy": {gvkDedupPolicy, dedupPolicies}, "scheduledreport": {gvkScheduledReport, scheduledReports}, "retentionpolicy": {gvkRetentionPolicy, retentionPolicies}, "hierarchynode": {gvkHierarchyNode, hierarchyNodes}, "exception": {gvkException, exceptions}, "customrole": {gvkCustomRole, customRoles}, "reportingest": {gvkReportIngest, reportIngests},
		"identityprovider": {gvkIdentityProvider, idps}, "accessbinding": {gvkAccessBinding, accessBindings}} {
		gvk, when := c.gvk, gen
		if name == "identityprovider" { // a platform admin approves a domain in the status (D227)
			when = builder.WithPredicates(predicate.Or(predicate.GenerationChangedPredicate{}, domainApprovalChanged()))
		}
		if err := ctrl.NewControllerManagedBy(mgr).Named(name).For(newObj(gvk), when).
			Watches(newObj(gvkTenant), handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, o client.Object) []reconcile.Request {
				return k.requestsInTenantNamespaces(ctx, gvk, o)
			})).Complete(c.r); err != nil {
			return nil, err
		}
	}
	return mgr, nil
}

// domainApprovalChanged lets an update through when status.domains of an IdentityProvider changed.
func domainApprovalChanged() predicate.Predicate {
	domains := func(o client.Object) any {
		u, ok := o.(*unstructured.Unstructured)
		if !ok {
			return nil
		}
		v, _, _ := unstructured.NestedFieldNoCopy(u.Object, "status", "domains")
		return v
	}
	return predicate.Funcs{
		CreateFunc:  func(event.CreateEvent) bool { return false },
		DeleteFunc:  func(event.DeleteEvent) bool { return false },
		GenericFunc: func(event.GenericEvent) bool { return false },
		UpdateFunc: func(e event.UpdateEvent) bool {
			return e.ObjectOld != nil && e.ObjectNew != nil && !reflect.DeepEqual(domains(e.ObjectOld), domains(e.ObjectNew))
		},
	}
}

// Run starts the manager and blocks until ctx ends.
func Run(ctx context.Context, cfg ManagerConfig) error {
	mgr, err := NewManager(cfg)
	if err != nil {
		return err
	}
	return mgr.Start(ctx)
}

func newObj(gvk schema.GroupVersionKind) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(gvk)
	return u
}

// kube holds the Kubernetes-side helpers shared by the controllers.
type kube struct {
	c      client.Client
	reader client.Reader
	cfg    ManagerConfig
	logger *slog.Logger
}

func (k *kube) retryInterval() time.Duration {
	if k.cfg.RetryInterval > 0 {
		return k.cfg.RetryInterval
	}
	return 30 * time.Second
}

func (k *kube) secretInterval(usual time.Duration) time.Duration {
	if k.cfg.SecretInterval > 0 {
		return k.cfg.SecretInterval
	}
	return usual
}

// requestsInTenantNamespaces maps a Tenant event to the resources of kind gvk in its namespaces.
func (k *kube) requestsInTenantNamespaces(ctx context.Context, gvk schema.GroupVersionKind, o client.Object) []reconcile.Request {
	u, ok := o.(*unstructured.Unstructured)
	if !ok {
		return nil
	}
	namespaces, _, _ := unstructured.NestedStringSlice(u.Object, "spec", "namespaces")
	var out []reconcile.Request
	for _, ns := range namespaces {
		list := &unstructured.UnstructuredList{}
		list.SetGroupVersionKind(gvk.GroupVersion().WithKind(gvk.Kind + "List"))
		if err := k.reader.List(ctx, list, client.InNamespace(ns)); err != nil {
			k.logger.Warn("listing resources for a tenant event", "kind", gvk.Kind, "namespace", ns, "err", err)
			continue
		}
		for _, it := range list.Items {
			out = append(out, reconcile.Request{NamespacedName: types.NamespacedName{Namespace: it.GetNamespace(), Name: it.GetName()}})
		}
	}
	return out
}

// ensureTenantNamespaces creates the namespaces a Tenant owns if they are missing, and binds the
// secret-reader ClusterRole to the operator inside each (D1, doc 04: "created if missing").
func (k *kube) ensureTenantNamespaces(ctx context.Context, t *TenantCR) error {
	for _, name := range t.Spec.Namespaces {
		if err := domain.ValidateTenantNamespace(name, k.cfg.ServiceAccountNamespace); err != nil {
			return err
		}
		ns := &corev1.Namespace{}
		if err := k.reader.Get(ctx, types.NamespacedName{Name: name}, ns); apierrors.IsNotFound(err) {
			ns = &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{
				"app.kubernetes.io/managed-by": "rampart-operator",
				"rampart.aspm.dev/tenant":      t.Metadata.Name, // informational; never trusted for binding (D20)
			}}}
			if err := k.c.Create(ctx, ns); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("creating namespace %q: %w", name, err)
			}
		} else if err != nil {
			return fmt.Errorf("reading namespace %q: %w", name, err)
		}
		if k.cfg.SecretReaderClusterRole == "" || k.cfg.ServiceAccountName == "" {
			continue
		}
		rb := &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "rampart-secret-reader", Namespace: name,
				Labels: map[string]string{"app.kubernetes.io/managed-by": "rampart-operator"}},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: k.cfg.SecretReaderClusterRole},
			Subjects: []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: k.cfg.ServiceAccountName, Namespace: k.cfg.ServiceAccountNamespace}},
		}
		if err := k.c.Create(ctx, rb); err != nil {
			if !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("binding the secret reader in %q: %w", name, err)
			}
			var existing rbacv1.RoleBinding
			if gerr := k.c.Get(ctx, client.ObjectKey{Namespace: name, Name: rb.Name}, &existing); gerr != nil {
				return fmt.Errorf("reading existing secret reader RoleBinding in %q: %w", name, gerr)
			}
			if existing.RoleRef != rb.RoleRef {
				return fmt.Errorf("existing secret reader RoleBinding in %q has unexpected RoleRef %v", name, existing.RoleRef)
			}
			if existing.Labels["app.kubernetes.io/managed-by"] == "rampart-operator" && !reflect.DeepEqual(existing.Subjects, rb.Subjects) {
				existing.Subjects = rb.Subjects
				if uerr := k.c.Update(ctx, &existing); uerr != nil {
					return fmt.Errorf("updating secret reader RoleBinding in %q: %w", name, uerr)
				}
			}
		}
	}
	return nil
}

// cr is a generic controller for one kind: read the object, reconcile it with the store, write the
// status back only when it changed (D21: status is throttled, no update loops).
type cr[T any, S any] struct {
	k         *kube
	gvk       schema.GroupVersionKind
	reconcile func(context.Context, *T) (*S, error)
	status    func(*T) *S
	// finalize runs when the resource is deleted. It returns done=false to keep the resource (and the status to
	// write, if any) and try again later. A kind without one has no finalizer.
	finalize        func(context.Context, *T) (*S, bool, error)
	periodicRequeue time.Duration
}

func (r *cr[T, S]) Reconcile(ctx context.Context, req reconcile.Request) (reconcile.Result, error) {
	u := newObj(r.gvk)
	if err := r.k.c.Get(ctx, req.NamespacedName, u); err != nil {
		return reconcile.Result{}, client.IgnoreNotFound(err)
	}
	if u.GetDeletionTimestamp() != nil {
		return r.finalizeDeleted(ctx, u)
	}
	if r.finalize != nil && !controllerutil.ContainsFinalizer(u, Finalizer) {
		controllerutil.AddFinalizer(u, Finalizer)
		if err := r.k.c.Update(ctx, u); err != nil {
			return reconcile.Result{}, err
		}
	}
	var obj T
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj); err != nil {
		return reconcile.Result{}, fmt.Errorf("decoding %s %s: %w", r.gvk.Kind, req.NamespacedName, err)
	}
	if m := metaOf(&obj); m != nil {
		m.Generation = u.GetGeneration()
	}
	st, rerr := r.reconcile(ctx, &obj)
	if st == nil {
		return reconcile.Result{}, rerr
	}
	if err := r.writeStatus(ctx, u, st); err != nil {
		return reconcile.Result{}, err
	}
	if rerr != nil {
		return reconcile.Result{}, rerr // backoff
	}
	// A resource waiting for something outside the cluster (a Tenant, a Secret) is retried, so it
	// recovers without anyone touching it.
	if readyFalse(st) {
		return reconcile.Result{RequeueAfter: r.k.retryInterval()}, nil
	}
	if r.periodicRequeue > 0 {
		return reconcile.Result{RequeueAfter: r.periodicRequeue}, nil
	}
	return reconcile.Result{}, nil
}

// finalizeDeleted does the work a deletion needs (docs/16 D21, D49), then lets the resource go. The work can be
// repeated: if the operator stops halfway, the next pass does it again.
func (r *cr[T, S]) finalizeDeleted(ctx context.Context, u *unstructured.Unstructured) (reconcile.Result, error) {
	if r.finalize == nil || !controllerutil.ContainsFinalizer(u, Finalizer) {
		return reconcile.Result{}, nil
	}
	var obj T
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj); err != nil {
		return reconcile.Result{}, fmt.Errorf("decoding %s %s/%s: %w", r.gvk.Kind, u.GetNamespace(), u.GetName(), err)
	}
	if m := metaOf(&obj); m != nil {
		m.Generation = u.GetGeneration()
	}
	st, done, err := r.finalize(ctx, &obj)
	if err != nil {
		return reconcile.Result{}, err
	}
	if !done {
		if st != nil {
			if err := r.writeStatus(ctx, u, st); err != nil {
				return reconcile.Result{}, err
			}
		}
		return reconcile.Result{RequeueAfter: r.k.retryInterval()}, nil
	}
	controllerutil.RemoveFinalizer(u, Finalizer)
	return reconcile.Result{}, client.IgnoreNotFound(r.k.c.Update(ctx, u))
}

func (r *cr[T, S]) writeStatus(ctx context.Context, u *unstructured.Unstructured, st *S) error {
	want, err := runtime.DefaultUnstructuredConverter.ToUnstructured(st)
	if err != nil {
		return err
	}
	have, _, _ := unstructured.NestedMap(u.Object, "status")
	if equalStatus(have, want) {
		return nil
	}
	u.Object["status"] = want
	return r.k.c.Status().Update(ctx, u)
}

func readyFalse[S any](st *S) bool {
	b, _ := json.Marshal(st)
	var m struct {
		Conditions []Condition `json:"conditions"`
	}
	_ = json.Unmarshal(b, &m)
	for _, c := range m.Conditions {
		if c.Type == "Ready" && c.Status != "True" {
			return true
		}
	}
	return false
}

// equalStatus compares two status maps ignoring condition transition times, which only move when a
// condition actually changes.
func equalStatus(a, b map[string]any) bool {
	return canonical(a) == canonical(b)
}

func canonical(m map[string]any) string {
	cp := runtime.DeepCopyJSON(map[string]any(m))
	if conds, ok := cp["conditions"].([]any); ok {
		for _, c := range conds {
			if cm, ok := c.(map[string]any); ok {
				delete(cm, "lastTransitionTime")
			}
		}
	}
	b, _ := json.Marshal(cp)
	return string(b)
}

func metaOf(obj any) *Metadata {
	switch v := obj.(type) {
	case *TenantCR:
		return &v.Metadata
	case *ApplicationCR:
		return &v.Metadata
	case *ScanSourceCR:
		return &v.Metadata
	case *SLAPolicyCR:
		return &v.Metadata
	}
	return nil
}

// apiSecretProvider reads Secrets straight from the API server (uncached).
type apiSecretProvider struct{ reader client.Reader }

func (p *apiSecretProvider) GetSecret(ctx context.Context, namespace, name, key string) ([]byte, error) {
	var s corev1.Secret
	if err := p.reader.Get(ctx, types.NamespacedName{Namespace: namespace, Name: name}, &s); err != nil {
		return nil, err
	}
	v, ok := s.Data[key]
	if !ok {
		return nil, fmt.Errorf("secret %s/%s has no key %q", namespace, name, key)
	}
	return v, nil
}

// firstSet is the first value that is not empty.
func firstSet(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}
