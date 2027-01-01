package operator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"rampart/internal/automation"
	"rampart/internal/componentpolicy"
	"rampart/internal/integrations/declarative"
	"slices"
	"strings"
	"time"

	"rampart/internal/collector"
	"rampart/internal/config/apply"
	"rampart/internal/crosstool"
	"rampart/internal/domain"
	"rampart/internal/exception"
	"rampart/internal/report"
	"rampart/internal/risk"
	"rampart/internal/secrets"
	"rampart/internal/store"

	"github.com/google/uuid"
)

// SecretProvider abstracts retrieving secrets from Kubernetes.
type SecretProvider interface {
	GetSecret(ctx context.Context, namespace, name, key string) ([]byte, error)
}

// SecretMaterialStore abstracts storing secret material into PostgreSQL. Implementations
// receive ciphertext only; wrap them in EncryptingSecretStore.
type SecretMaterialStore interface {
	SaveSecretMaterial(ctx context.Context, tenantID uuid.UUID, key string, encryptedValue []byte) error
	DeleteSecretMaterialPrefix(ctx context.Context, tenantID uuid.UUID, prefix string) error
}

// EncryptingSecretStore encrypts secret material (AES-256-GCM, per-tenant key, D1) before it
// reaches the underlying store. The reconcilers hand it the plaintext they read from the
// Kubernetes Secret; nothing readable is ever written to PostgreSQL.
type EncryptingSecretStore struct {
	Inner  SecretMaterialStore
	Cipher *secrets.Cipher
}

// SaveSecretMaterial encrypts value for the tenant and stores it under key.
func (s *EncryptingSecretStore) SaveSecretMaterial(ctx context.Context, tenantID uuid.UUID, key string, value []byte) error {
	ct, err := s.Cipher.Encrypt(tenantID, key, value)
	if err != nil {
		return fmt.Errorf("encrypting secret material: %w", err)
	}
	return s.Inner.SaveSecretMaterial(ctx, tenantID, key, ct)
}

// DeleteSecretMaterialPrefix delegates prefix deletion to the underlying store.
func (s *EncryptingSecretStore) DeleteSecretMaterialPrefix(ctx context.Context, tenantID uuid.UUID, prefix string) error {
	if s.Inner != nil {
		return s.Inner.DeleteSecretMaterialPrefix(ctx, tenantID, prefix)
	}
	return nil
}

// TenantReconciler handles reconciliation of Tenant custom resources.
type TenantReconciler struct {
	store        apply.ConfigStore
	ownNamespace string
}

func NewTenantReconciler(store apply.ConfigStore) *TenantReconciler {
	return &TenantReconciler{store: store}
}

func (r *TenantReconciler) Reconcile(ctx context.Context, cr *TenantCR) (*TenantStatus, error) {
	status := &cr.Status
	slug := cr.Metadata.Name
	if slug == "" {
		status.SetCondition("Ready", "False", "InvalidName", "metadata.name cannot be empty")
		return status, fmt.Errorf("metadata.name cannot be empty")
	}

	existing, err := r.store.GetTenantBySlug(ctx, slug)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	tenantID := domain.NewID()
	if existing != nil {
		tenantID = existing.ID
	}

	displayName := cr.Spec.DisplayName
	if displayName == "" {
		displayName = slug
	}

	tenant := domain.Tenant{
		ID:          tenantID,
		Slug:        slug,
		DisplayName: displayName,
		CreatedAt:   time.Now().UTC(),
	}

	if err := r.store.SaveTenant(ctx, tenant); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}

	// D20: the binding between namespaces and a tenant comes only from spec.namespaces.
	// Validate every requested namespace (including Rampart's own namespace) before claiming any in PostgreSQL.
	for _, ns := range cr.Spec.Namespaces {
		if err := domain.ValidateTenantNamespace(ns, r.ownNamespace); err != nil {
			status.SetCondition("Ready", "False", "ReservedNamespace", err.Error())
			return status, nil
		}
	}
	if syncer, ok := r.store.(interface {
		SyncTenantNamespaces(ctx context.Context, tenantID uuid.UUID, namespaces []string) error
	}); ok {
		if err := syncer.SyncTenantNamespaces(ctx, tenant.ID, cr.Spec.Namespaces); err != nil {
			if errors.Is(err, apply.ErrNamespaceOwned) {
				status.SetCondition("Ready", "False", "NamespaceOwnedByOtherTenant",
					"one or more namespaces are already listed by another tenant")
				return status, nil
			}
			status.SetCondition("Ready", "False", "StorageError", err.Error())
			return status, err
		}
	} else {
		for _, ns := range cr.Spec.Namespaces {
			if err := r.store.ClaimNamespace(ctx, tenant.ID, ns); err != nil {
				if errors.Is(err, apply.ErrNamespaceOwned) {
					status.SetCondition("Ready", "False", "NamespaceOwnedByOtherTenant",
						fmt.Sprintf("namespace %q is already listed by another tenant", ns))
					return status, nil
				}
				status.SetCondition("Ready", "False", "StorageError", err.Error())
				return status, err
			}
		}
	}

	status.ObservedGeneration = cr.Metadata.Generation
	status.TenantID = tenant.ID.String()

	// docs/54 W7, D160: the internal packages. A list that does not validate is not stored, so the one in force stays (an
	// internal package must not leave the cluster because a new pattern was mistyped), and Ready says why.
	if err := domain.ValidateInternalPackages(cr.Spec.InternalPackages); err != nil {
		status.SetCondition("Ready", "False", "InvalidInternalPackages", err.Error()+"; the previous list stays in force")
		return status, nil
	}
	if err := r.store.SaveTenantInternalPackages(ctx, tenant.ID, cr.Spec.InternalPackages); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	// D233: the same rule for the quotas. A mistyped one leaves the previous limit, not no limit.
	if err := cr.Spec.Quotas.Validate(); err != nil {
		status.SetCondition("Ready", "False", "InvalidQuotas", err.Error()+"; the previous quotas stay in force")
		return status, nil
	}
	if err := r.store.SaveTenantQuotas(ctx, tenant.ID, cr.Spec.Quotas); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	status.SetCondition("Ready", "True", "Reconciled", "Tenant configuration reconciled successfully")
	return status, nil
}

// ApplicationReconciler handles reconciliation of Application custom resources.
type ApplicationReconciler struct {
	store apply.ConfigStore
}

func NewApplicationReconciler(store apply.ConfigStore) *ApplicationReconciler {
	return &ApplicationReconciler{store: store}
}

func (r *ApplicationReconciler) Reconcile(ctx context.Context, cr *ApplicationCR) (*ApplicationStatus, error) {
	status := &cr.Status
	// D20: the tenant is whichever one lists this namespace in spec.namespaces. The namespace
	// name is never a tenant name and a label is never trusted.
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	if tenant == nil {
		// D17: a namespaced CR in a namespace that has no Tenant gets Ready=False, reason TenantNotFound
		status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		return status, nil
	}

	existing, err := r.store.GetApplicationBySlug(ctx, tenant.ID, cr.Metadata.Name)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	appID := domain.NewID()
	if existing != nil {
		appID = existing.ID
	}

	if cr.Spec.DisplayName == "" {
		cr.Spec.DisplayName = cr.Metadata.Name
	}
	app, err := cr.Spec.ToApplication(appID, tenant.ID, cr.Metadata.Name)
	if err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	app.CreatedAt = time.Now().UTC()

	if err := r.store.SaveApplication(ctx, app); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}

	status.ObservedGeneration = cr.Metadata.Generation
	status.ApplicationID = app.ID.String()
	status.SetCondition("Ready", "True", "Reconciled", "Application reconciled successfully")
	return status, nil
}

// ScanSourceReconciler handles reconciliation of ScanSource custom resources and secret synchronization.
type ScanSourceReconciler struct {
	store       apply.ConfigStore
	secrets     SecretProvider
	secretStore SecretMaterialStore
}

func NewScanSourceReconciler(store apply.ConfigStore, secrets SecretProvider, secretStore SecretMaterialStore) *ScanSourceReconciler {
	return &ScanSourceReconciler{
		store:       store,
		secrets:     secrets,
		secretStore: secretStore,
	}
}

func (r *ScanSourceReconciler) Reconcile(ctx context.Context, cr *ScanSourceCR) (*ScanSourceStatus, error) {
	status := &cr.Status
	// D20: the tenant is whichever one lists this namespace in spec.namespaces. The namespace
	// name is never a tenant name and a label is never trusted.
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	if tenant == nil {
		// D17: a namespaced CR in a namespace that has no Tenant gets Ready=False, reason TenantNotFound
		status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		return status, nil
	}

	// Application binding resolution (D140, D17)
	var appID uuid.UUID
	hasRef := cr.Spec.ApplicationRef.Name != "" ||
		cr.Spec.ApplicationRef.Repository != "" ||
		(cr.Spec.ApplicationRef.Selector != nil && len(cr.Spec.ApplicationRef.Selector.MatchLabels) > 0)
	if hasRef {
		if err := cr.Spec.ApplicationRef.Validate(); err != nil {
			status.SetCondition("Ready", "False", "InvalidApplicationRef", err.Error())
			return status, nil
		}
		app, err := r.store.FindApplicationByRef(ctx, tenant.ID, cr.Spec.ApplicationRef)
		if errors.Is(err, domain.ErrAmbiguousApplicationRef) {
			status.SetCondition("Ready", "False", "AmbiguousApplicationRef", err.Error())
			return status, nil
		}
		if err != nil {
			status.SetCondition("Ready", "False", "StorageError", err.Error())
			return status, err
		}
		if app == nil {
			status.SetCondition("Ready", "False", "ApplicationNotFound", "no matching application found for applicationRef in tenant")
			return status, nil
		}
		appID = app.ID
	}

	// Security categories validation
	categories := cr.Spec.Categories
	if len(categories) == 0 {
		categories = []string{"all"}
	}
	for _, cat := range categories {
		if cat != "all" && !domain.FindingCategory(cat).IsValid() {
			status.SetCondition("Ready", "False", "InvalidCategory", fmt.Sprintf("invalid security category %q", cat))
			return status, nil
		}
	}

	// Federation spec validation
	feds := cr.Spec.Auth.AllFederations()
	for i, fed := range feds {
		if err := fed.Validate(); err != nil {
			status.SetCondition("Ready", "False", "InvalidFederation", fmt.Sprintf("invalid federation[%d]: %v", i, err))
			return status, nil
		}
	}

	// Secret synchronization (D4 line 30, D17)
	var secretName, secretKey string
	if cr.Spec.Auth.TokenSecretRef != nil {
		secretName = cr.Spec.Auth.TokenSecretRef.Name
		secretKey = cr.Spec.Auth.TokenSecretRef.Key
	} else if cr.Spec.SecretRef != nil {
		secretName = cr.Spec.SecretRef.Name
		secretKey = cr.Spec.SecretRef.Key
	}

	if secretName != "" && secretKey != "" {
		if r.secrets == nil || r.secretStore == nil {
			status.SetCondition("Ready", "False", "SecretStoreUnavailable", "secretRef cannot be synced because secret reader or encrypted secret store is not configured")
			return status, nil
		}
		secretBytes, err := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, secretName, secretKey)
		if err != nil {
			status.SetCondition("Ready", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secretRef %s/%s: %v", secretName, secretKey, err))
			return status, nil
		}

		matKey := fmt.Sprintf("scansource:%s:%s", cr.Metadata.Name, secretKey)
		if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, matKey, secretBytes); err != nil {
			status.SetCondition("Ready", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync secret material: %v", err))
			return status, err
		}
	}

	if err := domain.ValidateTrackedRefs(cr.Spec.TrackedRefs); err != nil {
		status.SetCondition("Ready", "False", "InvalidTrackedRefs", err.Error())
		return status, nil
	}
	policy := domain.WithTrackedRefs(cr.Spec.IngestionPolicy, cr.Spec.TrackedRefs)
	if policy != nil {
		if err := policy.Validate(); err != nil {
			status.SetCondition("Ready", "False", "InvalidPolicy", fmt.Sprintf("invalid ingestionPolicy: %v", err))
			return status, nil
		}
	}

	for _, tr := range cr.Spec.TrustRules {
		if err := tr.Validate(); err != nil {
			status.SetCondition("Ready", "False", "InvalidTrustRule", fmt.Sprintf("invalid trustRule: %v", err))
			return status, nil
		}
	}

	scanType := cr.Spec.Type
	if scanType == "" {
		scanType = cr.Spec.ScannerFamily
	}
	if scanType == "" {
		scanType = "upload"
	}
	srcRecord := &domain.ScanSource{
		TenantID:        tenant.ID,
		Name:            cr.Metadata.Name,
		ScannerFamily:   cr.Spec.ScannerFamily,
		Type:            scanType,
		ApplicationID:   appID,
		ApplicationRef:  cr.Spec.ApplicationRef,
		Categories:      categories,
		Auth:            cr.Spec.Auth,
		IngestionPolicy: policy,
	}
	sourceID, err := r.store.SaveScanSourceRecord(ctx, srcRecord)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}

	trustRules := append([]domain.TrustRule(nil), cr.Spec.TrustRules...)
	for _, fed := range feds {
		if len(fed.BoundClaims) > 0 {
			trustRules = append(trustRules, fed.TrustRule()) // provider and claim names bind the token (D80, docs/51 1.3)
		}
	}

	// The stored rules are replaced every time, with an empty list too: a federation removed from the resource must stop
	// working (docs/51 step 1.3; before, the old rows stayed and CI could still exchange tokens).
	trSaver, ok := r.store.(interface {
		SaveTrustRules(ctx context.Context, tenantID, scanSourceID uuid.UUID, rules []domain.TrustRule) error
	})
	if !ok && len(trustRules) > 0 {
		status.SetCondition("Ready", "False", "StorageError", "store does not support trust rules")
		return status, fmt.Errorf("store does not support trust rules")
	}
	if ok {
		if err := trSaver.SaveTrustRules(ctx, tenant.ID, sourceID, trustRules); err != nil {
			status.SetCondition("Ready", "False", "StorageError", fmt.Sprintf("failed to save trust rules: %v", err))
			return status, err
		}
	}

	status.ObservedGeneration = cr.Metadata.Generation
	status.ScanSourceID = sourceID.String()
	status.SetCondition("Ready", "True", "Reconciled", "ScanSource reconciled successfully")
	return status, nil
}

// SLAPolicyReconciler handles reconciliation of SLAPolicy custom resources (docs/16 D41).
type SLAPolicyReconciler struct {
	store apply.ConfigStore
}

// NewSLAPolicyReconciler returns a reconciler.
func NewSLAPolicyReconciler(store apply.ConfigStore) *SLAPolicyReconciler {
	return &SLAPolicyReconciler{store: store}
}

// Reconcile stores the policy of the tenant that owns the namespace. A spec that fails validation is stored with
// its reason, is not applied (the tenant keeps the policy it had, or the built-in one), and says why in Ready.
func (r *SLAPolicyReconciler) Reconcile(ctx context.Context, cr *SLAPolicyCR) (*SLAPolicyStatus, error) {
	status := &cr.Status
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	if tenant == nil {
		status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		return status, nil
	}
	spec, err := json.Marshal(cr.Spec)
	if err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	obj := apply.PolicyObject{Namespace: cr.Metadata.Namespace, Name: cr.Metadata.Name, Spec: spec, Generation: cr.Metadata.Generation}
	if _, perr := risk.ParseSLAPolicy(spec); perr != nil {
		obj.Error = perr.Error()
	}
	if err := r.store.SaveSLAPolicy(ctx, tenant.ID, obj); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	status.ObservedGeneration = cr.Metadata.Generation
	if obj.Error != "" {
		status.SetCondition("Ready", "False", "InvalidSpec", obj.Error)
		return status, nil
	}
	status.SetCondition("Ready", "True", "Reconciled", "SLAPolicy reconciled; due dates are recomputed in the background")
	return status, nil
}

// PolicyReconciler reconciles RiskPolicy, ClusterRiskPolicy, ClusterSLAPolicy (D62), ClusterFeedMirror (D86),
// ComplianceFramework and ClusterComplianceFramework (D102), the way SLAPolicyReconciler
// reconciles SLAPolicy (D41): a spec that fails validation is stored with its reason and not applied, and Ready
// says why. A namespaced policy belongs to the tenant that owns its namespace; a cluster policy to every tenant.
type PolicyReconciler struct {
	store   apply.ConfigStore
	kind    string // risk | sla | feeds | compliance | …
	cluster bool
	label   string // the resource kind, for messages
	parse   func([]byte) error
	// check, when set, validates instead of parse and also sees the resource's name.
	check func(name string, spec []byte) error
	// checkNS, when set, validates instead of check and parse and also sees the resource's namespace (a namespaced
	// analyzer or tracker may name a Service only in its own namespace, docs/51 step 1.4).
	checkNS func(namespace, name string, spec []byte) error
	// shape, when set, is the form the spec is stored in (a ClusterSBOMParser is kept as the whole resource, with its kind).
	shape func(name string, spec []byte) []byte
	// syncSecrets, when set, copies the Secrets a valid namespaced spec names into the tenant's encrypted secret
	// material before the spec is stored. A Secret that cannot be read makes the spec not in force, with the reason.
	syncSecrets func(ctx context.Context, tenantID uuid.UUID, namespace, name string, spec []byte) error
	// tenantCheck, when set, validates a namespaced spec against its tenant (a ReportIngest's object prefix, D20).
	tenantCheck func(tenantID uuid.UUID, spec []byte) error
	// statusOf, when set, writes the Ready condition of a valid namespaced resource from what the server did with it
	// (a ReportIngest's run, D177) instead of the plain "reconciled".
	statusOf func(ctx context.Context, tenantID uuid.UUID, cr *PolicyCR, spec []byte, status *PolicyStatus)
	// clusterStatusOf is statusOf for a resource of the cluster.
	clusterStatusOf func(ctx context.Context, name string, spec []byte, status *PolicyStatus)
	// notInForce, when set, says why a valid namespaced resource does nothing yet: the Ready condition with its reason and
	// message. Without a reason it does what it says.
	notInForce func(ctx context.Context, tenantID uuid.UUID, spec []byte) (ready, reason, message string)
	// forget, when set, removes what the server keeps about a deleted namespaced resource.
	forget func(ctx context.Context, tenantID uuid.UUID, namespace, name string) error
}

// NewComplianceFrameworkReconciler reconciles namespaced ComplianceFramework resources (D102).
func NewComplianceFrameworkReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "compliance", label: "ComplianceFramework", check: apply.ValidateFramework}
}

// NewClusterComplianceFrameworkReconciler reconciles ClusterComplianceFramework resources (D102).
func NewClusterComplianceFrameworkReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "compliance", cluster: true, label: "ClusterComplianceFramework", check: apply.ValidateFramework}
}

// NewParserReconciler reconciles namespaced Parser resources (docs/29).
func NewParserReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "parser", cluster: false, label: "Parser", check: apply.ValidateTenantParser}
}

// NewClusterParserReconciler reconciles ClusterParser resources (docs/29).
func NewClusterParserReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "parser", cluster: true, label: "ClusterParser", check: apply.ValidateParser}
}

// NewClusterSBOMParserReconciler reconciles ClusterSBOMParser resources: the readers of SBOM formats (docs/29). They are
// kept with the cluster's other parsers, as the whole resource so the server can tell them from a report parser.
func NewClusterSBOMParserReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "parser", cluster: true, label: "ClusterSBOMParser",
		check: domain.ValidateClusterSBOMParserSpec, shape: domain.StoredSBOMParser}
}

// NewClusterExternalAnalyzerReconciler reconciles ClusterExternalAnalyzer resources: a service that Rampart calls over gRPC (docs/16 D143).
func NewClusterExternalAnalyzerReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.AnalyzerKindExternal, cluster: true, label: "ClusterExternalAnalyzer",
		check: func(_ string, spec []byte) error { _, err := domain.ParseExternalAnalyzerSpec(spec, false); return err }}
}

// NewExternalAnalyzerReconciler reconciles the namespaced ExternalAnalyzer: the same, for one tenant, which may name a Service and not an address.
func NewExternalAnalyzerReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.AnalyzerKindExternal, label: "ExternalAnalyzer",
		checkNS: func(ns, _ string, spec []byte) error {
			_, err := domain.ParseTenantExternalAnalyzerSpec(spec, ns)
			return err
		}}
}

// NewClusterSBOMAnalyzerReconciler reconciles ClusterSBOMAnalyzer resources: the matcher inside the server.
func NewClusterSBOMAnalyzerReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.AnalyzerKindSBOM, cluster: true, label: "ClusterSBOMAnalyzer",
		check: func(_ string, spec []byte) error { _, err := domain.ParseSBOMAnalyzerSpec(spec); return err }}
}

// NewSBOMAnalyzerReconciler reconciles the namespaced SBOMAnalyzer: the same, for one tenant.
func NewSBOMAnalyzerReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.AnalyzerKindSBOM, label: "SBOMAnalyzer",
		check: func(_ string, spec []byte) error { _, err := domain.ParseSBOMAnalyzerSpec(spec); return err }}
}

// NewClusterExternalTrackerReconciler reconciles ClusterExternalTracker resources: cluster-wide ticketing containers.
func NewClusterExternalTrackerReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.TrackerKindExternal, cluster: true, label: "ClusterExternalTracker",
		check: func(_ string, spec []byte) error { _, err := domain.ParseExternalTrackerSpec(spec, false); return err }}
}

// NewExternalTrackerReconciler reconciles namespaced ExternalTracker resources for a single tenant.
func NewExternalTrackerReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.TrackerKindExternal, label: "ExternalTracker",
		checkNS: func(ns, _ string, spec []byte) error {
			_, err := domain.ParseTenantExternalTrackerSpec(spec, ns)
			return err
		}}
}

// NewClusterLicenseGroupReconciler reconciles ClusterLicenseGroup resources: a named set of SPDX licences every tenant
// sees (docs/54 W6, D158).
func NewClusterLicenseGroupReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.LicenseGroupKind, cluster: true, label: "ClusterLicenseGroup",
		parse: func(b []byte) error { _, err := domain.ParseLicenseGroupSpec(b); return err }}
}

// NewLicenseGroupReconciler reconciles the namespaced LicenseGroup: the same, for one tenant.
func NewLicenseGroupReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.LicenseGroupKind, label: "LicenseGroup",
		parse: func(b []byte) error { _, err := domain.ParseLicenseGroupSpec(b); return err }}
}

// NewClusterAccessBindingReconciler reconciles ClusterAccessBinding resources: a role on whole tenants (D213).
func NewClusterAccessBindingReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.AccessBindingKind, cluster: true, label: "ClusterAccessBinding",
		parse: func(b []byte) error { _, err := domain.ParseClusterAccessBindingSpec(b); return err }}
}

// NewAccessBindingReconciler reconciles AccessBinding resources: a role on the tenant, on parts of its hierarchy or on
// its applications (D213).
func NewAccessBindingReconciler(store apply.ConfigStore) *PolicyReconciler {
	r := &PolicyReconciler{store: store, kind: domain.AccessBindingKind, label: "AccessBinding",
		parse: func(b []byte) error { _, err := domain.ParseAccessBindingSpec(b); return err }}
	r.notInForce = func(ctx context.Context, tenantID uuid.UUID, raw []byte) (ready, reason, message string) {
		spec, err := domain.ParseAccessBindingSpec(raw)
		rs, ok := store.(interface {
			CustomRoles(ctx context.Context, tenantID uuid.UUID) (domain.CustomRoles, error)
		})
		if err != nil || !ok || !strings.HasPrefix(spec.Role, domain.CustomRolePrefix) {
			return "", "", ""
		}
		roles, err := rs.CustomRoles(ctx, tenantID)
		if err != nil {
			return "Unknown", "Pending", "reading the roles of the tenant failed: " + err.Error()
		}
		if _, _, problem := roles.Resolve(spec.Role); problem != "" {
			return "False", "RoleNotFound", problem + ", so this binding gives nothing"
		}
		return "", "", ""
	}
	return r
}

// NewCustomRoleReconciler reconciles CustomRole resources: a role of one tenant (D234).
func NewCustomRoleReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.CustomRoleKind, label: "CustomRole",
		parse: func(b []byte) error { _, err := domain.ParseCustomRoleSpec(b); return err }}
}

// NewClusterPackageRegistryReconciler reconciles ClusterPackageRegistry resources (docs/54 W2, D161).
func NewClusterPackageRegistryReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: domain.PackageRegistryKind, cluster: true, label: "ClusterPackageRegistry",
		parse: func(b []byte) error { _, err := domain.ParseClusterPackageRegistrySpec(b); return err }}
}

// NewPackageRegistryReconciler reconciles namespaced PackageRegistry resources.
// The Secret its credentialsSecretRef names is read from the registry's own namespace and kept encrypted (D175).
func NewPackageRegistryReconciler(store apply.ConfigStore, secrets SecretProvider, secretStore SecretMaterialStore) *PolicyReconciler {
	r := &PolicyReconciler{store: store, kind: domain.PackageRegistryKind, label: "PackageRegistry",
		parse: func(b []byte) error { _, err := domain.ParsePackageRegistrySpec(b); return err }}
	r.syncSecrets = func(ctx context.Context, tenantID uuid.UUID, namespace, name string, raw []byte) error {
		spec, err := domain.ParsePackageRegistrySpec(raw)
		if err != nil {
			return err
		}
		if !spec.HasCredentials() {
			if secretStore != nil {
				if err := secretStore.DeleteSecretMaterialPrefix(ctx, tenantID, domain.PackageRegistrySecretStorageKey(namespace, name, "")); err != nil {
					return fmt.Errorf("clearing removed credentials: %w", err)
				}
			}
			return nil
		}
		if secrets == nil || secretStore == nil {
			return fmt.Errorf("credentialsSecretRef cannot be read: the operator runs without secret storage")
		}
		creds, err := readRegistryCredentials(ctx, secrets, namespace, spec.CredentialsSecretRef)
		if err != nil {
			return err
		}
		// Every slot is written, the unused ones empty, so a registry moved from a password to a token does not keep
		// sending the old password.
		for _, slot := range domain.PackageRegistryCredentialSlots {
			if err := secretStore.SaveSecretMaterial(ctx, tenantID, domain.PackageRegistrySecretStorageKey(namespace, name, slot), creds[slot]); err != nil {
				return fmt.Errorf("storing credential %s: %w", slot, err)
			}
		}
		return nil
	}
	r.forget = func(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
		if secretStore == nil {
			return nil
		}
		return secretStore.DeleteSecretMaterialPrefix(ctx, tenantID, domain.PackageRegistrySecretStorageKey(namespace, name, ""))
	}
	return r
}

// readRegistryCredentials reads a registry's Secret: with key set, that key is a token; otherwise username and
// password (Basic) or token (Bearer). Values are trimmed of the newline a `kubectl create secret --from-file` leaves.
func readRegistryCredentials(ctx context.Context, secrets SecretProvider, namespace string, ref domain.SecretKeyRef) (map[string][]byte, error) {
	get := func(key string) ([]byte, error) {
		b, err := secrets.GetSecret(ctx, namespace, ref.Name, key)
		return bytes.TrimSpace(b), err
	}
	out := map[string][]byte{"username": nil, "password": nil, "token": nil}
	if ref.Key != "" {
		tok, err := get(ref.Key)
		if err != nil || len(tok) == 0 {
			return nil, fmt.Errorf("secret %s/%s has no value under key %q", namespace, ref.Name, ref.Key)
		}
		out["token"] = tok
		return out, nil
	}
	user, uerr := get("username")
	if uerr == nil && len(user) > 0 {
		pass, perr := get("password")
		if perr != nil || len(pass) == 0 {
			return nil, fmt.Errorf("secret %s/%s has username but no password", namespace, ref.Name)
		}
		out["username"], out["password"] = user, pass
		return out, nil
	}
	tok, terr := get("token")
	if terr != nil || len(tok) == 0 {
		return nil, fmt.Errorf("secret %s/%s has neither username and password nor token", namespace, ref.Name)
	}
	out["token"] = tok
	return out, nil
}

// NewClusterAutomationPolicyReconciler reconciles ClusterAutomationPolicy resources (D228).
func NewClusterAutomationPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: automation.Kind, cluster: true, label: "ClusterAutomationPolicy",
		parse: func(b []byte) error { _, err := automation.Parse(b); return err }}
}

// NewClusterScanSourceReconciler reconciles ClusterScanSource resources (D236). The collector reads the reports; the status says how it went.
func NewClusterScanSourceReconciler(store apply.ConfigStore) *PolicyReconciler {
	r := &PolicyReconciler{store: store, kind: domain.ClusterScanSourceKind, cluster: true, label: "ClusterScanSource",
		parse: func(b []byte) error { _, err := domain.ParseClusterScanSourceSpec(b); return err }}
	r.clusterStatusOf = func(ctx context.Context, name string, raw []byte, status *PolicyStatus) {
		sp, err := domain.ParseClusterScanSourceSpec(raw)
		if err != nil {
			return // refused before
		}
		ss, ok := store.(domain.ClusterScanSourceStatusStore)
		if !ok {
			status.SetCondition("Ready", "Unknown", "Pending", "the server records what it does with this resource; this store cannot read it")
			return
		}
		all, err := ss.ListClusterScanSourceStatus(ctx)
		if err != nil {
			status.SetCondition("Ready", "Unknown", "Pending", "reading the server's state failed: "+err.Error())
			return
		}
		i := slices.IndexFunc(all, func(st domain.ClusterScanSourceStatus) bool {
			return st.Name == name && st.SpecHash == collector.SpecHash(sp)
		})
		if i < 0 {
			status.SetCondition("Ready", "Unknown", "Pending", "waiting for the collector to look at the cluster")
			return
		}
		ready, reason, message := clusterScanSourceReady(all[i])
		status.SetCondition("Ready", ready, reason, message)
	}
	return r
}

// clusterScanSourceReady is True while at least one resource is read. It leaves out what changes with every look, so that the resource is
// not written every time.
func clusterScanSourceReady(st domain.ClusterScanSourceStatus) (ready, reason, message string) {
	if st.Reason != "" {
		return "False", st.Reason, st.Message
	}
	var lines []string
	first, failed := "", 0
	for _, r := range st.Resources {
		line := fmt.Sprintf("%s: %d reports of %d workloads", r.Resource, r.Reports, r.Workloads)
		if r.NoTenant > 0 {
			line += fmt.Sprintf(", %d reports of namespaces that belong to no tenant", r.NoTenant)
		}
		if r.Reason != "" {
			failed++
			first = firstSet(first, r.Reason)
			line = fmt.Sprintf("%s: %s, %s", r.Resource, r.Reason, r.Message)
		}
		lines = append(lines, line)
	}
	parts := len(st.Resources)
	if r := st.Running; r != nil {
		parts++
		line := fmt.Sprintf("pods: %d images of %d workloads", r.Images, r.Workloads)
		if r.NoTenant > 0 {
			line += ", and pods of namespaces that belong to no tenant" // how many changes all the time
		}
		if r.Reason != "" {
			failed++
			first = firstSet(first, r.Reason)
			line = fmt.Sprintf("pods: %s, %s", r.Reason, r.Message)
		}
		lines = append(lines, line)
	}
	if st.Message != "" {
		lines = append(lines, st.Message)
	}
	switch message = strings.Join(lines, "; "); {
	case failed == 0:
		return "True", "Reading", message
	case failed < parts:
		return "True", "PartlyRead", message
	}
	return "False", first, message
}

// NewAutomationPolicyReconciler reconciles namespaced AutomationPolicy resources.
func NewAutomationPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: automation.Kind, label: "AutomationPolicy",
		parse: func(b []byte) error { _, err := automation.Parse(b); return err }}
}

// NewDedupPolicyReconciler reconciles DedupPolicy resources (D237).
func NewDedupPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: crosstool.Kind, label: "DedupPolicy",
		parse: func(b []byte) error { _, err := crosstool.Parse(b); return err }}
}

// NewRetentionPolicyReconciler reconciles RetentionPolicy resources (D244); the retention sweep reads them.
func NewRetentionPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	r := &PolicyReconciler{store: store, kind: domain.RetentionPolicyKind, label: "RetentionPolicy",
		parse: func(b []byte) error { _, err := domain.ParseRetentionSpec(b, false); return err }}
	r.statusOf = func(ctx context.Context, tenantID uuid.UUID, cr *PolicyCR, _ []byte, status *PolicyStatus) {
		retentionStatus(ctx, store, tenantID, cr.Metadata.Namespace+"/"+cr.Metadata.Name, status)
	}
	return r
}

// NewClusterRetentionPolicyReconciler reconciles ClusterRetentionPolicy resources: for every tenant, and for the logs all share.
func NewClusterRetentionPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	r := &PolicyReconciler{store: store, kind: domain.RetentionPolicyKind, cluster: true, label: "ClusterRetentionPolicy",
		parse: func(b []byte) error { _, err := domain.ParseRetentionSpec(b, true); return err }}
	r.clusterStatusOf = func(ctx context.Context, name string, _ []byte, status *PolicyStatus) {
		retentionStatus(ctx, store, uuid.Nil, "cluster/"+name, status)
	}
	return r
}

// retentionStatus sets Ready: False when another policy of the same level is in force. Somebody who asked to keep data longer
// must not read that all is well while it is deleted. Without a tenant it is about the cluster's policies.
func retentionStatus(ctx context.Context, store apply.ConfigStore, tenantID uuid.UUID, ref string, status *PolicyStatus) {
	ls, ok := store.(interface {
		ListPoliciesByKind(ctx context.Context, tenantID uuid.UUID, kind string) ([]domain.StoredPolicyObject, error)
		ListClusterPolicies(ctx context.Context, kind string) ([]domain.StoredPolicyObject, error)
	})
	if !ok {
		status.SetCondition("Ready", "Unknown", "Pending", "this store cannot say which policy is in force")
		return
	}
	var stored []domain.StoredPolicyObject
	var err error
	if tenantID == uuid.Nil {
		stored, err = ls.ListClusterPolicies(ctx, domain.RetentionPolicyKind)
	} else {
		stored, err = ls.ListPoliciesByKind(ctx, tenantID, domain.RetentionPolicyKind)
	}
	if err != nil {
		status.SetCondition("Ready", "Unknown", "Pending", "reading the policies failed: "+err.Error())
		return
	}
	got, err := domain.ResolveRetention(domain.RetentionPolicy{}, stored)
	if err != nil {
		status.SetCondition("Ready", "False", "NotInForce", "nothing is deleted until every retention policy can be read: "+err.Error())
		return
	}
	if !slices.Contains(got.Resources, ref) {
		status.SetCondition("Ready", "False", "NotInForce", "another policy is in force: of several, the one named default, else the first by name; in force are "+strings.Join(got.Resources, ", "))
		return
	}
	status.SetCondition("Ready", "True", "Reconciled", "the next retention sweep follows it; Administration shows every period and who set it")
}

// NewScheduledReportReconciler reconciles ScheduledReport resources (D241).
func NewScheduledReportReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: report.Kind, label: "ScheduledReport",
		parse: func(b []byte) error { _, err := report.Parse(b); return err }}
}

// NewClusterDedupPolicyReconciler reconciles ClusterDedupPolicy resources: for the tenants without a DedupPolicy of their own.
func NewClusterDedupPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: crosstool.Kind, cluster: true, label: "ClusterDedupPolicy",
		parse: func(b []byte) error { _, err := crosstool.Parse(b); return err }}
}

// NewExceptionReconciler reconciles Exception resources (D231). The server asks for the risk acceptance; the status says how
// far it is.
func NewExceptionReconciler(store apply.ConfigStore) *PolicyReconciler {
	r := &PolicyReconciler{store: store, kind: exception.Kind, label: "Exception",
		parse: func(b []byte) error { _, err := exception.Parse(b); return err }}
	r.statusOf = func(ctx context.Context, tenantID uuid.UUID, cr *PolicyCR, raw []byte, status *PolicyStatus) {
		e, err := exception.Parse(raw)
		if err != nil {
			return // refused before
		}
		exceptionStatus(ctx, store, tenantID, exception.Ref(cr.Metadata.Namespace, cr.Metadata.Name), e, status)
	}
	return r
}

// exceptionStatus sets Ready from the risk acceptance of an exception: True while it is approved, Unknown while it waits for
// the server or for a person, and False when it accepts nothing, with the reason.
func exceptionStatus(ctx context.Context, store apply.ConfigStore, tenantID uuid.UUID, ref string, e *exception.Exception, status *PolicyStatus) {
	es, ok := store.(interface {
		ExceptionStates(ctx context.Context, tenantID uuid.UUID) ([]exception.State, error)
	})
	if !ok {
		status.SetCondition("Ready", "Unknown", "Pending", "the server records what it does with this resource; this store cannot read it")
		return
	}
	states, err := es.ExceptionStates(ctx, tenantID)
	if err != nil {
		status.SetCondition("Ready", "Unknown", "Pending", "reading the server's state failed: "+err.Error())
		return
	}
	i := slices.IndexFunc(states, func(st exception.State) bool { return st.Ref() == ref && st.SpecHash == e.Hash() })
	if i < 0 {
		status.SetCondition("Ready", "Unknown", "Pending", "waiting for the server to ask for the risk acceptance")
		return
	}
	st := states[i]
	by := func(what string) string {
		msg := what + " by " + st.Approver
		if st.DecisionNote != "" {
			msg += ": " + st.DecisionNote
		}
		return msg
	}
	switch {
	case st.AcceptanceID == nil:
		status.SetCondition("Ready", "False", "NotAccepted", st.Problem)
	case st.Status == domain.AcceptancePending:
		status.SetCondition("Ready", "Unknown", "AwaitingApproval", fmt.Sprintf("%d findings match; the Workflow page shows the request to those who may approve it", st.Findings))
	case st.Status == domain.AcceptanceApproved:
		msg := fmt.Sprintf("%d findings are accepted until %s", st.Held, e.Spec.ExpiresAt.Format(time.RFC3339))
		if st.Problem != "" {
			msg += "; " + st.Problem
		}
		status.SetCondition("Ready", "True", "Approved", msg)
	case st.Status == domain.AcceptanceExpired:
		status.SetCondition("Ready", "False", "Expired", "it ended on "+e.Spec.ExpiresAt.Format(time.RFC3339))
	case st.Status == domain.AcceptanceRejected:
		status.SetCondition("Ready", "False", "Rejected", by("rejected"))
	default:
		status.SetCondition("Ready", "False", "Revoked", by("revoked"))
	}
}

// NewClusterComponentPolicyReconciler reconciles ClusterComponentPolicy resources (docs/54 W5, D163).
func NewClusterComponentPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: componentpolicy.Kind, cluster: true, label: "ClusterComponentPolicy",
		parse: func(b []byte) error { _, err := componentpolicy.Parse(b); return err }}
}

// NewComponentPolicyReconciler reconciles namespaced ComponentPolicy resources.
func NewComponentPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: componentpolicy.Kind, label: "ComponentPolicy",
		parse: func(b []byte) error { _, err := componentpolicy.Parse(b); return err }}
}

// NewReportIngestReconciler reconciles namespaced ReportIngest resources (docs/01 A3).
// The server starts the run (ingest.ReportIngestRound); the status says which run, how it went, or why there is none
// yet (D177).
func NewReportIngestReconciler(store apply.ConfigStore) *PolicyReconciler {
	r := &PolicyReconciler{store: store, kind: domain.ReportIngestKind, label: "ReportIngest",
		parse: func(b []byte) error { _, err := domain.ParseReportIngestSpec(b); return err }}
	r.tenantCheck = func(tenantID uuid.UUID, raw []byte) error {
		sp, err := domain.ParseReportIngestSpec(raw)
		if err != nil {
			return err
		}
		if !strings.HasPrefix(sp.ObjectKey, domain.ReportIngestObjectPrefix(tenantID)) {
			return fmt.Errorf("ObjectOutsideTenant: objectKey must lie under %s (the tenant's own prefix, D20)", domain.ReportIngestObjectPrefix(tenantID))
		}
		return nil
	}
	r.statusOf = func(ctx context.Context, tenantID uuid.UUID, cr *PolicyCR, raw []byte, status *PolicyStatus) {
		sp, _ := domain.ParseReportIngestSpec(raw)
		reportIngestStatus(ctx, store, tenantID, cr.Metadata.Namespace, cr.Metadata.Name, domain.ReportIngestUploadKey(cr.Metadata.Namespace, cr.Metadata.Name, sp), status)
	}
	r.forget = func(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
		if ss, ok := store.(domain.ReportIngestStateStore); ok {
			return ss.DeleteReportIngestState(ctx, tenantID, namespace, name)
		}
		return nil
	}
	return r
}

// reportIngestStatus sets Ready from the server's state and the run: Unknown while nothing is started or the run is
// going (the resource is looked at again), True when the run completed, False when it failed or cannot start.
func reportIngestStatus(ctx context.Context, store apply.ConfigStore, tenantID uuid.UUID, namespace, name, key string, status *PolicyStatus) {
	ss, ok := store.(domain.ReportIngestStateStore)
	if !ok {
		status.SetCondition("Ready", "Unknown", "Pending", "the server records what it does with this resource; this store cannot read it")
		return
	}
	st, err := ss.GetReportIngestState(ctx, tenantID, namespace, name)
	if err != nil {
		status.SetCondition("Ready", "Unknown", "Pending", "reading the server's state failed: "+err.Error())
		return
	}
	if st == nil || st.UploadKey != key {
		status.SetCondition("Ready", "Unknown", "Pending", "waiting for the server to start the run")
		return
	}
	if st.IngestRunID == nil {
		status.SetCondition("Ready", "False", st.Reason, st.Message)
		return
	}
	runs, ok := store.(interface {
		GetIngestRun(ctx context.Context, tenantID, runID uuid.UUID) (*domain.IngestRun, error)
	})
	if !ok {
		status.SetCondition("Ready", "Unknown", "Started", "ingest run "+st.IngestRunID.String())
		return
	}
	run, err := runs.GetIngestRun(ctx, tenantID, *st.IngestRunID)
	if err != nil || run == nil {
		status.SetCondition("Ready", "Unknown", "Started", "ingest run "+st.IngestRunID.String())
		return
	}
	stats := fmt.Sprintf("ingest run %s: parsed %d, created %d, updated %d, reactivated %d, closed %d", run.ID, run.Stats.Parsed,
		run.Stats.Created, run.Stats.Updated, run.Stats.Reactivated, run.Stats.Closed)
	switch run.Status {
	case domain.RunCompleted:
		status.SetCondition("Ready", "True", "Completed", stats)
	case domain.RunCompletedWithErrors:
		status.SetCondition("Ready", "True", "CompletedWithErrors", stats+"; "+run.Error)
	case domain.RunFailed, domain.RunStale:
		status.SetCondition("Ready", "False", "Failed", fmt.Sprintf("ingest run %s %s: %s", run.ID, run.Status, run.Error))
	default:
		status.SetCondition("Ready", "Unknown", "Running", fmt.Sprintf("ingest run %s is %s", run.ID, run.Status))
	}
}

func (r *PolicyReconciler) validate(namespace, name string, spec []byte) error {
	if r.checkNS != nil {
		return r.checkNS(namespace, name, spec)
	}
	if r.check != nil {
		return r.check(name, spec)
	}
	return r.parse(spec)
}

// NewRiskPolicyReconciler reconciles namespaced RiskPolicy resources.
func NewRiskPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "risk", label: "RiskPolicy", parse: parseRisk}
}

// NewClusterRiskPolicyReconciler reconciles ClusterRiskPolicy resources.
func NewClusterRiskPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "risk", cluster: true, label: "ClusterRiskPolicy", parse: parseRisk}
}

// NewClusterSLAPolicyReconciler reconciles ClusterSLAPolicy resources.
func NewClusterSLAPolicyReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "sla", cluster: true, label: "ClusterSLAPolicy", parse: func(b []byte) error {
		_, err := risk.ParseSLAPolicy(b)
		return err
	}}
}

// NewClusterFeedReconciler reconciles ClusterFeed resources.
func NewClusterFeedReconciler(store apply.ConfigStore) *PolicyReconciler {
	return &PolicyReconciler{store: store, kind: "feeds", cluster: true, label: "ClusterFeed", parse: func(b []byte) error {
		_, err := domain.ParseFeedMirrorSpec(b)
		return err
	}}
}

// NewClusterFeedMirrorReconciler reconciles ClusterFeedMirror resources (legacy alias).
func NewClusterFeedMirrorReconciler(store apply.ConfigStore) *PolicyReconciler {
	return NewClusterFeedReconciler(store)
}

func parseRisk(b []byte) error {
	_, err := risk.ParseRiskPolicySpec(b)
	return err
}

// Reconcile stores the policy.
func (r *PolicyReconciler) Reconcile(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	status := &cr.Status
	spec, err := json.Marshal(cr.Spec)
	if err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	obj := apply.PolicyObject{Namespace: cr.Metadata.Namespace, Name: cr.Metadata.Name, Spec: spec, Generation: cr.Metadata.Generation}
	var statusTenant uuid.UUID
	if perr := r.validate(cr.Metadata.Namespace, cr.Metadata.Name, spec); perr != nil {
		obj.Error = perr.Error()
	}
	if r.shape != nil {
		obj.Spec = r.shape(cr.Metadata.Name, spec)
	}
	if r.cluster {
		if obj.Error == "" && (r.kind == domain.AnalyzerKindExternal || r.kind == domain.AnalyzerKindSBOM) {
			otherKind := domain.AnalyzerKindExternal
			if r.kind == domain.AnalyzerKindExternal {
				otherKind = domain.AnalyzerKindSBOM
			}
			if ls, ok := r.store.(interface {
				ListClusterPolicies(ctx context.Context, kind string) ([]domain.StoredPolicyObject, error)
			}); ok {
				existing, lerr := ls.ListClusterPolicies(ctx, otherKind)
				if lerr != nil {
					status.SetCondition("Ready", "False", "StorageError", lerr.Error())
					return status, lerr
				}
				for _, a := range existing {
					if a.Error == "" && a.Name == cr.Metadata.Name {
						obj.Error = fmt.Sprintf("analyzer name %q is already used by %s (both share scanner family analyzer:%s)", cr.Metadata.Name, otherKind, cr.Metadata.Name)
						break
					}
				}
			}
		}
		err = r.store.SaveClusterPolicy(ctx, r.kind, obj)
	} else {
		tenant, terr := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
		if terr != nil {
			status.SetCondition("Ready", "False", "StorageError", terr.Error())
			return status, terr
		}
		if tenant == nil {
			status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
			return status, nil
		}
		if obj.Error == "" && (r.kind == domain.AnalyzerKindExternal || r.kind == domain.AnalyzerKindSBOM) {
			if as, ok := r.store.(domain.AnalyzerStore); ok {
				existing, lerr := as.ListAnalyzers(ctx, tenant.ID)
				if lerr != nil {
					status.SetCondition("Ready", "False", "StorageError", lerr.Error())
					return status, lerr
				}
				for _, a := range existing {
					if a.Origin == "tenant" && a.Namespace == cr.Metadata.Namespace && a.Error == "" && a.Name == cr.Metadata.Name && a.Kind != r.kind {
						obj.Error = fmt.Sprintf("analyzer name %q is already used by %s (both share scanner family analyzer:%s/%s)", cr.Metadata.Name, a.Kind, cr.Metadata.Namespace, cr.Metadata.Name)
						break
					}
				}
			}
		}
		if obj.Error == "" && r.tenantCheck != nil {
			if cerr := r.tenantCheck(tenant.ID, spec); cerr != nil {
				obj.Error = cerr.Error()
			}
		}
		statusTenant = tenant.ID
		if obj.Error == "" && r.syncSecrets != nil {
			if serr := r.syncSecrets(ctx, tenant.ID, cr.Metadata.Namespace, cr.Metadata.Name, spec); serr != nil {
				obj.Error = serr.Error()
			}
		}
		err = r.store.SaveTenantPolicy(ctx, tenant.ID, r.kind, obj)
	}
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	status.ObservedGeneration = cr.Metadata.Generation
	if obj.Error != "" {
		if r.kind == "parser" {
			status.SetCondition("ArtifactSynced", "False", "InvalidSpec", obj.Error)
		}
		if rest, ok := strings.CutPrefix(obj.Error, "ObjectOutsideTenant: "); ok { // D20's reason for a ReportIngest
			status.SetCondition("Ready", "False", "ObjectOutsideTenant", rest)
			return status, nil
		}
		status.SetCondition("Ready", "False", "InvalidSpec", obj.Error)
		return status, nil
	}
	if rerr := apply.RetireAppliedBindings(ctx, r.store, r.kind, statusTenant, spec); rerr != nil {
		status.SetCondition("Ready", "False", "StorageError", rerr.Error())
		return status, rerr
	}
	msg := r.label + " reconciled; scores and due dates are recomputed in the background"
	if r.kind == "compliance" {
		msg = r.label + " reconciled; the compliance report reads it"
	}
	if r.kind == domain.AnalyzerKindExternal || r.kind == domain.AnalyzerKindSBOM {
		msg = r.label + " reconciled; the Analyzers tab lists it and can test it"
	}
	if r.kind == domain.TrackerKindExternal {
		msg = r.label + " reconciled; the Ticketing tab lists it and can test it"
	}
	if r.kind == domain.AccessBindingKind {
		msg = r.label + " reconciled; it holds from the next request, and Administration lists it"
	}
	if r.kind == domain.CustomRoleKind {
		msg = r.label + " reconciled; a binding that names custom:" + cr.Metadata.Name + " gives it from the next request, and Administration lists it"
	}
	if r.kind == automation.Kind {
		msg = r.label + " reconciled; it runs on the next scan, and the Policies page shows what it does"
	}
	if r.kind == report.Kind {
		msg = r.label + " reconciled; the Reports page says when it comes next, and keeps what was sent"
	}
	if r.kind == crosstool.Kind {
		msg = r.label + " reconciled; the findings that are there follow it within a minute, and each scan at once"
	}
	if r.kind == domain.LicenseGroupKind {
		msg = r.label + " reconciled; the Licenses tab of each application reads it"
	}
	if r.kind == "parser" {
		msg = r.label + " reconciled; the ingestion pipeline reads it"
		var pHead struct {
			Runtime string `json:"runtime"`
			Source  struct {
				OCI string `json:"oci"`
			} `json:"source"`
		}
		_ = json.Unmarshal(spec, &pHead)
		if pHead.Runtime == "wasm" {
			if pHead.Source.OCI != "" {
				// Nothing pulls source.oci in this version (docs/34 F15): the module is read from the set the image ships, by
				// name, and its digest is checked when the server starts. Saying "Pulled" or "verified" here would be false.
				status.SetCondition("ArtifactSynced", "Unknown", "NotPulled", fmt.Sprintf("source.oci %s is recorded and is not pulled by Rampart; the module is read from the set shipped with the image, by name", pHead.Source.OCI))
			} else {
				status.SetCondition("ArtifactSynced", "False", "MissingSource", "source.oci is required for wasm runtime")
			}
		}
	}
	if r.statusOf != nil && statusTenant != uuid.Nil {
		r.statusOf(ctx, statusTenant, cr, spec, status)
		return status, nil
	}
	if r.clusterStatusOf != nil && r.cluster {
		r.clusterStatusOf(ctx, cr.Metadata.Name, spec, status)
		return status, nil
	}
	if r.notInForce != nil && statusTenant != uuid.Nil {
		if ready, reason, why := r.notInForce(ctx, statusTenant, spec); reason != "" {
			status.SetCondition("Ready", ready, reason, why)
			return status, nil
		}
	}
	status.SetCondition("Ready", "True", "Reconciled", msg)
	return status, nil
}

// Finalize removes the policy; what is left (or the built-in policy) applies, and the findings are re-scored.
func (r *PolicyReconciler) Finalize(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	if r.cluster {
		return nil, true, r.store.DeleteClusterPolicy(ctx, r.kind, cr.Metadata.Name)
	}
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		return nil, false, err
	}
	if tenant == nil {
		return nil, true, nil
	}
	if r.forget != nil {
		if err := r.forget(ctx, tenant.ID, cr.Metadata.Namespace, cr.Metadata.Name); err != nil {
			return nil, false, err
		}
	}
	return nil, true, r.store.DeleteTenantPolicy(ctx, tenant.ID, r.kind, cr.Metadata.Namespace, cr.Metadata.Name)
}

// IdentityProviderReconciler reconciles tenant-scoped IdentityProvider custom resources (docs/04, docs/14, docs/16 D64).
type IdentityProviderReconciler struct {
	store   apply.ConfigStore
	secrets SecretProvider
	sealer  SecretSealer
	now     func() time.Time
}

// NewIdentityProviderReconciler reads the Secrets a provider names from its own namespace and seals them (D198).
func NewIdentityProviderReconciler(store apply.ConfigStore, secrets SecretProvider, sealer SecretSealer) *IdentityProviderReconciler {
	return &IdentityProviderReconciler{store: store, secrets: secrets, sealer: sealer, now: time.Now}
}

func (r *IdentityProviderReconciler) Reconcile(ctx context.Context, cr *IdentityProviderCR) (*IdentityProviderStatus, error) {
	status := &cr.Status
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	if tenant == nil {
		status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		return status, nil
	}

	displayName := cr.Spec.DisplayName
	if displayName == "" {
		displayName = cr.Metadata.Name
	}
	idp := domain.IdentityProvider{
		TenantID:    &tenant.ID,
		Namespace:   cr.Metadata.Namespace,
		Name:        cr.Metadata.Name,
		DisplayName: displayName,
		Type:        cr.Spec.Type,
		Spec:        cr.Spec,
		Status: domain.IdentityProviderStatus{
			ObservedGeneration: cr.Metadata.Generation,
			RedirectURI:        fmt.Sprintf("/auth/oidc/%s/callback", cr.Metadata.Name),
		},
	}
	if err := idp.Validate(); err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	if idp.Spec.OIDC != nil {
		idp.Spec.OIDC.ClientSecret = "" // only ever from the Secret, sealed: never readable in the spec (D198)
	}
	sealed, fail := sealIdPSecrets(ctx, r.secrets, r.sealer, cr.Metadata.Namespace, tenant.ID, cr.Metadata.Name, idp.Spec, r.now())
	if fail != nil {
		status.SetCondition("Ready", "False", fail.reason, fail.message)
		return status, nil
	}
	idp.SealedSecrets = sealed

	// Preserve existing domain approvals only when bound to the same provider trust fingerprint (D27, H53).
	currentFP := idp.TrustFingerprint()
	existingApproved := make(map[string]domain.DomainClaimStatus)
	existingMatchesFP := false
	if existing, _ := r.store.GetIdentityProvider(ctx, &tenant.ID, cr.Metadata.Name); existing != nil {
		existingMatchesFP = existing.TrustFingerprint() == currentFP
		if existingMatchesFP {
			for _, d := range existing.Status.Domains {
				clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d.Domain), "@"))
				if d.Approved && d.TrustFingerprint == currentFP {
					existingApproved[clean] = d
				}
			}
		}
	}
	// status.domains is where a platform admin approves or withdraws a domain: the tenant can write the resource, not
	// its status. What it says about a domain wins over what was stored (D227), but an approval is accepted only if
	// it carries the current trust fingerprint, or if a platform admin approved the current generation without one
	// while the trust settings match what was already stored.
	sameGeneration := cr.Status.ObservedGeneration == cr.Metadata.Generation
	for _, d := range cr.Status.Domains {
		clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d.Domain), "@"))
		if d.Approved {
			if d.TrustFingerprint == currentFP {
				existingApproved[clean] = d
			} else if d.TrustFingerprint == "" && sameGeneration && existingMatchesFP {
				d.TrustFingerprint = currentFP
				existingApproved[clean] = d
			} else {
				delete(existingApproved, clean)
			}
		} else {
			delete(existingApproved, clean)
		}
	}

	for _, d := range cr.Spec.Login.EmailDomains {
		clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
		if prev, ok := existingApproved[clean]; ok {
			idp.Status.Domains = append(idp.Status.Domains, prev)
		} else {
			idp.Status.Domains = append(idp.Status.Domains, domain.DomainClaimStatus{
				Domain:   clean,
				Approved: false, // Default unapproved until platform admin approval or DNS verification per D27
			})
		}
	}
	if err := r.store.SaveIdentityProvider(ctx, &tenant.ID, idp); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	status.ObservedGeneration = cr.Metadata.Generation
	status.RedirectURI = idp.Status.RedirectURI
	status.Domains = idp.Status.Domains
	if waiting := idp.UnapprovedDomains(); len(waiting) > 0 {
		status.SetCondition("DomainsApproved", "False", "WaitingForApproval", "people of these domains are refused until a platform admin sets approved: true in status.domains: "+strings.Join(waiting, ", "))
	} else {
		status.SetCondition("DomainsApproved", "True", "Approved", "no domain waits for approval")
	}
	status.SetCondition("Ready", "True", "Reconciled", "IdentityProvider reconciled successfully")
	return status, nil
}

func (r *IdentityProviderReconciler) Finalize(ctx context.Context, cr *IdentityProviderCR) (*IdentityProviderStatus, bool, error) {
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		return nil, false, err
	}
	if tenant == nil {
		return nil, true, nil
	}
	return nil, true, r.store.DeleteIdentityProvider(ctx, &tenant.ID, cr.Metadata.Name)
}

// ClusterIdentityProviderReconciler reconciles platform-wide ClusterIdentityProvider custom resources (docs/04, docs/14, docs/16 D64).
type ClusterIdentityProviderReconciler struct {
	store     apply.ConfigStore
	secrets   SecretProvider
	sealer    SecretSealer
	namespace string // Rampart's own: where a cluster-wide provider's Secrets are
	now       func() time.Time
}

// NewClusterIdentityProviderReconciler reads the Secrets a cluster-wide provider names from Rampart's own namespace
// and seals them with the platform's key (D198).
func NewClusterIdentityProviderReconciler(store apply.ConfigStore, secrets SecretProvider, sealer SecretSealer) *ClusterIdentityProviderReconciler {
	return &ClusterIdentityProviderReconciler{store: store, secrets: secrets, sealer: sealer, now: time.Now}
}

func (r *ClusterIdentityProviderReconciler) Reconcile(ctx context.Context, cr *ClusterIdentityProviderCR) (*IdentityProviderStatus, error) {
	status := &cr.Status
	displayName := cr.Spec.DisplayName
	if displayName == "" {
		displayName = cr.Metadata.Name
	}
	redirectURI := fmt.Sprintf("/auth/oidc/%s/callback", cr.Metadata.Name)
	if cr.Spec.Type == "saml" {
		redirectURI = fmt.Sprintf("/auth/saml/%s/acs", cr.Metadata.Name)
	}
	idp := domain.IdentityProvider{
		TenantID:    nil, // Cluster-wide
		Name:        cr.Metadata.Name,
		DisplayName: displayName,
		Type:        cr.Spec.Type,
		Spec:        cr.Spec,
		Status: domain.IdentityProviderStatus{
			ObservedGeneration: cr.Metadata.Generation,
			RedirectURI:        redirectURI,
		},
	}
	if err := idp.Validate(); err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	if idp.Spec.OIDC != nil {
		idp.Spec.OIDC.ClientSecret = ""
	}
	sealed, fail := sealIdPSecrets(ctx, r.secrets, r.sealer, r.namespace, uuid.Nil, cr.Metadata.Name, idp.Spec, r.now())
	if fail != nil {
		status.SetCondition("Ready", "False", fail.reason, fail.message)
		return status, nil
	}
	idp.SealedSecrets = sealed
	if err := r.store.SaveIdentityProvider(ctx, nil, idp); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	status.ObservedGeneration = cr.Metadata.Generation
	status.RedirectURI = idp.Status.RedirectURI
	status.SetCondition("Ready", "True", "Reconciled", "ClusterIdentityProvider reconciled successfully")
	return status, nil
}

func (r *ClusterIdentityProviderReconciler) Finalize(ctx context.Context, cr *ClusterIdentityProviderCR) (*IdentityProviderStatus, bool, error) {
	return nil, true, r.store.DeleteIdentityProvider(ctx, nil, cr.Metadata.Name)
}

// ConnectorChecker verifies connectivity and authentication of a connector.
type ConnectorChecker interface {
	Check(ctx context.Context, conn domain.Connector, secret []byte) error
}

// ConnectorReconciler handles reconciliation of Connector custom resources (docs/04, docs/16 D69).
type ConnectorReconciler struct {
	store       apply.ConfigStore
	secrets     SecretProvider
	secretStore SecretMaterialStore
	allowlist   *domain.PlatformSSRFAllowlist
	checker     ConnectorChecker
	publicURL   string
}

func NewConnectorReconciler(store apply.ConfigStore, secrets SecretProvider, secretStore SecretMaterialStore, allowlist *domain.PlatformSSRFAllowlist) *ConnectorReconciler {
	return &ConnectorReconciler{
		store:       store,
		secrets:     secrets,
		secretStore: secretStore,
		allowlist:   allowlist,
	}
}

// SetChecker configures an active connectivity checker for connector verification.
func (r *ConnectorReconciler) SetChecker(checker ConnectorChecker) {
	r.checker = checker
}

// SetPublicURL sets the base public URL for webhook endpoint generation.
func (r *ConnectorReconciler) SetPublicURL(u string) {
	r.publicURL = strings.TrimSuffix(u, "/")
}

func extractConnectorSecretRef(spec *domain.ConnectorSpec) *domain.SecretKeyRef {
	if spec == nil {
		return nil
	}
	switch spec.Type {
	case domain.ConnectorTypeJira:
		if spec.Jira != nil {
			return &spec.Jira.CredentialsSecretRef
		}
	case domain.ConnectorTypeGitHub:
		if spec.GitHub != nil {
			return &spec.GitHub.CredentialsSecretRef
		}
	case domain.ConnectorTypeSlack:
		if spec.Slack != nil {
			return &spec.Slack.TokenSecretRef
		}
	case domain.ConnectorTypeTeams:
		if spec.Teams != nil {
			return &spec.Teams.WebhookSecretRef
		}
	case domain.ConnectorTypeEmail:
		if spec.Email != nil {
			return &spec.Email.SMTP.CredentialsSecretRef
		}
	case domain.ConnectorTypeWebhook:
		if spec.Webhook != nil {
			return &spec.Webhook.SecretRef
		}
	}
	return nil
}

func (r *ConnectorReconciler) Reconcile(ctx context.Context, cr *ConnectorCR) (*ConnectorStatus, error) {
	status := &cr.Status
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Connected", "False", "StorageError", err.Error())
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	if tenant == nil {
		status.SetCondition("Connected", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		return status, nil
	}

	conn := domain.Connector{
		TenantID:  tenant.ID,
		Namespace: cr.Metadata.Namespace,
		Name:      cr.Metadata.Name,
		Type:      cr.Spec.Type,
		Spec:      cr.Spec,
	}
	if err := conn.ValidateWithAllowlist(r.allowlist.ScopedTo(tenant.ID, conn.Type)); err != nil {
		reason := "InvalidSpec"
		if errors.Is(err, domain.ErrConnectorNotSupported) {
			reason = "NotSupported"
		} else if errors.Is(err, domain.ErrSSRFBlocked) {
			reason = "UnsafeAddress"
		}
		status.SetCondition("Connected", "False", reason, err.Error())
		status.SetCondition("Ready", "False", reason, err.Error())
		return status, nil
	}

	if conn.Type == domain.ConnectorTypePlugin {
		return r.reconcilePlugin(ctx, cr, tenant.ID, conn)
	}

	// Secret synchronization (D69: Secrets read from secret_material, synced from K8s secrets)
	var secretBytes []byte
	if cr.Spec.Type == domain.ConnectorTypeExternalTracker && cr.Spec.ExternalTracker != nil && r.secrets != nil && r.secretStore != nil {
		secretMap := make(map[string]string, len(cr.Spec.ExternalTracker.Secrets))
		for secName, ref := range cr.Spec.ExternalTracker.Secrets {
			secKey := ref.Key
			if secKey == "" {
				secKey = secName
			}
			rawBytes, serr := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, ref.Name, secKey)
			if serr != nil {
				status.SetCondition("Connected", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s (%s): %v", ref.Name, secKey, secName, serr))
				status.SetCondition("Ready", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s (%s): %v", ref.Name, secKey, secName, serr))
				return status, nil
			}
			if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, domain.ConnectorSecretStorageKey(cr.Metadata.Name, secName), rawBytes); err != nil {
				status.SetCondition("Connected", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync secret material %q: %v", secName, err))
				status.SetCondition("Ready", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync secret material %q: %v", secName, err))
				return status, err
			}
			secretMap[secName] = string(rawBytes)
		}
		if len(secretMap) > 0 {
			secretBytes, _ = json.Marshal(secretMap)
		}
	}
	secRef := extractConnectorSecretRef(&cr.Spec)
	if secRef != nil && secRef.Name != "" && r.secrets != nil && r.secretStore != nil {
		if cr.Spec.Type == domain.ConnectorTypeEmail {
			// For email: check if username and password keys exist separately
			userBytes, errUser := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, secRef.Name, "username")
			passBytes, errPass := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, secRef.Name, "password")
			if errUser == nil && errPass == nil {
				secretBytes = passBytes
				userKey := domain.ConnectorSecretStorageKey(cr.Metadata.Name, "username")
				if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, userKey, userBytes); err != nil {
					status.SetCondition("Connected", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync email username: %v", err))
					status.SetCondition("Ready", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync email username: %v", err))
					return status, err
				}
				passKey := domain.ConnectorSecretStorageKey(cr.Metadata.Name, "password")
				if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, passKey, passBytes); err != nil {
					status.SetCondition("Connected", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync email password: %v", err))
					status.SetCondition("Ready", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync email password: %v", err))
					return status, err
				}
			} else {
				secretKey := secRef.Key
				if secretKey == "" {
					secretKey = "token"
				}
				rawBytes, err := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, secRef.Name, secretKey)
				if err != nil {
					status.SetCondition("Connected", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s: %v", secRef.Name, secretKey, err))
					status.SetCondition("Ready", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s: %v", secRef.Name, secretKey, err))
					return status, nil
				}
				secretBytes = rawBytes
				storageKey := domain.ConnectorSecretStorageKey(cr.Metadata.Name, secretKey)
				if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, storageKey, secretBytes); err != nil {
					status.SetCondition("Connected", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync secret material: %v", err))
					status.SetCondition("Ready", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync secret material: %v", err))
					return status, err
				}
			}
		} else {
			secretKey := secRef.Key
			if secretKey == "" {
				secretKey = "token"
			}
			rawBytes, err := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, secRef.Name, secretKey)
			if err != nil {
				status.SetCondition("Connected", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s: %v", secRef.Name, secretKey, err))
				status.SetCondition("Ready", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s: %v", secRef.Name, secretKey, err))
				return status, nil
			}
			secretBytes = rawBytes
			storageKey := domain.ConnectorSecretStorageKey(cr.Metadata.Name, secretKey)
			if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, storageKey, secretBytes); err != nil {
				status.SetCondition("Connected", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync secret material: %v", err))
				status.SetCondition("Ready", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync secret material: %v", err))
				return status, err
			}
		}
	}

	// The secret an inbound webhook is verified with is its own Secret, never the API credential (D70).
	if ws := conn.WebhookSecret(); ws != nil && cr.Spec.Type != domain.ConnectorTypeWebhook && r.secrets != nil && r.secretStore != nil {
		wsKey := ws.Key
		if wsKey == "" {
			wsKey = "secret"
		}
		wb, werr := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, ws.Name, wsKey)
		if werr != nil || len(wb) == 0 {
			msg := fmt.Sprintf("webhook secret %s/%s was not found or is empty: inbound webhooks are refused until it is", ws.Name, wsKey)
			status.SetCondition("Connected", "False", "WebhookSecretNotFound", msg)
			status.SetCondition("Ready", "False", "WebhookSecretNotFound", msg)
			return status, nil
		}
		if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, domain.ConnectorWebhookSecretStorageKey(cr.Metadata.Name, ws.Key), wb); err != nil {
			status.SetCondition("Ready", "False", "SecretSyncFailed", fmt.Sprintf("failed to sync webhook secret: %v", err))
			return status, err
		}
	}

	now := time.Now().UTC()
	status.ObservedGeneration = cr.Metadata.Generation
	status.LastSync = &now

	// The row id is stable across saves; the inbound webhook URL names it (D78).
	if existing, gerr := r.store.GetConnector(ctx, tenant.ID, cr.Metadata.Name); gerr == nil && existing != nil && existing.ID != uuid.Nil {
		conn.ID = existing.ID
	} else if conn.ID == uuid.Nil {
		conn.ID = domain.NewID()
	}

	// Inbound webhook URL: only trackers that sync back (Jira, GitHub with twoWaySync) receive callbacks. It is
	// /hooks/tracker/{id} on the ingest gateway; no tenant, no name in it (D78, D287).
	status.WebhookURL = domain.InboundWebhookPath(conn)
	if status.WebhookURL != "" {
		status.WebhookURL = r.publicURL + status.WebhookURL
	}

	// Connection verification (D69, docs/04, docs/20 Milestone 3.1)
	var learned struct {
		accountID string
		fields    []string
	}
	if r.checker != nil {
		var err error
		if dc, ok := r.checker.(interface {
			CheckDetailed(ctx context.Context, conn domain.Connector, secret []byte) (domain.ConnectorCheckInfo, error)
		}); ok {
			var info domain.ConnectorCheckInfo
			info, err = dc.CheckDetailed(ctx, conn, secretBytes)
			learned.accountID, learned.fields = info.AccountID, info.AcceptedFields
		} else {
			err = r.checker.Check(ctx, conn, secretBytes)
		}
		if err != nil {
			status.SetCondition("Connected", "False", "AuthFailed", err.Error())
		} else {
			status.SetCondition("Connected", "True", "AuthOK", "Connector verified successfully")
		}
	} else {
		// Honest state: configuration valid and secrets synced, but connection not yet tested externally
		status.SetCondition("Connected", "Unknown", "PendingVerification", "Connector registered, connection not yet tested")
	}
	status.SetCondition("Ready", "True", "Reconciled", "Connector reconciled successfully")

	conn.Status = domain.ConnectorStatus{
		ObservedGeneration: status.ObservedGeneration,
		WebhookURL:         status.WebhookURL,
		LastSync:           status.LastSync,
		AccountID:          learned.accountID, // D87, D70 B6: the account Rampart acts as, read at Check
		AcceptedFields:     learned.fields,    // D87, D70 B10
	}
	for _, c := range status.Conditions {
		conn.Status.Conditions = append(conn.Status.Conditions, domain.ConnectorCondition{
			Type:               c.Type,
			Status:             c.Status,
			Reason:             c.Reason,
			Message:            c.Message,
			LastTransitionTime: c.LastTransitionTime,
		})
	}

	if err := r.store.SaveConnector(ctx, tenant.ID, conn); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	return status, nil
}

func (r *ConnectorReconciler) Finalize(ctx context.Context, cr *ConnectorCR) (*ConnectorStatus, bool, error) {
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		return nil, false, err
	}
	if tenant == nil {
		return nil, true, nil
	}

	// D49: Clean up all secret material copied for this connector (prefix: connector:<name>:)
	if r.secretStore != nil {
		prefix := fmt.Sprintf("connector:%s:", cr.Metadata.Name)
		if err := r.secretStore.DeleteSecretMaterialPrefix(ctx, tenant.ID, prefix); err != nil {
			return nil, false, fmt.Errorf("deleting connector secret material: %w", err)
		}
	}

	// A connector that was refused was never stored, and one whose removal was cut short is gone already. Both are done: an
	// error here would keep the finalizer, and the resource could never be deleted.
	if err := r.store.DeleteConnector(ctx, tenant.ID, cr.Metadata.Name); err != nil && !errors.Is(err, store.ErrConnectorNotFound) {
		return nil, false, err
	}
	return nil, true, nil
}

// reconcilePlugin handles a Connector that uses an IntegrationPackage (D94). The secret names come from the
// package's declaration, not from per-type code: each declared secret must be supplied, and each is stored under
// connector:<name>:<secret>. A declarative notifier has no probe, so Connected stays Unknown until a delivery.
func (r *ConnectorReconciler) reconcilePlugin(ctx context.Context, cr *ConnectorCR, tenantID uuid.UUID, conn domain.Connector) (*ConnectorStatus, error) {
	status := &cr.Status
	fail := func(reason, msg string) (*ConnectorStatus, error) {
		status.SetCondition("Connected", "False", reason, msg)
		status.SetCondition("Ready", "False", reason, msg)
		return status, nil
	}
	pkgs, ok := r.store.(domain.IntegrationPackages)
	if !ok {
		return fail("StorageError", "the store does not keep integration packages")
	}
	rec, err := pkgs.GetIntegrationPackage(ctx, tenantID, conn.Spec.Plugin.Name)
	if err != nil || rec == nil {
		return fail("UnknownIntegration", fmt.Sprintf("no IntegrationPackage %q in this tenant", conn.Spec.Plugin.Name))
	}
	if rec.Error != "" {
		return fail("PackageInvalid", fmt.Sprintf("IntegrationPackage %q does not validate: %s", rec.Name, rec.Error))
	}
	spec, err := declarative.Parse(rec.Spec)
	if err != nil {
		return fail("PackageInvalid", err.Error())
	}
	if spec.Kind != "notifier" && spec.Kind != "tracker" {
		// A parser package is used by uploads, not by a connector (D98).
		return fail("InvalidSpec", fmt.Sprintf("IntegrationPackage %q is a %s; a connector of type plugin names a notifier or a tracker", rec.Name, spec.Kind))
	}
	if _, err := spec.ValidateConfig(conn.Spec.Plugin.Config); err != nil {
		return fail("InvalidSpec", err.Error())
	}
	declared := map[string]bool{}
	for _, n := range spec.SecretNames() {
		declared[n] = true
		if _, ok := conn.Spec.Plugin.Secrets[n]; !ok {
			return fail("InvalidSpec", fmt.Sprintf("plugin.secrets.%s is required by IntegrationPackage %q", n, rec.Name))
		}
	}
	for n := range conn.Spec.Plugin.Secrets {
		if !declared[n] {
			return fail("InvalidSpec", fmt.Sprintf("plugin.secrets.%s is not declared by IntegrationPackage %q", n, rec.Name))
		}
	}
	if r.secrets != nil && r.secretStore != nil {
		for n, ref := range conn.Spec.Plugin.Secrets {
			b, err := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, ref.Name, ref.Key)
			if err != nil {
				return fail("SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s for %s: %v", ref.Name, ref.Key, n, err))
			}
			if err := r.secretStore.SaveSecretMaterial(ctx, tenantID, domain.ConnectorSecretStorageKey(conn.Name, n), b); err != nil {
				status.SetCondition("Ready", "False", "SecretSyncFailed", err.Error())
				return status, err
			}
		}
	}
	status.ObservedGeneration = cr.Metadata.Generation
	if spec.Kind == "tracker" {
		// D189: the first ticket tests it. Not probed here, so it is not claimed to be connected.
		status.SetCondition("Connected", "Unknown", "NotProbed", "A declarative tracker is not probed; the first ticket tests it")
	} else {
		status.SetCondition("Connected", "Unknown", "NotProbed", "A declarative notifier has no check request; the first delivery tests it")
	}
	status.SetCondition("Ready", "True", "Reconciled", fmt.Sprintf("uses %s %s", rec.Name, rec.Version))
	conn.Status = domain.ConnectorStatus{ObservedGeneration: status.ObservedGeneration}
	for _, c := range status.Conditions {
		conn.Status.Conditions = append(conn.Status.Conditions, domain.ConnectorCondition{Type: c.Type, Status: c.Status, Reason: c.Reason, Message: c.Message, LastTransitionTime: c.LastTransitionTime})
	}
	if err := r.store.SaveConnector(ctx, tenantID, conn); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	return status, nil
}

// TicketTrackerReconciler reconciles TicketTracker resources (docs/49 section 3).
type TicketTrackerReconciler struct {
	store       apply.ConfigStore
	secrets     SecretProvider
	secretStore SecretMaterialStore
}

// NewTicketTrackerReconciler creates a new TicketTrackerReconciler.
func NewTicketTrackerReconciler(store apply.ConfigStore, secrets SecretProvider, secretStore SecretMaterialStore) *TicketTrackerReconciler {
	return &TicketTrackerReconciler{store: store, secrets: secrets, secretStore: secretStore}
}

func (r *TicketTrackerReconciler) Reconcile(ctx context.Context, cr *PolicyCR) (*PolicyStatus, error) {
	status := &cr.Status
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	if tenant == nil {
		status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		return status, nil
	}
	rawSpec, err := json.Marshal(cr.Spec)
	if err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	spec, err := domain.ParseTicketTrackerSpec(rawSpec, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	if spec.CredentialsSecretRef.Name != "" || spec.WebhookSecretRef.Name != "" || len(spec.Secrets) > 0 {
		if r.secrets == nil || r.secretStore == nil {
			status.SetCondition("Ready", "False", "SecretStoreUnavailable", "secret references cannot be synced because secret reader or encrypted secret store is not configured")
			return status, nil
		}
		syncSlot := func(slot string, ref domain.SecretKeyRef) (bool, error) {
			if ref.Name == "" {
				return true, nil
			}
			key := ref.Key
			if key == "" {
				key = slot
			}
			raw, serr := r.secrets.GetSecret(ctx, cr.Metadata.Namespace, ref.Name, key)
			if serr != nil {
				status.SetCondition("Ready", "False", "SecretNotFound", fmt.Sprintf("failed to resolve secret %s/%s (%s): %v", ref.Name, key, slot, serr))
				return false, nil
			}
			if err := r.secretStore.SaveSecretMaterial(ctx, tenant.ID, domain.TicketTrackerSecretStorageKey(cr.Metadata.Namespace, cr.Metadata.Name, slot), raw); err != nil {
				status.SetCondition("Ready", "False", "SecretSyncFailed", err.Error())
				return false, err
			}
			return true, nil
		}
		if ok, err := syncSlot("credentials", spec.CredentialsSecretRef); err != nil || !ok {
			return status, err
		}
		if ok, err := syncSlot("webhook", spec.WebhookSecretRef); err != nil || !ok {
			return status, err
		}
		for slot, ref := range spec.Secrets {
			if ok, err := syncSlot(slot, ref); err != nil || !ok {
				return status, err
			}
		}
	}
	ts, ok := r.store.(domain.TicketTrackerStore)
	if !ok {
		status.SetCondition("Ready", "False", "StorageError", "config store does not support TicketTracker")
		return status, nil
	}
	enabled := true
	if spec.Enabled != nil {
		enabled = *spec.Enabled
	}
	status.ObservedGeneration = cr.Metadata.Generation
	status.SetCondition("Ready", "True", "Reconciled", fmt.Sprintf("bound to %s/%s", spec.TrackerRef.Scope, spec.TrackerRef.Name))
	var conds []domain.ConnectorCondition
	for _, c := range status.Conditions {
		conds = append(conds, domain.ConnectorCondition{Type: c.Type, Status: c.Status, Reason: c.Reason, Message: c.Message, LastTransitionTime: c.LastTransitionTime})
	}
	if err := ts.SaveTicketTracker(ctx, domain.TicketTracker{
		TenantID:   tenant.ID,
		Namespace:  cr.Metadata.Namespace,
		Name:       cr.Metadata.Name,
		Generation: cr.Metadata.Generation,
		Enabled:    enabled,
		Spec:       spec,
		Status:     domain.ConnectorStatus{ObservedGeneration: status.ObservedGeneration, Conditions: conds},
	}); err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	return status, nil
}

func (r *TicketTrackerReconciler) Finalize(ctx context.Context, cr *PolicyCR) (*PolicyStatus, bool, error) {
	status := &cr.Status
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		return status, false, err
	}
	if tenant == nil {
		return status, true, nil
	}
	if ts, ok := r.store.(domain.TicketTrackerStore); ok {
		if err := ts.DeleteTicketTracker(ctx, tenant.ID, cr.Metadata.Namespace, cr.Metadata.Name); err != nil {
			return status, false, err
		}
	}
	if r.secretStore != nil {
		keys := []string{domain.TicketTrackerSecretStorageKey(cr.Metadata.Namespace, cr.Metadata.Name, "")}
		// What an earlier version stored under the name alone goes too: a tracker of this name that is made later must not find it (D294). Each
		// slot by its name, because the keys of a namespace that is called like the tracker start in the same way.
		slots := []string{"credentials", "webhook"}
		if own, ok := cr.Spec["secrets"].(map[string]any); ok {
			for slot := range own {
				slots = append(slots, slot)
			}
		}
		for _, slot := range slots {
			keys = append(keys, domain.LegacyTicketTrackerSecretStorageKey(cr.Metadata.Name, slot))
		}
		for _, key := range keys {
			if err := r.secretStore.DeleteSecretMaterialPrefix(ctx, tenant.ID, key); err != nil {
				return status, false, err
			}
		}
	}
	return status, true, nil
}

// HierarchyNodeReconciler reconciles HierarchyNode resources (D244).
type HierarchyNodeReconciler struct{ store apply.ConfigStore }

// NewHierarchyNodeReconciler returns one.
func NewHierarchyNodeReconciler(store apply.ConfigStore) *HierarchyNodeReconciler {
	return &HierarchyNodeReconciler{store: store}
}

// Reconcile creates or updates the node. A node that waits for its parent is looked at again, as every resource that is not Ready.
func (r *HierarchyNodeReconciler) Reconcile(ctx context.Context, cr *HierarchyNodeCR) (*HierarchyNodeStatus, error) {
	status := &cr.Status
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	if tenant == nil {
		status.SetCondition("Ready", "False", "TenantNotFound", fmt.Sprintf("no tenant lists namespace %q", cr.Metadata.Namespace))
		return status, nil
	}
	status.ObservedGeneration = cr.Metadata.Generation
	raw, err := json.Marshal(cr.Spec)
	if err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	spec, err := domain.ParseHierarchyNodeSpec(cr.Metadata.Name, raw)
	if err != nil {
		status.SetCondition("Ready", "False", "InvalidSpec", err.Error())
		return status, nil
	}
	hs, ok := r.store.(domain.HierarchyStore)
	if !ok {
		status.SetCondition("Ready", "Unknown", "Pending", "this store keeps no hierarchy")
		return status, nil
	}
	st, err := hs.SaveHierarchyNode(ctx, tenant.ID, domain.HierarchyResource{Namespace: cr.Metadata.Namespace, Name: cr.Metadata.Name, Spec: *spec})
	if err != nil {
		for reason, is := range map[string]error{"ParentNotFound": domain.ErrHierarchyParent, "PathTaken": domain.ErrHierarchyTaken, "Moved": domain.ErrHierarchyMoved} {
			if errors.Is(err, is) {
				status.SetCondition("Ready", "False", reason, err.Error())
				return status, nil
			}
		}
		status.SetCondition("Ready", "False", "StorageError", err.Error())
		return status, err
	}
	status.Path, status.Applications, status.RiskScore = st.Path, st.Applications, st.RiskScore
	status.SetCondition("Ready", "True", "Reconciled", "applications whose spec.hierarchy gives this path, and access bindings that name it, belong to this node")
	return status, nil
}

// Finalize keeps the node, the applications under it and the access given on it (D49).
func (r *HierarchyNodeReconciler) Finalize(ctx context.Context, cr *HierarchyNodeCR) (*HierarchyNodeStatus, bool, error) {
	tenant, err := r.store.GetTenantByNamespace(ctx, cr.Metadata.Namespace)
	if err != nil {
		return nil, false, err
	}
	hs, ok := r.store.(domain.HierarchyStore)
	if tenant == nil || !ok {
		return nil, true, nil
	}
	return nil, true, hs.OrphanHierarchyNode(ctx, tenant.ID, cr.Metadata.Namespace, cr.Metadata.Name)
}
