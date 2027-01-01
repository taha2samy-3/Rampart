package ingest

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/normalize"
	"rampart/internal/store"
)

// DetermineAssetType derives the primary asset type per normative D10.
func DetermineAssetType(category domain.FindingCategory, uctx domain.UploadContext) domain.AssetType {
	// A report about a machine is about the machine, whatever it found there: packages, secrets, bad settings (D207).
	if uctx.Hostname != "" {
		return domain.AssetHost
	}
	if uctx.ClusterReport != nil { // about what runs, not about its image: two namespaces may run two versions of one (D236)
		return domain.AssetWorkload
	}
	switch category {
	case domain.CategorySAST, domain.CategorySecret, domain.CategoryIaC, domain.CategoryLicense:
		return domain.AssetRepository
	case domain.CategorySCA:
		if uctx.ImageDigest != "" || uctx.ImageRef != "" {
			return domain.AssetImage
		}
		return domain.AssetRepository
	case domain.CategoryContainer:
		return domain.AssetImage
	case domain.CategoryDAST:
		return domain.AssetURL
	case domain.CategoryCSPM:
		return domain.AssetCloudResource
	default:
		if uctx.ImageRef != "" {
			return domain.AssetImage
		}
		if uctx.Repository != "" {
			return domain.AssetRepository
		}
		return domain.AssetRepository
	}
}

// DeriveAssetKey extracts the normative natural key for an asset (D10).
// An asset is the long-lived entity; versions are builds/commits of it.
func DeriveAssetKey(assetType domain.AssetType, uctx domain.UploadContext) string {
	switch assetType {
	case domain.AssetRepository:
		repo := strings.TrimSpace(uctx.Repository)
		if repo == "" {
			repo = "default-repository"
		}
		return NormalizeRepositoryURL(repo)

	case domain.AssetImage:
		ref := strings.TrimSpace(uctx.ImageRef)
		if ref == "" {
			ref = strings.TrimSpace(uctx.Repository)
		}
		if ref == "" {
			ref = "default-image"
		}
		return NormalizeImageRef(ref)

	case domain.AssetURL:
		rawURL := strings.TrimSpace(uctx.Repository)
		if rawURL == "" {
			rawURL = "http://localhost"
		}
		return normalize.NormalizeURL(rawURL)

	case domain.AssetHost:
		return uctx.Hostname // checked and normalised when the upload came in (UploadContext.CheckHostname)

	case domain.AssetWorkload:
		if uctx.ClusterReport != nil {
			return uctx.ClusterReport.Workload.Key()
		}
		svc := strings.TrimSpace(uctx.Service)
		if svc == "" {
			svc = "default-workload"
		}
		return svc

	default:
		if uctx.Repository != "" {
			return NormalizeRepositoryURL(uctx.Repository)
		}
		return "default-asset"
	}
}

// NormalizeRepositoryURL and NormalizeImageRef live in internal/normalize so the store can match application
// selectors with the same rules (D56).
func NormalizeRepositoryURL(raw string) string { return normalize.RepositoryURL(raw) }

// NormalizeImageRef strips tags and digests from an image reference (D10).
func NormalizeImageRef(ref string) string { return normalize.ImageRef(ref) }

// ResolveAsset resolves or creates the long-lived asset matching (tenant_id, type, key) (D10).
func ResolveAsset(ctx context.Context, st Store, tenantID uuid.UUID, assetType domain.AssetType, key string) (*domain.Asset, error) {
	if tenantID == domain.NilID {
		return nil, domain.ErrInvalidTenantID
	}
	if key == "" {
		key = "unnamed-asset"
	}

	asset, err := st.LookupAsset(ctx, tenantID, assetType, key)
	if err == nil && asset != nil {
		return asset, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}

	// Create missing asset
	now := time.Now().UTC()
	newAsset := &domain.Asset{
		ID:          domain.NewID(),
		TenantID:    tenantID,
		Type:        assetType,
		Key:         key,
		DisplayName: key,
		Active:      true,
		FirstSeen:   now,
		LastSeen:    now,
	}

	if err := st.CreateAsset(ctx, newAsset); err != nil {
		// Retry lookup in case of race
		if existing, retryErr := st.LookupAsset(ctx, tenantID, assetType, key); retryErr == nil && existing != nil {
			return existing, nil
		}
		return nil, err
	}

	return newAsset, nil
}

// selectorStore is what selector resolution needs from the store (PostgreSQL; the in-memory store has no
// selectors and keeps the old order).
type selectorStore interface {
	ListApplicationSelectors(ctx context.Context, tenantID uuid.UUID) ([]normalize.AppSelectors, error)
	MoveAssetToApplication(ctx context.Context, tenantID, assetID, appID uuid.UUID) (bool, error)
}

// ResolveApplication resolves the application of an asset in the order of D10, and records it on the asset:
//  1. the application the asset already belongs to, unless that is the tenant's Unassigned application;
//  2. the application whose selectors match the asset key (D56);
//  3. the application the upload names (must exist, never created on the fly);
//  4. the tenant's built-in Unassigned application.
//
// An asset in Unassigned is resolved again on every run, so a selector declared after the first scan still
// claims it. Moving an asset moves its findings in the same transaction.
func ResolveApplication(ctx context.Context, st Store, tenantID uuid.UUID, asset *domain.Asset, declaredSlug string) (uuid.UUID, error) {
	return resolveApplication(ctx, st, tenantID, asset, declaredSlug, false, nil)
}

// ErrApplicationNotFound is returned when an upload names an application that does not exist and may not create it.
var ErrApplicationNotFound = errors.New("application not found")

// ResolveApplicationWith is ResolveApplication with the choice of step 3 made by the caller: with createMissing
// false, an application the upload names that does not exist is an error (ErrApplicationNotFound) instead of a new
// empty application, so a typo in a pipeline does not make one. created says a new application was made.
func ResolveApplicationWith(ctx context.Context, st Store, tenantID uuid.UUID, asset *domain.Asset, declaredSlug string, createMissing bool) (id uuid.UUID, created bool, err error) {
	id, err = resolveApplication(ctx, st, tenantID, asset, declaredSlug, createMissing, &created)
	return id, created, err
}

func resolveApplication(ctx context.Context, st Store, tenantID uuid.UUID, asset *domain.Asset, declaredSlug string, createMissing bool, created *bool) (uuid.UUID, error) {
	sel, hasSelectors := st.(selectorStore)
	if asset != nil && asset.ApplicationID != nil && *asset.ApplicationID != domain.NilID {
		if !hasSelectors {
			return *asset.ApplicationID, nil
		}
		if cur, err := st.GetApplication(ctx, tenantID, *asset.ApplicationID); err != nil || cur == nil || cur.Slug != "unassigned" {
			return *asset.ApplicationID, nil
		}
	}

	bind := func(appID uuid.UUID) (uuid.UUID, error) {
		if asset == nil {
			return appID, nil
		}
		if err := bindAsset(ctx, st, tenantID, asset, appID); err != nil {
			return domain.NilID, err
		}
		return appID, nil
	}

	if hasSelectors && asset != nil {
		apps, err := sel.ListApplicationSelectors(ctx, tenantID)
		if err != nil {
			return domain.NilID, err
		}
		if appID, ok := normalize.MatchApplication(apps, asset.Type, asset.Key); ok {
			return bind(appID)
		}
	}

	targetSlug := strings.ToLower(strings.TrimSpace(declaredSlug))
	if targetSlug == "" {
		targetSlug = "unassigned"
	}
	if asset != nil && asset.ApplicationID != nil && *asset.ApplicationID != domain.NilID && targetSlug == "unassigned" {
		return *asset.ApplicationID, nil // already in Unassigned, and nothing claims it
	}

	app, err := st.LookupApplication(ctx, tenantID, targetSlug)
	if err == nil && app != nil {
		return bind(app.ID)
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return domain.NilID, err
	}

	if !createMissing && targetSlug != "unassigned" {
		return domain.NilID, fmt.Errorf("%w: %q", ErrApplicationNotFound, targetSlug)
	}
	name := "Unassigned"
	if targetSlug != "unassigned" {
		name = targetSlug
	}
	newApp := &domain.Application{
		ID: domain.NewID(), TenantID: tenantID, Slug: targetSlug, Name: name,
		BusinessCriticality: "medium", Lifecycle: "production", Version: 1, CreatedAt: time.Now().UTC(),
	}
	if err := st.CreateApplication(ctx, newApp); err != nil {
		existing, retryErr := st.LookupApplication(ctx, tenantID, targetSlug)
		if retryErr != nil || existing == nil {
			return domain.NilID, err
		}
		return bind(existing.ID)
	}
	if created != nil && targetSlug != "unassigned" {
		*created = true
	}
	return bind(newApp.ID)
}

// bindAsset attaches an asset to an application: in PostgreSQL with its findings, in one transaction (D36).
func bindAsset(ctx context.Context, st Store, tenantID uuid.UUID, asset *domain.Asset, appID uuid.UUID) error {
	if sel, ok := st.(selectorStore); ok {
		if _, err := sel.MoveAssetToApplication(ctx, tenantID, asset.ID, appID); err != nil {
			return err
		}
	} else if asset.ApplicationID == nil || *asset.ApplicationID == domain.NilID {
		asset.ApplicationID = &appID // a store without selectors keeps what CreateAsset is given
		_ = st.CreateAsset(ctx, asset)
	}
	asset.ApplicationID = &appID
	return nil
}

// hostTrack is the one track of a machine.
const hostTrack = "default"

// ResolveTrack derives the track name from context per D10 line 135:
// default: context.environment, else context.branch when tracked, else default. A machine has one state and no
// versions (docs/36 section 16.1), so it has one track whatever environment an upload states.
func ResolveTrack(uctx domain.UploadContext) string {
	if uctx.Hostname != "" {
		return hostTrack
	}
	if uctx.ClusterReport != nil {
		return uctx.ClusterReport.Resource // each resource says only its own findings are gone
	}
	if env := strings.TrimSpace(uctx.Environment); env != "" {
		return env
	}
	if branch := strings.TrimSpace(uctx.Branch); branch != "" {
		return branch
	}
	return "default"
}

// IsEphemeral determines whether a run's ref is ephemeral (e.g. pull requests, feature branches) per D10 line 137.
// Ephemeral runs produce CI gate results but do not alter the persistent inventory.
func IsEphemeral(branch string, trackedRefs []string) bool {
	branch = strings.TrimSpace(branch)
	if branch == "" {
		return false
	}

	// Pull request patterns are always ephemeral
	lower := strings.ToLower(branch)
	if strings.HasPrefix(lower, "refs/pull/") ||
		strings.HasPrefix(lower, "pull/") ||
		strings.HasPrefix(lower, "pr/") ||
		strings.HasPrefix(lower, "merge-requests/") {
		return true
	}

	if len(trackedRefs) == 0 {
		trackedRefs = []string{"main", "master", "default", "release/*", "prod", "production"}
	}

	for _, ref := range trackedRefs {
		if ref == branch {
			return false
		}
		// A trailing * is a prefix: "release/*" (release/1.0), "hotfix-*", or "*" for every ref.
		if prefix, ok := strings.CutSuffix(ref, "*"); ok && strings.HasPrefix(branch, prefix) {
			return false
		}
	}

	return true
}

// policyReader is the part of a store that holds a ScanSource's ingestion policy.
type policyReader interface {
	GetScanSourceIngestionPolicy(ctx context.Context, tenantID, sourceID uuid.UUID) (*domain.IngestionPolicy, error)
}

// IsEphemeralFor is IsEphemeral with the tracked refs of the ScanSource the run belongs to (spec.trackedRefs). A source
// with none, a store that keeps no policy, or a policy that cannot be read all fall back to the default refs, so a
// failure to read the list never makes a run ephemeral that would have been tracked by default.
func IsEphemeralFor(ctx context.Context, st any, tenantID, sourceID uuid.UUID, branch string) bool {
	var refs []string
	if pr, ok := st.(policyReader); ok && sourceID != domain.NilID {
		if policy, err := pr.GetScanSourceIngestionPolicy(ctx, tenantID, sourceID); err == nil && policy != nil {
			refs = policy.TrackedRefs
		}
	}
	return IsEphemeral(branch, refs)
}
