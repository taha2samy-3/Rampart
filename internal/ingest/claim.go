package ingest

import (
	"context"
	"strings"

	"github.com/google/uuid"
	"rampart/internal/domain"
)

// An application of type repo is one branch of one repository (D140), and its releases are the tags its resource names
// (D173). An upload of that repository on that branch, or on one of those tags, belongs to it: that is the claim
// (AB2). It is decided before the asset, because the asset key of a claimed upload carries the branch
// (repository@branch, docs/36 section 16.3), so two branches of one repository are two assets. An application of type
// machine claims the uploads that name its host (AB6, D207).

// claimingAppLister is the part of a store that lists the applications that claim uploads.
type claimingAppLister interface {
	ListClaimingApplications(ctx context.Context, tenantID uuid.UUID) ([]domain.Application, error)
}

// releaseStore is the part of a store that records releases.
type releaseStore interface {
	RecordApplicationRelease(ctx context.Context, tenantID, appID uuid.UUID, tag, commit string, runID uuid.UUID) (bool, error)
	IsLatestApplicationRelease(ctx context.Context, tenantID, appID uuid.UUID, tag string) (bool, error)
}

// RefClaim is an upload claimed by an application of type repo or machine.
type RefClaim struct {
	App      domain.Application
	AssetKey string // repository@branch, or the host name: the application's own asset
	Track    string // the branch, or domain.ReleaseTrack for a release
	Release  string // the tag, when the upload is a release
}

// exactBranch puts a branch claim above any release pattern; a ref is a branch or a tag, never both, so it only
// orders candidates of one kind.
const exactBranch = 1 << 21

// ClaimByRef finds the application of type repo that claims an upload: the one naming its repository and its branch,
// or whose releases.tags match its tag (the most specific pattern wins; between equal ones the smaller slug, as apps
// come in slug order). Only repository assets are claimed: an image application is not built (docs/36 section 16.1).
func ClaimByRef(apps []domain.Application, assetType domain.AssetType, uctx domain.UploadContext) (RefClaim, bool) {
	if assetType != domain.AssetRepository || strings.TrimSpace(uctx.Repository) == "" {
		return RefClaim{}, false
	}
	key := repoIdentity(uctx.Repository)
	ref := domain.ParseRef(uctx.Branch, uctx.RefType)
	if ref.Name == "" || ref.Kind == domain.RefPull {
		return RefClaim{}, false
	}
	var best RefClaim
	bestScore := 0
	for _, a := range apps {
		if a.Type != "repo" || repoIdentity(a.Repository) != key {
			continue
		}
		line := domain.ParseRef(a.Branch, "").Name
		score, track, release := 0, "", ""
		switch ref.Kind {
		case domain.RefBranch:
			if ref.Name == line {
				score, track = exactBranch, line
			}
		case domain.RefTag:
			if s := domain.ReleaseMatch(a.ReleaseTags, ref.Name); s > 0 {
				score, track, release = s, domain.ReleaseTrack, ref.Name
			}
		}
		if score > bestScore {
			// The key comes from the application, so github.com/acme/shop and git@github.com:acme/shop.git in two
			// uploads are one asset.
			best = RefClaim{App: a, AssetKey: NormalizeRepositoryURL(a.Repository) + "@" + line, Track: track, Release: release}
			bestScore = score
		}
	}
	return best, bestScore > 0
}

// ClaimByHostname finds the application of type machine that is the upload's machine (D207). Between two applications
// naming one host the smaller slug wins, as apps come in slug order.
func ClaimByHostname(apps []domain.Application, uctx domain.UploadContext) (RefClaim, bool) {
	if uctx.Hostname == "" {
		return RefClaim{}, false
	}
	for _, a := range apps {
		if a.Type == "machine" && a.Hostname == uctx.Hostname {
			return RefClaim{App: a, AssetKey: a.Hostname, Track: hostTrack}, true
		}
	}
	return RefClaim{}, false
}

// repoIdentity is a repository address without its scheme: an application written as github.com/acme/shop and an upload
// stating https://github.com/acme/shop or git@github.com:acme/shop.git name the same repository.
func repoIdentity(raw string) string {
	k := NormalizeRepositoryURL(raw)
	if i := strings.Index(k, "://"); i >= 0 {
		k = k[i+3:]
	}
	return strings.ToLower(strings.TrimSuffix(k, "/"))
}

// claimUpload runs ClaimByHostname or ClaimByRef against the tenant's applications; nil when the store keeps none or none claims it.
func claimUpload(ctx context.Context, st Store, tenantID uuid.UUID, assetType domain.AssetType, uctx domain.UploadContext) (*RefClaim, error) {
	l, ok := st.(claimingAppLister)
	if !ok {
		return nil, nil
	}
	apps, err := l.ListClaimingApplications(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	c, ok := ClaimByHostname(apps, uctx)
	if !ok {
		c, ok = ClaimByRef(apps, assetType, uctx)
	}
	if !ok {
		return nil, nil
	}
	return &c, nil
}

// applyClaim resolves the claimed application's asset, attaches it, and records the release when the upload is one.
// It runs in the upload's transaction, so a refused upload leaves no asset and no release behind.
func applyClaim(ctx context.Context, st Store, tenantID uuid.UUID, assetType domain.AssetType, c *RefClaim, uctx domain.UploadContext, runID uuid.UUID) (*domain.Asset, error) {
	asset, err := ResolveAsset(ctx, st, tenantID, assetType, c.AssetKey)
	if err != nil {
		return nil, err
	}
	if err := bindAsset(ctx, st, tenantID, asset, c.App.ID); err != nil {
		return nil, err
	}
	if c.Release != "" {
		if rs, ok := st.(releaseStore); ok {
			if _, err := rs.RecordApplicationRelease(ctx, tenantID, c.App.ID, c.Release, strings.ToLower(strings.TrimSpace(uctx.Commit)), runID); err != nil {
				return nil, err
			}
		}
	}
	return asset, nil
}

// appGetter is the part of a store that reads one application.
type appGetter interface {
	GetApplication(ctx context.Context, tenantID, id uuid.UUID) (*domain.Application, error)
}

// RunIsEphemeral decides whether a run may change the persistent state (close findings, replace the inventory) or only
// gives a gate result (D10). Both upload paths and the runs API use it, so they cannot disagree:
//   - a release is ephemeral unless it is the application's latest, so scanning an old tag again cannot undo a newer
//     release on the release track (D173);
//   - on an application that names its branch (D140), only that branch is not ephemeral;
//   - otherwise the tracked refs decide, as before (IsEphemeralFor).
//
// A release whose order cannot be read is treated as ephemeral: the inventory then stays as it was.
func RunIsEphemeral(ctx context.Context, st any, run *domain.IngestRun) bool {
	ref := domain.ParseRef(run.Context.Branch, run.Context.RefType)
	if run.Track == domain.ReleaseTrack && ref.Kind == domain.RefTag {
		rs, ok := st.(releaseStore)
		if !ok {
			return true
		}
		latest, err := rs.IsLatestApplicationRelease(ctx, run.TenantID, run.ApplicationID, ref.Name)
		return err != nil || !latest
	}
	if g, ok := st.(appGetter); ok && run.ApplicationID != domain.NilID {
		if app, err := g.GetApplication(ctx, run.TenantID, run.ApplicationID); err == nil && app != nil && strings.TrimSpace(app.Branch) != "" {
			return ref.Kind != domain.RefBranch || ref.Name != domain.ParseRef(app.Branch, "").Name
		}
	}
	// A tag no application claims is judged by its full name, so a tag called main is not the branch main; trackedRefs
	// can still list refs/tags/... to keep such runs.
	name := run.Context.Branch
	if ref.Kind == domain.RefTag {
		name = "refs/tags/" + ref.Name
	}
	return IsEphemeralFor(ctx, st, run.TenantID, run.ScanSourceID, name)
}
