package ingest

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// baseline is the state an ephemeral run is compared with: one track of one asset.
type baseline struct {
	assetID uuid.UUID
	track   string
}

// trackProber is the part of a store that knows whether an asset ever had a finding on a track.
type trackProber interface {
	TrackHasFindings(ctx context.Context, tenantID, assetID uuid.UUID, track string) (bool, error)
}

// defaultBaselines are the usual names of a repository's main branch, in the order they are tried.
var defaultBaselines = []string{"main", "master", "default"}

// resolveBaseline finds what an ephemeral run is compared with (D10, D225):
//
//  1. the branch of the run's application, when it names one (D140);
//  2. else the application of type repo that names the run's repository. A pull request is not claimed by it (D173), but
//     what the pull request changes is that application's branch, whose findings are on the asset repository@branch.
//     Between several, main and master come first, then the smallest slug: the upload does not say which branch a pull
//     request is for;
//  3. else, on the run's own asset, the first branch trackedRefs names exactly (main when it is among them), or main,
//     master or default, the first that ever had a finding.
//
// An error is returned, not replaced by a guess: a comparison with the wrong branch calls old findings new, or new ones old.
func (p *Processor) resolveBaseline(ctx context.Context, run *domain.IngestRun, policy *domain.IngestionPolicy) (baseline, error) {
	own := baseline{assetID: run.AssetID}
	if g, ok := p.store.(appGetter); ok && run.ApplicationID != domain.NilID {
		app, err := g.GetApplication(ctx, run.TenantID, run.ApplicationID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return own, fmt.Errorf("ingest: reading the application of the run failed: %w", err)
		}
		if app != nil {
			if line := domain.ParseRef(app.Branch, "").Name; line != "" {
				own.track = line
				return own, nil
			}
		}
	}
	if app, line, err := p.applicationOfRepository(ctx, run); err != nil {
		return own, err
	} else if app != nil {
		own.track = line
		asset, err := p.store.LookupAsset(ctx, run.TenantID, domain.AssetRepository, NormalizeRepositoryURL(app.Repository)+"@"+line)
		if err != nil && !errors.Is(err, store.ErrNotFound) { // not found: the branch was never scanned, so everything is new
			return own, fmt.Errorf("ingest: looking up the baseline asset failed: %w", err)
		}
		if asset != nil {
			own.assetID = asset.ID
		}
		return own, nil
	}

	candidates := defaultBaselines
	if policy != nil {
		if named := exactRefs(policy.TrackedRefs); len(named) > 0 {
			candidates = named
		}
	}
	own.track = candidates[0]
	prober, ok := p.store.(trackProber)
	if !ok || len(candidates) == 1 {
		return own, nil
	}
	for _, track := range candidates {
		has, err := prober.TrackHasFindings(ctx, run.TenantID, run.AssetID, track)
		if err != nil {
			return own, fmt.Errorf("ingest: looking for the baseline track failed: %w", err)
		}
		if has {
			own.track = track
			break
		}
	}
	return own, nil
}

// applicationOfRepository is the application of type repo whose branch a run of the repository is compared with.
func (p *Processor) applicationOfRepository(ctx context.Context, run *domain.IngestRun) (*domain.Application, string, error) {
	l, ok := p.store.(claimingAppLister)
	if !ok || strings.TrimSpace(run.Context.Repository) == "" || run.Context.ImageRef != "" || run.Context.ImageDigest != "" {
		return nil, "", nil
	}
	apps, err := l.ListClaimingApplications(ctx, run.TenantID)
	if err != nil {
		return nil, "", fmt.Errorf("ingest: listing the applications of the repository failed: %w", err)
	}
	key := repoIdentity(run.Context.Repository)
	var best *domain.Application
	bestLine, bestRank := "", len(defaultBaselines)+1
	for i := range apps {
		line := domain.ParseRef(apps[i].Branch, "").Name
		if apps[i].Type != "repo" || line == "" || repoIdentity(apps[i].Repository) != key {
			continue
		}
		rank := len(defaultBaselines)
		for r, name := range defaultBaselines {
			if line == name {
				rank = r
			}
		}
		if rank < bestRank { // apps come in slug order, so the smaller slug stays between equals
			best, bestLine, bestRank = &apps[i], line, rank
		}
	}
	return best, bestLine, nil
}

// exactRefs are the names of trackedRefs that are one branch, not a prefix; main first when it is one of them.
func exactRefs(refs []string) []string {
	var out []string
	for _, r := range refs {
		switch {
		case strings.HasSuffix(r, "*"):
		case r == "main":
			out = append([]string{r}, out...)
		default:
			out = append(out, r)
		}
	}
	return out
}
