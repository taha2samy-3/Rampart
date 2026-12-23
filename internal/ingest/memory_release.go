package ingest

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
)

// ListClaimingApplications returns the tenant's applications of type repo and machine in slug order (AB2, D173, D207).
func (m *MemoryStore) ListClaimingApplications(_ context.Context, tenantID uuid.UUID) ([]domain.Application, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []domain.Application
	for _, a := range m.applications {
		if a.TenantID == tenantID && (a.Type == "repo" || a.Type == "machine") {
			out = append(out, *a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out, nil
}

// memReleaseNewer orders releases as the PostgreSQL store does: by first_seen, then by tag.
func memReleaseNewer(a, b *domain.ApplicationRelease) bool {
	return a.FirstSeen.After(b.FirstSeen) || (a.FirstSeen.Equal(b.FirstSeen) && a.Tag > b.Tag)
}

func (m *MemoryStore) appReleases(tenantID, appID uuid.UUID) []*domain.ApplicationRelease {
	prefix := fmt.Sprintf("%s:%s:", tenantID, appID)
	var out []*domain.ApplicationRelease
	for k, r := range m.releases {
		if len(k) > len(prefix) && k[:len(prefix)] == prefix {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return memReleaseNewer(out[i], out[j]) })
	return out
}

// RecordApplicationRelease records a run on a release and says whether the release is the latest (D173).
func (m *MemoryStore) RecordApplicationRelease(_ context.Context, tenantID, appID uuid.UUID, tag, commit string, runID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.releases == nil {
		m.releases = map[string]*domain.ApplicationRelease{}
	}
	key := fmt.Sprintf("%s:%s:%s", tenantID, appID, tag)
	now := time.Now().UTC()
	r, ok := m.releases[key]
	if !ok {
		r = &domain.ApplicationRelease{ApplicationID: appID, Tag: tag, FirstSeen: now}
		m.releases[key] = r
	}
	r.LastSeen, r.IngestRunID = now, runID
	if commit != "" {
		r.Commit = commit
	}
	all := m.appReleases(tenantID, appID)
	return all[0] == r, nil
}

// IsLatestApplicationRelease says whether tag is the application's latest release.
func (m *MemoryStore) IsLatestApplicationRelease(_ context.Context, tenantID, appID uuid.UUID, tag string) (bool, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	all := m.appReleases(tenantID, appID)
	return len(all) > 0 && all[0].Tag == tag, nil
}

// ListApplicationReleases returns an application's releases, the latest first.
func (m *MemoryStore) ListApplicationReleases(_ context.Context, tenantID, appID uuid.UUID) ([]domain.ApplicationRelease, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []domain.ApplicationRelease
	for i, r := range m.appReleases(tenantID, appID) {
		cp := *r
		cp.Latest = i == 0
		out = append(out, cp)
	}
	return out, nil
}
