package collector

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

type loopStore struct {
	*fakeStore
	objs     []domain.StoredPolicyObject
	statuses map[string]domain.ClusterScanSourceStatus
	looked   []string
}

func (s *loopStore) ListPoliciesByKind(_ context.Context, _ uuid.UUID, kind string) ([]domain.StoredPolicyObject, error) {
	if kind != domain.ClusterScanSourceKind {
		return nil, nil
	}
	return s.objs, nil
}

func (s *loopStore) ListClusterScanSourceStatus(context.Context) (out []domain.ClusterScanSourceStatus, err error) {
	for _, st := range s.statuses {
		out = append(out, st)
	}
	return out, nil
}

func (s *loopStore) SaveClusterScanSourceStatus(_ context.Context, st domain.ClusterScanSourceStatus) error {
	s.statuses[st.Name] = st
	s.looked = append(s.looked, st.Name)
	return nil
}

func (s *loopStore) DeleteClusterScanSourceStatus(_ context.Context, name string) error {
	delete(s.statuses, name)
	return nil
}

func TestRound_LooksWhenItIsDue(t *testing.T) {
	f := newFixture(t)
	s := &loopStore{fakeStore: f.s, statuses: map[string]domain.ClusterScanSourceStatus{"deleted": {Name: "deleted"}}}
	set := func(change func(*domain.ClusterScanSourceSpec)) {
		change(&f.spec)
		b, err := json.Marshal(f.spec)
		if err != nil {
			t.Fatal(err)
		}
		s.objs = []domain.StoredPolicyObject{{Origin: "cluster", Name: "tools", Spec: b, InForce: true}, {Origin: "cluster", Name: "wrong", Spec: []byte(`{}`), InForce: false},
			{Origin: "tenant", Namespace: "shop", Name: "theirs", Spec: b, InForce: true}}
	}
	set(func(sp *domain.ClusterScanSourceSpec) { sp.Interval = "10m" })
	c := &Collector{Cluster: f.c, Ingest: f.s, Store: s, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return f.now }}
	round := func(what string, after time.Duration, want ...string) {
		t.Helper()
		f.now, s.looked = f.now.Add(after), nil
		c.Round(t.Context(), s)
		if !slices.Equal(s.looked, want) {
			t.Fatalf("%s: looked at %v, not at %v", what, s.looked, want)
		}
	}
	round("the first time", 0, "tools")
	if _, ok := s.statuses["deleted"]; ok {
		t.Error("the status of a deleted source is kept")
	}
	round("too soon", 9*time.Minute)
	round("after its interval", time.Minute, "tools")
	set(func(sp *domain.ClusterScanSourceSpec) { sp.Suspend = true })
	round("its spec changed", 0, "tools")
	if s.statuses["tools"].Reason != "Suspended" {
		t.Errorf("%+v", s.statuses["tools"])
	}
	set(func(sp *domain.ClusterScanSourceSpec) { sp.Suspend = false })
	st := s.statuses["tools"]
	st.SpecHash, st.Resources = SpecHash(f.spec), []domain.ClusterResourceStatus{{Waiting: 1}}
	s.statuses["tools"] = st
	round("something waits", 59*time.Second)
	round("a minute later", time.Second, "tools")
}
