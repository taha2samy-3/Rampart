package query_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/collector"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

type clusterSourceStore struct {
	*parityStore
	statuses []domain.ClusterScanSourceStatus
	counts   map[uuid.UUID][]domain.ClusterReportCount
	fail     string
}

func (s *clusterSourceStore) ListClusterScanSourceStatus(context.Context) ([]domain.ClusterScanSourceStatus, error) {
	if s.fail == "status" {
		return nil, errors.New("down")
	}
	return s.statuses, nil
}

func (s *clusterSourceStore) ClusterReportCounts(_ context.Context, t uuid.UUID) ([]domain.ClusterReportCount, error) {
	if s.fail == "counts" {
		return nil, errors.New("down")
	}
	return s.counts[t], nil
}

// D236: a tenant sees how the reading goes and its own share, never the numbers of the cluster or a message that names another tenant.
func TestClusterSourcesAPI(t *testing.T) {
	tenant, at := domain.NewID(), time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	spec := json.RawMessage(`{"cluster":"prod","reports":[{"group":"reports.example.com","version":"v1","resources":["vulnerabilityreports","auditreports"],"parser":"tool"}]}`)
	sp, err := domain.ParseClusterScanSourceSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	pods := json.RawMessage(`{"cluster":"prod","runningImages":true}`)
	podsSpec, err := domain.ParseClusterScanSourceSpec(pods)
	if err != nil {
		t.Fatal(err)
	}
	st := &clusterSourceStore{parityStore: &parityStore{MemoryStore: ingest.NewMemoryStore(), policies: map[string][]domain.StoredPolicyObject{domain.ClusterScanSourceKind: {
		{Origin: "cluster", Name: "tools", Spec: spec, InForce: true},
		{Origin: "cluster", Name: "new", Spec: spec, InForce: true},
		{Origin: "cluster", Name: "wrong", Spec: json.RawMessage(`{"cluster":"prod"}`)},
		{Origin: "cluster", Name: "pods", Spec: pods, InForce: true},
		{Origin: "cluster", Name: "pods-new", Spec: pods, InForce: true},
	}}}, statuses: []domain.ClusterScanSourceStatus{
		{Name: "tools", SpecHash: collector.SpecHash(sp), CheckedAt: at, Message: "there is no tenant \"secret-team\"", Resources: []domain.ClusterResourceStatus{
			{Resource: "vulnerabilityreports.reports.example.com", Reports: 900, Workloads: 400},
			{Resource: "auditreports.reports.example.com", Reason: "NotInCluster", Message: "prod/secret-team/Deployment/x"}}},
		{Name: "new", SpecHash: "of the spec before", Reason: "Forbidden"},
		{Name: "pods", SpecHash: collector.SpecHash(podsSpec), CheckedAt: at, Running: &domain.ClusterRunningStatus{Pods: 911, Reason: "Forbidden", Message: "secret-team"}},
		{Name: "pods-new", SpecHash: "of the spec before", Running: &domain.ClusterRunningStatus{Reason: "Forbidden"}},
	}, counts: map[uuid.UUID][]domain.ClusterReportCount{
		tenant:         {{Source: "tools", Cluster: "prod", Resource: "vulnerabilityreports.reports.example.com", Workloads: 3, Reports: 5, ReadAt: at}, {Source: "tools", Cluster: "old", Resource: "auditreports.reports.example.com", Workloads: 77}},
		domain.NewID(): {{Source: "tools", Cluster: "prod", Resource: "vulnerabilityreports.reports.example.com", Workloads: 397}},
	}}
	authn := auth.NewAuthenticatorWithStore(st)
	tok := auth.FormatToken(tenant, "viewer_tok_cluster")
	authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	get := func(token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/cluster-sources", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := get(""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("signed out: %d", rec.Code)
	}
	rec := get(tok)
	var got struct{ Items []query.ClusterSourceItem }
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || rec.Code != http.StatusOK || len(got.Items) != 5 {
		t.Fatalf("%d %s %v", rec.Code, rec.Body, err)
	}
	tools := got.Items[0]
	if tools.Reason != "" || tools.CheckedAt == nil || !tools.CheckedAt.Equal(at) || tools.Interval != "5m0s" || len(tools.Resources) != 2 {
		t.Fatalf("%+v", tools)
	}
	if v := tools.Resources[0]; v.Workloads != 3 || v.Reports != 5 || v.ReadAt == nil || v.Reason != "" || v.Parser != "tool" {
		t.Errorf("the tenant's share: %+v", v)
	}
	if v := tools.Resources[1]; v.Reason != "NotInCluster" || v.Workloads != 0 || v.ReadAt != nil {
		t.Errorf("not in the cluster, and nothing of the cluster it was before: %+v", v)
	}
	if n := got.Items[1]; n.Reason != "Pending" || n.CheckedAt != nil {
		t.Errorf("a changed spec that nobody has looked at yet: %+v", n)
	}
	if n := got.Items[2]; n.Reason != "Invalid" || n.Resources == nil {
		t.Errorf("a spec that is not in force: %+v", n)
	}
	if tools.RunningImages || tools.RunningReason != "" {
		t.Errorf("a source that does not read the pods: %+v", tools)
	}
	if n := got.Items[3]; !n.RunningImages || n.RunningReason != "Forbidden" || n.Reason != "" || len(n.Resources) != 0 {
		t.Errorf("a source of pods that may not be read (D238): %+v", n)
	}
	if n := got.Items[4]; !n.RunningImages || n.RunningReason != "" || n.Reason != "Pending" {
		t.Errorf("a source of pods that nobody has looked at yet: %+v", n)
	}
	for _, secret := range []string{"secret-team", "911", "900", "400", "397"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("the answer tells a tenant %q", secret)
		}
	}
	for _, f := range []string{"status", "counts"} {
		st.fail = f
		if rec := get(tok); rec.Code != http.StatusInternalServerError {
			t.Errorf("%s cannot be read: %d", f, rec.Code)
		}
	}
}
