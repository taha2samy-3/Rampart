package store_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

// D233: the quotas of a tenant are stored by the system role, outlive a save of the tenant, and are read by the application
// role; no quota is no limit of its own.
func TestTenantQuotas_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	ctx := t.Context()
	n := int64(7)
	if q, err := h.store.TenantQuotas(ctx, h.tenant); err != nil || q.MaxIngestsPerHour != nil || q.MaxReportBytes != nil {
		t.Fatalf("by default: %+v %v", q, err)
	}
	if err := h.sys.SaveTenantQuotas(ctx, h.tenant, domain.TenantQuotas{MaxIngestsPerHour: &n}); err != nil {
		t.Fatal(err)
	}
	tn, err := h.sys.GetTenant(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.sys.SaveTenant(ctx, domain.Tenant{ID: h.tenant, Slug: tn.Slug, DisplayName: "Renamed"}); err != nil {
		t.Fatal(err)
	}
	if q, err := h.store.TenantQuotas(ctx, h.tenant); err != nil || q.MaxIngestsPerHour == nil || *q.MaxIngestsPerHour != 7 || q.MaxReportBytes != nil {
		t.Fatalf("after the tenant was saved again: %+v %v", q, err)
	}
	if err := h.store.SaveTenantQuotas(ctx, h.tenant, domain.TenantQuotas{}); err == nil {
		t.Error("the application role must not write the tenant row (D4)")
	}
	if err := h.sys.SaveTenantQuotas(ctx, uuid.New(), domain.TenantQuotas{}); err == nil {
		t.Error("quotas for a tenant that does not exist were saved")
	}
	if _, err := h.store.TenantQuotas(ctx, uuid.New()); err == nil {
		t.Error("a tenant that does not exist has quotas")
	}
	if err := h.sys.SaveTenantQuotas(ctx, h.tenant, domain.TenantQuotas{}); err != nil {
		t.Fatal(err)
	}
	if q, _ := h.store.TenantQuotas(ctx, h.tenant); q.MaxIngestsPerHour != nil {
		t.Errorf("they were taken away: %+v", q)
	}
}

// D233: a report over the tenant's own size is refused on both upload paths before anything exists, a smaller limit of the
// scan source still counts, and another tenant is not held to it.
func TestTenantQuotas_TheSizeOfAReport(t *testing.T) {
	h := newUploadHarness(t)
	report := policyReport(t)
	size := int64(len(report))
	set := func(limit int64) {
		t.Helper()
		if err := h.sys.SaveTenantQuotas(t.Context(), h.tenant, domain.TenantQuotas{MaxReportBytes: &limit}); err != nil {
			t.Fatal(err)
		}
	}
	presigned := func(source string) (int, []byte) {
		return h.call("POST", "/ingest/v1/uploads", ingest.CreateUploadRequest{ScanSourceID: source, FormatHint: "sarif", SizeBytes: size, Context: domain.UploadContext{Repository: "github.com/acme/quota", Branch: "main"}}, nil)
	}
	below := size - 1
	small := policySource(t, h, domain.IngestionPolicy{MaxReportBytes: &below})
	open := policySource(t, h, domain.IngestionPolicy{})

	set(below)
	for path, send := range map[string]func() (int, []byte){
		"presigned": func() (int, []byte) { return presigned(open) },
		"direct":    func() (int, []byte) { return h.direct(open, "sarif", report) },
	} {
		if code, body := send(); code != http.StatusRequestEntityTooLarge || !strings.Contains(string(body), "larger than the upload limit") {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if n := h.count(`SELECT (SELECT count(*) FROM asset WHERE tenant_id = $1) + (SELECT count(*) FROM ingest_run WHERE tenant_id = $1)`, h.tenant); n != 0 {
		t.Errorf("a refused report left %d assets and runs", n)
	}

	set(size) // exactly the limit is accepted
	if code, body := presigned(open); code != http.StatusCreated {
		t.Errorf("presigned, at the limit: %d %s", code, body)
	}
	if code, body := h.direct(open, "sarif", report); code != http.StatusCreated {
		t.Errorf("direct, at the limit: %d %s", code, body)
	}
	if code, body := presigned(small); code != http.StatusRequestEntityTooLarge || !strings.Contains(string(body), "scan source") {
		t.Errorf("the source's smaller limit: %d %s", code, body)
	}

	set(1)
	other := newUploadHarness(t)
	if code, body := other.direct(policySource(t, other, domain.IngestionPolicy{}), "sarif", report); code != http.StatusCreated {
		t.Errorf("another tenant: %d %s", code, body)
	}
}

// D233: GET /api/v1/limits says what is in force, whose it is and how much of the hour is used.
func TestLimitsAPI(t *testing.T) {
	h := newUploadHarness(t)
	api := query.NewAPIWithAuth(h.store, enrich.NewFeedStore(), auth.NewAuthenticatorWithStore(h.store))
	api.SetPlatformLimits(query.PlatformLimits{UploadsPerHour: 10, ReportBytes: 1000})
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	h.server = httptest.NewServer(mux)
	t.Cleanup(h.server.Close)
	get := func(token string) (int, query.TenantLimits) {
		t.Helper()
		code, body := h.callAs(token, "GET", "/api/v1/limits", nil, nil)
		var l query.TenantLimits
		if code == http.StatusOK {
			if err := json.Unmarshal(body, &l); err != nil {
				t.Fatal(err)
			}
		}
		return code, l
	}
	viewer := h.tokenFor(auth.RoleViewer, "viewer@acme.example")

	code, l := get(viewer)
	if code != http.StatusOK || l.UploadsPerHour.Limit != 10 || l.UploadsPerHour.SetBy != "platform" || l.UploadsPerHour.Used != 0 || l.ReportBytes.Limit != 1000 || l.ReportBytes.SetBy != "platform" || l.RequestsPerSecond != 50 {
		t.Fatalf("no quotas: %d %+v", code, l)
	}
	three, big := int64(3), int64(5000)
	if err := h.sys.SaveTenantQuotas(t.Context(), h.tenant, domain.TenantQuotas{MaxIngestsPerHour: &three, MaxReportBytes: &big}); err != nil {
		t.Fatal(err)
	}
	hour := l.UploadsPerHour.ResetsAt.Add(-domain.UploadsQuotaWindow)
	for _, c := range []struct{ add, used int64 }{{2, 2}, {7, 3}} { // refused uploads were counted too: it stops at the limit
		if _, err := h.store.IncrementQuota(t.Context(), h.tenant, domain.UploadsQuotaKey, hour, c.add); err != nil {
			t.Fatal(err)
		}
		if _, l = get(viewer); l.UploadsPerHour.Used != c.used || l.UploadsPerHour.Limit != 3 || l.UploadsPerHour.SetBy != "tenant" {
			t.Errorf("used: %+v, want %d of 3", l.UploadsPerHour, c.used)
		}
	}
	if l.ReportBytes.Limit != 1000 || l.ReportBytes.SetBy != "platform" {
		t.Errorf("a quota above the platform's limit has no effect: %+v", l.ReportBytes)
	}
	if code, _ := get(h.tokenFor(auth.RoleIngest, "ci")); code != http.StatusForbidden {
		t.Errorf("an ingest token: %d", code)
	}
	if code, _ := get("rpt_nobody"); code != http.StatusUnauthorized {
		t.Errorf("nobody: %d", code)
	}
}
