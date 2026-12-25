package query_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

type reportIngestStore struct {
	*parityStore
	states []domain.ReportIngestProgress
	fail   bool
}

func (s *reportIngestStore) ListReportIngestStates(context.Context, uuid.UUID) ([]domain.ReportIngestProgress, error) {
	if s.fail {
		return nil, errors.New("down")
	}
	return s.states, nil
}

// D249: a report asked for from storage that never came, or that was refused, showed only in the status of its resource.
func TestReportIngestsAPI(t *testing.T) {
	tenant, at, run, gone := domain.NewID(), time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC), uuid.New(), uuid.New()
	spec := json.RawMessage(`{"applicationSlug":"shop","parser":"sarif","objectKey":"tenants/x/nightly.json"}`)
	sp, err := domain.ParseReportIngestSpec(spec)
	if err != nil {
		t.Fatal(err)
	}
	obj := func(name string) domain.StoredPolicyObject {
		return domain.StoredPolicyObject{Origin: "tenant", Namespace: "team", Name: name, Spec: spec, InForce: true, UpdatedAt: at.Add(-time.Hour)}
	}
	state := func(name, reason string, id *uuid.UUID, status domain.IngestRunStatus) domain.ReportIngestProgress {
		return domain.ReportIngestProgress{ReportIngestState: domain.ReportIngestState{Namespace: "team", Name: name, UploadKey: domain.ReportIngestUploadKey("team", name, sp),
			IngestRunID: id, Reason: reason, Message: "why " + name, UpdatedAt: at}, RunStatus: status}
	}
	changed := state("changed", domain.ReportIngestUnknownParser, nil, "")
	changed.UploadKey = "reportingest:team/changed:of the spec before"
	outside, invalid, cluster := obj("outside"), obj("invalid"), obj("cluster")
	outside.InForce, outside.Error = false, "ObjectOutsideTenant: objectKey must lie under tenants/y/"
	invalid.InForce, invalid.Spec = false, json.RawMessage(`{"applicationSlug":"shop"}`)
	cluster.Origin = "cluster"
	st := &reportIngestStore{
		parityStore: &parityStore{MemoryStore: ingest.NewMemoryStore(), policies: map[string][]domain.StoredPolicyObject{domain.ReportIngestKind: {
			obj("done"), obj("purged"), obj("missing"), obj("wrong-parser"), obj("changed"), obj("fresh"), outside, invalid, cluster,
		}}},
		states: []domain.ReportIngestProgress{
			state("done", "", &run, domain.RunCompleted), state("purged", "", &gone, ""), state("missing", ingest.ReportIngestObjectNotFound, nil, ""),
			state("wrong-parser", domain.ReportIngestUnknownParser, nil, ""), changed,
		},
	}
	authn := auth.NewAuthenticatorWithStore(st)
	tok := auth.FormatToken(tenant, "viewer_tok_report_ingests")
	authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: "vera", Role: auth.RoleViewer, CreatedAt: time.Now().UTC()})
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	get := func(token string) (int, map[string]query.ReportIngestItem) {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/report-ingests", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		var body struct{ Items []query.ReportIngestItem }
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		out := map[string]query.ReportIngestItem{}
		for _, it := range body.Items {
			out[it.Name] = it
		}
		return rec.Code, out
	}
	if code, _ := get(""); code != http.StatusUnauthorized {
		t.Fatalf("without credentials: %d", code)
	}
	code, got := get(tok)
	if code != http.StatusOK || len(got) != 8 {
		t.Fatalf("want 8 resources of the tenant and none of the cluster: %d %+v", code, got)
	}
	for name, want := range map[string][3]string{
		"done":         {"started", "", "completed"},
		"purged":       {"started", "", ""}, // its run was removed by retention
		"missing":      {"waiting", "ObjectNotFound", ""},
		"wrong-parser": {"refused", "UnknownParser", ""},
		"changed":      {"pending", "", ""}, // the refusal was of the spec before
		"fresh":        {"pending", "", ""},
		"outside":      {"refused", "ObjectOutsideTenant", ""},
		"invalid":      {"refused", "InvalidSpec", ""},
	} {
		it := got[name]
		if it.State != want[0] || it.Reason != want[1] || string(it.RunStatus) != want[2] {
			t.Errorf("%s: %+v, want %v", name, it, want)
		}
		if (it.State == "waiting" || it.State == "refused") && it.Message == "" {
			t.Errorf("%s: no message says why", name)
		}
	}
	if d := got["done"]; d.RunID == nil || *d.RunID != run || d.Application != "shop" || d.Parser != "sarif" || d.ObjectKey != "tenants/x/nightly.json" || d.Namespace != "team" || !d.UpdatedAt.Equal(at) {
		t.Errorf("done: %+v", d)
	}
	if got["outside"].Message != "objectKey must lie under tenants/y/" {
		t.Errorf("the reason is not repeated in the message: %q", got["outside"].Message)
	}
	st.fail = true
	if code, _ := get(tok); code != http.StatusInternalServerError {
		t.Errorf("a state that cannot be read is an error, not an empty list: %d", code)
	}
}

func TestReportIngestRefusedForGood(t *testing.T) {
	for reason, want := range map[string]bool{
		domain.ReportIngestObjectOutsideTenant: true, domain.ReportIngestTooLarge: true, domain.ReportIngestSHA256Mismatch: true, domain.ReportIngestUnknownParser: true,
		ingest.ReportIngestObjectNotFound: false, ingest.ReportIngestOverQuota: false, ingest.ReportIngestParserUnavailable: false,
		ingest.ReportIngestApplicationNotFound: false, ingest.ReportIngestNoObjectStorage: false, ingest.ReportIngestFailed: false, "": false,
	} {
		if domain.ReportIngestRefusedForGood(reason) != want {
			t.Errorf("%q: want %v", reason, want)
		}
	}
}
