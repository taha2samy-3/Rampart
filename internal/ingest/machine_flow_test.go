package ingest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/ingest"
)

// AB6 end to end through the gateway (D207): a report that names a machine lands on the machine's host asset, in the
// application of type machine that names it.

func (e *releaseEnv) machine(t *testing.T, slug, host string) uuid.UUID {
	t.Helper()
	app, err := domain.ApplicationSpec{DisplayName: slug, Type: "machine", Machine: &domain.MachineSpec{Hostname: host}}.ToApplication(domain.NewID(), e.tenant, slug)
	if err != nil {
		t.Fatal(err)
	}
	app.CreatedAt = time.Now().UTC()
	if err := e.gw.Store().CreateApplication(context.Background(), &app); err != nil {
		t.Fatal(err)
	}
	return app.ID
}

// about uploads with exactly the fields given: releaseEnv.upload always names a repository.
func (e *releaseEnv) about(t *testing.T, fields map[string]string, body []byte) (int, ingest.DirectReportResponse, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	_ = mw.WriteField("format", "sarif")
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	part, _ := mw.CreateFormFile("file", "report.sarif")
	_, _ = part.Write(body)
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/ingest/v1/reports", &b)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	var res ingest.DirectReportResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	return rec.Code, res, rec.Body.String()
}

func (e *releaseEnv) host(t *testing.T, key string) *domain.Asset {
	t.Helper()
	a, err := e.gw.Store().LookupAsset(context.Background(), e.tenant, domain.AssetHost, key)
	if err != nil || a == nil {
		t.Fatalf("no host asset %q: %v", key, err)
	}
	return a
}

func TestMachine_ReportsBelongToTheApplicationThatNamesTheHost(t *testing.T) {
	e := newReleaseEnv(t)
	db := e.machine(t, "db-01", "db-01.acme.internal")
	e.machine(t, "db-02", "db-02.acme.internal")

	code, res, body := e.about(t, map[string]string{"hostname": "DB-01.acme.internal.", "environment": "staging"}, e.sarif)
	if code != http.StatusCreated || res.Application != "db-01" || res.Track != "default" || res.Ephemeral || res.Created == 0 {
		t.Fatalf("%d %s", code, body)
	}
	asset := e.host(t, "db-01.acme.internal")
	if asset.ApplicationID == nil || *asset.ApplicationID != db {
		t.Fatalf("the host asset is not the application's: %+v", asset)
	}
	first := res.Created

	// The same host in another case and environment is the same state: nothing is created twice.
	_, res, body = e.about(t, map[string]string{"hostname": "db-01.acme.internal", "environment": "production"}, e.sarif)
	if res.Created != 0 || res.Track != "default" {
		t.Fatalf("a second scan of the machine: %s", body)
	}
	// Another host has its own findings.
	_, res, body = e.about(t, map[string]string{"hostname": "db-02.acme.internal"}, e.sarif)
	if res.Application != "db-02" || res.Created != first {
		t.Fatalf("the other machine: %s", body)
	}
	// What a later scan no longer reports is closed on that machine only.
	fixed := bytes.ReplaceAll(bytes.ReplaceAll(e.sarif, []byte("rules.go.sql-injection"), []byte("rules.go.weak-hash")), []byte("pkg/auth/store.go"), []byte("pkg/auth/hash.go"))
	_, res, body = e.about(t, map[string]string{"hostname": "db-01.acme.internal"}, fixed)
	if res.Closed == 0 {
		t.Fatalf("a fixed finding stays open: %s", body)
	}
	open, err := e.gw.Store().GetActiveScopeFindings(context.Background(), e.tenant, e.host(t, "db-02.acme.internal").ID, "default")
	if err != nil || len(open) != first {
		t.Fatalf("db-02 has %d open findings, want %d (%v)", len(open), first, err)
	}
}

func TestMachine_UnclaimedHostAndNamedApplication(t *testing.T) {
	e := newReleaseEnv(t)
	e.machine(t, "db-01", "db-01.acme.internal")
	// The short name is another name: it is not claimed, and waits in Unassigned.
	_, res, body := e.about(t, map[string]string{"hostname": "db-01"}, e.sarif)
	if res.Application != "unassigned" || res.Ephemeral {
		t.Fatalf("an unclaimed host: %s", body)
	}
	e.host(t, "db-01")
	// It has one track as well, whatever environment the upload states.
	if _, res, body = e.about(t, map[string]string{"hostname": "db-01", "environment": "staging"}, e.sarif); res.Track != "default" || res.Created != 0 {
		t.Fatalf("the track of an unclaimed host: %s", body)
	}
	// An upload may file a host no application names under an application it names.
	_, res, body = e.about(t, map[string]string{"hostname": "web-01", "app": "shop-main"}, e.sarif)
	if res.Application != "shop-main" {
		t.Fatalf("the named application: %s", body)
	}
	// The machine's own application wins over the one the upload names, and the answer says so...
	_, res, body = e.about(t, map[string]string{"hostname": "db-01.acme.internal", "app": "shop-main"}, e.sarif)
	if res.Application != "db-01" || !strings.Contains(strings.Join(res.Warnings, " "), `machine db-01.acme.internal is named by application "db-01"`) {
		t.Fatalf("the claim and its warning: %s", body)
	}
	// ...also when the host was filed elsewhere before a resource named it.
	e.machine(t, "web-01", "web-01")
	_, res, body = e.about(t, map[string]string{"hostname": "web-01"}, e.sarif)
	if res.Application != "web-01" {
		t.Fatalf("a host named after its first scan: %s", body)
	}
}

func TestMachine_Refusals(t *testing.T) {
	e := newReleaseEnv(t)
	for name, f := range map[string]map[string]string{
		"a pattern":             {"hostname": "db-*"},
		"a URL":                 {"hostname": "https://db-01"},
		"with a repository":     {"hostname": "db-01", "repository": "github.com/acme/shop"},
		"with a branch":         {"hostname": "db-01", "branch": "main"},
		"with the branch alias": {"hostname": "db-01", "track": "main"},
		"with an image":         {"hostname": "db-01", "imageRef": "nginx:1.27"},
	} {
		if code, _, body := e.about(t, f, e.sarif); code != http.StatusBadRequest || !strings.Contains(body, "hostname") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if a, _ := e.gw.Store().LookupAsset(context.Background(), e.tenant, domain.AssetHost, "db-01"); a != nil {
		t.Fatal("a refused upload left an asset")
	}
}

func TestMachine_PresignedPath(t *testing.T) {
	e := newReleaseEnv(t)
	db := e.machine(t, "db-01", "db-01")
	post := func(path string, v any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(v)
		req := httptest.NewRequest("POST", path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+e.token)
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, req)
		return rec
	}
	create := func(c domain.UploadContext) *httptest.ResponseRecorder {
		return post("/ingest/v1/uploads", ingest.CreateUploadRequest{FormatHint: "sarif", SizeBytes: int64(len(e.sarif)), Context: c})
	}
	if rec := create(domain.UploadContext{Hostname: "db-01", Commit: "abc"}); rec.Code != http.StatusBadRequest {
		t.Fatalf("a machine with a commit: %d %s", rec.Code, rec.Body.String())
	}
	rec := create(domain.UploadContext{Hostname: "DB-01"})
	var cr ingest.CreateUploadResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &cr)
	if rec.Code != http.StatusCreated {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	e.objects.Put(strings.TrimPrefix(cr.PutURL, e.objects.Base), e.sarif)
	sum := sha256.Sum256(e.sarif)
	rec = post("/ingest/v1/uploads/"+cr.UploadID+"/complete", ingest.CompleteUploadRequest{SHA256: hex.EncodeToString(sum[:])})
	var done ingest.CompleteUploadResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &done)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	run, err := e.gw.Store().GetIngestRun(context.Background(), e.tenant, uuid.MustParse(done.IngestRunID))
	if err != nil || run.ApplicationID != db || run.Track != "default" || run.Context.Hostname != "db-01" || run.AssetID != e.host(t, "db-01").ID {
		t.Fatalf("%v %+v", err, run)
	}
	if ingest.RunIsEphemeral(context.Background(), e.gw.Store(), run) {
		t.Fatal("a scan of a machine is its state, not a gate result")
	}
}

// A CI token is trusted for one repository. It may not write into a machine's findings.
func TestMachine_FederatedTokenIsForARepository(t *testing.T) {
	for _, scope := range []string{"bind:repo:https://github.com/acme/shop", "bind:ref:refs/heads/main", "bind:sha:abc"} {
		c := domain.UploadContext{Hostname: "db-01"}
		if err := ingest.BindUploadContext([]string{"ingest", scope}, &c); !errors.Is(err, ingest.ErrContextMismatch) {
			t.Errorf("%s: %v", scope, err)
		}
	}
	c := domain.UploadContext{Hostname: "db-01"}
	if err := ingest.BindUploadContext([]string{"ingest"}, &c); err != nil || c.Repository != "" {
		t.Errorf("an API token: %v %+v", err, c)
	}
}

func TestClaimByHostname(t *testing.T) {
	apps := []domain.Application{
		{Slug: "a", Type: "repo", Hostname: "db-01"}, // not a machine, whatever the column says
		{Slug: "b", Type: "machine", Hostname: "db-01"},
		{Slug: "c", Type: "machine", Hostname: "db-01"},
		{Slug: "d", Type: "machine"},
	}
	if c, ok := ingest.ClaimByHostname(apps, domain.UploadContext{Hostname: "db-01"}); !ok || c.App.Slug != "b" || c.AssetKey != "db-01" {
		t.Fatalf("%v %+v", ok, c)
	}
	if _, ok := ingest.ClaimByHostname(apps, domain.UploadContext{Hostname: "db-02"}); ok {
		t.Fatal("another host was claimed")
	}
	if _, ok := ingest.ClaimByHostname(apps, domain.UploadContext{}); ok {
		t.Fatal("an upload about no machine was claimed by a machine without a name")
	}
}
