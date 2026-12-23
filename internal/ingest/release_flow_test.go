package ingest_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
)

// The flows of D173 and AB2 end to end through the gateway: an application of type repo claims its branch and its
// releases, a release replaces the one before it on the release track, an older release scanned again changes
// nothing, and what no application names is handled as before.

const shopRepo = "github.com/acme/shop" // the key comes from the application's address

type releaseEnv struct {
	gw      *ingest.Gateway
	mux     *http.ServeMux
	objects *objectstore.Memory
	tenant  uuid.UUID
	token   string
	sarif   []byte
}

func newReleaseEnv(t *testing.T) *releaseEnv {
	t.Helper()
	gw := ingest.NewGateway(jobs.NewInMemJobQueue())
	objects := objectstore.NewMemory()
	gw.SetObjectStore(objects)
	tenant := uuid.MustParse(ingest.DefaultTenantUUIDStr)
	authn := auth.NewAuthenticatorWithStore(gw.Store())
	token := authn.DefaultAdminToken(tenant)
	gw.SetAuthenticator(authn)
	mux := http.NewServeMux()
	gw.RegisterRoutes(mux)
	sarif, err := os.ReadFile("../testdata/reports/sarif/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	e := &releaseEnv{gw: gw, mux: mux, objects: objects, tenant: tenant, token: token, sarif: sarif}
	e.app(t, "shop-main", "main", "v*")
	e.app(t, "shop-lts", "lts", "v1.*")
	return e
}

func (e *releaseEnv) app(t *testing.T, slug, branch string, tags ...string) {
	t.Helper()
	spec := domain.ApplicationSpec{DisplayName: slug, Type: "repo", Repository: "github.com/acme/shop", Branch: branch,
		Releases: &domain.ReleaseSpec{Tags: tags}}
	app, err := spec.ToApplication(domain.NewID(), e.tenant, slug)
	if err != nil {
		t.Fatal(err)
	}
	app.CreatedAt = time.Now().UTC()
	if err := e.gw.Store().CreateApplication(context.Background(), &app); err != nil {
		t.Fatal(err)
	}
}

func (e *releaseEnv) upload(t *testing.T, fields map[string]string, body []byte) (int, ingest.DirectReportResponse) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	_ = mw.WriteField("format", "sarif")
	_ = mw.WriteField("repository", "git@github.com:acme/shop.git")
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	part, _ := mw.CreateFormFile("file", "report.sarif")
	if body == nil {
		body = e.sarif
	}
	_, _ = part.Write(body)
	_ = mw.Close()
	req := httptest.NewRequest("POST", "/ingest/v1/reports", &b)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	var res ingest.DirectReportResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &res)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusBadRequest {
		t.Fatalf("upload %v: %d %s", fields, rec.Code, rec.Body.String())
	}
	return rec.Code, res
}

func (e *releaseEnv) releases(t *testing.T, slug string) []domain.ApplicationRelease {
	t.Helper()
	app, err := e.gw.Store().LookupApplication(context.Background(), e.tenant, slug)
	if err != nil {
		t.Fatal(err)
	}
	type lister interface {
		ListApplicationReleases(context.Context, uuid.UUID, uuid.UUID) ([]domain.ApplicationRelease, error)
	}
	list, err := e.gw.Store().(lister).ListApplicationReleases(context.Background(), e.tenant, app.ID)
	if err != nil {
		t.Fatal(err)
	}
	return list
}

func (e *releaseEnv) openOnReleaseTrack(t *testing.T) int {
	t.Helper()
	asset, err := e.gw.Store().LookupAsset(context.Background(), e.tenant, domain.AssetRepository, shopRepo+"@main")
	if err != nil {
		t.Fatal(err)
	}
	open, err := e.gw.Store().GetActiveScopeFindings(context.Background(), e.tenant, asset.ID, domain.ReleaseTrack)
	if err != nil {
		t.Fatal(err)
	}
	return len(open)
}

func (e *releaseEnv) assetApp(t *testing.T, key string) string {
	t.Helper()
	asset, err := e.gw.Store().LookupAsset(context.Background(), e.tenant, domain.AssetRepository, key)
	if err != nil || asset == nil || asset.ApplicationID == nil {
		t.Fatalf("asset %q: %v %+v", key, err, asset)
	}
	app, err := e.gw.Store().GetApplication(context.Background(), e.tenant, *asset.ApplicationID)
	if err != nil {
		t.Fatal(err)
	}
	return app.Slug
}

func TestRelease_BranchIsClaimedByItsApplication(t *testing.T) {
	e := newReleaseEnv(t)
	_, res := e.upload(t, map[string]string{"branch": "main"}, nil)
	if res.Application != "shop-main" || res.Track != "main" || res.Ephemeral {
		t.Fatalf("main belongs to shop-main, on track main, and is not ephemeral: %+v", res)
	}
	_, res = e.upload(t, map[string]string{"branch": "refs/heads/lts"}, nil)
	if res.Application != "shop-lts" || res.Track != "lts" || res.Ephemeral {
		t.Fatalf("lts belongs to shop-lts: %+v", res)
	}
	// One repository, two branches, two assets (docs/36 section 16.3).
	if e.assetApp(t, shopRepo+"@main") != "shop-main" || e.assetApp(t, shopRepo+"@lts") != "shop-lts" {
		t.Fatal("each branch application has its own asset, repository@branch")
	}
	// A branch no application names is not claimed: it goes where it went before, and is ephemeral by default.
	_, res = e.upload(t, map[string]string{"branch": "feature/x"}, nil)
	if res.Application == "shop-main" || res.Application == "shop-lts" || !res.Ephemeral {
		t.Fatalf("feature/x is not claimed and is ephemeral: %+v", res)
	}
	// A pull request of the repository is never claimed.
	_, res = e.upload(t, map[string]string{"branch": "refs/pull/7/merge"}, nil)
	if res.Application == "shop-main" || !res.Ephemeral {
		t.Fatalf("a pull request is not claimed and is ephemeral: %+v", res)
	}
}

func TestRelease_TagsGoOnTheReleaseTrackAndTheLatestWins(t *testing.T) {
	e := newReleaseEnv(t)
	_, res := e.upload(t, map[string]string{"branch": "v2.0.0", "refType": "tag", "commit": "AAAA111"}, nil)
	if res.Application != "shop-main" || res.Track != domain.ReleaseTrack || res.Ephemeral {
		t.Fatalf("v2.0.0 is a release of shop-main on the release track: %+v", res)
	}
	if res.Created == 0 {
		t.Fatalf("the first release creates its findings: %+v", res)
	}
	// The release goes on the application's own asset, not on a new one per tag.
	if e.assetApp(t, shopRepo+"@main") != "shop-main" {
		t.Fatal("a release is on the application's asset")
	}

	time.Sleep(2 * time.Millisecond)
	// v2.1.0 is the next release and replaces v2.0.0: the same scanner no longer reports v2.0.0's finding.
	fixed := bytes.ReplaceAll(bytes.ReplaceAll(e.sarif, []byte("rules.go.sql-injection"), []byte("rules.go.weak-hash")), []byte("pkg/auth/store.go"), []byte("pkg/auth/hash.go"))
	_, res = e.upload(t, map[string]string{"branch": "refs/tags/v2.1.0"}, fixed)
	if res.Track != domain.ReleaseTrack || res.Ephemeral {
		t.Fatalf("v2.1.0 is the latest release: %+v", res)
	}
	if res.Closed == 0 {
		t.Fatalf("the new release closes what the old one had and it no longer has: %+v", res)
	}
	before := e.openOnReleaseTrack(t)
	// v2.0.0 scanned again is older than the latest: a gate result only (its Created counts what is new against the
	// baseline, nothing is saved), so it does not bring back the findings v2.1.0 closed.
	_, res = e.upload(t, map[string]string{"branch": "v2.0.0", "refType": "tag"}, nil)
	if !res.Ephemeral {
		t.Fatalf("an older release is ephemeral: %+v", res)
	}
	if after := e.openOnReleaseTrack(t); after != before {
		t.Fatalf("an older release changed the release track: %d open findings before, %d after", before, after)
	}

	list := e.releases(t, "shop-main")
	if len(list) != 2 || list[0].Tag != "v2.1.0" || !list[0].Latest || list[1].Tag != "v2.0.0" || list[1].Latest {
		t.Fatalf("releases, the latest first: %+v", list)
	}
	if list[1].Commit != "aaaa111" {
		t.Fatalf("the commit of a release is kept when a later run does not state one: %+v", list[1])
	}
}

func TestRelease_MostSpecificPatternAndUnclaimedTags(t *testing.T) {
	e := newReleaseEnv(t)
	// v1.5.0 matches v* (shop-main) and v1.* (shop-lts): the longer pattern wins.
	_, res := e.upload(t, map[string]string{"branch": "v1.5.0", "refType": "tag"}, nil)
	if res.Application != "shop-lts" || res.Track != domain.ReleaseTrack {
		t.Fatalf("v1.5.0 belongs to shop-lts: %+v", res)
	}
	if len(e.releases(t, "shop-lts")) != 1 || len(e.releases(t, "shop-main")) != 0 {
		t.Fatal("the release is recorded on shop-lts only")
	}
	// A tag that no pattern names is not a release; a tag called main is not the branch main.
	_, res = e.upload(t, map[string]string{"branch": "main", "refType": "tag"}, nil)
	if res.Application == "shop-main" || res.Track == "main" && !res.Ephemeral {
		t.Fatalf("tag main is not branch main: %+v", res)
	}
	if !res.Ephemeral {
		t.Fatalf("an unclaimed tag is ephemeral by default: %+v", res)
	}
	// A ref type that is neither branch nor tag is refused.
	if code, _ := e.upload(t, map[string]string{"branch": "v1", "refType": "commit"}, nil); code != http.StatusBadRequest {
		t.Fatalf("refType commit: %d", code)
	}
	// The application the upload names is not used when another one claims the ref, and the response says so.
	_, res = e.upload(t, map[string]string{"branch": "main", "app": "shop-lts"}, nil)
	if res.Application != "shop-main" || len(res.Warnings) == 0 || !strings.Contains(strings.Join(res.Warnings, " "), "shop-main") {
		t.Fatalf("the claim wins over the named application, with a warning: %+v", res)
	}
}

// The presigned path makes the same decisions as the direct one: the claim, the asset, the track and ephemeral.
func TestRelease_PresignedPathClaimsTheSameWay(t *testing.T) {
	e := newReleaseEnv(t)
	run := func(ctxIn domain.UploadContext) *domain.IngestRun {
		t.Helper()
		body, _ := json.Marshal(ingest.CreateUploadRequest{FormatHint: "sarif", SizeBytes: int64(len(e.sarif)), Context: ctxIn})
		req := httptest.NewRequest("POST", "/ingest/v1/uploads", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+e.token)
		rec := httptest.NewRecorder()
		e.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusCreated {
			t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
		}
		var cr ingest.CreateUploadResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &cr)
		e.objects.Put(strings.TrimPrefix(cr.PutURL, e.objects.Base), e.sarif)
		sum := sha256.Sum256(e.sarif)
		body, _ = json.Marshal(ingest.CompleteUploadRequest{SHA256: hex.EncodeToString(sum[:])})
		req = httptest.NewRequest("POST", "/ingest/v1/uploads/"+cr.UploadID+"/complete", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+e.token)
		rec = httptest.NewRecorder()
		e.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("complete: %d %s", rec.Code, rec.Body.String())
		}
		var done ingest.CompleteUploadResponse
		_ = json.Unmarshal(rec.Body.Bytes(), &done)
		r, err := e.gw.Store().GetIngestRun(context.Background(), e.tenant, uuid.MustParse(done.IngestRunID))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	lookup := func(slug string) uuid.UUID {
		app, err := e.gw.Store().LookupApplication(context.Background(), e.tenant, slug)
		if err != nil {
			t.Fatal(err)
		}
		return app.ID
	}

	r := run(domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"})
	if r.ApplicationID != lookup("shop-main") || r.Track != "main" || ingest.RunIsEphemeral(context.Background(), e.gw.Store(), r) {
		t.Fatalf("main through the presigned path: %+v", r)
	}
	r = run(domain.UploadContext{Repository: "github.com/acme/shop", Branch: "v3.0.0", RefType: "tag"})
	if r.ApplicationID != lookup("shop-main") || r.Track != domain.ReleaseTrack || ingest.RunIsEphemeral(context.Background(), e.gw.Store(), r) {
		t.Fatalf("a release through the presigned path: %+v", r)
	}
	if list := e.releases(t, "shop-main"); len(list) != 1 || list[0].Tag != "v3.0.0" || list[0].IngestRunID != r.ID {
		t.Fatalf("the release is recorded with its run: %+v", list)
	}

	body, _ := json.Marshal(ingest.CreateUploadRequest{FormatHint: "sarif", SizeBytes: 10, Context: domain.UploadContext{Branch: "x", RefType: "sha"}})
	req := httptest.NewRequest("POST", "/ingest/v1/uploads", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.token)
	rec := httptest.NewRecorder()
	e.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("context.ref_type sha must be refused: %d", rec.Code)
	}
}

// A federated token bound to a tag lets the client say the tag by its short name, and refuses a branch of the same
// name, so a branch run cannot report as the release.
func TestRelease_FederatedTagBinding(t *testing.T) {
	scopes := []string{"bind:ref:refs/tags/v1.2.0"}
	ok := domain.UploadContext{Branch: "v1.2.0", RefType: "tag"}
	if err := ingest.BindUploadContext(scopes, &ok); err != nil {
		t.Fatalf("short tag name with ref_type tag: %v", err)
	}
	asBranch := domain.UploadContext{Branch: "v1.2.0"}
	if err := ingest.BindUploadContext(scopes, &asBranch); err == nil {
		t.Fatal("a branch called v1.2.0 is not the tag the token is for")
	}
	filled := domain.UploadContext{}
	if err := ingest.BindUploadContext(scopes, &filled); err != nil || domain.ParseRef(filled.Branch, filled.RefType) != (domain.Ref{Kind: domain.RefTag, Name: "v1.2.0"}) {
		t.Fatalf("an empty ref takes the token's tag: %+v %v", filled, err)
	}
	branchToken := []string{"bind:ref:refs/heads/main"}
	asTag := domain.UploadContext{Branch: "main", RefType: "tag"}
	if err := ingest.BindUploadContext(branchToken, &asTag); err == nil {
		t.Fatal("a run on branch main may not report as tag main")
	}
}
