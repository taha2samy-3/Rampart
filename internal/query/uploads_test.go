package query_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/integrations"
	"rampart/internal/jobs"
	"rampart/internal/objectstore"
	"rampart/internal/parsertest"
	"rampart/internal/query"
)

type memObjectStore struct {
	data map[string][]byte
}

func newMemObjectStore() *memObjectStore {
	return &memObjectStore{data: make(map[string][]byte)}
}

func (m *memObjectStore) Write(ctx context.Context, key string, data []byte, contentType string) error {
	m.data[key] = data
	return nil
}

func (m *memObjectStore) Open(ctx context.Context, key string) (io.ReadCloser, error) {
	d, ok := m.data[key]
	if !ok {
		return nil, objectstore.ErrNotFound
	}
	return io.NopCloser(bytes.NewReader(d)), nil
}

func (m *memObjectStore) Delete(ctx context.Context, key string) error {
	delete(m.data, key)
	return nil
}

func (m *memObjectStore) Stat(ctx context.Context, key string) (int64, error) {
	d, ok := m.data[key]
	if !ok {
		return 0, objectstore.ErrNotFound
	}
	return int64(len(d)), nil
}

func (m *memObjectStore) EnsureBucket(ctx context.Context) error {
	return nil
}

func (m *memObjectStore) PresignPut(ctx context.Context, key string, size int64, ttl time.Duration) (objectstore.Presigned, error) {
	return objectstore.Presigned{
		URL:     "http://objectstore.local/" + key,
		Headers: map[string]string{"Content-Type": "application/octet-stream"},
		Expires: time.Now().Add(ttl),
	}, nil
}

// uploadCall sends a request signed in as an admin, or by nobody when the content type is empty.
type uploadCall func(method, path, contentType string, body []byte) *httptest.ResponseRecorder

// uploadAPI is the query API with or without the ingest gateway behind its upload routes.
func uploadAPI(t *testing.T, withGateway bool) (call uploadCall, st *ingest.MemoryStore, objs *memObjectStore, tenant uuid.UUID) {
	t.Helper()
	st = ingest.NewMemoryStore()
	tenant = uuid.MustParse(ingest.DefaultTenantUUIDStr)
	authn := auth.NewAuthenticatorWithStore(st)
	token := authn.DefaultAdminToken(tenant)
	api := query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn)
	objs = newMemObjectStore()
	api.SetObjectStore(objs)
	if withGateway {
		t.Setenv("RAMPART_PARSERS_DIR", parsertest.Dir())
		gw := ingest.NewGatewayWithDeps(jobs.NewInMemJobQueue(), st, integrations.DefaultRegistry(), enrich.NewFeedStore())
		gw.SetAuthenticator(authn)
		gw.SetObjectStore(objs)
		api.SetGateway(gw)
	}
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	return func(method, path, contentType string, body []byte) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if contentType != "" {
			req.Header.Set("Authorization", "Bearer "+token)
			req.Header.Set("Content-Type", contentType)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}, st, objs, tenant
}

func multipartReport(t *testing.T) (string, []byte) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	part, err := mw.CreateFormFile("file", "test-report.sarif")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = part.Write([]byte(`{"version":"2.1.0","runs":[]}`))
	_ = mw.WriteField("format", "sarif")
	_ = mw.WriteField("repository", "github.com/acme/shop")
	_ = mw.WriteField("branch", "main")
	_ = mw.Close()
	return mw.FormDataContentType(), b.Bytes()
}

// The upload routes of the query API are the gateway's own, its refusals included.
func TestQueryAPI_UploadsGoThroughTheGateway(t *testing.T) {
	call, st, objs, tenant := uploadAPI(t, true)
	report := []byte(`{"version":"2.1.0","runs":[]}`)
	create := func() (id string) {
		t.Helper()
		w := call("POST", "/api/v1/uploads", "application/json", []byte(fmt.Sprintf(`{"format":"sarif","sizeBytes":%d,"context":{"repository":"github.com/acme/shop","branch":"main"}}`, len(report))))
		var res ingest.CreateUploadResponse
		if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != http.StatusCreated || res.PutURL == "" {
			t.Fatalf("create: %d %s", w.Code, w.Body.String())
		}
		up, err := st.GetUpload(context.Background(), tenant, uuid.MustParse(res.UploadID))
		if err != nil {
			t.Fatal(err)
		}
		_ = objs.Write(context.Background(), up.ObjectRef, report, "application/octet-stream")
		return res.UploadID
	}
	sum := sha256.Sum256(report)
	w := call("POST", "/api/v1/uploads/"+create()+"/complete", "application/json", []byte(`{"sha256":"`+hex.EncodeToString(sum[:])+`"}`))
	if w.Code != http.StatusAccepted {
		t.Fatalf("complete: %d %s", w.Code, w.Body.String())
	}
	if w = call("POST", "/api/v1/uploads/"+create()+"/complete", "application/json", []byte(`{"sha256":"short"}`)); w.Code != http.StatusBadRequest {
		t.Fatalf("a digest that is not one: %d %s", w.Code, w.Body.String())
	}
	ct, body := multipartReport(t)
	w = call("POST", "/api/v1/uploads/direct", ct, body)
	var res ingest.DirectReportResponse
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil || w.Code != http.StatusCreated || res.Application != "unassigned" || res.Parser != "sarif" {
		t.Fatalf("direct: %d %s", w.Code, w.Body.String())
	}
}

// Without the gateway nothing can parse a report, so no route accepts one and no run is recorded (D209).
func TestQueryAPI_UploadsWithoutAGateway(t *testing.T) {
	call, st, objs, tenant := uploadAPI(t, false)
	ct, body := multipartReport(t)
	for path, req := range map[string]struct {
		contentType string
		body        []byte
	}{
		"/api/v1/uploads": {"application/json", []byte(`{"format":"sarif","sizeBytes":3}`)},
		"/api/v1/uploads/01931f6a-0000-7000-8000-000000000001/complete": {"application/json", []byte(`{"sha256":"` + strings.Repeat("a", 64) + `"}`)},
		"/api/v1/uploads/direct": {ct, body},
	} {
		if w := call("POST", path, req.contentType, req.body); w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "ingest gateway") {
			t.Errorf("%s: %d %s", path, w.Code, w.Body.String())
		}
		if w := call("POST", path, "", req.body); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a sign-in: %d %s", path, w.Code, w.Body.String())
		}
	}
	runs, err := st.ListIngestRuns(context.Background(), tenant, 10, nil)
	if err != nil || len(runs) != 0 || len(objs.data) != 0 {
		t.Fatalf("a refused upload left %d runs and %d objects (%v)", len(runs), len(objs.data), err)
	}
}
