package query_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

// codeownersMemory adds a CODEOWNERS file to the in-memory store, and counts what the handler asks of it.
type codeownersMemory struct {
	*ingest.MemoryStore
	files   map[uuid.UUID]*store.ApplicationCodeowners
	applied int
}

func (c *codeownersMemory) SaveApplicationCodeowners(_ context.Context, _ uuid.UUID, app uuid.UUID, content, by string) error {
	if content == "" {
		delete(c.files, app)
		return nil
	}
	c.files[app] = &store.ApplicationCodeowners{Content: content, UpdatedBy: by, UpdatedAt: time.Now()}
	return nil
}

func (c *codeownersMemory) GetApplicationCodeowners(_ context.Context, _ uuid.UUID, app uuid.UUID) (*store.ApplicationCodeowners, error) {
	return c.files[app], nil
}

func (c *codeownersMemory) ApplyApplicationCodeowners(context.Context, uuid.UUID, uuid.UUID) (store.CodeownersApplied, error) {
	c.applied++
	return store.CodeownersApplied{Findings: 7, Changed: 2}, nil
}

func codeownersServer(t *testing.T, withFiles bool) (*http.ServeMux, string, uuid.UUID, *codeownersMemory) {
	t.Helper()
	mem := ingest.NewMemoryStore()
	tenantID := uuid.MustParse("01931f6a-0000-7000-8000-000000000000")
	app := &domain.Application{ID: domain.NewID(), TenantID: tenantID, Name: "shop"}
	if err := mem.CreateApplication(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(mem)
	token := authn.DefaultAdminToken(tenantID)
	var api *query.API
	var co *codeownersMemory
	if withFiles {
		co = &codeownersMemory{MemoryStore: mem, files: map[uuid.UUID]*store.ApplicationCodeowners{}}
		api = query.NewAPIWithAuth(co, enrich.NewFeedStore(), authn)
	} else {
		api = query.NewAPIWithAuth(mem, enrich.NewFeedStore(), authn)
	}
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	return mux, token, app.ID, co
}

func callCodeowners(mux *http.ServeMux, token, method, path, body string) (int, []byte) {
	var rd *bytes.Reader
	if body != "" {
		rd = bytes.NewReader([]byte(body))
	} else {
		rd = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

// A store that does not keep the file says so (501): nothing pretends to store it.
func TestCodeownersNeedsAStoreThatKeepsIt(t *testing.T) {
	mux, token, app, _ := codeownersServer(t, false)
	path := "/api/v1/applications/" + app.String() + "/codeowners"
	for _, m := range []string{"GET", "PUT"} {
		if code, body := callCodeowners(mux, token, m, path, `{"content":"* @a"}`); code != http.StatusNotImplemented {
			t.Fatalf("%s: %d %s", m, code, body)
		}
	}
}

func TestCodeownersHandler(t *testing.T) {
	mux, token, app, co := codeownersServer(t, true)
	path := "/api/v1/applications/" + app.String() + "/codeowners"

	file := "# top\n*  @acme/all  # everyone\n/docs/ docs@acme.example\n!secret.txt @x\n/vendor/\n"
	body, _ := json.Marshal(map[string]string{"content": file})
	code, raw := callCodeowners(mux, token, "PUT", path, string(body))
	if code != http.StatusOK {
		t.Fatalf("PUT: %d %s", code, raw)
	}
	var res query.CodeownersResponse
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	if res.Content != file || !slices.Equal(res.InvalidLines, []int{4}) || len(res.Rules) != 3 {
		t.Fatalf("the file as read: %s", raw)
	}
	if res.Rules[0].Line != 2 || res.Rules[0].Pattern != "*" || !slices.Equal(res.Rules[0].Owners, []string{"@acme/all"}) {
		t.Fatalf("rule 1 (the inline comment is not an owner): %+v", res.Rules[0])
	}
	// A line with no owners is sent as an empty list, never null: the UI reads it as "un-owned".
	if !strings.Contains(string(raw), `"owners":[]`) {
		t.Fatalf("an un-owning rule must carry owners: []: %s", raw)
	}
	if res.Applied == nil || res.Applied.Findings != 7 || res.Applied.Changed != 2 || co.applied != 1 {
		t.Fatalf("applied: %s (calls %d)", raw, co.applied)
	}
	if co.files[app] == nil || co.files[app].UpdatedBy == "" {
		t.Fatal("the file was not stored with who sent it")
	}

	code, raw = callCodeowners(mux, token, "GET", path, "")
	var got query.CodeownersResponse
	_ = json.Unmarshal(raw, &got)
	if code != http.StatusOK || got.Content != file || got.Applied != nil || got.UpdatedAt == nil {
		t.Fatalf("GET: %d %s", code, raw)
	}

	refusals := []struct {
		name string
		path string
		body string
		want int
	}{
		{"not JSON", path, "* @acme/all", http.StatusBadRequest},
		{"no content", path, `{}`, http.StatusBadRequest},
		{"content null", path, `{"content":null}`, http.StatusBadRequest},
		{"an unknown field", path, `{"content":"","sha":"abc"}`, http.StatusBadRequest},
		{"a NUL character", path, `{"content":"* @a\u0000"}`, http.StatusBadRequest},
		{"3 MB", path, `{"content":"` + strings.Repeat("a", domain.MaxCodeownersBytes) + `"}`, http.StatusRequestEntityTooLarge},
		{"a body beyond any file", path, `{"content":"` + strings.Repeat(`\n`, domain.MaxCodeownersBytes+(64<<10)) + `"}`, http.StatusBadRequest},
		{"an unknown application", "/api/v1/applications/" + uuid.NewString() + "/codeowners", `{"content":"* @a"}`, http.StatusNotFound},
		{"a name, not an id", "/api/v1/applications/shop/codeowners", `{"content":"* @a"}`, http.StatusNotFound},
	}
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			before := co.applied
			if code, raw := callCodeowners(mux, token, "PUT", c.path, c.body); code != c.want {
				t.Fatalf("got %d, want %d: %.300s", code, c.want, raw)
			}
			if co.applied != before {
				t.Fatal("a refused PUT applied the file")
			}
		})
	}
	if co.files[app] == nil || co.files[app].Content != file {
		t.Fatal("a refused PUT changed the stored file")
	}

	// An empty content removes the file; GET then answers with an empty one.
	if code, raw := callCodeowners(mux, token, "PUT", path, `{"content":""}`); code != http.StatusOK {
		t.Fatalf("remove: %d %s", code, raw)
	}
	if co.files[app] != nil || co.applied != 2 {
		t.Fatalf("after removal: stored %v, applied %d", co.files[app], co.applied)
	}
	code, raw = callCodeowners(mux, token, "GET", path, "")
	got = query.CodeownersResponse{}
	_ = json.Unmarshal(raw, &got)
	if code != http.StatusOK || got.Content != "" || got.UpdatedAt != nil || got.Rules == nil || got.InvalidLines == nil {
		t.Fatalf("GET after removal: %d %s", code, raw)
	}
	if code, _ := callCodeowners(mux, "", "GET", path, ""); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", code)
	}
}
