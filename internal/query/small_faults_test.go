package query_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/clientip"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/query"
	"rampart/internal/store"
)

func person(authn *auth.Authenticator, tenant uuid.UUID, email string, role auth.Role) string {
	tok := auth.FormatToken(tenant, "token_of_"+strings.NewReplacer("@", "_", ".", "_").Replace(email))
	authn.RegisterToken(tok, &auth.TokenRecord{ID: domain.NewID(), TenantID: tenant, Subject: email, Role: role, CreatedAt: time.Now().UTC()})
	return tok
}

func call(h http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// D278: any member could delete any view.
func TestSavedViews_WhoMayDeleteOne(t *testing.T) {
	const everybody, own = "tenant", "user"
	for _, tc := range []struct {
		name, scope, by string
		role            auth.Role
		want            int
	}{
		{"their own", everybody, "sara@acme.example", auth.RoleViewer, http.StatusNoContent},
		{"their own, in other letters", everybody, "Sara@Acme.example", auth.RoleViewer, http.StatusNoContent},
		{"their own, for themselves", own, "sara@acme.example", auth.RoleViewer, http.StatusNoContent},
		{"somebody else's", everybody, "omar@acme.example", auth.RoleMaintainer, http.StatusForbidden},
		{"somebody else's, by an administrator", everybody, "boss@acme.example", auth.RoleAdmin, http.StatusNoContent},
		{"what somebody else keeps for themselves", own, "omar@acme.example", auth.RoleMaintainer, http.StatusNotFound},
		{"and an administrator does not see it either", own, "boss@acme.example", auth.RoleAdmin, http.StatusNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st, tenant := newMockGroupViewStore(), uuid.New()
			authn := auth.NewAuthenticatorWithStore(st)
			mux := http.NewServeMux()
			query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
			v := &domain.SavedView{ID: uuid.New(), TenantID: tenant, Owner: "sara@acme.example", Name: "Mine", Query: "is:open", Scope: tc.scope}
			_ = st.CreateSavedView(context.Background(), v)
			if rec := call(mux, person(authn, tenant, tc.by, tc.role), "DELETE", "/api/v1/views/"+v.ID.String(), ""); rec.Code != tc.want {
				t.Fatalf("%d %s, want %d", rec.Code, rec.Body, tc.want)
			}
			if _, left := st.views[v.ID]; left == (tc.want == http.StatusNoContent) {
				t.Errorf("the view is there: %v", left)
			}
		})
	}
}

// D278: the check looks a name up from the server's network.
func TestConnectorCheck_NeedsTheRightToManageIntegrations(t *testing.T) {
	st, tenant := ingest.NewMemoryStore(), uuid.New()
	authn := auth.NewAuthenticatorWithStore(st)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
	const res = "kind: Connector\nmetadata: {name: w}\nspec: {type: webhook, webhook: {url: http://10.0.0.5/hook}}"
	for role, want := range map[auth.Role]int{auth.RoleViewer: http.StatusForbidden, auth.RoleMaintainer: http.StatusForbidden, auth.RoleAdmin: http.StatusOK} {
		if rec := call(mux, person(authn, tenant, string(role)+"@acme.example", role), "POST", "/api/v1/connectors/validate", res); rec.Code != want {
			t.Errorf("%s: %d %s, want %d", role, rec.Code, rec.Body, want)
		}
	}
}

// brokenStore fails as a database does, with text that is nobody's business.
type brokenStore struct {
	*ingest.MemoryStore
	err error
}

const inner = `dial tcp 10.2.3.4:5432: FATAL: password authentication failed for user "rampart_app"`

func (b *brokenStore) ListHeldCloses(context.Context, uuid.UUID, string) ([]domain.HeldClose, error) {
	return nil, b.err
}
func (b *brokenStore) ListSavedViews(context.Context, uuid.UUID, string) ([]domain.SavedView, error) {
	return nil, b.err
}
func (b *brokenStore) CreateSavedView(context.Context, *domain.SavedView) error { return b.err }
func (b *brokenStore) GetSavedView(context.Context, uuid.UUID, uuid.UUID) (*domain.SavedView, error) {
	return nil, b.err
}

func (b *brokenStore) GetHeldClose(_ context.Context, tenant, id uuid.UUID) (*domain.HeldClose, error) {
	return &domain.HeldClose{ID: id, IngestRunID: id}, nil
}
func (b *brokenStore) GetIngestRun(_ context.Context, tenant, id uuid.UUID) (*domain.IngestRun, error) {
	return &domain.IngestRun{ID: id, TenantID: tenant}, nil
}
func (b *brokenStore) ApplyHeldClose(context.Context, uuid.UUID, uuid.UUID, string) (int, error) {
	return 0, b.err
}
func (b *brokenStore) DecideHeldClose(context.Context, uuid.UUID, uuid.UUID, string, string) error {
	return b.err
}

// D278: the text of an inner error goes to the log and not to the caller.
func TestInnerErrorsStayInTheLog(t *testing.T) {
	var log bytes.Buffer
	before := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	defer slog.SetDefault(before)

	st := &brokenStore{MemoryStore: ingest.NewMemoryStore(), err: errors.New(inner)}
	tenant, id := uuid.New(), uuid.NewString()
	authn := auth.NewAuthenticatorWithStore(st)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(st, nil, authn).RegisterRoutes(mux)
	admin := authn.DefaultAdminToken(tenant)
	for _, tc := range [][3]string{
		{"GET", "/api/v1/held-closes", ""}, {"POST", "/api/v1/held-closes/" + id + "/confirm", ""}, {"POST", "/api/v1/held-closes/" + id + "/discard", ""},
		{"GET", "/api/v1/views", ""}, {"POST", "/api/v1/views", `{"name":"n","query":"is:open"}`}, {"DELETE", "/api/v1/views/" + id, ""},
	} {
		log.Reset()
		rec := call(mux, admin, tc[0], tc[1], tc[2])
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "10.2.3.4") || strings.Contains(rec.Body.String(), "rampart_app") {
			t.Errorf("%s %s: %d %s", tc[0], tc[1], rec.Code, rec.Body)
		}
		if !strings.Contains(log.String(), "10.2.3.4") {
			t.Errorf("%s %s: the reason is not in the log: %s", tc[0], tc[1], log.String())
		}
	}

	st.err = store.ErrHeldCloseDecided
	for _, do := range []string{"confirm", "discard"} {
		if rec := call(mux, admin, "POST", "/api/v1/held-closes/"+id+"/"+do, ""); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already decided") {
			t.Errorf("%s of one that is decided: %d %s", do, rec.Code, rec.Body)
		}
	}
}

// D278: the audit log had the address of the ingress for every change.
func TestAudit_HasTheAddressOfTheClient(t *testing.T) {
	defer clientip.SetTrusted(nil)
	clientip.SetTrusted([]string{"10.0.0.0/8"})
	st, tenant := ingest.NewMemoryStore(), uuid.New()
	authn := auth.NewAuthenticatorWithStore(st)
	api := query.NewAPIWithAuth(st, nil, authn)
	mux := http.NewServeMux()
	api.RegisterRoutes(mux)
	req := httptest.NewRequest("POST", "/api/v1/views", strings.NewReader(`{"name":"n","query":"is:open"}`))
	req.Header.Set("Authorization", "Bearer "+authn.DefaultAdminToken(tenant))
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 198.51.100.9")
	req.RemoteAddr = "10.0.0.9:5555"
	api.Audited(mux).ServeHTTP(httptest.NewRecorder(), req)
	if evs := st.AuditEvents(); len(evs) != 1 || evs[0].IP != "198.51.100.9" {
		t.Fatalf("%+v", evs)
	}
}
