package query_test

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/ingest"
	"rampart/internal/query"
)

// noSessionRoutes are the state-changing routes that no browser session authorises, each with the reason a CSRF token
// has no meaning there. A new state-changing route is checked unless it is added here.
var noSessionRoutes = map[string]string{
	"POST /auth/local/login":                   "the sign-in itself; JSON only, which a cross-site form cannot send",
	"POST /auth/saml/{idp}/acs":                "the IdP's signed response, bound to the sealed state cookie (D172)",
	"POST /auth/saml/{idp}/slo":                "the IdP's signed message (D199)",
	"POST /auth/oidc/{idp}/backchannel-logout": "the provider's signed token, no cookie (D199)",
	"POST /auth/device/code":                   "the CLI starts a device login; no session",
	"POST /auth/device/token":                  "the CLI polls with its device code; no session",
	"POST /oauth/register":                     "an assistant registers itself; nothing is stored (D242)",
	"POST /oauth/token":                        "an assistant's code or refresh token is the credential (D242)",
	"POST /oauth/revoke":                       "an assistant's token is the credential (D242)",
	"POST /ingest/v1/t/{tenant}/token":         "the CI's OIDC token is the credential (D22)",
	"POST /api/v1/feeds/{name}":                "a feed plugin's own token, from the file its feed names (D94)",
	"POST /hooks/jira/{id}":                    "signed by the sender (D78)",
	"POST /hooks/github/{id}":                  "signed by the sender (D78)",
}

// Every state-changing route refuses a browser session without its CSRF token. The routes are read from the source,
// because each handler authenticates the caller itself: one that forgot would be open to any site the administrator
// visits. The same requests with the token must get past authentication, so a refusal is about the token.
func TestEveryMutatingRouteNeedsTheCSRFToken(t *testing.T) {
	reg := regexp.MustCompile(`Handle(?:Func)?\("((?:POST|PUT|PATCH|DELETE) /[^"]*)"`)
	routes := map[string]bool{}
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join("..", "..", dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range reg.FindAllStringSubmatch(string(src), -1) {
				routes[m[1]] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(routes) < 50 {
		t.Fatalf("found %d state-changing routes; the scan is wrong", len(routes))
	}
	for r := range noSessionRoutes {
		if !routes[r] {
			t.Errorf("%s is exempt but not registered: remove it from noSessionRoutes", r)
		}
	}

	ctx := context.Background()
	st := ingest.NewMemoryStore()
	tenant := domain.NewID()
	if err := st.CreateTenant(ctx, &domain.Tenant{ID: tenant, Slug: "default", DisplayName: "Default"}); err != nil {
		t.Fatal(err)
	}
	user, err := st.UpsertUser(ctx, auth.User{Issuer: "i", Subject: "owner", Email: "owner@example.com", Name: "Owner"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.UpsertMember(ctx, tenant, user, auth.RoleOwner); err != nil {
		t.Fatal(err)
	}
	sm, err := auth.NewSessionManager(st, auth.SessionConfig{Key: []byte(strings.Repeat("k", 32))})
	if err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(st)
	authn.SetSessions(sm)
	mux := http.NewServeMux()
	gw := ingest.NewGatewayWithDeps(nil, st, nil, nil)
	gw.SetAuthenticator(authn)
	api := query.NewAPIWithAuth(st, enrich.NewFeedStore(), authn)
	api.SetGateway(gw) // as the server wires it
	api.RegisterRoutes(mux)
	gw.RegisterRoutes(mux)
	auth.NewHandlers(auth.HandlerDeps{Sessions: sm, Identity: st, Tenants: st, IdPs: st, Authn: authn}).RegisterRoutes(mux)
	oauth, err := auth.NewOAuth(auth.OAuthDeps{Store: struct{ auth.AssistantStore }{}, Sessions: sm, PublicURL: "https://rampart.example"}, []byte(strings.Repeat("k", 32)))
	if err != nil {
		t.Fatal(err)
	}
	oauth.RegisterRoutes(mux)

	call := func(route string, csrf bool) *httptest.ResponseRecorder {
		value, rec, err := sm.Create(ctx, tenant, user) // a session each: logout and tenant switch end theirs
		if err != nil {
			t.Fatal(err)
		}
		method, path, _ := strings.Cut(route, " ")
		path = regexp.MustCompile(`\{[^}]+\}`).ReplaceAllString(path, "01931f6a-0000-7000-8000-000000000001")
		req := httptest.NewRequest(method, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(&http.Cookie{Name: sm.CookieName(), Value: value, Expires: time.Now().Add(time.Hour)})
		if csrf {
			req.Header.Set("X-CSRF-Token", sm.CSRFToken(rec.ID))
		}
		if _, pattern := mux.Handler(req); pattern != route {
			t.Fatalf("%s is served by %q: register its package in this test", route, pattern)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		return w
	}
	checked := 0
	for route := range routes {
		if _, ok := noSessionRoutes[route]; ok {
			continue
		}
		checked++
		if w := call(route, false); w.Code != http.StatusForbidden && w.Code != http.StatusUnauthorized {
			t.Errorf("%s with a session and no CSRF token: %d, want 403 or 401: %.200s", route, w.Code, w.Body.String())
		}
		if w := call(route, true); w.Code == http.StatusUnauthorized || strings.Contains(w.Body.String(), "CSRF") {
			t.Errorf("%s with the CSRF token is still refused: %d %.200s", route, w.Code, w.Body.String())
		}
	}
	t.Logf("%d state-changing routes checked, %d exempt", checked, len(noSessionRoutes))
}
