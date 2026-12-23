package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/enrich"
	"rampart/internal/operator"
	"rampart/internal/query"
	"rampart/internal/store"
)

// bindingEnv is a server on PostgreSQL with two applications, its control plane, and people who signed in with groups.
type bindingEnv struct {
	t        *testing.T
	h        *uploadHarness
	srv      *httptest.Server
	sm       *auth.SessionManager
	slug, ns string
	shop     *domain.Application
	wallet   *domain.Application
	inShop   *domain.Finding
	inWallet *domain.Finding
}

func newBindingEnv(t *testing.T) *bindingEnv {
	h := newUploadHarness(t)
	ctx := context.Background()
	now := time.Now().UTC()
	e := &bindingEnv{t: t, h: h, slug: "bind-" + uuid.NewString()[:8]}
	e.ns = e.slug + "-ns"
	// A tenant of its own: ClusterAccessBindings of other tests name other tenants.
	h.tenant = uuid.New()
	if err := h.sys.CreateTenant(ctx, &domain.Tenant{ID: h.tenant, Slug: e.slug, DisplayName: e.slug, CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := h.sys.ClaimNamespace(ctx, h.tenant, e.ns); err != nil {
		t.Fatal(err)
	}
	mk := func(slug, path string) (*domain.Application, *domain.Finding) {
		app := &domain.Application{ID: uuid.New(), TenantID: h.tenant, Slug: slug, Name: strings.ToUpper(slug), HierarchyPath: path, BusinessCriticality: "high", Lifecycle: "production", CreatedAt: now}
		if err := h.store.CreateApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
		asset := &domain.Asset{ID: uuid.New(), TenantID: h.tenant, ApplicationID: &app.ID, Type: domain.AssetRepository, Key: "github.com/acme/" + slug, DisplayName: slug, Active: true, FirstSeen: now, LastSeen: now}
		if err := h.store.CreateAsset(ctx, asset); err != nil {
			t.Fatal(err)
		}
		f := &domain.Finding{ID: uuid.New(), TenantID: h.tenant, FindingKey: "bind-" + slug, DedupScope: slug + ":main", AssetID: asset.ID, ApplicationID: app.ID, Track: "main",
			RuleScannerFamily: "semgrep", RuleID: "r", Title: slug, Category: domain.CategorySAST, Severity: domain.SeverityHigh, ToolSeverity: "high", State: domain.StateOpen,
			FirstSeen: now, LastSeen: now, OccurrenceCount: 1, Version: 1, CreatedAt: now, UpdatedAt: now}
		if err := h.store.UpsertFindings(ctx, h.tenant, []*domain.Finding{f}); err != nil {
			t.Fatal(err)
		}
		return app, f
	}
	e.shop, e.inShop = mk("shop", "retail.shop")
	e.wallet, e.inWallet = mk("wallet", "fintech.payments.wallet")
	var err error
	if e.sm, err = auth.NewSessionManager(h.store, auth.SessionConfig{Key: []byte(strings.Repeat("k", 32))}); err != nil {
		t.Fatal(err)
	}
	authn := auth.NewAuthenticatorWithStore(h.store)
	authn.SetSessions(e.sm)
	mux := http.NewServeMux()
	query.NewAPIWithAuth(h.store, enrich.NewFeedStore(), authn).RegisterRoutes(mux)
	e.srv = httptest.NewServer(mux)
	t.Cleanup(e.srv.Close)
	return e
}

// person is a viewer of the tenant who signed in through a provider that gave these groups.
func (e *bindingEnv) person(email, idp string, groups ...string) func(method, path, body string) (int, string) {
	e.t.Helper()
	ctx := context.Background()
	id, err := e.h.store.UpsertUser(ctx, auth.User{Issuer: "https://" + idp + ".test", Subject: uuid.NewString(), Email: email, Name: email})
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.h.store.UpsertMember(ctx, e.h.tenant, id, auth.RoleViewer); err != nil {
		e.t.Fatal(err)
	}
	value, rec, err := e.sm.CreateFederated(ctx, e.h.tenant, id, auth.IdPLink{ID: uuid.New(), Name: idp, Subject: "sub-" + email}, "", groups, auth.SessionLimits{})
	if err != nil {
		e.t.Fatal(err)
	}
	return e.caller(func(r *http.Request) {
		r.AddCookie(&http.Cookie{Name: e.sm.CookieName(), Value: value})
		r.Header.Set("X-CSRF-Token", e.sm.CSRFToken(rec.ID))
	})
}

func (e *bindingEnv) token(role auth.Role, subject string) func(method, path, body string) (int, string) {
	tok := e.h.tokenFor(role, subject)
	return e.caller(func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+tok) })
}

func (e *bindingEnv) caller(sign func(*http.Request)) func(method, path, body string) (int, string) {
	return func(method, path, body string) (int, string) {
		e.t.Helper()
		req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader([]byte(body)))
		req.Header.Set("Content-Type", "application/json")
		sign(req)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			e.t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
}

func (e *bindingEnv) mayTriage(who func(method, path, body string) (int, string), f *domain.Finding) bool {
	e.t.Helper()
	code, body := who("PATCH", "/api/v1/findings/"+f.ID.String(), `{"note":"n"}`)
	if code != http.StatusOK && code != http.StatusForbidden {
		e.t.Fatalf("triage: %d %s", code, body)
	}
	return code == http.StatusOK
}

func (e *bindingEnv) reconcile(r *operator.PolicyReconciler, cr *operator.PolicyCR, wantReady string) {
	e.t.Helper()
	st, err := r.Reconcile(context.Background(), cr)
	if err != nil {
		e.t.Fatal(err)
	}
	if c := st.GetCondition("Ready"); c == nil || c.Status != wantReady {
		e.t.Fatalf("%s: Ready is %+v, want %s", cr.Metadata.Name, c, wantReady)
	}
}

func spec(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// An AccessBinding for a group gives the role to the people who signed in with that group, on the applications it
// names, until it is edited or deleted (D213).
func TestAccessBindingResource_GivesAGroupItsRole(t *testing.T) {
	e := newBindingEnv(t)
	ann, eve := e.person("ann@acme.example", "okta", "payments devs"), e.person("eve@acme.example", "okta", "others")
	fromEntra := e.person("sam@acme.example", "entra", "payments devs")
	named := e.token(auth.RoleViewer, "devs-token")
	r := operator.NewAccessBindingReconciler(e.h.sys)
	cr := &operator.PolicyCR{Metadata: operator.Metadata{Name: "payments", Namespace: e.ns, Generation: 1},
		Spec: spec(t, `{"role":"triager","subjects":[{"kind":"Group","idp":"okta","name":"payments devs"},{"kind":"Group","name":"devs-token"}],"scope":{"applications":["shop","not-yet"]}}`)}

	if e.mayTriage(ann, e.inShop) {
		t.Fatal("a viewer may triage before there is a binding")
	}
	e.reconcile(r, cr, "True")
	for _, c := range []struct {
		name string
		who  func(method, path, body string) (int, string)
		f    *domain.Finding
		want bool
	}{
		{"a member on the application", ann, e.inShop, true},
		{"a member on another application", ann, e.inWallet, false},
		{"someone outside the group", eve, e.inShop, false},
		{"the same group at another provider", fromEntra, e.inShop, false},
		{"a token that is named as a group", named, e.inShop, false},
	} {
		if got := e.mayTriage(c.who, c.f); got != c.want {
			t.Errorf("%s: may triage %v, want %v", c.name, got, c.want)
		}
	}
	if _, body := ann("GET", "/api/v1/me/access", ""); !strings.Contains(body, e.shop.ID.String()) || strings.Contains(body, e.wallet.ID.String()) {
		t.Errorf("me/access: %s", body)
	}

	// The list says where the role comes from, and the API does not change it.
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	_, body := boss("GET", "/api/v1/access-bindings", "")
	var list struct{ Items []domain.AccessBinding }
	if err := json.Unmarshal([]byte(body), &list); err != nil || len(list.Items) != 4 {
		t.Fatalf("list: %v %s", err, body)
	}
	pending := 0
	for _, b := range list.Items {
		if b.ManagedBy != "k8s" || b.Resource != e.ns+"/payments" || b.SubjectKind != "group" {
			t.Errorf("listed as %+v", b)
		}
		if b.ApplicationID == uuid.Nil && b.ApplicationName == "not-yet" {
			pending++
		}
	}
	if pending != 2 {
		t.Errorf("%d grants on the application that is not there, want 2", pending)
	}
	if code, body := boss("DELETE", "/api/v1/access-bindings/"+list.Items[0].ID.String(), ""); code != http.StatusConflict || !strings.Contains(body, e.ns+"/payments") {
		t.Errorf("deleting what a resource grants: %d %s", code, body)
	}
	if _, body := boss("GET", "/api/v1/access-bindings?application="+e.shop.ID.String(), ""); strings.Count(body, `"subject"`) != 2 {
		t.Errorf("the application's bindings: %s", body)
	}

	// A spec that is refused leaves the last valid one in force (D41); a valid edit replaces it at once.
	cr.Metadata.Generation, cr.Spec = 2, spec(t, `{"role":"triager","subjects":[],"scope":{"applications":["shop"]}}`)
	e.reconcile(r, cr, "False")
	if !e.mayTriage(ann, e.inShop) {
		t.Error("a refused edit took the role away")
	}
	cr.Metadata.Generation, cr.Spec = 3, spec(t, `{"role":"triager","subjects":[{"kind":"Group","name":"payments devs"}],"scope":{"hierarchy":["fintech"]}}`)
	e.reconcile(r, cr, "True")
	if e.mayTriage(ann, e.inShop) || !e.mayTriage(ann, e.inWallet) || !e.mayTriage(fromEntra, e.inWallet) {
		t.Error("the edit is not what holds")
	}
	// The applications under a hierarchy node are named, so the UI offers the decision there.
	if _, body := ann("GET", "/api/v1/me/access", ""); !strings.Contains(body, `"`+e.wallet.ID.String()+`":"triager"`) || strings.Contains(body, e.shop.ID.String()) || !strings.Contains(body, `"fintech":"triager"`) {
		t.Errorf("me/access with a hierarchy role: %s", body)
	}
	if _, done, err := r.Finalize(context.Background(), cr); err != nil || !done {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if e.mayTriage(ann, e.inWallet) {
		t.Error("the role outlived its resource")
	}
}

// A ClusterAccessBinding gives a role on whole tenants: those it names, or all.
func TestClusterAccessBinding_OnPostgreSQL(t *testing.T) {
	e := newBindingEnv(t)
	group := "sec-" + uuid.NewString()[:8]
	sec := e.person("sec@acme.example", "okta", group)
	r := operator.NewClusterAccessBindingReconciler(e.h.sys)
	cr := &operator.PolicyCR{Metadata: operator.Metadata{Name: group, Generation: 1}}
	defer func() { _, _, _ = r.Finalize(context.Background(), cr) }()
	set := func(role, scope string) {
		t.Helper()
		cr.Metadata.Generation++
		cr.Spec = spec(t, `{"role":"`+role+`","subjects":[{"kind":"Group","name":"`+group+`"}],"scope":`+scope+`}`)
		e.reconcile(r, cr, "True")
	}
	admin := func() bool { code, _ := sec("GET", "/api/v1/audit", ""); return code == http.StatusOK }

	set("admin", `{"tenants":["some-other-tenant"]}`)
	if admin() || e.mayTriage(sec, e.inShop) {
		t.Error("a binding on another tenant holds here")
	}
	set("triager", `{"tenants":["`+e.slug+`"]}`)
	if admin() || !e.mayTriage(sec, e.inShop) || !e.mayTriage(sec, e.inWallet) {
		t.Error("triager of this tenant is not what holds")
	}
	// An endpoint for administrators counts a role on the whole tenant too, not the member's role alone.
	set("admin", `{"allTenants":true}`)
	if !admin() {
		t.Error("an administrator by binding is refused at an endpoint for administrators")
	}
}

// The API: a group and a person of the same name are two subjects, and neither takes the other's binding.
func TestAccessBindings_AGroupAndAPersonOfOneName(t *testing.T) {
	e := newBindingEnv(t)
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	give := func(body string) (int, string) { t.Helper(); return boss("POST", "/api/v1/access-bindings", body) }
	app := `"applicationId":"` + e.shop.ID.String() + `"`

	if code, body := give(`{"subject":"devs","subjectKind":"group","role":"triager",` + app + `}`); code != http.StatusCreated {
		t.Fatalf("group: %d %s", code, body)
	}
	if e.mayTriage(e.token(auth.RoleViewer, "devs"), e.inShop) {
		t.Error("a token that is named as the group has the group's role")
	}
	member := e.person("ann@acme.example", "okta", "devs")
	if !e.mayTriage(member, e.inShop) || e.mayTriage(member, e.inWallet) {
		t.Error("a member does not have the group's role on that application only")
	}
	for name, body := range map[string]string{
		"a person of the group's name":        `{"subject":"devs","role":"owner",` + app + `}`,
		"the group at one provider only":      `{"subject":"devs","subjectKind":"group","idp":"okta","role":"owner",` + app + `}`,
		"a group that differs in letter case": `{"subject":"Devs","subjectKind":"group","role":"owner",` + app + `}`,
	} {
		if code, got := give(body); code != http.StatusConflict {
			t.Errorf("%s: %d %s", name, code, got)
		}
	}
	if code, _ := give(`{"subject":"devs","subjectKind":"group","role":"viewer",` + app + `}`); code != http.StatusCreated || e.mayTriage(member, e.inShop) {
		t.Errorf("a second call for the same group does not replace its role (%d)", code)
	}
	for name, body := range map[string]string{
		"a kind the API does not take": `{"subject":"x","subjectKind":"serviceaccount","role":"viewer",` + app + `}`,
		"a person with a space":        `{"subject":"a b","role":"viewer",` + app + `}`,
		"a path that is not one":       `{"subject":"a","role":"viewer","hierarchyPath":"a..b"}`,
		"a provider with a space":      `{"subject":"a","idp":"o k","role":"viewer",` + app + `}`,
	} {
		if code, got := give(body); code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, code, got)
		}
	}
	if code, body := give(`{"subject":"Payments Devs","subjectKind":"group","role":"viewer",` + app + `}`); code != http.StatusCreated {
		t.Errorf("a group with a space in its name: %d %s", code, body)
	}
}

// "rampart apply" kept rows and no resource before D213. Applied again, the resource takes their place, so taking a
// person out of it takes the role away.
func TestAccessBindingResource_ReplacesTheRowsOfAnOlderApply(t *testing.T) {
	e := newBindingEnv(t)
	ctx := context.Background()
	for _, who := range []string{"old@acme.example", "keep@acme.example"} {
		if err := e.h.store.UpsertAccessBinding(ctx, e.h.tenant, &domain.AccessBinding{Subject: who, Role: "triager", ApplicationID: e.shop.ID, ManagedBy: "k8s"}); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.h.store.UpsertAccessBinding(ctx, e.h.tenant, &domain.AccessBinding{Subject: "old@acme.example", Role: "triager", ApplicationID: e.wallet.ID}); err != nil {
		t.Fatal(err)
	}
	old, keep := e.token(auth.RoleViewer, "old@acme.example"), e.token(auth.RoleViewer, "keep@acme.example")
	if !e.mayTriage(old, e.inShop) {
		t.Fatal("the older row does not hold")
	}
	a := apply.NewApplier(e.h.sys)
	doc := func(who string) []byte {
		return []byte("apiVersion: rampart.aspm.dev/v1alpha1\nkind: AccessBinding\nmetadata: {name: shop, namespace: " + e.ns + "}\nspec:\n  role: triager\n  subjects: [{kind: User, name: " + who + "}]\n  scope: {applications: [shop]}\n")
	}
	if _, err := a.ApplyDocument(ctx, doc("old@acme.example")); err != nil {
		t.Fatal(err)
	}
	if !e.mayTriage(old, e.inShop) {
		t.Error("the role is lost when the resource is applied")
	}
	if _, err := a.ApplyDocument(ctx, doc("new@acme.example")); err != nil {
		t.Fatal(err)
	}
	if e.mayTriage(old, e.inShop) {
		t.Error("the role stays after the person left the resource")
	}
	if !e.mayTriage(old, e.inWallet) || !e.mayTriage(keep, e.inShop) {
		t.Error("a row that the resource does not replace is gone: one made in the API, or another person's")
	}
	if _, err := a.ApplyDocument(ctx, []byte(strings.Replace(string(doc("x@y")), "triager", "platform-admin", 1))); err == nil || !strings.Contains(err.Error(), "unknown role") {
		t.Errorf("a role that is not there: %v", err)
	}
}

// A node covers what is below it, not its namesakes: an underscore in a path stands for itself.
func TestApplicationsUnder_OnPostgreSQL(t *testing.T) {
	e := newBindingEnv(t)
	ctx := context.Background()
	want := map[string]bool{}
	for slug, c := range map[string]struct {
		path string
		in   bool
	}{"node": {"a_b", true}, "below": {"a_b.c", true}, "namesake": {"axb.c", false}, "longer": {"a_bc", false}, "none": {"", false}} {
		app := &domain.Application{ID: uuid.New(), TenantID: e.h.tenant, Slug: slug, Name: slug, HierarchyPath: c.path, BusinessCriticality: "low", Lifecycle: "production", CreatedAt: time.Now().UTC()}
		if err := e.h.store.CreateApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
		if c.in {
			want[app.ID.String()] = true
		}
	}
	var bs store.AccessBindings = e.h.store
	got, err := bs.ApplicationsUnder(ctx, e.h.tenant, []string{"a_b", "nothing"})
	if err != nil || len(got) != len(want) {
		t.Fatalf("%v %v, want %d", got, err, len(want))
	}
	for id := range got {
		if !want[id.String()] {
			t.Errorf("%s at %q is not under a_b", id, got[id])
		}
	}
}

// The groups of a sign-in come back with the session, and a session from before the column has none.
func TestSessionGroups_OnPostgreSQL(t *testing.T) {
	e := newBindingEnv(t)
	ctx := context.Background()
	id, _ := e.h.store.UpsertUser(ctx, auth.User{Issuer: "https://g.test", Subject: uuid.NewString(), Email: "g@acme.example"})
	_ = e.h.store.UpsertMember(ctx, e.h.tenant, id, auth.RoleViewer)
	for _, in := range [][]string{nil, {"a", "b c", `quo"te,{}`}} {
		_, rec, err := e.sm.CreateFederated(ctx, e.h.tenant, id, auth.IdPLink{}, "", in, auth.SessionLimits{})
		if err != nil {
			t.Fatal(err)
		}
		p, err := e.h.store.LookupSession(ctx, e.h.tenant, rec.TokenHash)
		if err != nil || strings.Join(p.Session.Groups, "|") != strings.Join(in, "|") {
			t.Errorf("groups %q came back as %q (%v)", in, p.Session.Groups, err)
		}
	}
}
