package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/config/apply"
	"rampart/internal/domain"
	"rampart/internal/ingest"
	"rampart/internal/operator"
)

type person = func(method, path, body string) (int, string)

// role stores a CustomRole as the operator does.
func (e *bindingEnv) role(ns, name, says string) *operator.PolicyCR {
	e.t.Helper()
	cr := &operator.PolicyCR{Metadata: operator.Metadata{Name: name, Namespace: ns, Generation: 1}, Spec: spec(e.t, says)}
	e.reconcile(operator.NewCustomRoleReconciler(e.h.sys), cr, "True")
	return cr
}

// give makes a binding through the API and gives its id.
func (e *bindingEnv) give(by person, body string, want int) (id, answer string) {
	e.t.Helper()
	code, got := by("POST", "/api/v1/access-bindings", body)
	if code != want {
		e.t.Fatalf("giving %s: %d %s, want %d", body, code, got, want)
	}
	var b domain.AccessBinding
	_ = json.Unmarshal([]byte(got), &b)
	return b.ID.String(), got
}

func status(who person, method, path, body string) int {
	code, _ := who(method, path, body)
	return code
}

func onApp(app *domain.Application) string { return `"applicationId":"` + app.ID.String() + `"` }

// A CustomRole and an AccessBinding that names it: the people of the binding may do what the role says, where the binding says,
// and what the resource says now is what holds (D234).
func TestCustomRole_ByResources(t *testing.T) {
	e := newBindingEnv(t)
	ctx := context.Background()
	ann := e.person("ann@acme.example", "okta", "helpers")
	bindings, roles := operator.NewAccessBindingReconciler(e.h.sys), operator.NewCustomRoleReconciler(e.h.sys)
	ab := &operator.PolicyCR{Metadata: operator.Metadata{Name: "helpers", Namespace: e.ns, Generation: 1},
		Spec: spec(t, `{"role":"custom:helper","subjects":[{"kind":"Group","name":"helpers"}],"scope":{"applications":["shop"]}}`)}

	// The binding may be applied before the role: it gives nothing, and says so.
	st, err := bindings.Reconcile(ctx, ab)
	if err != nil {
		t.Fatal(err)
	}
	if c := st.GetCondition("Ready"); c == nil || c.Status != "False" || c.Reason != "RoleNotFound" || !strings.Contains(c.Message, `"helper"`) {
		t.Fatalf("a binding whose role is not there: %+v", c)
	}
	if e.mayTriage(ann, e.inShop) {
		t.Fatal("a role that is not there gives something")
	}

	cr := e.role(e.ns, "helper", `{"permissions":["findings.triage"]}`)
	e.reconcile(bindings, ab, "True")
	if !e.mayTriage(ann, e.inShop) || e.mayTriage(ann, e.inWallet) {
		t.Error("the role does not hold on the application of the binding only")
	}
	if status(ann, "POST", "/api/v1/groups", `{"name":"g","application_id":"`+e.shop.ID.String()+`"}`) != http.StatusForbidden {
		t.Error("the role gives a permission it does not name")
	}

	// An edit of the role holds at once, and one that is refused changes nothing (D41).
	cr.Metadata.Generation, cr.Spec = 2, spec(t, `{"permissions":["findings.triage","nothing.like.this"]}`)
	e.reconcile(roles, cr, "False")
	if !e.mayTriage(ann, e.inShop) {
		t.Error("a refused edit took the role away")
	}
	cr.Metadata.Generation, cr.Spec = 3, spec(t, `{"permissions":["groups.manage"]}`)
	e.reconcile(roles, cr, "True")
	if e.mayTriage(ann, e.inShop) || status(ann, "POST", "/api/v1/groups", `{"name":"g","application_id":"`+e.shop.ID.String()+`"}`) != http.StatusCreated {
		t.Error("the edit is not what holds")
	}

	// A role of the same name in another namespace of the tenant: nobody can say which one is meant, so neither is given.
	other := e.ns + "-2"
	if err := e.h.sys.ClaimNamespace(ctx, e.h.tenant, other); err != nil {
		t.Fatal(err)
	}
	twin := e.role(other, "helper", `{"extends":"owner","permissions":["feeds.sync"]}`)
	if code := status(ann, "POST", "/api/v1/groups", `{"name":"g2","application_id":"`+e.shop.ID.String()+`"}`); code != http.StatusForbidden {
		t.Errorf("with two roles of one name: %d", code)
	}
	if st, _ := bindings.Reconcile(ctx, ab); st.GetCondition("Ready").Status != "False" || !strings.Contains(st.GetCondition("Ready").Message, "rename one") {
		t.Errorf("two roles of one name: %+v", st.GetCondition("Ready"))
	}
	if _, _, err := roles.Finalize(ctx, twin); err != nil {
		t.Fatal(err)
	}
	if code := status(ann, "POST", "/api/v1/groups", `{"name":"g3","application_id":"`+e.shop.ID.String()+`"}`); code != http.StatusCreated {
		t.Errorf("after one of the two is gone: %d", code)
	}
	if _, done, err := roles.Finalize(ctx, cr); err != nil || !done {
		t.Fatalf("finalize: %v %v", done, err)
	}
	if code := status(ann, "POST", "/api/v1/groups", `{"name":"g4","application_id":"`+e.shop.ID.String()+`"}`); code != http.StatusForbidden {
		t.Errorf("the role outlived its resource: %d", code)
	}
}

// A role of another tenant is not a role here.
func TestCustomRole_StaysInItsTenant(t *testing.T) {
	e, o := newBindingEnv(t), newBindingEnv(t)
	o.role(o.ns, "helper", `{"permissions":["findings.triage"]}`)
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	if _, got := e.give(boss, `{"subject":"x@acme.example","role":"custom:helper",`+onApp(e.shop)+`}`, http.StatusBadRequest); !strings.Contains(got, "there is no CustomRole") {
		t.Errorf("a role of another tenant: %s", got)
	}
	if _, body := boss("GET", "/api/v1/roles", ""); strings.Contains(body, "custom:helper") {
		t.Error("the roles of another tenant are listed")
	}
}

// The API: the roles are listed, a binding names one, and what the caller may do is named permission by permission.
func TestCustomRole_ByTheAPI(t *testing.T) {
	e := newBindingEnv(t)
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	e.role(e.ns, "auditor", `{"displayName":"Auditor","description":"Reads all","permissions":["audit.read","reports.download"]}`)
	lina := e.token(auth.RoleViewer, "lina@acme.example")

	var roles struct {
		Items []struct {
			Role        string   `json:"role"`
			DisplayName string   `json:"display_name"`
			Extends     string   `json:"extends"`
			Resource    string   `json:"resource"`
			Permissions []string `json:"permissions"`
		} `json:"items"`
		Permissions []domain.PermissionInfo `json:"permissions"`
	}
	_, body := lina("GET", "/api/v1/roles", "") // every member may read what a role is
	if err := json.Unmarshal([]byte(body), &roles); err != nil || len(roles.Items) != 6 || len(roles.Permissions) != len(domain.PermissionCatalogue()) {
		t.Fatalf("roles: %v %s", err, body)
	}
	if r := roles.Items[5]; r.Role != "custom:auditor" || r.DisplayName != "Auditor" || r.Extends != "viewer" || r.Resource != e.ns+"/auditor" || !slices.Equal(r.Permissions, []string{"read", "reports.download", "audit.read"}) {
		t.Errorf("the custom role: %+v", r)
	}

	// On one application, a permission about the whole tenant gives nothing.
	e.give(boss, `{"subject":"lina@acme.example","role":"custom:auditor",`+onApp(e.shop)+`}`, http.StatusCreated)
	if code := status(lina, "GET", "/api/v1/audit", ""); code != http.StatusForbidden {
		t.Errorf("audit.read on one application opens the audit log: %d", code)
	}
	id, answer := e.give(boss, `{"subject":"lina@acme.example","role":"custom:auditor","tenantScope":true}`, http.StatusCreated)
	if !strings.Contains(answer, `"custom:auditor"`) {
		t.Errorf("the answer: %s", answer)
	}
	if code := status(lina, "GET", "/api/v1/audit", ""); code != http.StatusOK {
		t.Errorf("audit.read on the tenant: %d", code)
	}
	if e.mayTriage(lina, e.inShop) || status(lina, "POST", "/api/v1/access-bindings", `{"subject":"y@acme.example","role":"viewer",`+onApp(e.shop)+`}`) != http.StatusForbidden {
		t.Error("an auditor changes something")
	}
	var me struct {
		Role                   string              `json:"role"`
		Permissions            []string            `json:"permissions"`
		ApplicationPermissions map[string][]string `json:"application_permissions"`
	}
	_, body = lina("GET", "/api/v1/me/access", "")
	if err := json.Unmarshal([]byte(body), &me); err != nil || me.Role != "viewer" || !slices.Equal(me.Permissions, []string{"read", "reports.download", "audit.read"}) || len(me.ApplicationPermissions[e.shop.ID.String()]) != 3 {
		t.Errorf("me/access: %v %s", err, body)
	}
	if code := status(boss, "DELETE", "/api/v1/access-bindings/"+id, ""); code != http.StatusNoContent {
		t.Errorf("removing: %d", code)
	}
	if code := status(lina, "GET", "/api/v1/audit", ""); code != http.StatusForbidden {
		t.Errorf("the role outlived its binding: %d", code)
	}
	for _, role := range []string{"custom:", "custom:Not A Name", "custom:absent", "platform-admin", ""} {
		e.give(boss, `{"subject":"y@acme.example","role":"`+role+`",`+onApp(e.shop)+`}`, http.StatusBadRequest)
	}
}

// Nobody gives, replaces or takes away more than they hold in the place themselves.
func TestCustomRole_NobodyGivesMoreThanTheyHold(t *testing.T) {
	e := newBindingEnv(t)
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	e.role(e.ns, "doorkeeper", `{"extends":"triager","permissions":["access.manage"]}`)
	e.role(e.ns, "closer", `{"permissions":["closes.decide"]}`)
	e.role(e.ns, "auditor", `{"permissions":["audit.read"]}`)
	door, owner := e.token(auth.RoleViewer, "door@acme.example"), e.token(auth.RoleViewer, "owner@acme.example")
	e.give(boss, `{"subject":"door@acme.example","role":"custom:doorkeeper",`+onApp(e.shop)+`}`, http.StatusCreated)
	e.give(boss, `{"subject":"owner@acme.example","role":"owner",`+onApp(e.shop)+`}`, http.StatusCreated)
	bobs, _ := e.give(boss, `{"subject":"bob@acme.example","role":"maintainer",`+onApp(e.shop)+`}`, http.StatusCreated)

	for name, c := range map[string]struct {
		by   person
		body string
		want int
	}{
		"what they hold":                        {door, `{"subject":"new@acme.example","role":"triager",` + onApp(e.shop) + `}`, http.StatusCreated},
		"their own role":                        {door, `{"subject":"new2@acme.example","role":"custom:doorkeeper",` + onApp(e.shop) + `}`, http.StatusCreated},
		"a built-in role above them":            {door, `{"subject":"new3@acme.example","role":"maintainer",` + onApp(e.shop) + `}`, http.StatusForbidden},
		"to themselves":                         {door, `{"subject":"door@acme.example","role":"owner",` + onApp(e.shop) + `}`, http.StatusForbidden},
		"a custom role with one thing more":     {door, `{"subject":"new4@acme.example","role":"custom:closer",` + onApp(e.shop) + `}`, http.StatusForbidden},
		"in place of a role above them":         {door, `{"subject":"BOB@acme.example","role":"viewer",` + onApp(e.shop) + `}`, http.StatusForbidden},
		"another application":                   {door, `{"subject":"new5@acme.example","role":"viewer",` + onApp(e.wallet) + `}`, http.StatusForbidden},
		"the whole tenant":                      {door, `{"subject":"new6@acme.example","role":"viewer","tenantScope":true}`, http.StatusForbidden},
		"an owner, a role above maintainer":     {owner, `{"subject":"new7@acme.example","role":"owner",` + onApp(e.shop) + `}`, http.StatusCreated},
		"an owner, a role for the whole tenant": {owner, `{"subject":"new8@acme.example","role":"custom:auditor",` + onApp(e.shop) + `}`, http.StatusForbidden},
	} {
		if code, got := c.by("POST", "/api/v1/access-bindings", c.body); code != c.want {
			t.Errorf("%s: %d %s, want %d", name, code, got, c.want)
		}
	}
	if code := status(door, "DELETE", "/api/v1/access-bindings/"+bobs, ""); code != http.StatusForbidden {
		t.Errorf("taking away a role above their own: %d", code)
	}
	if code := status(owner, "DELETE", "/api/v1/access-bindings/"+bobs, ""); code != http.StatusNoContent {
		t.Errorf("an owner takes a maintainer's role away: %d", code)
	}
	if !e.mayTriage(e.token(auth.RoleViewer, "new@acme.example"), e.inShop) {
		t.Error("the role that was given does not hold")
	}
}

// The table refused admin on the whole tenant, which the API and the screen offer.
func TestAdminOnTheWholeTenant_ByTheAPI(t *testing.T) {
	e := newBindingEnv(t)
	boss, ops := e.token(auth.RoleAdmin, "boss@acme.example"), e.token(auth.RoleViewer, "ops@acme.example")
	e.give(boss, `{"subject":"ops@acme.example","role":"admin","tenantScope":true}`, http.StatusCreated)
	if code := status(ops, "GET", "/api/v1/audit", ""); code != http.StatusOK {
		t.Errorf("an administrator by binding: %d", code)
	}
	e.give(boss, `{"subject":"ops@acme.example","role":"admin",`+onApp(e.shop)+`}`, http.StatusBadRequest)
	// The table holds the rule too, whoever writes to it.
	if err := e.h.store.UpsertAccessBinding(context.Background(), e.h.tenant, &domain.AccessBinding{Subject: "z", Role: "admin", ApplicationID: e.shop.ID}); err == nil {
		t.Error("the table keeps an admin of one application")
	}
	if err := e.h.store.UpsertAccessBinding(context.Background(), e.h.tenant, &domain.AccessBinding{Subject: "z", Role: "custom:No Such", ApplicationID: e.shop.ID}); err == nil {
		t.Error("the table keeps a role with no possible name")
	}
}

// report sends a report as a program does: in one request, or to the object store and then complete.
func (e *bindingEnv) report(token, app, repo string, direct bool) (int, string) {
	e.t.Helper()
	raw, err := os.ReadFile("../testdata/reports/sarif/semgrep.sarif")
	if err != nil {
		e.t.Fatal(err)
	}
	if direct {
		q := url.Values{"source": {"default"}, "format": {"sarif"}, "branch": {"main"}, "repository": {repo}}
		if app != "" {
			q.Set("application", app)
		}
		req, _ := http.NewRequest(http.MethodPost, e.h.server.URL+"/ingest/v1/reports?"+q.Encode(), bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			e.t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	code, body := e.h.do(token, "POST", "/ingest/v1/uploads", ingest.CreateUploadRequest{ScanSourceID: "default", FormatHint: "sarif", SizeBytes: int64(len(raw)),
		Context: domain.UploadContext{Repository: repo, Branch: "main", Application: app}}, nil)
	if code != http.StatusCreated {
		return code, string(body)
	}
	var up ingest.CreateUploadResponse
	_ = json.Unmarshal(body, &up)
	if st := e.h.put(up, raw); st != http.StatusOK {
		e.t.Fatalf("put: %d", st)
	}
	code, body = e.h.do(token, "POST", "/ingest/v1/uploads/"+up.UploadID+"/complete", ingest.CompleteUploadRequest{SHA256: sha(raw)}, nil)
	return code, string(body)
}

// taken says that a report was accepted: at once in one request, or as a job.
func taken(code int) bool { return code == http.StatusCreated || code == http.StatusAccepted }

// An upload asks for reports.upload on the application the report belongs to, on both ways in. Before D234 a viewer who was a
// triager of one application was offered the upload by the screen and refused by the server.
func TestUpload_ByARoleOnOneApplication(t *testing.T) {
	e := newBindingEnv(t)
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	e.role(e.ns, "uploader", `{"permissions":["reports.upload"]}`)
	e.role(e.ns, "app-maker", `{"permissions":["reports.upload","applications.create"]}`)
	tok := func(subject string) string { return e.h.tokenFor(auth.RoleViewer, subject) }
	up, nobody, maker := tok("up@acme.example"), tok("nobody@acme.example"), tok("maker@acme.example")
	e.give(boss, `{"subject":"up@acme.example","role":"custom:uploader",`+onApp(e.shop)+`}`, http.StatusCreated)
	e.give(boss, `{"subject":"maker@acme.example","role":"custom:app-maker","tenantScope":true}`, http.StatusCreated)

	runs := func() int {
		var n int
		if err := e.h.pool.QueryRow(context.Background(), `SELECT count(*) FROM ingest_run WHERE tenant_id = $1`, e.h.tenant).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for name, direct := range map[string]bool{"in one request": true, "through the object store": false} {
		repo := "github.com/acme/" + strings.ReplaceAll(name, " ", "-")
		if code, body := e.report(up, "shop", repo+"-shop", direct); !taken(code) {
			t.Errorf("%s, to their application: %d %s", name, code, body)
		}
		before := runs()
		for what, c := range map[string]struct{ token, app string }{
			"to another application":  {up, "wallet"},
			"to no application":       {up, ""},
			"by someone without it":   {nobody, "shop"},
			"by them, not one at all": {nobody, ""},
		} {
			if code, body := e.report(c.token, c.app, repo+"-no-"+uuid.NewString()[:6], direct); code != http.StatusForbidden {
				t.Errorf("%s, %s: %d %s", name, what, code, body)
			}
		}
		if after := runs(); after != before {
			t.Errorf("%s: refused uploads left %d runs", name, after-before)
		}
		if code, body := e.report(maker, "wallet", repo+"-wallet", direct); !taken(code) {
			t.Errorf("%s, by a role on the whole tenant: %d %s", name, code, body)
		}
	}
	var leftovers int
	if err := e.h.pool.QueryRow(context.Background(), `SELECT count(*) FROM asset WHERE tenant_id = $1 AND key LIKE '%-no-%'`, e.h.tenant).Scan(&leftovers); err != nil || leftovers != 0 {
		t.Errorf("refused uploads left %d assets (%v)", leftovers, err)
	}

	// A repository that belongs to another application takes the report there, whatever the upload names (D10).
	shared := "github.com/acme/of-wallet"
	if code, body := e.report(maker, "wallet", shared, true); !taken(code) {
		t.Fatalf("claiming the repository: %d %s", code, body)
	}
	for _, direct := range []bool{true, false} {
		if code, body := e.report(up, "shop", shared, direct); code != http.StatusForbidden {
			t.Errorf("a repository of another application, direct %v: %d %s", direct, code, body)
		}
	}
}

// A repository that an application declares is that application's from its first upload on: the report is checked against it.
func TestUpload_ToARepositoryAnApplicationDeclares(t *testing.T) {
	e := newBindingEnv(t)
	repo := "github.com/acme/declared-" + uuid.NewString()[:8]
	app := domain.Application{ID: uuid.New(), TenantID: e.h.tenant, Slug: "declared", Name: "Declared", Type: "repo", Repository: repo, Branch: "main", BusinessCriticality: "high", Lifecycle: "production", Version: 1, CreatedAt: time.Now().UTC()}
	if err := e.h.store.SaveApplication(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	e.give(boss, `{"subject":"shop-only@acme.example","role":"triager",`+onApp(e.shop)+`}`, http.StatusCreated)
	e.give(boss, `{"subject":"declared@acme.example","role":"triager",`+onApp(&app)+`}`, http.StatusCreated)
	for _, direct := range []bool{true, false} {
		if code, body := e.report(e.h.tokenFor(auth.RoleViewer, "shop-only@acme.example"), "", repo, direct); code != http.StatusForbidden {
			t.Errorf("by a triager of another application, direct %v: %d %s", direct, code, body)
		}
		if code, body := e.report(e.h.tokenFor(auth.RoleViewer, "declared@acme.example"), "", repo, direct); !taken(code) {
			t.Errorf("by a triager of the application, direct %v: %d %s", direct, code, body)
		}
	}
}

// A CI token does one thing (D80): a binding that names its subject gives it nothing more.
func TestCustomRole_NeverWidensACIToken(t *testing.T) {
	e := newBindingEnv(t)
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	e.give(boss, `{"subject":"ci-job","role":"admin","tenantScope":true}`, http.StatusCreated)
	ci := e.token(auth.RoleIngest, "ci-job")
	if e.mayTriage(ci, e.inShop) {
		t.Error("a CI token decides a finding")
	}
	for _, path := range []string{"/api/v1/audit", "/api/v1/access-bindings", "/api/v1/roles", "/api/v1/me/access"} {
		if code := status(ci, "GET", path, ""); code != http.StatusForbidden {
			t.Errorf("a CI token reads %s: %d", path, code)
		}
	}
}

// "rampart apply" stores a CustomRole, and refuses one that is not valid.
func TestApply_CustomRole(t *testing.T) {
	e := newBindingEnv(t)
	ctx := context.Background()
	a := apply.NewApplier(e.h.sys)
	doc := func(perm string) []byte {
		return []byte("apiVersion: rampart.aspm.dev/v1alpha1\nkind: CustomRole\nmetadata: {name: helper, namespace: " + e.ns + "}\nspec:\n  permissions: [" + perm + "]\n")
	}
	if _, err := a.ApplyDocument(ctx, doc("findings.triage")); err != nil {
		t.Fatal(err)
	}
	boss := e.token(auth.RoleAdmin, "boss@acme.example")
	e.give(boss, `{"subject":"h@acme.example","role":"custom:helper",`+onApp(e.shop)+`}`, http.StatusCreated)
	if !e.mayTriage(e.token(auth.RoleViewer, "h@acme.example"), e.inShop) {
		t.Error("a role that was applied from a file does not hold")
	}
	if _, err := a.ApplyDocument(ctx, doc("administer")); err == nil || !strings.Contains(err.Error(), "stays with the role admin") {
		t.Errorf("a role that gives administer: %v", err)
	}
}
