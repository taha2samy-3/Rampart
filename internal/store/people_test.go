package store_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/query"
)

type peoplePage struct {
	Items []domain.Person `json:"items"`
	Total int             `json:"total"`
	Next  string          `json:"next_cursor"`
}

func (e *scimEnv) people(who person, params string) peoplePage {
	e.t.Helper()
	code, body := who("GET", "/api/v1/people?"+params, "")
	var p peoplePage
	if err := json.Unmarshal([]byte(body), &p); code != http.StatusOK || err != nil {
		e.t.Fatalf("people?%s: %d %s", params, code, body)
	}
	return p
}

// The list of people (D235): who is a member, who was sent and has not come yet, and who was switched off.
func TestPeople(t *testing.T) {
	e := newSCIMEnv(t)
	e.provider(&e.h.tenant, e.idp, scimToken, func(p *domain.IdentityProvider) { p.Spec.Provisioning.StripGroupPrefix = "rp-" })
	admin := e.token(auth.RoleAdmin, "root")
	ann := e.push("ann@acme.io", true)
	bob := e.push("Bob@acme.io", true)
	eve := e.push("eve@acme.io", false)
	e.scim("PATCH", "/Users/"+bob, `{"Operations":[{"op":"add","path":"name","value":{"givenName":"Zed","familyName":"Example"}}]}`, 200)
	e.group("rp-ops", ann, bob)
	gone := e.push("gone@acme.io", true)
	e.scim("DELETE", "/Users/"+gone, "", 204)
	if code, _ := e.signIn("okta", "00u1", "ann@acme.io", "office"); code != "" {
		t.Fatal(code)
	}
	e.person("mix@acme.io", "third", "helpers") // a member the provider knows nothing of

	line := func(p domain.Person) string {
		return fmt.Sprintf("%s|%s|%s|%s|%s|%v|%v", p.Name, p.Email, p.Role, p.State, p.Provider, p.Groups, p.LastSignIn != nil)
	}
	all := e.people(admin, "")
	var got []string
	for _, p := range all.Items {
		got = append(got, line(p))
	}
	want := []string{
		"ann@acme.io|ann@acme.io|viewer|active|okta|[office ops]|true",
		"|eve@acme.io||off|okta|[]|false",
		"mix@acme.io|mix@acme.io|viewer|active|third|[helpers]|true",
		"Zed Example|Bob@acme.io||waiting|okta|[ops]|false",
	}
	if !slices.Equal(got, want) || all.Total != 4 || all.Next != "" {
		t.Errorf("%d of %d:\n%s", len(got), all.Total, strings.Join(got, "\n"))
	}

	// Page by page: everybody once, in the same order.
	var ids []string
	cursor := ""
	for range 10 {
		p := e.people(admin, "limit=1&cursor="+cursor)
		if len(p.Items) != 1 || p.Total != 4 {
			t.Fatalf("%+v", p)
		}
		ids = append(ids, line(p.Items[0]))
		if cursor = p.Next; cursor == "" {
			break
		}
	}
	if !slices.Equal(ids, want) {
		t.Errorf("page by page:\n%s", strings.Join(ids, "\n"))
	}
	for search, n := range map[string]int{"ACME": 4, "zed": 1, "bob@": 1, "  zed  ": 1, "%": 0, "_": 0, "'": 0, "nobody": 0} {
		if p := e.people(admin, "q="+url.QueryEscape(search)); p.Total != n || len(p.Items) != n {
			t.Errorf("%q finds %d, want %d", search, p.Total, n)
		}
	}
	if code, body := admin("GET", "/api/v1/people?q=nobody", ""); code != 200 || !strings.Contains(body, `"items":[]`) {
		t.Errorf("nobody: %d %s", code, body)
	}
	for _, bad := range []string{"cursor=x", "cursor=" + strings.Repeat("A", 60), "limit=0", "limit=201", "limit=x", "q=" + strings.Repeat("a", 201), "q=%00"} {
		if code := status(admin, "GET", "/api/v1/people?"+bad, ""); code != http.StatusBadRequest {
			t.Errorf("%s: %d", bad, code)
		}
	}

	// Who may read it: those who give roles somewhere, or look after the providers.
	viewer, lead := e.token(auth.RoleViewer, "v"), e.person("lead@acme.io", "third")
	if code := status(viewer, "GET", "/api/v1/people", ""); code != http.StatusForbidden {
		t.Errorf("a viewer reads the list: %d", code)
	}
	if code := status(lead, "GET", "/api/v1/people", ""); code != http.StatusForbidden {
		t.Errorf("a member reads the list: %d", code)
	}
	e.give(admin, `{"subject":"lead@acme.io","role":"owner",`+onApp(e.shop)+`}`, http.StatusCreated)
	if code := status(lead, "GET", "/api/v1/people", ""); code != http.StatusOK {
		t.Errorf("the owner of an application, who gives roles on it, does not: %d", code)
	}
	other := newSCIMEnv(t)
	if p := other.people(other.token(auth.RoleAdmin, "root"), ""); p.Total != 0 {
		t.Errorf("another tenant sees %+v", p)
	}

	// Without scim in the resource, those who were only sent are nobody's.
	_ = eve
	e.provider(&e.h.tenant, e.idp, scimToken, func(p *domain.IdentityProvider) { p.Spec.Provisioning.SCIM = nil })
	if p := e.people(admin, ""); p.Total != 3 {
		t.Errorf("after scim is taken out: %+v", p)
	}
}

// What the page of the identity providers says of SCIM, and which providers it lists.
func TestIdentityProviders_SaySCIM(t *testing.T) {
	e := newSCIMEnv(t)
	cluster := "far-" + e.slug
	e.provider(nil, cluster, scimToken, func(p *domain.IdentityProvider) { p.Spec.AllowedTenants = []string{"another-tenant"} })
	t.Cleanup(func() { _ = e.h.sys.DeleteIdentityProvider(t.Context(), nil, cluster) })
	e.provider(&e.h.tenant, "plain", "", func(p *domain.IdentityProvider) { p.Spec.Provisioning.SCIM = nil })
	e.push("ann@acme.io", true)
	e.group("ops", e.push("eve@acme.io", false))
	code, body := e.token(auth.RoleAdmin, "root")("GET", "/api/v1/identity-providers", "")
	var got struct {
		Items []query.IdentityProviderSummary `json:"items"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil || code != http.StatusOK {
		t.Fatal(code, body)
	}
	seen := map[string]query.IdentityProviderSummary{}
	for _, p := range got.Items {
		seen[p.Name] = p
	}
	if _, ok := seen[cluster]; ok {
		t.Error("a provider of other tenants is listed")
	}
	if p, ok := seen["plain"]; !ok || p.SCIM != nil {
		t.Errorf("a provider without scim: %+v", p)
	}
	s := seen["okta"].SCIM
	if s == nil || s.Endpoint != e.base || s.Users != 2 || s.SwitchedOff != 1 || s.Groups != 1 || s.LastChange == nil {
		t.Errorf("%+v", s)
	}
	if strings.Contains(body, scimToken) {
		t.Error("the token is in the answer")
	}
}
