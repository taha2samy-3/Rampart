package auth_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// fakeSCIM is what a provider sent, and what became of the sign-in. The real one is tested with PostgreSQL in internal/store.
type fakeSCIM struct {
	sent    domain.SCIMSignIn
	err     error
	out     bool // switched off while signing in
	linkErr error

	asked  []string // the issuer key, the subject, the address
	conn   domain.SCIMConnection
	linked uuid.UUID
}

func (f *fakeSCIM) SCIMSignInOf(_ context.Context, c domain.SCIMConnection, issuerKey, subject, email string, groups []string) (domain.SCIMSignIn, error) {
	f.conn, f.asked = c, []string{issuerKey, subject, email}
	if f.sent.Groups == nil {
		f.sent.Groups = groups
	}
	return f.sent, f.err
}

func (f *fakeSCIM) LinkSCIMUser(_ context.Context, _ domain.SCIMConnection, _, user uuid.UUID) (bool, error) {
	f.linked = user
	return !f.out, f.linkErr
}

func withSCIM(p *domain.IdentityProvider) {
	p.Spec.Provisioning.SCIM = &domain.SCIMConfig{TokenSecretRef: &domain.SecretKeyRef{Name: "s", Key: "k"}}
}

// What provisioning does to a sign-in (D235).
func TestSCIM_AtTheSignIn(t *testing.T) {
	id, no := uuid.New(), false
	for name, c := range map[string]struct {
		scim   *fakeSCIM
		policy auth.RolePolicy
		change func(*domain.IdentityProvider)
		want   string
	}{
		"sent: in, with no role from anywhere":   {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true}}, auth.RolePolicy{}, withSCIM, ""},
		"sent, though new people are not let in": {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true}}, auth.RolePolicy{}, func(p *domain.IdentityProvider) { withSCIM(p); p.Spec.Provisioning.JIT = &no }, ""},
		"switched off":                           {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id}}, auth.RolePolicy{DefaultRole: auth.RoleViewer}, withSCIM, "deactivated"},
		"switched off during the sign-in":        {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true}, out: true}, auth.RolePolicy{}, withSCIM, "deactivated"},
		"not sent: the policy decides":           {&fakeSCIM{}, auth.RolePolicy{DefaultRole: auth.RoleViewer}, withSCIM, ""},
		"not sent, and no role":                  {&fakeSCIM{}, auth.RolePolicy{}, withSCIM, "no_access"},
		"not sent, and new people not let in":    {&fakeSCIM{}, auth.RolePolicy{DefaultRole: auth.RoleViewer}, func(p *domain.IdentityProvider) { withSCIM(p); p.Spec.Provisioning.JIT = &no }, "no_access"},
		"sent, in another domain":                {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true}}, auth.RolePolicy{}, func(p *domain.IdentityProvider) { withSCIM(p); p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "domain_not_allowed"},
		"the group comes from what was pushed":   {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true, Groups: []string{"staff"}}}, auth.RolePolicy{}, func(p *domain.IdentityProvider) { withSCIM(p); p.Spec.Login.RequireGroup = "staff" }, ""},
		"the group is claimed, and not pushed":   {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true, Groups: []string{}}}, auth.RolePolicy{}, func(p *domain.IdentityProvider) { withSCIM(p); p.Spec.Login.RequireGroup = "devs" }, "group_required"},
		"it cannot be read":                      {&fakeSCIM{err: errors.New("down")}, auth.RolePolicy{DefaultRole: auth.RoleViewer}, withSCIM, "internal"},
		"it cannot be written":                   {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true}, linkErr: errors.New("down")}, auth.RolePolicy{}, withSCIM, "internal"},
		"a server that cannot tell":              {nil, auth.RolePolicy{DefaultRole: auth.RoleViewer}, withSCIM, "internal"},
		"a provider without scim is not asked":   {&fakeSCIM{sent: domain.SCIMSignIn{ID: &id}}, auth.RolePolicy{DefaultRole: auth.RoleViewer}, func(*domain.IdentityProvider) {}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnvWith(t, c.policy, func(d *auth.HandlerDeps) {
				if c.scim != nil {
					d.SCIM = c.scim
				}
			})
			code, sess, _ := e.signInWith(t, c.change)
			if code != c.want || (sess != nil) != (c.want == "") {
				t.Fatalf("got %q, session %v; want %q", code, sess != nil, c.want)
			}
			if c.scim != nil && c.want == "" && c.scim.sent.ID != nil && c.scim.sent.Active && c.scim.linked == uuid.Nil {
				t.Error("the person was not linked to what the provider sent")
			}
		})
	}
}

// A strong role still comes from the policy, and who is asked about is the person of this tenant's provider.
func TestSCIM_AtTheSignIn_RoleAndPerson(t *testing.T) {
	id := uuid.New()
	f := &fakeSCIM{sent: domain.SCIMSignIn{ID: &id, Active: true, Groups: []string{"rp-ops", "other"}}}
	e := newEnvWith(t, auth.RolePolicy{Bindings: []auth.Binding{{Kind: "group", Name: "ops", Role: auth.RoleAdmin}}}, func(d *auth.HandlerDeps) { d.SCIM = f })
	_, sess, _ := e.signInWith(t, func(p *domain.IdentityProvider) {
		withSCIM(p)
		p.Spec.Provisioning.GroupFilter, p.Spec.Provisioning.StripGroupPrefix = "^rp-", "rp-"
	})
	if sess == nil {
		t.Fatal("not in")
	}
	req, _ := http.NewRequest("GET", "/", nil)
	req.AddCookie(sess)
	p, err := e.sm.Principal(req)
	if err != nil || p.Role != auth.RoleAdmin || !slices.Equal(p.Session.Groups, []string{"ops"}) {
		t.Errorf("%+v %v", p, err)
	}
	key := "tenant:" + e.tenant.String() + "|" + e.idp.srv.URL
	if !slices.Equal(f.asked, []string{key, "u-1", "alice@example.com"}) || f.conn.IssuerKey != key || f.conn.TenantID != e.tenant || f.conn.IdPName != "corp" {
		t.Errorf("asked about %v as %+v", f.asked, f.conn)
	}
	if got := f.conn.Keep([]string{"rp-a", "b"}); !slices.Equal(got, []string{"a"}) {
		t.Errorf("the connection keeps %v", got)
	}
}
