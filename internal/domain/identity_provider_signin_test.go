package domain_test

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

func provider(change func(*domain.IdentityProvider)) *domain.IdentityProvider {
	tenant := uuid.New()
	p := &domain.IdentityProvider{TenantID: &tenant, Name: "okta", Type: domain.IdPOIDC, Spec: domain.IdentityProviderSpec{
		Type: domain.IdPOIDC, OIDC: &domain.IdPOIDCConfig{Issuer: "https://okta.example.com", ClientID: "c"}}}
	if change != nil {
		change(p)
	}
	return p
}

// Each setting that cannot be applied is refused when it is written, with a message that names it (D227).
func TestIdentityProvider_RefusesWhatItCannotApply(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*domain.IdentityProvider)
		want   string // "" is accepted
	}{
		"nothing set":            {nil, ""},
		"S256":                   {func(p *domain.IdentityProvider) { p.Spec.OIDC.PKCE = "S256" }, ""},
		"plain PKCE":             {func(p *domain.IdentityProvider) { p.Spec.OIDC.PKCE = "plain" }, "S256"},
		"a domain":               {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com", "@Acme.org "} }, ""},
		"an address as a domain": {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"bob@acme.com"} }, "login.allowedDomains"},
		"a pattern as a domain":  {func(p *domain.IdentityProvider) { p.Spec.Login.EmailDomains = []string{"*.acme.com"} }, "login.emailDomains"},
		"an empty domain":        {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{" "} }, "login.allowedDomains"},
		"a filter":               {func(p *domain.IdentityProvider) { p.Spec.Provisioning.GroupFilter = "^rampart-" }, ""},
		"a broken filter":        {func(p *domain.IdentityProvider) { p.Spec.Provisioning.GroupFilter = "(" }, "groupFilter"},
		"timeouts": {func(p *domain.IdentityProvider) {
			p.Spec.Session = domain.IdPSessionConfig{IdleTimeout: "5m", AbsoluteTimeout: "12h"}
		}, ""},
		"no unit":      {func(p *domain.IdentityProvider) { p.Spec.Session.IdleTimeout = "30" }, "session.idleTimeout"},
		"too short":    {func(p *domain.IdentityProvider) { p.Spec.Session.IdleTimeout = "4m59s" }, "at least 5m"},
		"negative":     {func(p *domain.IdentityProvider) { p.Spec.Session.AbsoluteTimeout = "-1h" }, "session.absoluteTimeout"},
		"revalidation": {func(p *domain.IdentityProvider) { p.Spec.Session.RevalidateInterval = "15m" }, "not built"},
	} {
		t.Run(name, func(t *testing.T) {
			err := provider(c.change).Validate()
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestIdentityProvider_AdmitLogin(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*domain.IdentityProvider)
		email  string
		groups []string
		want   error
	}{
		"no setting":                {nil, "", nil, nil},
		"allowed domain":            {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"Acme.com"} }, "bob@ACME.com", nil, nil},
		"second domain":             {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"a.com", "@b.com"} }, "x@b.com", nil, nil},
		"other domain":              {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "bob@evil.com", nil, domain.ErrLoginDomainNotAllowed},
		"subdomain":                 {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "bob@x.acme.com", nil, domain.ErrLoginDomainNotAllowed},
		"ending like the domain":    {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "bob@notacme.com", nil, domain.ErrLoginDomainNotAllowed},
		"the domain in the name":    {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "bob@acme.com@evil.com", nil, domain.ErrLoginDomainNotAllowed},
		"no address":                {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "", nil, domain.ErrLoginDomainNotAllowed},
		"the domain as the address": {func(p *domain.IdentityProvider) { p.Spec.Login.AllowedDomains = []string{"acme.com"} }, "acme.com", nil, domain.ErrLoginDomainNotAllowed},
		"in the group":              {func(p *domain.IdentityProvider) { p.Spec.Login.RequireGroup = "sec" }, "", []string{"a", "sec"}, nil},
		"not in the group":          {func(p *domain.IdentityProvider) { p.Spec.Login.RequireGroup = "sec" }, "", []string{"security"}, domain.ErrLoginGroupRequired},
		"no groups at all":          {func(p *domain.IdentityProvider) { p.Spec.Login.RequireGroup = "sec" }, "", nil, domain.ErrLoginGroupRequired},
		"unapproved domain":         {func(p *domain.IdentityProvider) { p.Spec.Login.EmailDomains = []string{"acme.com"} }, "bob@acme.com", nil, domain.ErrLoginDomainUnverified},
		"cluster-wide provider": {func(p *domain.IdentityProvider) { p.TenantID = nil; p.Spec.Login.EmailDomains = []string{"acme.com"} },
			"bob@acme.com", nil, nil},
		"cluster-wide provider, other domain": {func(p *domain.IdentityProvider) { p.TenantID = nil; p.Spec.Login.EmailDomains = []string{"acme.com"} },
			"bob@evil.com", nil, domain.ErrLoginDomainUnverified},
	} {
		t.Run(name, func(t *testing.T) {
			if err := provider(c.change).AdmitLogin(c.email, c.groups); !errors.Is(err, c.want) {
				t.Errorf("got %v, want %v", err, c.want)
			}
		})
	}
}

func TestIdentityProvider_ApproveDomain(t *testing.T) {
	p := provider(func(p *domain.IdentityProvider) { p.Spec.Login.EmailDomains = []string{"acme.com", "acme.org"} })
	if err := p.ApproveDomain("evil.com", time.Now()); err == nil {
		t.Error("a domain the provider does not list must be refused")
	}
	if err := p.ApproveDomain(" @ACME.com", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := p.ApproveDomain("acme.com", time.Now()); err != nil || len(p.Status.Domains) != 1 {
		t.Errorf("approving twice must change nothing: %v %+v", err, p.Status.Domains)
	}
	if got := p.UnapprovedDomains(); !slices.Equal(got, []string{"acme.org"}) {
		t.Errorf("still waiting: %v", got)
	}
}

func TestIdentityProvider_KeepGroups(t *testing.T) {
	in := []string{"rampart-devs", "hr", "rampart-", "my-rampart-x"}
	for name, c := range map[string]struct {
		p    domain.IdPProvisioningConfig
		want []string
	}{
		"nothing set":      {domain.IdPProvisioningConfig{}, in},
		"filter":           {domain.IdPProvisioningConfig{GroupFilter: "^rampart-"}, []string{"rampart-devs", "rampart-"}},
		"filter and strip": {domain.IdPProvisioningConfig{GroupFilter: "^rampart-", StripGroupPrefix: "rampart-"}, []string{"devs"}},
		"strip only":       {domain.IdPProvisioningConfig{StripGroupPrefix: "rampart-"}, []string{"devs", "hr", "my-rampart-x"}},
		"broken filter":    {domain.IdPProvisioningConfig{GroupFilter: "("}, nil},
	} {
		if got := c.p.KeepGroups(in); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestIdentityProvider_AbsentMeansTheSafeOrUsualChoice(t *testing.T) {
	no := false
	if !(domain.IdPOIDCConfig{}).EmailMustBeVerified() || (domain.IdPOIDCConfig{RequireEmailVerified: &no}).EmailMustBeVerified() {
		t.Error("requireEmailVerified: absent is true, false is false")
	}
	if !(domain.IdPProvisioningConfig{}).CreatesMembers() || (domain.IdPProvisioningConfig{JIT: &no}).CreatesMembers() {
		t.Error("jit: absent is true, false is false")
	}
	if i, a := (domain.IdPSessionConfig{IdleTimeout: "x", AbsoluteTimeout: "2h"}).Timeouts(); i != 0 || a != 2*time.Hour {
		t.Errorf("timeouts: %s %s", i, a)
	}
}
