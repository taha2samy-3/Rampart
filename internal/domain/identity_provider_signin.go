package domain

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// What a provider's settings say about who may sign in, and for how long. Every setting is applied or refused (D227).

var (
	// ErrPKCEMethod refuses a PKCE method other than S256, the only one Rampart uses.
	ErrPKCEMethod = errors.New("identity provider: oidc.pkce must be S256: Rampart always uses it")
	// ErrRevalidateInterval refuses a setting that is designed and not built.
	ErrRevalidateInterval = errors.New("identity provider: session.revalidateInterval is not built: remove it, and use a shorter session.absoluteTimeout to have people signed in again by the provider")

	// ErrLoginDomainUnverified: login.emailDomains does not list the person's domain, or nobody approved it (D27).
	ErrLoginDomainUnverified = errors.New("the email domain is not an approved domain of the identity provider")
	// ErrLoginDomainNotAllowed: login.allowedDomains does not list the person's email domain.
	ErrLoginDomainNotAllowed = errors.New("the email domain is not in login.allowedDomains")
	// ErrLoginGroupRequired: the person is not in login.requireGroup.
	ErrLoginGroupRequired = errors.New("the person is not in the group of login.requireGroup")
)

// MinIdPSessionTimeout is the shortest idle or absolute timeout of a provider. A session's activity is recorded once
// a minute, so a timeout near that would end sessions that are in use.
const MinIdPSessionTimeout = 5 * time.Minute

// EmailMustBeVerified says whether the provider has to vouch for the email address: yes, unless the spec says no.
func (c IdPOIDCConfig) EmailMustBeVerified() bool {
	return c.RequireEmailVerified == nil || *c.RequireEmailVerified
}

// CreatesMembers says whether a sign-in may add someone to the tenant: yes, unless the spec says no.
func (c IdPProvisioningConfig) CreatesMembers() bool { return c.JIT == nil || *c.JIT }

func normalDomain(d string) string {
	return strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
}

func listsDomain(list []string, clean string) bool {
	return slices.ContainsFunc(list, func(d string) bool { return normalDomain(d) == clean })
}

func (s *IdentityProviderSpec) validateSignIn() error {
	for field, list := range map[string][]string{"login.emailDomains": s.Login.EmailDomains, "login.allowedDomains": s.Login.AllowedDomains} {
		for _, d := range list {
			if c := normalDomain(d); c == "" || strings.ContainsAny(c, "@*/ ") {
				return fmt.Errorf("identity provider: %s: %q is not a domain name (write it like acme.com)", field, d)
			}
		}
	}
	if _, err := regexp.Compile(s.Provisioning.GroupFilter); err != nil {
		return fmt.Errorf("identity provider: provisioning.groupFilter: %w", err)
	}
	if c := s.Provisioning.SCIM; c != nil && (c.TokenSecretRef == nil || strings.TrimSpace(c.TokenSecretRef.Name) == "" || strings.TrimSpace(c.TokenSecretRef.Key) == "") {
		return ErrSCIMToken
	}
	if strings.TrimSpace(s.Session.RevalidateInterval) != "" {
		return ErrRevalidateInterval
	}
	for field, v := range map[string]string{"idleTimeout": s.Session.IdleTimeout, "absoluteTimeout": s.Session.AbsoluteTimeout} {
		if strings.TrimSpace(v) == "" {
			continue
		}
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return fmt.Errorf("identity provider: session.%s: %w", field, err)
		}
		if d < MinIdPSessionTimeout {
			return fmt.Errorf("identity provider: session.%s must be at least %s, got %s", field, MinIdPSessionTimeout, v)
		}
	}
	return nil
}

// UnapprovedDomains are the domains of login.emailDomains that wait for a platform admin (D27).
func (idp *IdentityProvider) UnapprovedDomains() []string {
	var out []string
	for _, d := range idp.Spec.Login.EmailDomains {
		if c := normalDomain(d); !idp.IsDomainApproved(c) {
			out = append(out, c)
		}
	}
	return out
}

// ApproveDomain records that a platform admin approved a domain the tenant's provider lists in login.emailDomains (D27).
// A domain the provider does not list is refused: approving it would do nothing now and surprise someone later.
func (idp *IdentityProvider) ApproveDomain(name string, now time.Time) error {
	clean := normalDomain(name)
	if clean == "" || !listsDomain(idp.Spec.Login.EmailDomains, clean) {
		return fmt.Errorf("identity provider %q does not list the domain %q in login.emailDomains", idp.Name, name)
	}
	fp := idp.TrustFingerprint()
	for i := range idp.Status.Domains {
		if normalDomain(idp.Status.Domains[i].Domain) == clean {
			idp.Status.Domains[i].Approved, idp.Status.Domains[i].TrustFingerprint, idp.Status.Domains[i].VerifiedAt = true, fp, &now
			return nil
		}
	}
	idp.Status.Domains = append(idp.Status.Domains, DomainClaimStatus{Domain: clean, Approved: true, TrustFingerprint: fp, VerifiedAt: &now})
	return nil
}

// AdmitLogin says whether the provider's login settings let this person in (docs/14 section 3). groups are the ones the
// provider gave, before groupFilter and stripGroupPrefix.
func (idp *IdentityProvider) AdmitLogin(email string, groups []string) error {
	if len(idp.Spec.Login.EmailDomains) > 0 && !idp.IsDomainApproved(email) {
		return ErrLoginDomainUnverified
	}
	if allowed := idp.Spec.Login.AllowedDomains; len(allowed) > 0 {
		at := strings.LastIndex(email, "@")
		if at < 0 || !listsDomain(allowed, normalDomain(email[at+1:])) {
			return ErrLoginDomainNotAllowed
		}
	}
	if g := strings.TrimSpace(idp.Spec.Login.RequireGroup); g != "" && !slices.Contains(groups, g) {
		return ErrLoginGroupRequired
	}
	return nil
}

// KeepGroups is the groups Rampart uses, for roles and access bindings: those that match groupFilter, without
// stripGroupPrefix. A filter that cannot be read keeps none, so a mistake never gives a role.
func (c IdPProvisioningConfig) KeepGroups(groups []string) []string {
	if c.GroupFilter == "" && c.StripGroupPrefix == "" {
		return groups
	}
	re, err := regexp.Compile(c.GroupFilter)
	if err != nil {
		return nil
	}
	kept := make([]string, 0, len(groups))
	for _, g := range groups {
		if !re.MatchString(g) {
			continue
		}
		if g = strings.TrimPrefix(g, c.StripGroupPrefix); g != "" {
			kept = append(kept, g)
		}
	}
	return kept
}

// Timeouts are the provider's session limits; 0 when it sets none. The server's own limits still apply: the shorter
// one ends the session.
func (c IdPSessionConfig) Timeouts() (idle, absolute time.Duration) {
	read := func(v string) time.Duration {
		if d, err := time.ParseDuration(strings.TrimSpace(v)); err == nil && d > 0 {
			return d
		}
		return 0
	}
	return read(c.IdleTimeout), read(c.AbsoluteTimeout)
}
