package auth

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"rampart/internal/domain"
)

// NewIdPHTTPClient returns an HTTP client for tenant and cluster identity provider calls
// (OIDC discovery, token exchange, JWKS fetches, and SAML metadata retrieval).
//
// Always-blocked destinations (loopback unless allowLoopback, link-local, cloud metadata,
// multicast, unspecified) are refused at connect time, after DNS resolution. Private RFC 1918
// and CGNAT ranges are refused unless explicitly permitted by allowlist (by CIDR or hostname).
func NewIdPHTTPClient(timeout time.Duration, allowlist *domain.PlatformSSRFAllowlist, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Never inherit ambient HTTP(S)_PROXY: a proxy would connect to the IdP without passing our dial guard.
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		var ips []net.IP
		if ip := net.ParseIP(host); ip != nil {
			ips = []net.IP{ip}
		} else {
			addrs, lerr := net.DefaultResolver.LookupIPAddr(ctx, host)
			if lerr != nil {
				return nil, lerr
			}
			for _, a := range addrs {
				ips = append(ips, a.IP)
			}
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("idp: no addresses resolved for %q", host)
		}
		for _, ip := range ips {
			if domain.IsBlockedIPWithAllowlistAndHost(ip, host, allowlist, allowLoopback) {
				return nil, fmt.Errorf("idp: %w: %s", domain.ErrSSRFBlocked, ip)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: idpRedirectPolicy}
}

// PlatformIdPAllowlist is the allow list for a provider that a platform admin configured: the platform's own, and the host that the admin
// named. A company's provider often has a private address, and the admin who writes the configuration may open it (D294). Loopback and the
// addresses of cloud metadata stay refused, and a tenant's own provider never gets this.
func PlatformIdPAllowlist(base *domain.PlatformSSRFAllowlist, rawURL string) *domain.PlatformSSRFAllowlist {
	out := domain.PlatformSSRFAllowlist{}
	if base != nil {
		out = *base
	}
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Hostname() != "" {
		out.AllowedHosts = append(slices.Clone(out.AllowedHosts), u.Hostname())
	}
	return &out
}

// idpClient is the client for what a stored provider is asked at rawURL.
func (h *Handlers) idpClient(idpObj *domain.IdentityProvider, rawURL string) *http.Client {
	if idpObj.TenantID == nil {
		return NewIdPHTTPClient(10*time.Second, PlatformIdPAllowlist(h.IdPSSRFAllowlist, rawURL), false)
	}
	return NewIdPHTTPClient(10*time.Second, nil, false)
}

func idpRedirectPolicy(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("idp: stopped after 5 redirects")
	}
	first := via[0]
	if first.URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("idp: a redirect from https to http is refused")
	}
	if req.URL.Host != first.URL.Host {
		req.Header.Del("Authorization")
		req.Header.Del("Cookie")
	}
	return nil
}

// withIdPRedirects layers the IdP redirect policy onto a caller-supplied HTTP client.
func withIdPRedirects(c *http.Client) *http.Client {
	cp := *c
	prev := c.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := idpRedirectPolicy(req, via); err != nil {
			return err
		}
		if prev != nil {
			return prev(req, via)
		}
		return nil
	}
	return &cp
}
