package auth

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"
	"time"

	"rampart/internal/domain"
)

// NewIdPHTTPClient returns an HTTP client for tenant and cluster identity provider calls
// (OIDC discovery, token exchange, JWKS fetches, and SAML metadata retrieval).
//
// Always-blocked destinations (loopback unless allowLoopback, link-local, cloud metadata,
// multicast, unspecified) are refused at connect time, after DNS resolution. Private RFC 1918
// and CGNAT ranges are refused unless explicitly permitted by allowlist.
func NewIdPHTTPClient(timeout time.Duration, allowlist *domain.PlatformSSRFAllowlist, allowLoopback bool) *http.Client {
	dialer := &net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			ip := net.ParseIP(host)
			if ip == nil {
				return fmt.Errorf("idp: cannot read destination address %q", address)
			}
			if domain.IsBlockedIPWithAllowlistAndHost(ip, "", allowlist, allowLoopback) {
				return fmt.Errorf("idp: %w: %s", domain.ErrSSRFBlocked, ip)
			}
			return nil
		},
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.DialContext = dialer.DialContext
	return &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: idpRedirectPolicy}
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
