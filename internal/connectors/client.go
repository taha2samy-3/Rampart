package connectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"syscall"
	"time"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

var (
	ErrSSRFDialBlocked  = errors.New("connectors: SSRF guard blocked connection to private or link-local address")
	ErrResponseTooLarge = errors.New("connectors: response body exceeded size limit")
)

const (
	DefaultTimeout         = 10 * time.Second
	MaxResponseBytes int64 = 2 * 1024 * 1024 // 2 MiB max response size per D69
	MaxRetries             = 4
	MaxRetryAfter          = 60 * time.Second // Cap Retry-After to 60 seconds
)

// SafeClient is the hardened outbound HTTP client enforcing SSRF guards, timeouts, and response limits (D69).
//
// The platform allowlist in its configuration applies to a request only when the request carries the scope
// of the connector it is made for (D77): use Scoped(tenant, type) to get a client for one connector. An
// unscoped client applies the default policy (public addresses only) even when an allowlist is configured.
type SafeClient struct {
	httpClient *http.Client
	cfg        SafeClientConfig
	scope      *ssrfScope
}

type ssrfScope struct {
	tenantID      uuid.UUID
	connectorType domain.ConnectorType
}

type allowlistCtxKey struct{}

// Scoped returns a client for one connector of one tenant. It shares the connection pool of c; every request
// it sends is checked against the allowlist as it applies to that connector (D77).
func (c *SafeClient) Scoped(tenantID uuid.UUID, connectorType domain.ConnectorType) *SafeClient {
	if c == nil {
		return nil
	}
	cp := *c
	cp.scope = &ssrfScope{tenantID: tenantID, connectorType: connectorType}
	return &cp
}

// effectiveAllowlist is the platform allowlist narrowed to this client's scope; without a scope it grants nothing.
func (c *SafeClient) effectiveAllowlist() *domain.PlatformSSRFAllowlist {
	if c.cfg.Allowlist == nil {
		return nil
	}
	if c.scope == nil {
		return c.cfg.Allowlist.ScopedTo(uuid.Nil, "")
	}
	return c.cfg.Allowlist.ScopedTo(c.scope.tenantID, c.scope.connectorType)
}

// allowlistFrom reads the allowlist a request was sent with; a request that carries none gets the platform
// allowlist with no scope, which grants nothing.
func allowlistFrom(ctx context.Context, platform *domain.PlatformSSRFAllowlist) *domain.PlatformSSRFAllowlist {
	if al, ok := ctx.Value(allowlistCtxKey{}).(*domain.PlatformSSRFAllowlist); ok {
		return al
	}
	return platform.ScopedTo(uuid.Nil, "")
}

// AllowLoopback returns whether this client allows loopback connections (test mode only).
func (c *SafeClient) AllowLoopback() bool {
	if c == nil {
		return false
	}
	return c.cfg.AllowLoopback
}

// HTTPClient is a plain *http.Client for one tenant and scope that keeps every SSRF check of Do (the URL before
// sending, every dialled address, redirects) without Do's response limit, for callers that read large answers
// with their own bound (package registries, D175). Credentials are never sent across a redirect to another host.
func (c *SafeClient) HTTPClient(tenantID uuid.UUID, connectorType domain.ConnectorType) *http.Client {
	sc := c.Scoped(tenantID, connectorType)
	cp := *sc.httpClient
	cp.Transport = scopedTransport{base: sc.httpClient.Transport, allowlist: sc.effectiveAllowlist(), loopback: sc.cfg.AllowLoopback}
	return &cp
}

type scopedTransport struct {
	base      http.RoundTripper
	allowlist *domain.PlatformSSRFAllowlist
	loopback  bool
}

func (t scopedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.WithContext(context.WithValue(req.Context(), allowlistCtxKey{}, t.allowlist))
	if !t.loopback {
		if err := domain.ValidateOutboundURL(req.URL.String(), t.allowlist); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrSSRFDialBlocked, err)
		}
	}
	return t.base.RoundTrip(req)
}

// SafeClientConfig configures SafeClient options.
type SafeClientConfig struct {
	AllowLoopback bool
	Allowlist     *domain.PlatformSSRFAllowlist
}

// NewSafeClient creates a hardened HTTP client with dial-time SSRF verification (D69).
func NewSafeClient() *SafeClient {
	return NewSafeClientWithConfig(SafeClientConfig{})
}

// NewSafeClientWithConfig creates a SafeClient with specific settings (e.g., allow loopback for local tests).
func NewSafeClientWithConfig(cfg SafeClientConfig) *SafeClient {
	dialer := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
		Control: func(network, address string, c syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				host = address
			}
			ip := net.ParseIP(host)
			if ip != nil {
				if domain.IsAlwaysBlockedIP(ip, cfg.AllowLoopback) {
					return fmt.Errorf("%w: IP %s is in forbidden range (metadata/loopback/link-local/multicast)", ErrSSRFDialBlocked, ip.String())
				}
			}
			return nil
		},
	}

	transport := &http.Transport{
		Proxy: nil, // No ambient proxy bypass
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
				port = "443"
			}
			var ips []net.IP
			if ip := net.ParseIP(host); ip != nil {
				ips = []net.IP{ip}
			} else {
				var lerr error
				ips, lerr = net.DefaultResolver.LookupIP(ctx, "ip", host)
				if lerr != nil {
					return nil, fmt.Errorf("%w: dns lookup failed for %q: %w", ErrSSRFDialBlocked, host, lerr)
				}
				if len(ips) == 0 {
					return nil, fmt.Errorf("%w: no IPs found for %q", ErrSSRFDialBlocked, host)
				}
			}

			allowlist := allowlistFrom(ctx, cfg.Allowlist)
			var lastErr error
			for _, ip := range ips {
				if domain.IsBlockedIPWithAllowlistAndHost(ip, host, allowlist, cfg.AllowLoopback) {
					lastErr = fmt.Errorf("%w: destination %s (%s) is blocked by SSRF policy (D69)", ErrSSRFDialBlocked, host, ip.String())
					continue
				}
				conn, dialErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
				if dialErr == nil {
					return conn, nil
				}
				lastErr = dialErr
			}
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, fmt.Errorf("%w: failed to dial destination %s", ErrSSRFDialBlocked, host)
		},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   DefaultTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("stopped after 3 redirects (D69)")
			}
			// Security guard: Prevent forwarding credentials to different host on redirect
			if len(via) > 0 {
				initialReq := via[0]
				if initialReq.URL.Host != req.URL.Host {
					if initialReq.Header.Get("Authorization") != "" ||
						initialReq.Header.Get("X-Api-Key") != "" ||
						initialReq.Header.Get("Webhook-Signature") != "" {
						return errors.New("cross-host redirect blocked for authenticated request (D69 credential guard)")
					}
				}
			}
			// Verify redirect target URL scheme and host against SSRF
			if !cfg.AllowLoopback {
				if err := domain.ValidateConnectorURLWithAllowlist(req.URL.String(), allowlistFrom(req.Context(), cfg.Allowlist)); err != nil {
					return fmt.Errorf("%w: redirect target blocked: %v", ErrSSRFDialBlocked, err)
				}
			}
			return nil
		},
	}

	return &SafeClient{httpClient: client, cfg: cfg}
}

// SanitizeURL removes sensitive query parameters and credentials from URLs for safe logging and error reporting.
func SanitizeURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "[malformed url]"
	}
	u.User = nil
	u.RawQuery = ""
	return u.String()
}

// SanitizeError unboxes *url.Error with errors.As to redact sensitive tokens/parameters in URLs (D69).
func SanitizeError(err error) error {
	if err == nil {
		return nil
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		sanitizedURL := SanitizeURL(urlErr.URL)
		return fmt.Errorf("%s %s: %w", urlErr.Op, sanitizedURL, urlErr.Err)
	}
	return err
}

func parseRetryAfter(headerVal string) (time.Duration, error) {
	if headerVal == "" {
		return 0, nil
	}
	// 1. Integer seconds format
	if s, err := strconv.Atoi(headerVal); err == nil && s >= 0 {
		return time.Duration(s) * time.Second, nil
	}
	// 2. HTTP-date format (RFC 1123, RFC 850, ANSIC)
	formats := []string{time.RFC1123, time.RFC850, time.ANSIC}
	for _, f := range formats {
		if t, err := time.Parse(f, headerVal); err == nil {
			d := time.Until(t)
			if d < 0 {
				d = 0
			}
			return d, nil
		}
	}
	return 0, fmt.Errorf("invalid Retry-After value %q", headerVal)
}

func sleepWithContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Do executes an HTTP request with bounded response size and returns the read body.
func (c *SafeClient) Do(req *http.Request) ([]byte, int, http.Header, error) {
	allowlist := c.effectiveAllowlist()
	req = req.WithContext(context.WithValue(req.Context(), allowlistCtxKey{}, allowlist))
	// Checked before sending as well as at dial time: a pooled connection is reused without a new dial, so
	// without this a request outside the scope could ride a connection another connector opened (D77).
	if !c.cfg.AllowLoopback {
		if err := domain.ValidateOutboundURL(req.URL.String(), allowlist); err != nil {
			return nil, 0, nil, fmt.Errorf("%w: %w", ErrSSRFDialBlocked, err)
		}
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, 0, nil, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	limitedReader := io.LimitReader(resp.Body, MaxResponseBytes+1)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, resp.StatusCode, resp.Header, err
	}
	if int64(len(body)) > MaxResponseBytes {
		return nil, resp.StatusCode, resp.Header, ErrResponseTooLarge
	}

	return body, resp.StatusCode, resp.Header, nil
}

// DoWithRetry executes an HTTP request with exponential backoff and Retry-After honouring (D69).
func (c *SafeClient) DoWithRetry(ctx context.Context, req *http.Request, idempotent bool) ([]byte, int, http.Header, error) {
	var lastErr error
	backoff := 500 * time.Millisecond

	maxAttempts := 1
	if idempotent {
		maxAttempts = MaxRetries
	}
	if maxAttempts > 1 && req.Body != nil && req.Body != http.NoBody && req.GetBody == nil {
		maxAttempts = 1
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		select {
		case <-ctx.Done():
			return nil, 0, nil, ctx.Err()
		default:
		}

		attemptReq := req.Clone(ctx)
		if attempt > 0 && req.GetBody != nil {
			freshBody, gerr := req.GetBody()
			if gerr != nil {
				return nil, 0, nil, fmt.Errorf("resetting request body for retry: %w", gerr)
			}
			attemptReq.Body = freshBody
		}

		body, status, headers, err := c.Do(attemptReq)
		if err == nil {
			// Success or client error not subject to retry
			if status < 500 && status != http.StatusTooManyRequests {
				return body, status, headers, nil
			}

			// Handle 429 Too Many Requests (Rate limit per D69)
			if status == http.StatusTooManyRequests {
				waitTime := backoff
				if ra := headers.Get("Retry-After"); ra != "" {
					parsedWait, parseErr := parseRetryAfter(ra)
					if parseErr == nil && parsedWait > 0 {
						if parsedWait > MaxRetryAfter {
							return body, status, headers, fmt.Errorf("server requested excessive Retry-After (%v), exceeding limit of %v", parsedWait, MaxRetryAfter)
						}
						waitTime = parsedWait
					}
				}
				// Add jitter
				jitter := time.Duration(rand.Intn(200)) * time.Millisecond
				waitTime += jitter

				if attempt < maxAttempts-1 {
					if err := sleepWithContext(ctx, waitTime); err != nil {
						return nil, status, headers, err
					}
					backoff *= 2
					continue
				}
				return body, status, headers, fmt.Errorf("rate limited after %d attempts: %w", attempt+1, StatusError(status))
			}

			// 5xx server error on idempotent request
			if idempotent && attempt < maxAttempts-1 {
				jitter := time.Duration(rand.Intn(100)) * time.Millisecond
				if err := sleepWithContext(ctx, backoff+jitter); err != nil {
					return nil, status, headers, err
				}
				backoff *= 2
				continue
			}
			return body, status, headers, fmt.Errorf("server error: %w", StatusError(status))
		}

		// Dial or network error
		lastErr = err
		if errors.Is(err, ErrSSRFDialBlocked) {
			// Do not retry SSRF blocks
			return nil, 0, nil, err
		}

		if idempotent && attempt < maxAttempts-1 {
			jitter := time.Duration(rand.Intn(100)) * time.Millisecond
			if err := sleepWithContext(ctx, backoff+jitter); err != nil {
				return nil, 0, nil, err
			}
			backoff *= 2
			continue
		}
	}

	return nil, 0, nil, lastErr
}
