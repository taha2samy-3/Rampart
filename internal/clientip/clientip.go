// Package clientip says which address a request comes from. The rate limits, the sign-in limit and the audit log all ask
// here, so that they never disagree about who a client is (docs/16 D278).
package clientip

import (
	"net"
	"net/http"
	"strings"
	"sync/atomic"
)

var trusted atomic.Pointer[[]*net.IPNet]

// SetTrusted sets the reverse proxies whose X-Forwarded-For is believed (server.trustedProxies, D84).
// Invalid entries are skipped; configuration validation refuses them at startup.
func SetTrusted(cidrs []string) {
	var nets []*net.IPNet
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(c)); err == nil {
			nets = append(nets, n)
		}
	}
	trusted.Store(&nets)
}

// Of is the address of the client: the peer, or what the trusted proxies in front of the server say of it.
func Of(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		host = r.RemoteAddr
	}
	proxies := trusted.Load()
	if proxies == nil || len(*proxies) == 0 || !in(net.ParseIP(host), *proxies) {
		return host // the peer is the client, or an untrusted peer whose X-Forwarded-For could be forged
	}
	// Behind trusted proxies: walk X-Forwarded-For from the right, skipping our own proxies; the first address
	// that is not one of them is the client (D84). The leftmost entries are whatever the client claimed.
	var hops []string
	for _, h := range r.Header.Values("X-Forwarded-For") {
		for _, p := range strings.Split(h, ",") {
			hops = append(hops, strings.TrimSpace(p))
		}
	}
	for i := len(hops) - 1; i >= 0; i-- {
		ip := net.ParseIP(hops[i])
		if ip == nil {
			break
		}
		if !in(ip, *proxies) {
			return ip.String()
		}
	}
	return host
}

func in(ip net.IP, nets []*net.IPNet) bool {
	if ip == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}
