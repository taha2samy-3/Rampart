package domain

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// MaxHostname is the longest host name DNS allows (RFC 1035 section 2.3.4, without the final dot).
const MaxHostname = 253

// hostnameRe is a host name: labels of letters, digits, - and _ joined by dots. An underscore is not allowed in a DNS
// host name (RFC 1123), but Windows and some clouds make such machine names, so it is accepted. An IPv4 address passes.
var hostnameRe = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$`)

// NormalHostname checks a machine's host name and returns it as the asset key has it: lower case, no final dot. The
// short name and the full one ("db-01", "db-01.acme.internal") stay two names: nothing here can tell they are one machine.
func NormalHostname(raw string) (string, error) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if h == "" {
		return "", fmt.Errorf("the host name is empty")
	}
	if len(h) > MaxHostname || !hostnameRe.MatchString(h) {
		return "", fmt.Errorf("%q is not a host name: labels of letters, digits, - and _ joined by dots, at most %d characters, with no port, address scheme or pattern", raw, MaxHostname)
	}
	return h, nil
}

// CheckHostname normalises the host name of an upload about a machine (AB6, D207). A report is about one thing: a
// machine has no repository, branch, commit or image, so a context that names one of them as well is refused rather
// than filed under one of the two. A context with no host name is left alone.
func (c *UploadContext) CheckHostname() error {
	if c.ClusterReport != nil {
		return errors.New("cluster_report is not a field of an upload: only the server reads the reports of a cluster")
	}
	if strings.TrimSpace(c.Hostname) == "" {
		c.Hostname = ""
		return nil
	}
	for _, f := range []struct{ name, value string }{
		{"repository", c.Repository}, {"branch", c.Branch}, {"refType", c.RefType}, {"commit", c.Commit},
		{"imageRef", c.ImageRef}, {"imageDigest", c.ImageDigest},
	} {
		if strings.TrimSpace(f.value) != "" {
			return fmt.Errorf("hostname and %s cannot be given together: a report is about a machine, or about a repository or an image", f.name)
		}
	}
	h, err := NormalHostname(c.Hostname)
	if err != nil {
		return fmt.Errorf("hostname: %w", err)
	}
	c.Hostname = h
	return nil
}
