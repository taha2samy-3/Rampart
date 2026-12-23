package enrich

import "testing"

func TestAdvisorySource(t *testing.T) {
	for _, c := range []struct{ feed, id, want string }{
		{"osv", "GHSA-aaaa-bbbb-cccc", "ghsa"}, {"osv", "ghsa-aaaa-bbbb-cccc", "ghsa"}, {"osv-live", "GHSA-aaaa-bbbb-cccc", "ghsa"},
		{"osv", "PYSEC-2024-1", "osv"}, {"osv-live", "GO-2024-1", "osv"}, {"osv", "XGHSA-1", "osv"},
		{"inhouse", "GHSA-aaaa-bbbb-cccc", "inhouse"}, {"inhouse", "ACME-1", "inhouse"},
	} {
		if got := advisorySource(c.feed, c.id); got != c.want {
			t.Errorf("%s from %s: %s, want %s", c.id, c.feed, got, c.want)
		}
	}
}
