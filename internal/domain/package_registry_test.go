package domain

import "testing"

func TestParsePackageRegistrySpec_AndOutdatedDistance(t *testing.T) {
	s, err := ParsePackageRegistrySpec([]byte(`{"ecosystem":"npm"}`))
	if err != nil {
		t.Fatalf("valid spec failed: %v", err)
	}
	if s.URL != "https://registry.npmjs.org" || s.CacheValidity != "24h" || s.RateLimitPerMinute != 60 {
		t.Fatalf("unexpected defaults: %+v", s)
	}
	if _, err := ParsePackageRegistrySpec([]byte(`{"ecosystem":"unknown"}`)); err == nil {
		t.Fatal("expected error for unknown ecosystem")
	}
	if _, err := ParsePackageRegistrySpec([]byte(`{"ecosystem":"pypi","url":"ftp://bad"}`)); err == nil {
		t.Fatal("expected error for non-http url")
	}

	cases := []struct{ cur, lat, want string }{
		{"1.2.3", "1.2.3", "current"},
		{"1.2.3", "1.2.5", "patch"},
		{"1.2.3", "1.4.0", "minor"},
		{"1.2.3", "2.0.0", "major"},
		{"v1.2.0", "1.3.0", "minor"},
		{"custom", "2.0.0", "unknown"},
	}
	for _, tc := range cases {
		if got := OutdatedDistance(tc.cur, tc.lat); got != tc.want {
			t.Errorf("OutdatedDistance(%q, %q) = %q, want %q", tc.cur, tc.lat, got, tc.want)
		}
	}
}
