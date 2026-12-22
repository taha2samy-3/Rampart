package registry

import "testing"

func TestOutdated_EcosystemOrder(t *testing.T) {
	cases := []struct{ eco, installed, latest, want string }{
		{"npm", "4.17.20", "4.17.21", "patch"},
		{"npm", "4.17.21", "4.17.21", "current"},
		{"npm", "3.0.0", "4.17.21", "major"},
		{"npm", "5.0.0-beta.1", "4.17.21", "current"}, // a pre-release ahead of the latest stable is not outdated
		{"npm", "4.17.21-rc.1", "4.17.21", "behind"},
		{"pypi", "1.9", "1.10", "minor"}, // text order would call 1.9 newer
		{"pypi", "1.16.0", "1.17.0", "minor"},
		{"pypi", "2.0.0rc1", "2.0.0", "behind"},
		{"maven", "4.13", "4.13.2", "patch"},
		{"maven", "1.0", "1.0.0", "current"},
		{"maven", "2.15.0-RC1", "2.15.0", "behind"},
		{"golang", "v1.6.0", "v1.6.0", "current"},
		{"golang", "v1.5.0", "v1.6.0", "minor"},
		{"cargo", "1.0.18", "1.0.19", "patch"},
		{"nuget", "13.0.3", "13.0.4", "patch"},
		{"nuget", "12.0.1.1", "13.0.4", "behind"}, // four parts: behind, distance not named
		{"rubygems", "13.4.2", "13.4.2", "current"},
		{"rubygems", "12.3.3", "13.4.2", "major"},
		{"npm", "", "1.0.0", ""},
		{"deb", "1.0", "2.0", ""}, // no registry client, no answer
	}
	for _, c := range cases {
		if got := Outdated(c.eco, c.installed, c.latest); got != c.want {
			t.Errorf("Outdated(%s, %q, %q) = %q, want %q", c.eco, c.installed, c.latest, got, c.want)
		}
	}
}
