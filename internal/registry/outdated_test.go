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
		{"wolfi", "3.4.1-r0", "3.4.1-r1", "behind"},
		{"wolfi", "3.4.1-r1", "3.4.1-r1", "current"},
		{"wolfi", "3.4.0-r9", "3.4.1-r0", "behind"},
		{"chainguard", "1.37.0-r0", "1.37.0-r2", "behind"},
		{"chainguard", "1.37.0-r2", "1.37.0-r2", "current"},
		{"github", "v4.1.0", "v4.2.2", "minor"},
		{"github", "4.2.2", "v4.2.2", "current"},
		{"github", "v3.6.0", "v4.2.2", "major"},
		{"github", "11bd71901bb5b14a51823b1670d0081c744f12a0", "v4.2.2", ""},
		{"npm", "", "1.0.0", ""},
		{"deb", "1.0", "2.0", ""}, // no registry client, no answer
	}
	for _, c := range cases {
		if got := Outdated(c.eco, c.installed, c.latest); got != c.want {
			t.Errorf("Outdated(%s, %q, %q) = %q, want %q", c.eco, c.installed, c.latest, got, c.want)
		}
	}
}

func TestOutdatedWithRef_GitHubSHAs(t *testing.T) {
	cases := []struct {
		name, eco, installed, latest, latestCommit, resolvedTag, compareStatus, want string
	}{
		{"short sha matches latest commit", "github", "11bd719", "v4.2.2", "11bd71901bb5b14a51823b1670d0081c744f12a0", "", "", "current"},
		{"sha resolved to older minor tag", "github", "a81bbbf", "v4.2.2", "11bd71901bb5b14a51823b1670d0081c744f12a0", "v4.1.0", "behind", "minor"},
		{"untagged sha behind via compare", "github", "a81bbbf", "v4.2.2", "", "", "behind", "behind"},
		{"untagged sha identical via compare", "github", "a81bbbf", "v4.2.2", "", "", "identical", "current"},
		{"diverged sha stays unknown", "github", "deadbeef", "v4.2.2", "", "", "diverged", ""},
		{"non-github delegates to Outdated", "npm", "4.17.20", "4.17.21", "", "", "", "patch"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := OutdatedWithRef(c.eco, c.installed, c.latest, c.latestCommit, c.resolvedTag, c.compareStatus); got != c.want {
				t.Fatalf("got %q, want %q", got, c.want)
			}
		})
	}
}
