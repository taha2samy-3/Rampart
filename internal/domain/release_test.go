package domain_test

import (
	"strings"
	"testing"

	"rampart/internal/domain"
)

func TestParseRef(t *testing.T) {
	for _, c := range []struct {
		ref, refType string
		want         domain.Ref
	}{
		{"main", "", domain.Ref{Kind: domain.RefBranch, Name: "main"}},
		{"refs/heads/release/2.x", "", domain.Ref{Kind: domain.RefBranch, Name: "release/2.x"}},
		{"refs/tags/v1.2.0", "", domain.Ref{Kind: domain.RefTag, Name: "v1.2.0"}},
		{"refs/tags/v1.2.0", "branch", domain.Ref{Kind: domain.RefTag, Name: "v1.2.0"}}, // a full ref says its own kind
		{"v1.2.0", "tag", domain.Ref{Kind: domain.RefTag, Name: "v1.2.0"}},
		{"v1.2.0", "TAG", domain.Ref{Kind: domain.RefTag, Name: "v1.2.0"}},
		{"v1.2.0", "", domain.Ref{Kind: domain.RefBranch, Name: "v1.2.0"}},
		{"refs/pull/7/merge", "", domain.Ref{Kind: domain.RefPull, Name: "refs/pull/7/merge"}},
		{"merge-requests/12", "tag", domain.Ref{Kind: domain.RefPull, Name: "merge-requests/12"}}, // never a release
		{"  ", "tag", domain.Ref{}},
	} {
		if got := domain.ParseRef(c.ref, c.refType); got != c.want {
			t.Errorf("ParseRef(%q, %q) = %+v, want %+v", c.ref, c.refType, got, c.want)
		}
	}
	if !domain.ValidRefType("") || !domain.ValidRefType("Tag") || domain.ValidRefType("commit") {
		t.Error("ValidRefType: empty, branch and tag only")
	}
}

func TestReleaseMatch_MostSpecificWins(t *testing.T) {
	if domain.ReleaseMatch([]string{"v*"}, "v1.2") == 0 || domain.ReleaseMatch([]string{"v*"}, "1.2") != 0 {
		t.Fatal("v* matches tags starting with v only")
	}
	exact := domain.ReleaseMatch([]string{"v2.0.0"}, "v2.0.0")
	longer := domain.ReleaseMatch([]string{"v2.*"}, "v2.0.0")
	shorter := domain.ReleaseMatch([]string{"v*"}, "v2.0.0")
	if exact <= longer || longer <= shorter || shorter <= 0 {
		t.Fatalf("exact %d > longer prefix %d > shorter prefix %d > 0", exact, longer, shorter)
	}
	if domain.ReleaseMatch([]string{"v2.0.0"}, "v2.0.0-rc1") != 0 {
		t.Fatal("an exact name is not a prefix")
	}
}

func TestApplicationSpec_Releases(t *testing.T) {
	app, err := buildApp(t, domain.ApplicationSpec{DisplayName: "Shop", Type: "repo", Repository: "github.com/acme/shop", Branch: "main",
		Releases: &domain.ReleaseSpec{Tags: []string{" v* ", "2024.*"}}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(app.ReleaseTags, ",") != "v*,2024.*" {
		t.Fatalf("release tags not kept, trimmed: %q", app.ReleaseTags)
	}
	none, err := buildApp(t, domain.ApplicationSpec{DisplayName: "Shop", Type: "repo", Repository: "github.com/acme/shop", Branch: "main"})
	if err != nil || len(none.ReleaseTags) != 0 {
		t.Fatalf("no releases unless the resource names them: %v %v", none.ReleaseTags, err)
	}
	many := make([]string, 21)
	for i := range many {
		many[i] = "v" + strings.Repeat("1", i+1)
	}
	for _, c := range []struct {
		name string
		spec domain.ApplicationSpec
		want string
	}{
		{"releases need type repo", domain.ApplicationSpec{DisplayName: "x", Releases: &domain.ReleaseSpec{Tags: []string{"v*"}}}, "need type repo"},
		{"a star in the middle", repoWith("v*.0"), "only at the end"},
		{"every tag", repoWith("*"), "every tag a release"},
		{"a full ref", repoWith("refs/tags/v1"), "without refs/tags/"},
		{"an empty entry", repoWith(" "), "empty entry"},
		{"a space", repoWith("v 1"), "no spaces"},
		{"too many", repoWith(many...), "at most 20"},
	} {
		if _, err := buildApp(t, c.spec); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: want an error containing %q, got %v", c.name, c.want, err)
		}
	}
}

func repoWith(tags ...string) domain.ApplicationSpec {
	return domain.ApplicationSpec{DisplayName: "x", Type: "repo", Repository: "github.com/acme/shop", Branch: "main",
		Releases: &domain.ReleaseSpec{Tags: tags}}
}
