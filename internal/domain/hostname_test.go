package domain_test

import (
	"strings"
	"testing"

	"rampart/internal/domain"
)

func TestNormalHostname(t *testing.T) {
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	for in, want := range map[string]string{
		"db-01.acme.internal": "db-01.acme.internal", " DB-01.Acme.Internal. ": "db-01.acme.internal", "db-01": "db-01",
		"WIN_SRV01": "win_srv01", "10.0.4.7": "10.0.4.7", "x": "x", long: long,
	} {
		if got, err := domain.NormalHostname(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", " ", ".", "db-*", "db 01", "db-01:22", "https://db-01", "acme/db", "-db", "db-", "a..b", ".db", "db-01..",
		"fe80::1", "db\n01", "дб", strings.Repeat("a", 64), long + "d"} {
		if got, err := domain.NormalHostname(in); err == nil {
			t.Errorf("%q was accepted as %q", in, got)
		}
	}
}

func TestUploadContext_CheckHostname(t *testing.T) {
	ok := domain.UploadContext{Hostname: "DB-01.", Environment: "production", Application: "db", BuildID: "7"}
	if err := ok.CheckHostname(); err != nil || ok.Hostname != "db-01" {
		t.Fatalf("%v %+v", err, ok)
	}
	// no machine: nothing is checked and nothing changes
	repo := domain.UploadContext{Repository: "github.com/a/b", Branch: "main", Hostname: "  "}
	if err := repo.CheckHostname(); err != nil || repo.Hostname != "" || repo.Branch != "main" {
		t.Fatalf("%v %+v", err, repo)
	}
	for field, c := range map[string]domain.UploadContext{
		"repository": {Repository: "github.com/a/b"}, "branch": {Branch: "main"}, "refType": {RefType: "tag"}, "commit": {Commit: "abc"},
		"imageRef": {ImageRef: "nginx:1"}, "imageDigest": {ImageDigest: "sha256:1"},
	} {
		c.Hostname = "db-01"
		if err := c.CheckHostname(); err == nil || !strings.Contains(err.Error(), "hostname and "+field+" cannot") {
			t.Errorf("%s with a hostname: %v", field, err)
		}
	}
	bad := domain.UploadContext{Hostname: "db-*"}
	if err := bad.CheckHostname(); err == nil || !strings.HasPrefix(err.Error(), "hostname: ") {
		t.Errorf("a pattern: %v", err)
	}
}

func TestApplicationSpec_MachineIsOneHost(t *testing.T) {
	app, err := buildApp(t, domain.ApplicationSpec{DisplayName: "DB", Type: " Machine ", Machine: &domain.MachineSpec{Hostname: "DB-01.acme.internal."}, Environment: "production"})
	if err != nil {
		t.Fatal(err)
	}
	if app.Type != "machine" || app.Hostname != "db-01.acme.internal" || app.Repository != "" || app.Branch != "" || app.Environment != "production" {
		t.Fatalf("%+v", app)
	}
	m := func(h string) *domain.MachineSpec { return &domain.MachineSpec{Hostname: h} }
	for name, c := range map[string]struct {
		spec domain.ApplicationSpec
		want string
	}{
		"no machine":              {domain.ApplicationSpec{Type: "machine"}, "needs machine.hostname"},
		"an empty hostname":       {domain.ApplicationSpec{Type: "machine", Machine: m(" ")}, "needs machine.hostname"},
		"a pattern":               {domain.ApplicationSpec{Type: "machine", Machine: m("db-*")}, "machine.hostname"},
		"a machine with a repo":   {domain.ApplicationSpec{Type: "machine", Machine: m("db"), Repository: "github.com/a/b"}, "need type repo"},
		"a machine with a branch": {domain.ApplicationSpec{Type: "machine", Machine: m("db"), Branch: "main"}, "need type repo"},
		"a repo with a machine":   {domain.ApplicationSpec{Type: "repo", Repository: "github.com/a/b", Branch: "main", Machine: m("db")}, "machine needs type machine"},
		"a machine without type":  {domain.ApplicationSpec{Machine: m("db")}, "machine needs type machine"},
		"releases of a machine":   {domain.ApplicationSpec{Type: "machine", Machine: m("db"), Releases: &domain.ReleaseSpec{Tags: []string{"v*"}}}, "releases need type repo"},
	} {
		if _, err := buildApp(t, c.spec); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func TestReportIngest_AboutAMachine(t *testing.T) {
	const base = `{"applicationSlug":"db","parser":"trivy","objectKey":"tenants/x/r.json"`
	sp, err := domain.ParseReportIngestSpec([]byte(base + `,"hostname":"DB-01."}`))
	if err != nil || sp.Hostname != "db-01" || sp.UploadContext().Hostname != "db-01" {
		t.Fatalf("%v %+v", err, sp)
	}
	for _, bad := range []string{`,"hostname":"db-*"}`, `,"hostname":"db","repository":"github.com/a/b"}`, `,"hostname":"db","imageRef":"nginx"}`} {
		if _, err := domain.ParseReportIngestSpec([]byte(base + bad)); err == nil || !strings.Contains(err.Error(), "hostname") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
