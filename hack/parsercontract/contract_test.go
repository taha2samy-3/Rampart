// Package parsercontract tests hack/parser-contract.sh, the check that the parsers' copies of our files are ours (docs/16 D223).
package parsercontract

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

// checkouts writes the two parser repositories as they should be: our files under their import path.
func checkouts(t *testing.T) (parsers, sbom string) {
	t.Helper()
	parsers, sbom = t.TempDir(), t.TempDir()
	put := func(repo, name, src, dst string) {
		b, err := os.ReadFile(filepath.Join(root, "internal", src))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(repo, "pkg", dst)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		s := strings.ReplaceAll(string(b), `"rampart/internal/`, `"github.com/rampart-aspm/`+name+`/pkg/`)
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"contract", "enums", "id", "location"} {
		put(parsers, "parsers", "domain/"+f+".go", "domain/"+f+".go")
	}
	put(parsers, "parsers", "normalize/normalize.go", "normalize/normalize.go")
	put(sbom, "sbom-parsers", "normalize/normalize.go", "normalize/normalize.go")
	return parsers, sbom
}

func check(parsers, sbom string) (string, error) {
	out, err := exec.Command("bash", filepath.Join(root, "hack", "parser-contract.sh"), parsers, sbom).CombinedOutput()
	return string(out), err
}

func edit(t *testing.T, path, from, to string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), from) {
		t.Fatalf("%s does not contain %q", path, from)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(b), from, to, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestTheSameFilesAreAccepted(t *testing.T) {
	parsers, sbom := checkouts(t)
	write(t, filepath.Join(parsers, "pkg/domain/own_test.go"), "package domain\n")   // a test of its own is its business
	write(t, filepath.Join(parsers, "pkg/parseutil/util.go"), "package parseutil\n") // so is a package that we do not have
	if out, err := check(parsers, sbom); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestADifferenceIsRefusedAndNamed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		names string // what the message has to name
		do    func(t *testing.T, parsers, sbom string)
	}{
		{"a field is missing", "Attributes", func(t *testing.T, p, _ string) {
			edit(t, filepath.Join(p, "pkg/domain/contract.go"), "	Attributes     map[string]any  `json:\"attributes,omitempty\"`\n", "")
		}},
		{"a JSON name changed", "vuln_ids", func(t *testing.T, p, _ string) {
			edit(t, filepath.Join(p, "pkg/domain/contract.go"), `"vuln_ids,omitempty"`, `"vulns,omitempty"`)
		}},
		{"a function changed in the parsers", "normalize.go", func(t *testing.T, p, _ string) {
			edit(t, filepath.Join(p, "pkg/normalize/normalize.go"), "strings.TrimSpace(s)", "s")
		}},
		{"a function changed in the SBOM readers", "normalize.go", func(t *testing.T, _, s string) {
			edit(t, filepath.Join(s, "pkg/normalize/normalize.go"), "strings.TrimSpace(s)", "s")
		}},
		{"a file is missing", "enums.go", func(t *testing.T, p, _ string) {
			if err := os.Remove(filepath.Join(p, "pkg/domain/enums.go")); err != nil {
				t.Fatal(err)
			}
		}},
		{"a new copy in a shared package", "domain/other.go", func(t *testing.T, p, _ string) {
			write(t, filepath.Join(p, "pkg/domain/other.go"), "package domain\n")
		}},
		{"a new package in the SBOM readers", "graph/graph.go", func(t *testing.T, _, s string) {
			write(t, filepath.Join(s, "pkg/graph/graph.go"), "package graph\n")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			parsers, sbom := checkouts(t)
			tc.do(t, parsers, sbom)
			out, err := check(parsers, sbom)
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(out, tc.names) || !strings.Contains(out, "parser-modules.env") {
				t.Errorf("the message names neither %q nor what to do:\n%s", tc.names, out)
			}
		})
	}
}

func TestItNeedsBothCheckouts(t *testing.T) {
	out, err := exec.Command("bash", filepath.Join(root, "hack", "parser-contract.sh"), t.TempDir()).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "usage:") {
		t.Errorf("%v %s", err, out)
	}
}
