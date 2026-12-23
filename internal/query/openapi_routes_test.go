package query

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every /api/v1 route the server registers is in openapi.json, and openapi.json documents no /api/v1 route the server
// does not register (G6, D182). It reads the registrations from the source of the whole module, because routes are
// registered in several packages (auth, ingest, query). `python3 hack/openapi-routes.py` adds a missing route.
func TestOpenAPIDocumentsEveryRoute(t *testing.T) {
	reg := regexp.MustCompile(`Handle(?:Func)?\("(GET|POST|PUT|PATCH|DELETE) (/api/v1/[^"]*)"`)
	wildcard := regexp.MustCompile(`\{(\w+)\.\.\.\}`)
	root := filepath.Join("..", "..")
	registered := map[string]string{}
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range reg.FindAllStringSubmatch(string(src), -1) {
				registered[m[1]+" "+wildcard.ReplaceAllString(m[2], "{$1}")] = path
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(registered) < 100 {
		t.Fatalf("found %d registered routes; the scan is wrong", len(registered))
	}

	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(openAPISpec, &spec); err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for path, ops := range spec.Paths {
		if !strings.HasPrefix(path, "/api/v1/") {
			continue
		}
		for method := range ops {
			switch method {
			case "get", "post", "put", "patch", "delete":
				documented[strings.ToUpper(method)+" "+path] = true
			}
		}
	}
	for route, file := range registered {
		if !documented[route] {
			t.Errorf("%s (registered in %s) is not in openapi.json: run python3 hack/openapi-routes.py", route, file)
		}
	}
	for route := range documented {
		if _, ok := registered[route]; !ok {
			t.Errorf("openapi.json documents %s, which no handler registers", route)
		}
	}
}

// Every operation is well formed: a summary, at least one response, each {name} of its path declared once as a
// required path parameter and no path parameter the path does not have, no parameter twice, and every $ref resolves.
func TestOpenAPIOperationsAreWellFormed(t *testing.T) {
	type param struct {
		Name     string `json:"name"`
		In       string `json:"in"`
		Required bool   `json:"required"`
	}
	type operation struct {
		Summary    string                     `json:"summary"`
		Parameters []param                    `json:"parameters"`
		Responses  map[string]json.RawMessage `json:"responses"`
	}
	var spec struct {
		Paths      map[string]map[string]json.RawMessage `json:"paths"`
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(openAPISpec, &spec); err != nil {
		t.Fatal(err)
	}
	placeholder := regexp.MustCompile(`\{(\w+)\}`)
	ops := 0
	for path, methods := range spec.Paths {
		want := map[string]bool{}
		for _, m := range placeholder.FindAllStringSubmatch(path, -1) {
			want[m[1]] = true
		}
		for method, raw := range methods {
			if method == "parameters" {
				continue
			}
			ops++
			var op operation
			if err := json.Unmarshal(raw, &op); err != nil {
				t.Fatalf("%s %s: %v", method, path, err)
			}
			where := strings.ToUpper(method) + " " + path
			if strings.TrimSpace(op.Summary) == "" {
				t.Errorf("%s: no summary", where)
			}
			if len(op.Responses) == 0 {
				t.Errorf("%s: no responses", where)
			}
			seen := map[string]bool{}
			got := map[string]bool{}
			for _, p := range op.Parameters {
				key := p.In + ":" + p.Name
				if seen[key] {
					t.Errorf("%s: parameter %s twice", where, key)
				}
				seen[key] = true
				if p.In != "path" {
					continue
				}
				got[p.Name] = true
				if !want[p.Name] {
					t.Errorf("%s: path parameter %q is not in the path", where, p.Name)
				}
				if !p.Required {
					t.Errorf("%s: path parameter %q must be required", where, p.Name)
				}
			}
			for name := range want {
				if !got[name] {
					t.Errorf("%s: {%s} is not declared as a path parameter", where, name)
				}
			}
		}
	}
	if ops < 100 {
		t.Fatalf("only %d operations", ops)
	}
	for _, m := range regexp.MustCompile(`"\$ref":\s*"#/components/schemas/([^"]+)"`).FindAllStringSubmatch(string(openAPISpec), -1) {
		if _, ok := spec.Components.Schemas[m[1]]; !ok {
			t.Errorf("$ref to a missing schema %s", m[1])
		}
	}
}
