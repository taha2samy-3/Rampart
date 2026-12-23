package main

import (
	"encoding/json"
	"go/types"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// document is a spec with one operation for each route, each answering "an object" with the given statuses.
func document(routes map[string][]string) map[string]any {
	paths := map[string]any{}
	for route, codes := range routes {
		method, path, _ := strings.Cut(route, " ")
		responses := map[string]any{}
		for _, c := range codes {
			responses[c] = map[string]any{"description": "Success", "content": map[string]any{"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}}
		}
		item, _ := paths[path].(map[string]any)
		if item == nil {
			item = map[string]any{}
			paths[path] = item
		}
		item[strings.ToLower(method)] = map[string]any{"responses": responses}
	}
	return map[string]any{"openapi": "3.0.3", "paths": paths, "components": map[string]any{"schemas": map[string]any{}}}
}

// generate runs the generator over the fixture and gives the document back.
func generate(t *testing.T, doc map[string]any) (map[string]any, string, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "openapi.json")
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(path, false, "rampart/hack/openapi-schemas/testdata/fixture"); err != nil {
		return nil, path, err
	}
	raw, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out, path, nil
}

func at(v any, keys ...string) any {
	for _, k := range keys {
		m, _ := v.(map[string]any)
		v = m[k]
	}
	return v
}

func same(t *testing.T, what string, got any, want string) {
	t.Helper()
	var w any
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, w) {
		g, _ := json.Marshal(got)
		t.Errorf("%s:\n got %s\nwant %s", what, g, want)
	}
}

func response(doc any, method, path, code string) any {
	return at(doc, "paths", path, method, "responses", code, "content", "application/json", "schema")
}

func TestSchemasComeFromTheHandlers(t *testing.T) {
	doc, path, err := generate(t, document(map[string][]string{
		"GET /api/v1/items/{id}": {"200"}, "GET /api/v1/items": {"200"}, "PUT /api/v1/items/{id}": {"200", "201"}, "POST /api/v1/items": {"201"},
		"GET /api/v1/later": {"200"}, "GET /api/v1/a": {"200"}, "GET /api/v1/b": {"200"},
	}))
	if err != nil {
		t.Fatal(err)
	}
	schemas := at(doc, "components", "schemas")
	same(t, "one item, sent by a function the handler calls; the 400 is not a success", response(doc, "get", "/api/v1/items/{id}", "200"), `{"$ref":"#/components/schemas/Item"}`)
	same(t, "Item", at(schemas, "Item"), `{"type":"object","x-schema-from":"rampart/hack/openapi-schemas/testdata/fixture.Item",
		"required":["children","count","due","id","name","raw","sent","tags"],
		"properties":{"id":{"type":"string"},"name":{"type":"integer"},"due":{"type":"string","format":"date-time","nullable":true},"note":{"type":"string"},
		"tags":{"type":"array","items":{"type":"string"}},"labels":{"type":"object","additionalProperties":{"type":"string"}},
		"count":{"type":"string"},"sent":{"type":"string","format":"date-time"},"left":{"type":"string","format":"date-time"},"children":{"type":"array","items":{"$ref":"#/components/schemas/Item"}},"raw":{}}}`)
	same(t, "a map literal, behind a wrapper", response(doc, "get", "/api/v1/items", "200"), `{"type":"object","required":["items","total"],"properties":{
		"items":{"type":"array","items":{"$ref":"#/components/schemas/Item"}},"total":{"type":"integer"},"next_cursor":{"type":"string"}}}`)
	for _, code := range []string{"200", "201"} {
		same(t, "a status in a variable: "+code, response(doc, "put", "/api/v1/items/{id}", code), `{"$ref":"#/components/schemas/Base"}`)
		same(t, "a status passed to a function variable, the undocumented one added: "+code, response(doc, "post", "/api/v1/items", code), `{"$ref":"#/components/schemas/Item"}`)
	}
	same(t, "the outer field wins when the embedded struct comes after it", at(schemas, "Later", "properties"), `{"level":{"type":"string"}}`)
	a, b := at(response(doc, "get", "/api/v1/a", "200"), "items", "$ref"), at(response(doc, "get", "/api/v1/b", "200"), "items", "$ref")
	if a == b || a == nil || b == nil {
		t.Errorf("two local types of one name share a schema: %v, %v", a, b)
	}

	if err := run(path, true, "rampart/hack/openapi-schemas/testdata/fixture"); err != nil {
		t.Errorf("a second run changes what the first wrote: %v", err)
	}
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, []byte(strings.Replace(string(raw), `"tags"`, `"labels2"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(path, true, "rampart/hack/openapi-schemas/testdata/fixture"); err == nil || !strings.Contains(err.Error(), "is not what the code gives") {
		t.Errorf("an edited schema passed the check: %v", err)
	}
}

func TestAnOperationWithoutAKnownTypeIsRefused(t *testing.T) {
	_, path, err := generate(t, document(map[string][]string{"GET /api/v1/nothing": {"200"}, "GET /api/v1/a": {"200"}, "GET /api/v1/by-hand": {"200"}, "GET /api/v1/unregistered": {"200"}}))
	if err == nil || !strings.Contains(err.Error(), "GET /api/v1/by-hand, GET /api/v1/nothing, GET /api/v1/unregistered") || !strings.Contains(err.Error(), "GET /api/v1/nothing") || strings.Contains(err.Error(), "/api/v1/a") {
		t.Fatalf("got %v", err)
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "x-schema-from") {
		t.Error("the file was written although the run failed")
	}
}

// An operation written by an earlier run whose handler no longer shows its type is refused; its old schema is not kept,
// or it would point at a component that is gone.
func TestAForgottenSchemaIsNotKept(t *testing.T) {
	doc := document(map[string][]string{"GET /api/v1/nothing": {"200"}})
	op := at(doc, "paths", "/api/v1/nothing", "get").(map[string]any)
	op["x-schema-from"] = "handleNothing"
	at(op, "responses", "200", "content", "application/json").(map[string]any)["schema"] = map[string]any{"$ref": "#/components/schemas/Old"}
	if _, _, err := generate(t, doc); err == nil || !strings.Contains(err.Error(), "GET /api/v1/nothing") {
		t.Fatalf("got %v", err)
	}
}

func TestHandWrittenSchemasStay(t *testing.T) {
	doc := document(map[string][]string{"GET /api/v1/items/{id}": {"200"}, "GET /api/v1/a": {"200"}})
	mine := map[string]any{"type": "object", "properties": map[string]any{"x": map[string]any{"type": "string"}}}
	at(doc, "components", "schemas").(map[string]any)["Item"] = mine
	at(doc, "components", "schemas").(map[string]any)["Gone"] = map[string]any{"type": "object", "x-schema-from": "a type nobody sends now"}
	at(doc, "paths", "/api/v1/a", "get", "responses", "200", "content", "application/json").(map[string]any)["schema"] = mine
	out, _, err := generate(t, doc)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(response(out, "get", "/api/v1/a", "200"), any(mine)) || !reflect.DeepEqual(at(out, "components", "schemas", "Item"), any(mine)) {
		t.Error("a hand-written schema was rewritten")
	}
	same(t, "the Go type gets a name of its own", response(out, "get", "/api/v1/items/{id}", "200"), `{"$ref":"#/components/schemas/FixtureItem"}`)
	if at(out, "components", "schemas", "Gone") != nil {
		t.Error("a generated schema nothing uses is still there")
	}
}

func TestRoutesOfTheFixture(t *testing.T) {
	pkgs, err := load("rampart/hack/openapi-schemas/testdata/fixture")
	if err != nil {
		t.Fatal(err)
	}
	var routes map[string]types.Object = pkgs[0].routes()
	if len(routes) != 9 || routes["GET /healthz"] != nil || routes["GET /api/v1/items"].Name() != "handleList" {
		t.Errorf("%v", routes)
	}
}
