package domain_test

import (
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"rampart/internal/domain"
)

// crdSpecSchema is the openAPIV3Schema of spec in deploy/crds/connector.yaml.
func crdSpecSchema(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile("../../deploy/crds/connector.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema map[string]any `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &crd); err != nil || len(crd.Spec.Versions) == 0 {
		t.Fatalf("connector CRD: %v", err)
	}
	props, _ := crd.Spec.Versions[0].Schema.OpenAPIV3Schema["properties"].(map[string]any)
	spec, _ := props["spec"].(map[string]any)
	if spec == nil {
		t.Fatal("the CRD has no spec schema")
	}
	return spec
}

// missingInCRD lists the paths the Go schema has and the CRD would prune: a field the CRD does not declare under an
// object that does not preserve unknown fields is dropped by the API server before Rampart reads it.
func missingInCRD(goSchema, crd map[string]any, path string, out *[]string) {
	if crd["x-kubernetes-preserve-unknown-fields"] == true {
		return
	}
	if items, ok := goSchema["items"].(map[string]any); ok {
		if ci, ok := crd["items"].(map[string]any); ok {
			missingInCRD(items, ci, path+"[]", out)
		}
		return
	}
	if ap, ok := goSchema["additionalProperties"].(map[string]any); ok {
		if ca, ok := crd["additionalProperties"].(map[string]any); ok {
			missingInCRD(ap, ca, path+".*", out)
		} else if crd["additionalProperties"] == nil {
			*out = append(*out, path+".* (a map in Go, not in the CRD)")
		}
		return
	}
	gp, _ := goSchema["properties"].(map[string]any)
	cp, _ := crd["properties"].(map[string]any)
	for name, sub := range gp {
		c, ok := cp[name].(map[string]any)
		if !ok {
			*out = append(*out, path+"."+name)
			continue
		}
		if gs, ok := sub.(map[string]any); ok {
			if e, ok := gs["enum"].([]string); ok {
				if ce, _ := c["enum"].([]any); len(ce) != len(e) {
					*out = append(*out, path+"."+name+" (enum differs from the Go tag)")
				} else {
					for i := range e {
						if ce[i] != e[i] {
							*out = append(*out, path+"."+name+" (enum differs from the Go tag)")
							break
						}
					}
				}
			}
			missingInCRD(gs, c, path+"."+name, out)
		}
	}
}

// D190: every field the catalogue's form can write is declared in the Connector CRD, so the API server keeps it.
// email.smtp.tlsMode was missing: the server pruned it, and "implicit" on port 587 became STARTTLS without a word.
func TestCRDDeclaresEveryConfigField(t *testing.T) {
	spec := crdSpecSchema(t)
	props, _ := spec["properties"].(map[string]any)
	var missing []string
	for _, e := range domain.ConnectorCatalogue() {
		block, ok := props[e.ConfigKey].(map[string]any)
		if !ok {
			missing = append(missing, "spec."+e.ConfigKey+" (the whole block)")
			continue
		}
		missingInCRD(e.ConfigSchema, block, "spec."+e.ConfigKey, &missing)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("the Connector CRD would prune these fields:\n  %s", strings.Join(missing, "\n  "))
	}
}

// D249: every field of a connector is in the CRD, not only the block of its type. spec.routing was not: the API server
// dropped it without a word, so a connector told to send only critical findings sent all of them.
func TestCRDDeclaresTheWholeConnectorSpec(t *testing.T) {
	crd := crdSpecSchema(t)
	var missing []string
	missingInCRD(domain.JSONSchemaOf(reflect.TypeFor[domain.ConnectorSpec]()), crd, "spec", &missing)
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Errorf("the Connector CRD would prune these fields:\n  %s", strings.Join(missing, "\n  "))
	}
	routing := crd["properties"].(map[string]any)["routing"].(map[string]any)["properties"].(map[string]any)
	events := routing["events"].(map[string]any)["items"].(map[string]any)["enum"].([]any)
	got := make([]string, 0, len(events))
	for _, e := range events {
		got = append(got, e.(string))
	}
	if !reflect.DeepEqual(got, domain.ConnectorEvents) {
		t.Errorf("the events of the CRD are %v, the server's are %v", got, domain.ConnectorEvents)
	}
}

// The check itself finds a missing field, a missing nested field and a differing enum; and stops at an object that
// preserves unknown fields.
func TestMissingInCRDFindsDrift(t *testing.T) {
	goSchema := map[string]any{"properties": map[string]any{
		"a":    map[string]any{"type": "string"},
		"mode": map[string]any{"type": "string", "enum": []string{"x", "y"}},
		"n":    map[string]any{"properties": map[string]any{"deep": map[string]any{"type": "string"}}},
		"open": map[string]any{"properties": map[string]any{"anything": map[string]any{"type": "string"}}},
	}}
	crd := map[string]any{"properties": map[string]any{
		"mode": map[string]any{"type": "string", "enum": []any{"x"}},
		"n":    map[string]any{"properties": map[string]any{}},
		"open": map[string]any{"type": "object", "x-kubernetes-preserve-unknown-fields": true},
	}}
	var got []string
	missingInCRD(goSchema, crd, "s", &got)
	sort.Strings(got)
	want := []string{"s.a", "s.mode (enum differs from the Go tag)", "s.n.deep"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
