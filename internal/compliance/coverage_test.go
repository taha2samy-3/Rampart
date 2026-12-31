package compliance

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

type packages struct {
	domain.IntegrationPackages
	list []domain.IntegrationPackageRecord
	err  error
}

func (p packages) ListIntegrationPackages(context.Context, uuid.UUID) ([]domain.IntegrationPackageRecord, error) {
	return p.list, p.err
}

// A parser package says what its tool looks for, also for a run that found nothing.
func TestDeclaredCategories(t *testing.T) {
	pkg := func(name, kind, spec, err string) domain.IntegrationPackageRecord {
		return domain.IntegrationPackageRecord{Name: name, Kind: kind, Spec: json.RawMessage(spec), Error: err}
	}
	shared := make([]string, 1, 4) // room at the end: adding to it in place would write into the caller's list
	shared[0] = "sast"
	found := map[string][]string{"acme": shared, "other": {"dast"}}
	got := DeclaredCategories(context.Background(), packages{list: []domain.IntegrationPackageRecord{
		pkg("acme-parser", "parser", `{"family":"acme","category":"sca"}`, ""),
		pkg("again", "parser", `{"family":"acme","category":"sca"}`, ""),
		pkg("nameless", "parser", `{"category":"iac"}`, ""),
		pkg("broken", "parser", `{"family":"broken","category":"sca"}`, "does not compile"),
		pkg("tracker", "tracker", `{"family":"tracker","category":"sca"}`, ""),
		pkg("silent", "parser", `{"family":"silent"}`, ""),
		pkg("junk", "parser", `[`, ""),
	}}, uuid.New(), found)
	want := map[string][]string{"acme": {"sast", "sca"}, "other": {"dast"}, "mapping:acme-parser": {"sca"}, "mapping:again": {"sca"}, "mapping:nameless": {"iac"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v\nnot\n%v", got, want)
	}
	if !slices.Equal(found["acme"], []string{"sast"}) || shared[:2][1] != "" || len(found) != 2 {
		t.Errorf("the lists of the caller changed: %v, %q", found, shared[:2])
	}
	for name, st := range map[string]any{"a store without packages": struct{}{}, "one that fails": packages{err: errors.New("no")}, "nothing": nil} {
		if got := DeclaredCategories(context.Background(), st, uuid.New(), found); !reflect.DeepEqual(got, found) {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestUntested(t *testing.T) {
	declared := map[string][]string{"acme": {"sast"}}
	for _, c := range []struct {
		asset    domain.AssetType
		families []string
		missing  []string
		ok       bool
	}{
		{domain.AssetRepository, nil, []string{"sast", "sca", "secret"}, false},
		{domain.AssetRepository, []string{"acme", "gitleaks"}, []string{"sca"}, false},
		{domain.AssetRepository, []string{"semgrep", "cluster:trivy"}, nil, true},
		{domain.AssetImage, []string{"gitleaks"}, []string{"container"}, false},
		{domain.AssetImage, []string{"cyclonedx"}, nil, true}, // the packages of an image are what a scan of it reads
		{domain.AssetURL, []string{"trivy"}, []string{"dast"}, false},
		{domain.AssetURL, []string{"zap"}, nil, true},
		{domain.AssetCloudResource, []string{"kube-bench"}, nil, true},
		{domain.AssetWorkload, nil, nil, false},
		{domain.AssetWorkload, []string{"nobody-knows-it"}, nil, true},
		{"new-type", nil, nil, false},
	} {
		if got, ok := Untested(c.asset, c.families, declared); ok != c.ok || !slices.Equal(got, c.missing) {
			t.Errorf("%s with %v lacks %v, %v", c.asset, c.families, got, ok)
		}
	}
}
