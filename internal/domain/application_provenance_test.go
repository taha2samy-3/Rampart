package domain_test

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/google/uuid"
	"sigs.k8s.io/yaml"

	"rampart/internal/domain"
)

var (
	goodSigners = []string{
		"github.com/acme/build/.github/workflows/build.yml",
		"https://github.com/acme/build/.github/workflows/build.yaml",
		"github.com/acme/build/.github/workflows/build.yml@refs/tags/v1.2.0",
		"github.com/acme/build/.github/workflows/build.yml@refs/heads/release/2026",
		"github.com/Acme_Org/build.tools/.github/workflows/go-build.yml",
	}
	badSigners = []string{
		"",
		"acme/build/.github/workflows/build.yml",
		"gitlab.com/acme/build/.github/workflows/build.yml",
		"github.com/acme/build/.github/workflows/*.yml",
		"github.com/acme/build/.github/workflows/build.yml@main",
		"github.com/acme/build/.github/workflows/build.yml@refs/pull/1/merge",
		"github.com/acme/build/.github/workflows/build.json",
		"github.com/acme/build/ci/build.yml",
		"github.com/acme/build/.github/workflows/sub/build.yml",
		"http://github.com/acme/build/.github/workflows/build.yml",
		"github.com/acme/build/.github/workflows/build.yml ",
	}
)

// G3, D194: the signer workflows of an Application resource are checked, normalised and kept on the application.
func TestApplicationProvenanceSigners(t *testing.T) {
	spec := domain.ApplicationSpec{DisplayName: "Shop", Provenance: &domain.ProvenanceSpec{SignerWorkflows: []string{
		" https://github.com/acme/build/.github/workflows/build.yml ",
		"github.com/acme/build/.github/workflows/release.yml@refs/tags/v2",
	}}}
	app, err := spec.ToApplication(uuid.New(), uuid.New(), "shop")
	if err != nil {
		t.Fatal(err)
	}
	want := "github.com/acme/build/.github/workflows/build.yml,github.com/acme/build/.github/workflows/release.yml@refs/tags/v2"
	if got := strings.Join(app.ProvenanceSigners, ","); got != want {
		t.Fatalf("got %s", got)
	}
	if app, _ := (domain.ApplicationSpec{DisplayName: "Shop"}).ToApplication(uuid.New(), uuid.New(), "shop"); app.ProvenanceSigners != nil {
		t.Fatalf("none given: %v", app.ProvenanceSigners)
	}
	for _, s := range goodSigners[:4] {
		if _, err := domain.NormalSignerWorkflows([]string{s}); err != nil {
			t.Errorf("%q: %v", s, err)
		}
	}
	for _, s := range append(badSigners[:len(badSigners)-1], "github.com/acme/../.github/workflows/build.yml", "github.com/acme/build/.github/workflows/b.yml@refs/heads/../x") {
		spec := domain.ApplicationSpec{DisplayName: "Shop", Provenance: &domain.ProvenanceSpec{SignerWorkflows: []string{s}}}
		if _, err := spec.ToApplication(uuid.New(), uuid.New(), "shop"); err == nil || !strings.Contains(err.Error(), "provenance.signerWorkflows") {
			t.Errorf("%q: %v", s, err)
		}
	}
	many := make([]string, domain.MaxSignerWorkflows+1)
	for i := range many {
		many[i] = "github.com/acme/build/.github/workflows/build.yml"
	}
	if _, err := domain.NormalSignerWorkflows(many); err == nil || !strings.Contains(err.Error(), "at most 20") {
		t.Fatalf("21: %v", err)
	}
	if _, err := domain.NormalSignerWorkflows(many[:20]); err != nil {
		t.Fatalf("20: %v", err)
	}
}

// The Application CRD refuses what the server refuses, so a resource is not accepted by Kubernetes and then dropped.
func TestApplicationCRDSignerPatternAgrees(t *testing.T) {
	raw, err := os.ReadFile("../../deploy/crds/application.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var crd struct {
		Spec struct {
			Versions []struct {
				Schema struct {
					OpenAPIV3Schema struct {
						Properties struct {
							Spec struct {
								Properties map[string]struct {
									Properties map[string]struct {
										MaxItems int `json:"maxItems"`
										Items    struct {
											Pattern string `json:"pattern"`
										} `json:"items"`
									} `json:"properties"`
								} `json:"properties"`
							} `json:"spec"`
						} `json:"properties"`
					} `json:"openAPIV3Schema"`
				} `json:"schema"`
			} `json:"versions"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(raw, &crd); err != nil {
		t.Fatal(err)
	}
	sw := crd.Spec.Versions[0].Schema.OpenAPIV3Schema.Properties.Spec.Properties["provenance"].Properties["signerWorkflows"]
	if sw.MaxItems != domain.MaxSignerWorkflows || sw.Items.Pattern == "" {
		t.Fatalf("CRD: %+v", sw)
	}
	re := regexp.MustCompile(sw.Items.Pattern)
	for _, s := range goodSigners {
		if !re.MatchString(s) {
			t.Errorf("the CRD refuses %q, which the server takes", s)
		}
	}
	for _, s := range badSigners {
		if re.MatchString(s) {
			t.Errorf("the CRD takes %q, which the server refuses", s)
		}
	}
}
