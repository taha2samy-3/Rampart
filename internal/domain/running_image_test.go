package domain

import (
	"strings"
	"testing"
)

func TestManifestDigest(t *testing.T) {
	hex := "sha256:" + strings.Repeat("ab", 32)
	for id, want := range map[string]string{
		"docker.io/library/nginx@" + hex:             hex,
		"docker-pullable://registry:5000/a/b@" + hex: hex,
		" ghcr.io/acme/shop@" + hex + "\n":           hex,
		hex:                                          "", // of the configuration, which nobody else knows
		"docker://" + hex:                            "",
		"ghcr.io/acme/shop:1.2":                      "",
		"ghcr.io/acme/shop@sha256:abc":               "",
		"ghcr.io/acme/shop@" + strings.ToUpper(hex):  "",
		"ghcr.io/acme/shop@" + hex + "/../x":         "",
		"":                                           "",
	} {
		if got := ManifestDigest(id); got != want {
			t.Errorf("%q: %q", id, got)
		}
	}
}

// A source has to read something, and may read only the pods.
func TestClusterScanSource_RunningImages(t *testing.T) {
	sp, err := ParseClusterScanSourceSpec([]byte(`{"cluster":"prod","runningImages":true}`))
	if err != nil || !sp.RunningImages {
		t.Fatalf("%+v %v", sp, err)
	}
	for _, spec := range []string{`{"cluster":"prod"}`, `{"cluster":"prod","runningImages":false}`, `{"cluster":"prod","reports":[]}`} {
		if _, err := ParseClusterScanSourceSpec([]byte(spec)); err == nil || !strings.Contains(err.Error(), "runningImages") {
			t.Errorf("%s: %v", spec, err)
		}
	}
}
