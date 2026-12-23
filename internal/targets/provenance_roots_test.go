package targets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// D194: the roots of trust are read at start; a file that is set but unusable stops the server.
func TestLoadProvenanceVerifier(t *testing.T) {
	v, err := loadProvenanceVerifier("../provenance/testdata/trusted_root.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(v.Issuers(), ","); got != "GitHub, Inc.,sigstore.dev" {
		t.Fatalf("issuers: %s", got)
	}
	dir := t.TempDir()
	empty := filepath.Join(dir, "empty.jsonl")
	junk := filepath.Join(dir, "junk.jsonl")
	_ = os.WriteFile(empty, nil, 0o600)
	_ = os.WriteFile(junk, []byte("{not json\n"), 0o600)
	for path, want := range map[string]string{
		filepath.Join(dir, "missing.jsonl"): "reading trusted roots",
		empty:                               "none",
		junk:                                "line 1",
		dir:                                 "reading trusted roots",
	} {
		if _, err := loadProvenanceVerifier(path); err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "provenance") {
			t.Errorf("%s: %v", path, err)
		}
	}
}
