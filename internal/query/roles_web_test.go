package query

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"rampart/internal/domain"
)

// webRoles is what the tests and the development server of the web app take for the roles, so that a screen is never tried
// against permissions the server does not have. RAMPART_UPDATE_FIXTURES=1 writes it again.
const webRoles = "../../web/src/test/roles.json"

func TestWebRolesAreTheServersRoles(t *testing.T) {
	items := make([]RoleItem, 0, len(domain.BuiltinRoles))
	for _, role := range domain.BuiltinRoles {
		items = append(items, RoleItem{Role: role, Permissions: domain.PermissionsOfRole(role).Names()})
	}
	var want bytes.Buffer
	enc := json.NewEncoder(&want)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(map[string]any{"items": items, "permissions": domain.PermissionCatalogue()}); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("RAMPART_UPDATE_FIXTURES") != "" {
		if err := os.WriteFile(webRoles, want.Bytes(), 0o644); err != nil { //nolint:gosec // a fixture in the repository
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(webRoles)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("%s is not what the server gives: run this test with RAMPART_UPDATE_FIXTURES=1", webRoles)
	}
}
