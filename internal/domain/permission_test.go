package domain_test

import (
	"encoding/json"
	"strings"
	"testing"

	"rampart/internal/domain"
)

// D234: what each built-in role allows. The table is written out, so a change of a role is a change of this test.
func TestPermissions_OfTheBuiltinRoles(t *testing.T) {
	triager := []string{"read", "findings.triage", "acceptances.request", "reports.upload", "analysis.run"}
	maintainer := append(append([]string{}, triager...), "acceptances.decide", "groups.manage", "closes.decide", "reports.download", "compliance.attest", "applications.edit", "applications.create")
	owner := append(append([]string{}, maintainer...), "access.manage")
	for role, want := range map[string][]string{
		"":           {},
		"nobody":     {},
		"ingest":     {"reports.upload"},
		"viewer":     {"read"},
		"triager":    triager,
		"maintainer": maintainer,
		"owner":      owner,
		"admin":      append(append([]string{}, owner...), "audit.read", "settings.edit", "integrations.manage", "feeds.sync", "administer"),
	} {
		if got := strings.Join(domain.PermissionsOfRole(role).Names(), " "); got != strings.Join(want, " ") {
			t.Errorf("%q allows %q, want %q", role, got, strings.Join(want, " "))
		}
	}
	if domain.PermissionsOfRole("admin").Has(0) {
		t.Error("a check that names no permission passed")
	}
	seen := map[domain.Permissions]bool{}
	for _, p := range domain.PermissionCatalogue() {
		if seen[p.Permission] || p.Description == "" || p.Permission.NeededRole() != p.From {
			t.Errorf("%s: used twice, without a description, or its lowest role is not %s", p.Name, p.From)
		}
		seen[p.Permission] = true
	}
}

func TestParseCustomRoleSpec(t *testing.T) {
	for spec, want := range map[string]string{
		`{"permissions":["audit.read"]}`:                                 "read audit.read",
		`{"extends":"triager","permissions":["acceptances.decide"]}`:     "read findings.triage acceptances.request reports.upload analysis.run acceptances.decide",
		`{"extends":"viewer","permissions":["feeds.sync","feeds.sync"]}`: "read feeds.sync",
	} {
		s, err := domain.ParseCustomRoleSpec([]byte(spec))
		if err != nil || strings.Join(s.Set().Names(), " ") != want {
			t.Errorf("%s: %q %v", spec, s.Set(), err)
		}
	}
	for spec, says := range map[string]string{
		`{`:                               "not valid",
		`{}`:                              "permissions is empty",
		`{"permissions":["audit.write"]}`: `no permission "audit.write"`,
		`{"permissions":["read"]}`:        "reads the tenant already",
		`{"permissions":["audit.read","administer"]}`:                                     `permissions[1]: "administer" stays with the role admin`,
		`{"extends":"admin","permissions":["audit.read"]}`:                                "already has every permission",
		`{"extends":"root","permissions":["audit.read"]}`:                                 `unknown role "root"`,
		`{"extends":"ingest","permissions":["audit.read"]}`:                               "unknown role",
		`{"extends":"maintainer","permissions":["findings.triage"]}`:                      "adds nothing",
		`{"displayName":"` + strings.Repeat("x", 101) + `","permissions":["audit.read"]}`: "at most 100",
	} {
		if _, err := domain.ParseCustomRoleSpec([]byte(spec)); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v, want %q", spec, err, says)
		}
	}
}

// A binding that names a role nobody can point at gives nothing, and says why.
func TestCustomRoles_Resolve(t *testing.T) {
	spec := json.RawMessage(`{"extends":"triager","permissions":["audit.read"]}`)
	roles := domain.CustomRolesOf([]domain.StoredCustomRole{
		{Namespace: "a", Name: "auditor", Spec: spec},
		{Namespace: "a", Name: "double", Spec: spec}, {Namespace: "b", Name: "double", Spec: spec},
		{Namespace: "a", Name: "broken", Spec: json.RawMessage(`{"permissions":["gone"]}`)},
	})
	b := domain.AccessBinding{Role: "custom:auditor"}
	b.Resolve(roles)
	if b.BaseRole() != "triager" || !b.Permissions.Has(domain.PermReadAudit|domain.PermTriage) || b.Permissions.Has(domain.PermAttest) || b.Problem != "" {
		t.Errorf("%+v", b)
	}
	for role, says := range map[string]string{"custom:double": "two CustomRoles", "custom:broken": "no CustomRole", "custom:gone": "no CustomRole"} {
		b := domain.AccessBinding{Role: role}
		if b.Resolve(roles); b.BaseRole() != "" || b.Permissions != 0 || !strings.Contains(b.Problem, says) {
			t.Errorf("%s: %+v", role, b)
		}
	}
	b = domain.AccessBinding{Role: "owner"}
	if b.Resolve(nil); b.BaseRole() != "owner" || b.Extends != "" || !b.Permissions.Has(domain.PermManageAccess) {
		t.Errorf("a built-in role: %+v", b)
	}
}
