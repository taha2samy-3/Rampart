package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Permissions is a set of the things a role allows (D234). A built-in role is such a set, and a CustomRole adds to one.
// Every check in the server asks for a permission, never for a role.
type Permissions uint32

const (
	// PermRead is reading the tenant. Every role has it except ingest, so it is not offered in a CustomRole.
	PermRead Permissions = 1 << iota
	PermTriage
	PermRequestAcceptance
	PermUpload
	PermAnalyze
	PermDecideAcceptance
	PermManageGroups
	PermDecideClose
	PermReadReport
	PermAttest
	PermEditApplication
	PermCreateApplication
	PermManageAccess
	PermReadAudit
	PermEditSettings
	PermManageIntegrations
	PermSyncFeeds
	// PermAdminister is what stays with the administrator: giving a role on the whole tenant, and groups that belong to no
	// application. A role that could give roles on the tenant would be an administrator, so it is not offered either.
	PermAdminister
)

// PermissionInfo describes one permission.
type PermissionInfo struct {
	Permission Permissions `json:"-"`
	Name       string      `json:"name"`
	// Description says what it allows, for a person who puts a role together.
	Description string `json:"description"`
	// From is the lowest built-in role that has it.
	From string `json:"from"`
	// TenantWide says that it only means something for the whole tenant: a binding on one application gives nothing with it.
	TenantWide bool `json:"tenant_wide"`
	// Grantable says that a CustomRole may name it.
	Grantable bool `json:"-"`
}

var permissionCatalogue = []PermissionInfo{
	{PermRead, "read", "Read everything in the tenant", "viewer", true, false},
	{PermTriage, "findings.triage", "Change the state, severity and owner of a finding, comment, and import VEX decisions", "triager", false, true},
	{PermRequestAcceptance, "acceptances.request", "Ask for a risk acceptance and attach its proof", "triager", false, true},
	{PermUpload, "reports.upload", "Upload reports and SBOMs", "triager", false, true},
	{PermAnalyze, "analysis.run", "Ask for a new analysis of an application or a vulnerability", "triager", false, true},
	{PermDecideAcceptance, "acceptances.decide", "Approve, reject and revoke risk acceptances", "maintainer", false, true},
	{PermManageGroups, "groups.manage", "Create and delete groups of findings, and open a ticket for one", "maintainer", false, true},
	{PermDecideClose, "closes.decide", "Confirm or discard a mass close that is held back", "maintainer", false, true},
	{PermReadReport, "reports.download", "Download the raw report of a run", "maintainer", false, true},
	{PermAttest, "compliance.attest", "Attest a control that is checked by hand", "maintainer", false, true},
	{PermEditApplication, "applications.edit", "Change what an application says about itself: its context, code owners, catalog file and provenance", "maintainer", false, true},
	{PermCreateApplication, "applications.create", "Create an application with an upload", "maintainer", true, true},
	{PermManageAccess, "access.manage", "Give and take away roles, up to what one holds", "owner", false, true},
	{PermReadAudit, "audit.read", "Read and download the audit log", "admin", true, true},
	{PermEditSettings, "settings.edit", "Change the workflow settings of the tenant", "admin", true, true},
	{PermManageIntegrations, "integrations.manage", "Test analyzers and trackers, see the identity providers, and retry tickets and failed jobs", "admin", true, true},
	{PermSyncFeeds, "feeds.sync", "Start a synchronisation of the feeds or a scheduled task, for every tenant", "admin", true, true},
	{PermAdminister, "administer", "Give roles on the whole tenant", "admin", true, false},
}

// PermissionCatalogue lists every permission, from the most common to the most powerful.
func PermissionCatalogue() []PermissionInfo { return slices.Clone(permissionCatalogue) }

// BuiltinRoles are the roles that are always there, from the least to the most.
var BuiltinRoles = []string{"viewer", "triager", "maintainer", "owner", "admin"}

var builtinPermissions = func() map[string]Permissions {
	out := map[string]Permissions{"ingest": PermUpload} // a CI token hands over reports and reads nothing (D22, D80)
	for _, p := range permissionCatalogue {
		for _, role := range BuiltinRoles[slices.Index(BuiltinRoles, p.From):] {
			out[role] |= p.Permission
		}
	}
	return out
}()

// PermissionsOfRole is what a built-in role allows; nothing for a name that is not one.
func PermissionsOfRole(role string) Permissions { return builtinPermissions[role] }

// Has says whether every permission of p is in the set. The empty set is in none: a check that names nothing is a mistake.
func (s Permissions) Has(p Permissions) bool { return p != 0 && s&p == p }

// Names lists the permissions of the set in the order of the catalogue.
func (s Permissions) Names() []string {
	out := []string{}
	for _, p := range permissionCatalogue {
		if s.Has(p.Permission) {
			out = append(out, p.Name)
		}
	}
	return out
}

func (s Permissions) String() string { return strings.Join(s.Names(), ", ") }

// NeededRole names the lowest built-in role with a permission, for an answer that says what is missing.
func (s Permissions) NeededRole() string {
	for _, role := range BuiltinRoles {
		if builtinPermissions[role].Has(s) {
			return role
		}
	}
	return "admin"
}

// CustomRoleKind is the policy kind of CustomRole resources (docs/04, D234).
const CustomRoleKind = "custom_role"

// CustomRolePrefix is how a binding names a CustomRole: "custom:auditor".
const CustomRolePrefix = "custom:"

// CustomRoleSpec is the spec of a CustomRole: a built-in role and what is added to it. It only adds, as the bindings do
// (D48), so nobody has to work out what a role takes away.
type CustomRoleSpec struct {
	DisplayName string   `json:"displayName,omitempty"`
	Description string   `json:"description,omitempty"`
	Extends     string   `json:"extends,omitempty"`
	Permissions []string `json:"permissions"`
}

// Base is the built-in role the role extends.
func (s CustomRoleSpec) Base() string {
	if s.Extends == "" {
		return "viewer"
	}
	return s.Extends
}

// Set is everything the role allows.
func (s CustomRoleSpec) Set() Permissions {
	set := PermissionsOfRole(s.Base())
	for _, p := range permissionCatalogue {
		if p.Grantable && slices.Contains(s.Permissions, p.Name) {
			set |= p.Permission
		}
	}
	return set
}

// ParseCustomRoleSpec reads and checks the spec of a CustomRole. A name that is no permission is refused: a role that
// silently gave less than it says would be found out by the person it was made for.
func ParseCustomRoleSpec(raw []byte) (CustomRoleSpec, error) {
	var s CustomRoleSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("the spec is not valid: %w", err)
	}
	switch s.Extends {
	case "", "viewer", "triager", "maintainer", "owner":
	case "admin":
		return s, errors.New("extends: an administrator already has every permission")
	default:
		return s, fmt.Errorf("extends: unknown role %q; the roles are viewer, triager, maintainer and owner", s.Extends)
	}
	if len(s.DisplayName) > 100 || len(s.Description) > 500 {
		return s, errors.New("displayName is at most 100 bytes and description at most 500")
	}
	if len(s.Permissions) == 0 {
		return s, errors.New("permissions is empty: the role adds nothing to the one it extends")
	}
	for i, name := range s.Permissions {
		p := slices.IndexFunc(permissionCatalogue, func(p PermissionInfo) bool { return p.Name == name })
		switch {
		case p < 0:
			return s, fmt.Errorf("permissions[%d]: there is no permission %q", i, name)
		case !permissionCatalogue[p].Grantable && name == "read":
			return s, fmt.Errorf("permissions[%d]: every role reads the tenant already", i)
		case !permissionCatalogue[p].Grantable:
			return s, fmt.Errorf("permissions[%d]: %q stays with the role admin", i, name)
		}
	}
	if s.Set() == PermissionsOfRole(s.Base()) {
		return s, fmt.Errorf("the role adds nothing: %s has these permissions already", s.Base())
	}
	return s, nil
}

// StoredCustomRole is a CustomRole of a tenant, with the spec that is in force.
type StoredCustomRole struct {
	Namespace string
	Name      string
	Spec      json.RawMessage
}

// CustomRoles are the roles of a tenant by name. Two namespaces of one tenant may each have a CustomRole of one name; a
// binding says only the name, so such a role gives nothing until one of the two is renamed.
type CustomRoles map[string]struct {
	Spec  CustomRoleSpec
	Twice bool
}

// CustomRolesOf reads the roles of a tenant. One that does not parse was accepted by another version, and is left out.
func CustomRolesOf(stored []StoredCustomRole) CustomRoles {
	out := CustomRoles{}
	for _, r := range stored {
		spec, err := ParseCustomRoleSpec(r.Spec)
		if err != nil {
			continue
		}
		have, twice := out[r.Name]
		have.Spec, have.Twice = spec, twice
		out[r.Name] = have
	}
	return out
}

// Resolve finds what a role named by a binding allows: the built-in role it is or extends, its permissions, and, when it
// gives nothing, why.
func (c CustomRoles) Resolve(role string) (base string, set Permissions, problem string) {
	name, custom := strings.CutPrefix(role, CustomRolePrefix)
	if !custom {
		return role, PermissionsOfRole(role), ""
	}
	r, ok := c[name]
	switch {
	case !ok:
		return "", 0, fmt.Sprintf("there is no CustomRole %q in this tenant", name)
	case r.Twice:
		return "", 0, fmt.Sprintf("two CustomRoles of this tenant are named %q: rename one", name)
	}
	return r.Spec.Base(), r.Spec.Set(), ""
}

var customRoleRe = regexp.MustCompile(`^custom:[a-z0-9]([-a-z0-9.]*[a-z0-9])?$`)

// ValidateBindingRole checks how a binding names its role: a built-in one, or custom:<name>.
func ValidateBindingRole(role string) error {
	switch {
	case slices.Contains(BuiltinRoles, role):
		return nil
	case strings.HasPrefix(role, CustomRolePrefix):
		if len(role) > 253+len(CustomRolePrefix) || !customRoleRe.MatchString(role) {
			return fmt.Errorf("%q is not custom:<the name of a CustomRole>", role)
		}
		return nil
	}
	return fmt.Errorf("unknown role %q; the roles are %s, and custom:<name> for a CustomRole", role, strings.Join(BuiltinRoles, ", "))
}
