package domain

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
)

// AccessBindingKind is the kind under which ClusterAccessBinding and AccessBinding resources are stored in
// cluster_policy and policy_object (D213). What a resource grants is worked out when it is asked for, so an edit or a
// deletion takes effect at the next request.
const AccessBindingKind = "access_binding"

// The kinds of subject a binding names. A stored binding has them in lower case.
const (
	SubjectUser           = "user"
	SubjectGroup          = "group"
	SubjectServiceAccount = "serviceaccount"
)

const (
	maxBindingSubjects = 500
	maxBindingScopes   = 500
	maxSubjectLength   = 254
	maxGroupLength     = 256
)

// BindingSubject is who a binding is for. A User is named by the subject the identity provider gives (`subject`) or by
// e-mail address (`name`), a Group by its name in the groups claim, a ServiceAccount by the subject of its token.
type BindingSubject struct {
	Kind    string `json:"kind"`
	IdP     string `json:"idp,omitempty"`
	Name    string `json:"name,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// ID is the name the subject is matched by.
func (s BindingSubject) ID() string {
	if s.Subject != "" {
		return s.Subject
	}
	return s.Name
}

// AccessBindingSpec is the spec of an AccessBinding: a role for subjects on the tenant, on parts of the hierarchy, or
// on applications (by slug).
type AccessBindingSpec struct {
	Role     string           `json:"role"`
	Subjects []BindingSubject `json:"subjects"`
	Scope    struct {
		Tenant       bool     `json:"tenant,omitempty"`
		Hierarchy    []string `json:"hierarchy,omitempty"`
		Applications []string `json:"applications,omitempty"`
	} `json:"scope"`
}

// ClusterAccessBindingSpec is the spec of a ClusterAccessBinding: a role on whole tenants.
type ClusterAccessBindingSpec struct {
	Role     string           `json:"role"`
	Subjects []BindingSubject `json:"subjects"`
	Scope    struct {
		AllTenants bool     `json:"allTenants,omitempty"`
		Tenants    []string `json:"tenants,omitempty"` // slugs
	} `json:"scope"`
}

// ParseAccessBindingSpec validates the spec of an AccessBinding.
func ParseAccessBindingSpec(raw []byte) (AccessBindingSpec, error) {
	var s AccessBindingSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("the spec is not valid: %w", err)
	}
	if err := checkBinding(s.Role, s.Subjects); err != nil {
		return s, err
	}
	places := len(s.Scope.Hierarchy) + len(s.Scope.Applications)
	switch {
	case !s.Scope.Tenant && places == 0:
		return s, errors.New("scope names nothing: set tenant, hierarchy or applications")
	case places > maxBindingScopes:
		return s, fmt.Errorf("scope names %d places; the most is %d", places, maxBindingScopes)
	case s.Role == "admin" && places > 0:
		return s, errors.New("admin belongs to the whole tenant: use scope.tenant alone, or the role owner")
	}
	for _, h := range s.Scope.Hierarchy {
		if err := ValidateHierarchyScope(h); err != nil {
			return s, err
		}
	}
	for _, a := range s.Scope.Applications {
		if strings.TrimSpace(a) == "" || a != strings.TrimSpace(a) {
			return s, fmt.Errorf("scope.applications: %q is not the slug of an application", a)
		}
	}
	return s, nil
}

// ParseClusterAccessBindingSpec validates the spec of a ClusterAccessBinding.
func ParseClusterAccessBindingSpec(raw []byte) (ClusterAccessBindingSpec, error) {
	var s ClusterAccessBindingSpec
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, fmt.Errorf("the spec is not valid: %w", err)
	}
	if err := checkBinding(s.Role, s.Subjects); err != nil {
		return s, err
	}
	switch {
	case strings.HasPrefix(s.Role, CustomRolePrefix):
		return s, errors.New("a CustomRole belongs to one tenant: bind it with an AccessBinding there")
	case s.Scope.AllTenants && len(s.Scope.Tenants) > 0:
		return s, errors.New("scope has both allTenants and tenants: set one")
	case !s.Scope.AllTenants && len(s.Scope.Tenants) == 0:
		return s, errors.New("scope names nothing: set allTenants or tenants")
	case len(s.Scope.Tenants) > maxBindingScopes:
		return s, fmt.Errorf("scope names %d tenants; the most is %d", len(s.Scope.Tenants), maxBindingScopes)
	}
	for _, t := range s.Scope.Tenants {
		if strings.TrimSpace(t) == "" || t != strings.TrimSpace(t) {
			return s, fmt.Errorf("scope.tenants: %q is not the slug of a tenant", t)
		}
	}
	return s, nil
}

func checkBinding(role string, subjects []BindingSubject) error {
	if err := ValidateBindingRole(role); err != nil {
		return err
	}
	if len(subjects) == 0 {
		return errors.New("subjects is empty: the binding is for nobody")
	}
	if len(subjects) > maxBindingSubjects {
		return fmt.Errorf("%d subjects; the most is %d (bind a group)", len(subjects), maxBindingSubjects)
	}
	for i, s := range subjects {
		if s.Name != "" && s.Subject != "" {
			return fmt.Errorf("subjects[%d] has both name and subject: set one", i)
		}
		if err := ValidateBindingSubject(strings.ToLower(s.Kind), s.IdP, s.ID()); err != nil {
			return fmt.Errorf("subjects[%d]: %w", i, err)
		}
	}
	return nil
}

// ValidateBindingSubject checks a subject of a stored binding: its kind in lower case, the identity provider that must
// vouch for it (empty: any), and its name.
func ValidateBindingSubject(kind, idp, name string) error {
	limit := maxSubjectLength
	switch kind {
	case SubjectUser, SubjectServiceAccount:
		if strings.ContainsAny(name, " \t\r\n") {
			return errors.New("a person or a token has no spaces in its name")
		}
	case SubjectGroup: // the name of a group may have spaces
		limit = maxGroupLength
		if strings.ContainsAny(name, "\t\r\n") {
			return errors.New("the name of a group is on one line")
		}
	default:
		return fmt.Errorf("unknown kind %q: User, Group or ServiceAccount", kind)
	}
	switch {
	case name == "" || name != strings.TrimSpace(name):
		return errors.New("the name is empty, or starts or ends with a space")
	case len(name) > limit:
		return fmt.Errorf("the name is longer than %d bytes", limit)
	case kind == SubjectServiceAccount && idp != "":
		return errors.New("a ServiceAccount signs in with a token, not through an identity provider: leave idp out")
	case len(idp) > maxSubjectLength || strings.ContainsAny(idp, " \t\r\n"):
		return errors.New("idp is the name of an identity provider")
	}
	return nil
}

var hierarchyScopeRe = regexp.MustCompile(`^[A-Za-z0-9_-]+(\.[A-Za-z0-9_-]+)*$`)

// CanonicalHierarchyPath returns the canonical stored form of a hierarchy path, applying the same
// segment normalization used when HierarchyNode resources are persisted.
func CanonicalHierarchyPath(path string) string {
	parts := strings.Split(path, ".")
	for i, part := range parts {
		parts[i] = slugifySpec(part)
	}
	return strings.Join(parts, ".")
}

// ValidateHierarchyScope checks the path of a hierarchy node, such as fintech.payments.
// Non-canonical spellings (for example dashed slugs when nodes store underscores) are rejected with the canonical form.
func ValidateHierarchyScope(path string) error {
	if len(path) > 1024 || !hierarchyScopeRe.MatchString(path) {
		return fmt.Errorf("%q is not the path of a hierarchy node, such as fintech.payments", path)
	}
	if canonical := CanonicalHierarchyPath(path); canonical != "" && canonical != path {
		return fmt.Errorf("hierarchy path %q is not canonical; use %q", path, canonical)
	}
	return nil
}

// BindingCaller is who asks, as the bindings see them.
type BindingCaller struct {
	Email   string
	Subject string // of a token, or the address of a person
	// IdP is the identity provider of the sign-in, and IdPSubject the person's subject there. Groups are the groups it
	// gave at the sign-in. All are empty for a token.
	IdP        string
	IdPSubject string
	Groups     []string
	// Token says that the caller holds an API token and is no signed-in person.
	Token bool
}

// Is says whether the binding is for the caller. People and tokens are compared without regard to case, as addresses
// are; the name of a group is compared exactly, because two groups may differ in case only.
func (c BindingCaller) Is(b *AccessBinding) bool {
	if b.IdP != "" && b.IdP != c.IdP {
		return false
	}
	is := func(have string) bool { return have != "" && strings.EqualFold(have, b.Subject) }
	switch b.SubjectKind {
	case SubjectGroup:
		return b.Subject != "" && slices.Contains(c.Groups, b.Subject)
	case SubjectServiceAccount:
		return c.Token && is(c.Subject)
	case SubjectUser, "":
		if b.ExactSubject {
			return b.Subject != "" && c.IdPSubject != "" && c.IdPSubject == b.Subject
		}
		return is(c.Email) || is(c.Subject) || (b.Subject != "" && c.IdPSubject != "" && c.IdPSubject == b.Subject)
	}
	return false
}

// StoredAccessBinding is a ClusterAccessBinding or an AccessBinding as stored. Spec is the one in force: the last valid
// one (D41).
type StoredAccessBinding struct {
	Origin    string // cluster | tenant
	Namespace string
	Name      string
	Spec      json.RawMessage
	InForce   bool
	UpdatedAt time.Time
}

// bindingNamespace makes the ids of what resources grant: the same grant has the same id each time it is listed.
var bindingNamespace = uuid.MustParse("5b0f6c1e-6f0e-4d52-9a3c-2d1f0c7a8e21")

// ManagedByResource is AccessBinding.ManagedBy of a grant that comes from a resource.
const ManagedByResource = "k8s"

// GrantsOf turns the resources into what they grant in one tenant, one entry for a subject and a place. app finds an
// application by slug; an application that is not there yet is listed without an id, and the grant holds once it is.
func GrantsOf(stored []StoredAccessBinding, tenantSlug string, app func(slug string) (id uuid.UUID, name string, ok bool)) []AccessBinding {
	var out []AccessBinding
	for _, r := range stored {
		if !r.InForce {
			continue
		}
		var role string
		var subjects []BindingSubject
		var places []AccessBinding
		resource := r.Name
		if r.Origin == "cluster" {
			s, err := ParseClusterAccessBindingSpec(r.Spec)
			if err != nil || (!s.Scope.AllTenants && !slices.Contains(s.Scope.Tenants, tenantSlug)) {
				continue
			}
			role, subjects, places = s.Role, s.Subjects, []AccessBinding{{TenantScope: true}}
		} else {
			resource = r.Namespace + "/" + r.Name
			s, err := ParseAccessBindingSpec(r.Spec)
			if err != nil {
				continue
			}
			role, subjects = s.Role, s.Subjects
			if s.Scope.Tenant {
				places = append(places, AccessBinding{TenantScope: true})
			}
			for _, h := range s.Scope.Hierarchy {
				places = append(places, AccessBinding{HierarchyPath: h})
			}
			for _, slug := range s.Scope.Applications {
				p := AccessBinding{ApplicationName: slug}
				if id, name, ok := app(slug); ok {
					p.ApplicationID, p.ApplicationName = id, name
				}
				p.CreatedBy = slug // only for the id below: the slug, when the application is not there
				places = append(places, p)
			}
		}
		seen := map[uuid.UUID]bool{}
		for _, s := range subjects {
			for _, p := range places {
				b := p
				b.Subject, b.SubjectKind, b.IdP, b.Role = s.ID(), strings.ToLower(s.Kind), s.IdP, role
				b.ExactSubject = b.SubjectKind == SubjectUser && s.Subject != ""
				key, _ := json.Marshal([]string{r.Origin, resource, b.SubjectKind, b.IdP, b.Subject, b.HierarchyPath, p.CreatedBy})
				b.ID = uuid.NewSHA1(bindingNamespace, key)
				b.ManagedBy, b.Resource, b.CreatedBy, b.CreatedAt = ManagedByResource, resource, "resource:"+resource, r.UpdatedAt
				if !seen[b.ID] {
					seen[b.ID] = true
					out = append(out, b)
				}
			}
		}
	}
	return out
}
