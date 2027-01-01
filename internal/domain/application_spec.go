package domain

import (
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/google/uuid"
)

// ApplicationSpec is the spec of an Application resource (docs/04), shared by the operator and `rampart apply`
// so both turn the same YAML into the same row (D3, D55).
type ApplicationSpec struct {
	DisplayName          string            `json:"displayName"`
	BusinessCriticality  string            `json:"businessCriticality,omitempty"`
	InternetFacing       bool              `json:"internetFacing,omitempty"`
	Owners               []string          `json:"owners,omitempty"`
	Team                 string            `json:"team,omitempty"`
	OnCall               string            `json:"onCall,omitempty"`
	Labels               map[string]string `json:"labels,omitempty"`
	DataClassification   []string          `json:"dataClassification,omitempty"`
	CompensatingControls []string          `json:"compensatingControls,omitempty"`
	// ComplianceScope names the compliance scopes the application is in (for example pci, sox): a framework with
	// appliesTo.complianceScope reads only the applications that list it (docs/16 D102).
	ComplianceScope []string  `json:"complianceScope,omitempty"`
	Lifecycle       string    `json:"lifecycle,omitempty"`
	Hierarchy       []string  `json:"hierarchy,omitempty"`
	Selectors       Selectors `json:"selectors,omitempty"`
	// Type is what kind of thing the application is (D140). "repo" is built: it names one branch of one repository, with
	// Repository and Branch. "machine" is one host, with Machine (D207). Empty is a repository-wide application, as
	// before, and takes none of them.
	Type       string `json:"type,omitempty"`
	Repository string `json:"repository,omitempty"`
	Branch     string `json:"branch,omitempty"`
	// Machine names the host of a "machine" application.
	Machine *MachineSpec `json:"machine,omitempty"`
	// Releases names the tags of Repository that are releases of this application (D173); type repo only.
	Releases    *ReleaseSpec   `json:"releases,omitempty"`
	Environment string         `json:"environment,omitempty"`
	Attributes  map[string]any `json:"attributes,omitempty"`
	// Provenance says what the application's build provenance is checked against (G3, D194).
	Provenance *ProvenanceSpec `json:"provenance,omitempty"`
}

// MachineSpec names one machine: a server, a VM, a node.
type MachineSpec struct {
	Hostname string `json:"hostname"`
}

// ProvenanceSpec lists the reusable workflows the owner trusts to build the application in isolation. A build signed
// by one of them on a GitHub-hosted runner is SLSA Build L3 (D194).
type ProvenanceSpec struct {
	SignerWorkflows []string `json:"signerWorkflows,omitempty"`
}

// MaxSignerWorkflows bounds ProvenanceSpec.SignerWorkflows; the CRD says the same.
const MaxSignerWorkflows = 20

// SignerWorkflowRe is a signer workflow: "github.com/<owner>/<repo>/.github/workflows/<file>.yml", optionally pinned
// to a branch or a tag with "@refs/heads/<branch>" or "@refs/tags/<tag>". An "https://" prefix is allowed and dropped.
var SignerWorkflowRe = regexp.MustCompile(`^github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml(@refs/(heads|tags)/[A-Za-z0-9_./-]+)?$`)

// NormalSignerWorkflows checks a signer workflow list and returns it without the "https://" prefix and spaces.
func NormalSignerWorkflows(in []string) ([]string, error) {
	if len(in) > MaxSignerWorkflows {
		return nil, fmt.Errorf("provenance.signerWorkflows: at most %d, not %d", MaxSignerWorkflows, len(in))
	}
	var out []string
	for _, w := range in {
		t := strings.TrimPrefix(strings.TrimSpace(w), "https://")
		if !SignerWorkflowRe.MatchString(t) || strings.Contains(t, "..") {
			return nil, fmt.Errorf(`provenance.signerWorkflows: %q must be "github.com/<owner>/<repo>/.github/workflows/<file>.yml", optionally with "@refs/heads/<branch>" or "@refs/tags/<tag>"`, w)
		}
		out = append(out, t)
	}
	return out, nil
}

// ApplicationTypes are the types an Application resource may name today.
var ApplicationTypes = []string{"repo", "machine"}

// Environments are the values of an application's environment (D140). It has no default: an application that does not
// say is not described, and the score gives it no environment points.
var Environments = []string{"production", "staging", "test", "development"}

// identity is what an application is and where it runs, checked and normalised.
type identity struct{ typ, repository, branch, hostname, environment string }

// validateIdentity checks type, the fields that name each type, and environment together.
func (s ApplicationSpec) validateIdentity() (identity, error) {
	id, err := s.validateType()
	if err != nil {
		return identity{}, err
	}
	id.environment = strings.ToLower(strings.TrimSpace(s.Environment))
	if id.environment != "" && !slices.Contains(Environments, id.environment) {
		return identity{}, fmt.Errorf("environment %q is not one of %s", s.Environment, strings.Join(Environments, ", "))
	}
	return id, nil
}

func (s ApplicationSpec) validateType() (identity, error) {
	typ, repository, branch := strings.ToLower(strings.TrimSpace(s.Type)), strings.TrimSpace(s.Repository), strings.TrimSpace(s.Branch)
	if typ != "repo" && (repository != "" || branch != "") {
		return identity{}, fmt.Errorf("repository and branch need type repo")
	}
	if typ != "machine" && s.Machine != nil {
		return identity{}, fmt.Errorf("machine needs type machine")
	}
	switch typ {
	case "":
		return identity{}, nil
	case "repo":
		if repository == "" || branch == "" {
			return identity{}, fmt.Errorf("type repo needs repository and branch: an application is one branch of one repository")
		}
		if strings.ContainsAny(repository, "* \t") {
			return identity{}, fmt.Errorf("repository %q must be one repository address, with no * and no spaces", s.Repository)
		}
		if strings.ContainsAny(branch, "* \t") {
			return identity{}, fmt.Errorf("branch %q must be one branch name, with no * and no spaces (an application is one branch)", s.Branch)
		}
		return identity{typ: typ, repository: repository, branch: branch}, nil
	case "machine":
		if s.Machine == nil || strings.TrimSpace(s.Machine.Hostname) == "" {
			return identity{}, fmt.Errorf("type machine needs machine.hostname: an application is one machine")
		}
		h, err := NormalHostname(s.Machine.Hostname)
		if err != nil {
			return identity{}, fmt.Errorf("machine.hostname: %w", err)
		}
		return identity{typ: typ, hostname: h}, nil
	}
	return identity{}, fmt.Errorf("type %q is not one of %s", s.Type, strings.Join(ApplicationTypes, ", "))
}

// Limits on the ownership fields; the CRD says the same.
const (
	maxTeam       = 128
	maxOnCall     = 256
	maxLabels     = 32
	maxLabelValue = 256
)

// labelKeyRe is a label key: a Kubernetes-style name with an optional prefix ("tier", "acme.com/cost-center").
var labelKeyRe = regexp.MustCompile(`^([a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?/)?[A-Za-z0-9]([A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)

// ValidTeam checks the name of a team: one line of at most 128 characters. Rampart keeps no list of teams, so any name
// is taken (D264).
func ValidTeam(team string) error {
	if len(team) > maxTeam || strings.ContainsFunc(team, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return fmt.Errorf("team is one line of at most %d characters", maxTeam)
	}
	return nil
}

// validateOwnership checks team, onCall and labels and returns them trimmed (B4, D176).
func (s ApplicationSpec) validateOwnership() (team, onCall string, labels map[string]string, err error) {
	team, onCall = strings.TrimSpace(s.Team), strings.TrimSpace(s.OnCall)
	if err := ValidTeam(team); err != nil {
		return "", "", nil, err
	}
	if len(onCall) > maxOnCall || strings.ContainsAny(onCall, "\n\r") {
		return "", "", nil, fmt.Errorf("onCall is one line of at most %d characters", maxOnCall)
	}
	if len(s.Labels) > maxLabels {
		return "", "", nil, fmt.Errorf("labels: at most %d, got %d", maxLabels, len(s.Labels))
	}
	for k, v := range s.Labels {
		if !labelKeyRe.MatchString(k) {
			return "", "", nil, fmt.Errorf("labels key %q is not a label name (letters, digits, - _ ., an optional prefix/)", k)
		}
		if len(v) > maxLabelValue || strings.ContainsAny(v, "\n\r") {
			return "", "", nil, fmt.Errorf("labels[%s] is one line of at most %d characters", k, maxLabelValue)
		}
		if labels == nil {
			labels = map[string]string{}
		}
		labels[k] = strings.TrimSpace(v)
	}
	return team, onCall, labels, nil
}

// Selectors attach assets to an application automatically (docs/04, D10 resolution step (b), D56). A pattern is
// an exact key or a prefix ending in "*". Workloads need a connected cluster (the collector, after v1.0, D21).
type Selectors struct {
	Repositories []RepositorySelector `json:"repositories,omitempty"`
	Images       []ImageSelector      `json:"images,omitempty"`
	Workloads    []json.RawMessage    `json:"workloads,omitempty"`
}

// RepositorySelector matches repository assets by clone URL.
type RepositorySelector struct {
	URL string `json:"url"`
}

// ImageSelector matches image assets by registry/repository (no tag, no digest).
type ImageSelector struct {
	Repository string `json:"repository"`
}

// Empty says the application declares no selector.
func (s Selectors) Empty() bool { return len(s.Repositories) == 0 && len(s.Images) == 0 }

func (s Selectors) validate() error {
	if len(s.Workloads) > 0 {
		return fmt.Errorf("selectors.workloads is not built: it needs a connected cluster (the collector, after v1.0)")
	}
	check := func(field, v string) error {
		v = strings.TrimSpace(v)
		if v == "" || v == "*" {
			return fmt.Errorf("%s must name a key or a prefix ending in *", field)
		}
		if strings.Contains(strings.TrimSuffix(v, "*"), "*") {
			return fmt.Errorf("%s %q: * is allowed only at the end", field, v)
		}
		return nil
	}
	for _, r := range s.Repositories {
		if err := check("selectors.repositories[].url", r.URL); err != nil {
			return err
		}
	}
	for _, i := range s.Images {
		if err := check("selectors.images[].repository", i.Repository); err != nil {
			return err
		}
	}
	return nil
}

// Data classifications (docs/03). pii, pci and phi add the sensitive-data factor of the score (docs/06).
var dataClassifications = map[string]bool{"pii": true, "pci": true, "phi": true, "secret": true, "public": true}

// Compensating controls (docs/03). The resource spells them in camelCase, the database in snake_case (D17).
var compensatingControls = map[string]string{
	"waf": "waf", "apiGateway": "api_gateway", "mtls": "mtls", "privateNetwork": "private_network",
}

// complianceScopeRe is the shape of a compliance scope, the same as a framework's appliesTo.complianceScope (D102).
var complianceScopeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9:._-]{0,63}$`)

// ToApplication validates the spec and builds the application it describes. Unknown values are refused, not
// dropped, so a typo in a resource shows as Ready=False instead of a silently lower score.
func (s ApplicationSpec) ToApplication(id, tenantID uuid.UUID, slug string) (Application, error) {
	crit := strings.ToLower(strings.TrimSpace(s.BusinessCriticality))
	switch crit {
	case "":
		crit = "medium"
	case "critical", "high", "medium", "low":
	default:
		return Application{}, fmt.Errorf("businessCriticality %q is not one of critical, high, medium, low", s.BusinessCriticality)
	}
	var classes []string
	for _, c := range s.DataClassification {
		c = strings.ToLower(strings.TrimSpace(c))
		if !dataClassifications[c] {
			return Application{}, fmt.Errorf("dataClassification %q is not one of pii, pci, phi, secret, public", c)
		}
		classes = append(classes, c)
	}
	var controls []string
	for _, c := range s.CompensatingControls {
		v, ok := compensatingControls[strings.TrimSpace(c)]
		if !ok {
			return Application{}, fmt.Errorf("compensatingControls %q is not one of waf, apiGateway, mtls, privateNetwork", c)
		}
		controls = append(controls, v)
	}
	var scopes []string
	seenScope := map[string]bool{}
	for _, c := range s.ComplianceScope {
		if !complianceScopeRe.MatchString(c) {
			return Application{}, fmt.Errorf("complianceScope %q: lower-case letters, digits and - . _ :, starting with a letter or digit", c)
		}
		if !seenScope[c] {
			seenScope[c] = true
			scopes = append(scopes, c)
		}
	}
	if err := s.Selectors.validate(); err != nil {
		return Application{}, err
	}
	ident, err := s.validateIdentity()
	if err != nil {
		return Application{}, err
	}
	var releaseTags []string
	if s.Releases != nil && len(s.Releases.Tags) > 0 {
		if ident.typ != "repo" {
			return Application{}, fmt.Errorf("releases need type repo: a release is a tag of the application's repository")
		}
		if err := s.Releases.validate(); err != nil {
			return Application{}, err
		}
		for _, t := range s.Releases.Tags {
			releaseTags = append(releaseTags, strings.TrimSpace(t))
		}
	}
	team, onCall, labels, err := s.validateOwnership()
	if err != nil {
		return Application{}, err
	}
	var signers []string
	if s.Provenance != nil {
		if signers, err = NormalSignerWorkflows(s.Provenance.SignerWorkflows); err != nil {
			return Application{}, err
		}
	}
	lifecycle := "production"
	if strings.TrimSpace(s.Lifecycle) != "" {
		lifecycle, err = NormalizeLifecycle(s.Lifecycle)
		if err != nil {
			return Application{}, err
		}
	}
	name := s.DisplayName
	if name == "" {
		name = slug
	}
	var hierarchyPath string
	if len(s.Hierarchy) > 0 {
		var parts []string
		for _, h := range s.Hierarchy {
			sh := slugifySpec(h)
			if sh != "" {
				parts = append(parts, sh)
			}
		}
		hierarchyPath = strings.Join(parts, ".")
	}
	return Application{
		ID: id, TenantID: tenantID, Slug: slug, Name: name, BusinessCriticality: crit, InternetFacing: s.InternetFacing,
		Owners: s.Owners, DataClassification: classes, CompensatingControls: controls, Lifecycle: lifecycle,
		ComplianceScope: scopes, HierarchyPath: hierarchyPath, Type: ident.typ, Repository: ident.repository, Branch: ident.branch,
		Hostname: ident.hostname, Environment: ident.environment,
		ReleaseTags: releaseTags, Attributes: s.Attributes, Team: team, OnCall: onCall, Labels: labels,
		ProvenanceSigners: signers,
		Selectors:         Selectors{Repositories: s.Selectors.Repositories, Images: s.Selectors.Images},
	}, nil
}

func slugifySpec(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var out []rune
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			out = append(out, r)
		} else if r == '-' || r == ' ' || r == '.' {
			out = append(out, '_')
		}
	}
	return strings.Trim(string(out), "_")
}
