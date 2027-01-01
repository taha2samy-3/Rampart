package domain

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Backstage catalog descriptors (B4, D193). An application's CI sends its catalog-info.yaml, and the owner of the
// entity it describes becomes the application's team when the Application resource names none. The format is
// Backstage's (backstage.io/docs/features/software-catalog/descriptor-format and .../references): an envelope of
// apiVersion backstage.io/*, kind, metadata (name, namespace) and spec, several entities per file, one per YAML
// document.

// MaxCatalogInfoBytes bounds a catalog-info.yaml. Backstage sets no limit; a descriptor is a few kilobytes, and a
// megabyte is far above any real one.
const MaxCatalogInfoBytes = 1 << 20

// maxCatalogDocuments bounds the documents read from one file.
const maxCatalogDocuments = 200

// ErrCatalogInfo wraps every reason a catalog-info.yaml or an entity choice is refused.
var ErrCatalogInfo = errors.New("catalog-info")

// ownedKinds are the kinds whose spec.owner Backstage requires (Component, API, Resource, System, Domain). A
// Template's owner is optional and a Group, User or Location has none; those are read and skipped.
var ownedKinds = map[string]string{"component": "Component", "api": "API", "resource": "Resource", "system": "System", "domain": "Domain"}

var (
	// Backstage's default name rule: 1 to 63 characters, runs of [a-zA-Z0-9] separated by one of - _ .
	catalogNameRe = regexp.MustCompile(`^[a-zA-Z0-9]+(?:[-_.][a-zA-Z0-9]+)*$`)
	// a namespace: runs of [a-zA-Z0-9] separated by -, at most 63 characters
	catalogNamespaceRe = regexp.MustCompile(`^[a-zA-Z0-9]+(?:-[a-zA-Z0-9]+)*$`)
)

// CatalogEntity is one owned entity of a catalog-info.yaml. Refs are complete and lower case, as Backstage writes
// them between systems: kind:namespace/name.
type CatalogEntity struct {
	Ref       string `json:"ref"`
	Kind      string `json:"kind"` // as Backstage spells it: Component, API, Resource, System, Domain
	Name      string `json:"name"`
	Owner     string `json:"owner"`            // group:default/payments or user:default/jane
	System    string `json:"system,omitempty"` // system:default/checkout
	Lifecycle string `json:"lifecycle,omitempty"`
	Type      string `json:"type,omitempty"`
}

// ParseEntityRef reads a Backstage string reference, [<kind>:][<namespace>/]<name>, with the context's default
// kind and namespace, and returns it complete and in lower case. Backstage compares references case-insensitively.
func ParseEntityRef(ref, defaultKind, defaultNamespace string) (kind, namespace, name string, err error) {
	ref = strings.TrimSpace(ref)
	kind, rest, hasKind := strings.Cut(ref, ":")
	if !hasKind {
		kind, rest = defaultKind, ref
	}
	namespace, name, hasNS := strings.Cut(rest, "/")
	if !hasNS {
		namespace, name = defaultNamespace, rest
	}
	kind, namespace = strings.ToLower(kind), strings.ToLower(namespace)
	switch {
	case kind == "" || !catalogNameRe.MatchString(kind):
		return "", "", "", fmt.Errorf("%w: %q: the kind is missing or malformed", ErrCatalogInfo, ref)
	case len(namespace) > 63 || !catalogNamespaceRe.MatchString(namespace):
		return "", "", "", fmt.Errorf("%w: %q: the namespace is malformed", ErrCatalogInfo, ref)
	case len(name) > 63 || !catalogNameRe.MatchString(name):
		return "", "", "", fmt.Errorf("%w: %q: the name is malformed", ErrCatalogInfo, ref)
	}
	return kind, namespace, strings.ToLower(name), nil
}

// ParseCatalogInfo reads the owned entities of a catalog-info.yaml, in file order. Documents of other kinds, other
// apiVersions (a Kubernetes object kept in the same file) and empty documents are skipped; an owned entity that
// breaks Backstage's rules (no name, no owner, an owner that is not a Group or a User) is refused, with the
// document's number.
func ParseCatalogInfo(content string) ([]CatalogEntity, error) {
	if len(content) >= MaxCatalogInfoBytes {
		return nil, fmt.Errorf("%w: the file is %d bytes; the limit is under %d", ErrCatalogInfo, len(content), MaxCatalogInfoBytes)
	}
	dec := yaml.NewDecoder(bytes.NewReader([]byte(content)))
	var out []CatalogEntity
	seen := map[string]bool{}
	for doc := 1; ; doc++ {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if doc > maxCatalogDocuments {
			return nil, fmt.Errorf("%w: more than %d documents", ErrCatalogInfo, maxCatalogDocuments)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: document %d is not YAML of the descriptor's shape: %v", ErrCatalogInfo, doc, err)
		}
		if node.Kind == 0 || (len(node.Content) == 1 && node.Content[0].Kind == yaml.ScalarNode && node.Content[0].Tag == "!!null") {
			continue
		}
		var env struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
		}
		if err := node.Decode(&env); err != nil {
			return nil, fmt.Errorf("%w: document %d is not YAML of the descriptor's shape: %v", ErrCatalogInfo, doc, err)
		}
		kind, owned := ownedKinds[strings.ToLower(env.Kind)]
		if !owned || !strings.HasPrefix(env.APIVersion, "backstage.io/") {
			continue
		}
		var d struct {
			APIVersion string `yaml:"apiVersion"`
			Kind       string `yaml:"kind"`
			Metadata   struct {
				Name      string `yaml:"name"`
				Namespace string `yaml:"namespace"`
			} `yaml:"metadata"`
			Spec struct {
				Owner     string `yaml:"owner"`
				System    string `yaml:"system"`
				Lifecycle string `yaml:"lifecycle"`
				Type      string `yaml:"type"`
			} `yaml:"spec"`
		}
		if err := node.Decode(&d); err != nil {
			return nil, fmt.Errorf("%w: document %d is not YAML of the descriptor's shape: %v", ErrCatalogInfo, doc, err)
		}
		ns, name := strings.ToLower(d.Metadata.Namespace), d.Metadata.Name
		if ns == "" {
			ns = "default"
		}
		if len(name) > 63 || !catalogNameRe.MatchString(name) || len(ns) > 63 || !catalogNamespaceRe.MatchString(ns) {
			return nil, fmt.Errorf("%w: document %d (%s): metadata.name %q or namespace %q breaks Backstage's rules", ErrCatalogInfo, doc, kind, d.Metadata.Name, d.Metadata.Namespace)
		}
		name = strings.ToLower(name)
		if strings.TrimSpace(d.Spec.Owner) == "" {
			return nil, fmt.Errorf("%w: document %d (%s %s): spec.owner is required", ErrCatalogInfo, doc, kind, name)
		}
		ok, ons, oname, err := ParseEntityRef(d.Spec.Owner, "group", ns)
		if err != nil {
			return nil, fmt.Errorf("%w: document %d (%s %s): spec.owner: %v", ErrCatalogInfo, doc, kind, name, err)
		}
		if ok != "group" && ok != "user" {
			return nil, fmt.Errorf("%w: document %d (%s %s): spec.owner %q is a %s; an owner is a Group or a User", ErrCatalogInfo, doc, kind, name, d.Spec.Owner, ok)
		}
		e := CatalogEntity{
			Ref: strings.ToLower(kind) + ":" + ns + "/" + name, Kind: kind, Name: name,
			Owner: ok + ":" + ons + "/" + oname, Lifecycle: oneLine(d.Spec.Lifecycle, 64), Type: oneLine(d.Spec.Type, 64),
		}
		if s := strings.TrimSpace(d.Spec.System); s != "" {
			sk, sns, sname, err := ParseEntityRef(s, "system", ns)
			if err != nil {
				return nil, fmt.Errorf("%w: document %d (%s %s): spec.system: %v", ErrCatalogInfo, doc, kind, name, err)
			}
			e.System = sk + ":" + sns + "/" + sname
		}
		if seen[e.Ref] {
			return nil, fmt.Errorf("%w: %s is described twice", ErrCatalogInfo, e.Ref)
		}
		seen[e.Ref] = true
		out = append(out, e)
	}
	return out, nil
}

// oneLine is s trimmed, its first line only, and at most max bytes on a character boundary.
func oneLine(s string, max int) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	s = strings.TrimSpace(s)
	for len(s) > max {
		_, size := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-size]
	}
	return s
}

// ChooseCatalogEntity picks the entity that describes the application.
//   - want, when given, names it ([kind:][namespace/]name; the kind defaults to component, the namespace to default).
//   - Otherwise the only owned entity; else the only Component; else the one whose name is the application's slug.
//
// Anything else is ambiguous, and the error lists the refs to choose from.
func ChooseCatalogEntity(entities []CatalogEntity, want, appSlug string) (CatalogEntity, error) {
	if len(entities) == 0 {
		return CatalogEntity{}, fmt.Errorf("%w: no Component, API, Resource, System or Domain with an owner in the file", ErrCatalogInfo)
	}
	refs := make([]string, len(entities))
	for i, e := range entities {
		refs[i] = e.Ref
	}
	sort.Strings(refs)
	if strings.TrimSpace(want) != "" {
		k, ns, n, err := ParseEntityRef(want, "component", "default")
		if err != nil {
			return CatalogEntity{}, err
		}
		for _, e := range entities {
			if e.Ref == k+":"+ns+"/"+n {
				return e, nil
			}
		}
		return CatalogEntity{}, fmt.Errorf("%w: %s is not in the file; it describes %s", ErrCatalogInfo, k+":"+ns+"/"+n, strings.Join(refs, ", "))
	}
	if len(entities) == 1 {
		return entities[0], nil
	}
	if one, ok := only(entities, func(e CatalogEntity) bool { return e.Kind == "Component" }); ok {
		return one, nil
	}
	if one, ok := only(entities, func(e CatalogEntity) bool { return strings.EqualFold(e.Name, appSlug) }); ok {
		return one, nil
	}
	return CatalogEntity{}, fmt.Errorf("%w: the file describes %s; name the one for this application", ErrCatalogInfo, strings.Join(refs, ", "))
}

func only(es []CatalogEntity, keep func(CatalogEntity) bool) (CatalogEntity, bool) {
	var found []CatalogEntity
	for _, e := range es {
		if keep(e) {
			found = append(found, e)
		}
	}
	if len(found) == 1 {
		return found[0], true
	}
	return CatalogEntity{}, false
}
