package domain

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// HierarchyNodeSpec is the spec of a HierarchyNode (D244): one unit of the organisation, under its parent.
type HierarchyNodeSpec struct {
	// Parent is the name of another HierarchyNode of the namespace. Empty is a root.
	Parent string `json:"parent,omitempty"`
	// Slug is the part of the path that is this node's. Empty takes the name of the resource. A dash becomes an underscore, as
	// it does in the spec.hierarchy of an application, so that both name the same node.
	Slug        string   `json:"slug,omitempty"`
	DisplayName string   `json:"displayName,omitempty"`
	Tags        []string `json:"tags,omitempty"`
}

// Limits of a HierarchyNode, the same as in its definition.
const (
	maxHierarchyDisplayName = 200
	maxHierarchyTags        = 50
	maxHierarchyTag         = 100
)

var (
	hierarchySlugRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9_-]{0,61}[a-z0-9])?$`)
	resourceNameRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$`)
)

// ParseHierarchyNodeSpec reads and checks the spec of the resource called name. The Slug it returns is the part of the path.
func ParseHierarchyNodeSpec(name string, raw []byte) (*HierarchyNodeSpec, error) {
	var s HierarchyNodeSpec
	if len(raw) > 0 && !bytes.Equal(raw, []byte("null")) {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&s); err != nil {
			return nil, fmt.Errorf("hierarchy node: %w", err)
		}
	}
	switch {
	case s.Parent == name:
		return nil, errors.New("hierarchy node: a node is not its own parent")
	case s.Parent != "" && !resourceNameRe.MatchString(s.Parent):
		return nil, fmt.Errorf("hierarchy node: parent %q is not the name of a HierarchyNode", s.Parent)
	case s.Slug != "" && !hierarchySlugRe.MatchString(s.Slug):
		return nil, fmt.Errorf("hierarchy node: slug %q: at most 63 lower case letters, digits, dashes and underscores, with a letter or a digit at both ends", s.Slug)
	case len(s.DisplayName) > maxHierarchyDisplayName:
		return nil, fmt.Errorf("hierarchy node: displayName is longer than %d bytes", maxHierarchyDisplayName)
	case len(s.Tags) > maxHierarchyTags:
		return nil, fmt.Errorf("hierarchy node: more than %d tags", maxHierarchyTags)
	}
	for _, t := range s.Tags {
		if strings.TrimSpace(t) == "" || len(t) > maxHierarchyTag {
			return nil, fmt.Errorf("hierarchy node: a tag is empty or longer than %d bytes", maxHierarchyTag)
		}
	}
	if s.Slug == "" {
		s.Slug = name
	}
	if s.Slug = slugifySpec(s.Slug); s.Slug == "" {
		return nil, errors.New("hierarchy node: the name gives no part of a path; set slug")
	}
	return &s, nil
}

// HierarchyResource is a HierarchyNode as the control plane hands it to the store.
type HierarchyResource struct {
	Namespace, Name string
	Spec            HierarchyNodeSpec // from ParseHierarchyNodeSpec
}

// HierarchyState is what the status of a HierarchyNode says.
type HierarchyState struct {
	Path string
	// Applications counts those of the node and of everything under it; RiskScore is the highest of their open findings.
	Applications, RiskScore int
}

// Why a HierarchyNode is not applied. The operator turns each into the reason of Ready.
var (
	ErrHierarchyParent = errors.New("the parent is not there")
	ErrHierarchyTaken  = errors.New("another resource declares this path")
	ErrHierarchyMoved  = errors.New("a node does not move")
)

// HierarchyStore keeps the nodes that resources declare.
type HierarchyStore interface {
	// SaveHierarchyNode creates or updates the node of a resource. A node that applications made by naming its path is taken over.
	SaveHierarchyNode(ctx context.Context, tenantID uuid.UUID, r HierarchyResource) (HierarchyState, error)
	// OrphanHierarchyNode keeps the node and what is under it; no resource declares it any more (D49).
	OrphanHierarchyNode(ctx context.Context, tenantID uuid.UUID, namespace, name string) error
}
