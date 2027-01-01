// Package crosstool makes one issue of what several tools report about the same thing (D237). Nothing is merged into anything: one
// finding stands for the group, and the others are its duplicates until it stands no more. So each tool goes on closing its own
// findings, and switching the policy off gives back what was there.
package crosstool

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"

	"rampart/internal/domain"
)

// Kind is the stored kind of a DedupPolicy and a ClusterDedupPolicy.
const Kind = "dedup"

// Spec is the spec of a DedupPolicy.
type Spec struct {
	CrossTool CrossTool `json:"crossTool"`
}

// CrossTool says whether, and for which findings, the same issue from several tools is one.
type CrossTool struct {
	Enabled bool `json:"enabled"`
	// Categories are sca, sast or both. Empty: sca, where the vulnerability and the package say that it is the same issue.
	Categories []domain.FindingCategory `json:"categories,omitempty"`
}

// Covers says whether findings of a category are made one.
func (c CrossTool) Covers(cat domain.FindingCategory) bool {
	if !c.Enabled {
		return false
	}
	if len(c.Categories) == 0 {
		return cat == domain.CategorySCA
	}
	return slices.Contains(c.Categories, cat)
}

// Parse reads and checks a spec. A setting that is not known is refused: it would be a promise that nothing keeps.
func Parse(raw []byte) (*Spec, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var sp Spec
	if err := dec.Decode(&sp); err != nil {
		return nil, fmt.Errorf("spec: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("spec: something follows it")
	}
	seen := map[domain.FindingCategory]bool{}
	for _, c := range sp.CrossTool.Categories {
		if c != domain.CategorySCA && c != domain.CategorySAST {
			return nil, fmt.Errorf("spec.crossTool.categories: %q cannot be compared between tools; sca and sast can", c)
		}
		if seen[c] {
			return nil, fmt.Errorf("spec.crossTool.categories: %s is there twice", c)
		}
		seen[c] = true
	}
	return &sp, nil
}
