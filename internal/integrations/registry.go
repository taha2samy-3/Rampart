package integrations

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"sort"
	"strings"
	"sync"

	"rampart/internal/domain"
)

var (
	ErrIntegrationNotFound  = errors.New("integrations: integration not found")
	ErrDuplicateIntegration = errors.New("integrations: duplicate integration registration")
)

// IntegrationKind categorizes the integration extension point (docs/19 §1).
type IntegrationKind string

// Only parsers have a shared contract. Trackers, notifiers and sources run on their own interfaces
// (domain.Tracker, connectors.Notifier); a shared contract for them is
// written when a second real implementation needs one (D96, docs/26).
const KindParser IntegrationKind = "parser"

// SupportLevel indicates official tier (cluster-wide CRD, certified, or community).
type SupportLevel string

const (
	SupportCluster   SupportLevel = "cluster"
	SupportCertified SupportLevel = "certified"
	SupportCommunity SupportLevel = "community"
)

// Descriptor provides metadata about an integration component.
type Descriptor struct {
	ID           string          `json:"id"`
	Name         string          `json:"name"`
	Kind         IntegrationKind `json:"kind"`
	Category     string          `json:"category,omitempty"`
	Version      string          `json:"version"`
	SupportLevel SupportLevel    `json:"support_level"`
	Description  string          `json:"description"`
	ConfigSchema json.RawMessage `json:"config_schema,omitempty"`
	Secrets      []string        `json:"secrets,omitempty"`
	Egress       []string        `json:"egress,omitempty"`
	Capabilities []string        `json:"capabilities,omitempty"`
	// Unavailable says why the parser is listed and cannot run (its WASM module is not on this server). Empty: it can.
	Unavailable string `json:"unavailable,omitempty"`
}

// ParserContract defines the ingestion parsing interface (docs/19 §2).
type ParserContract interface {
	Descriptor() Descriptor
	Detect(head []byte, filename string, contentType string) (confidence int)
	Parse(ctx context.Context, r io.Reader, pc domain.ParseContext) iter.Seq2[domain.RawFinding, error]
}

// Registry is the catalogue of parsers.
type Registry struct {
	mu      sync.RWMutex
	parsers map[string]ParserContract
}

// NewRegistry initializes an empty integration registry.
func NewRegistry() *Registry {
	return &Registry{
		parsers: make(map[string]ParserContract),
	}
}

// RegisterParser registers a parser contract in the registry.
func (r *Registry) RegisterParser(p ParserContract) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	id := p.Descriptor().ID
	if _, exists := r.parsers[id]; exists {
		return fmt.Errorf("%w: parser %q already registered", ErrDuplicateIntegration, id)
	}

	r.parsers[id] = p
	return nil
}

// GetParser retrieves a parser by ID, normalizing cluster: or bare format names.
func (r *Registry) GetParser(id string) (ParserContract, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	// 1. Direct match
	if p, exists := r.parsers[id]; exists {
		return p, nil
	}

	// 2. Strip any known prefix to find the clean root name
	clean := strings.TrimPrefix(id, "cluster:")
	isSBOM := strings.HasPrefix(clean, "sbom-")
	cleanSBOM := strings.TrimPrefix(clean, "sbom-")

	candidates := []string{
		"cluster:" + clean,
		clean,
		"cluster:sbom-" + cleanSBOM,
		"cluster:sbom-" + clean,
	}
	if isSBOM {
		candidates = append(candidates, "sbom-"+cleanSBOM)
	}

	for _, cand := range candidates {
		if p, exists := r.parsers[cand]; exists {
			return p, nil
		}
	}

	return nil, fmt.Errorf("%w: parser %q", ErrIntegrationNotFound, id)
}

// ListParsers returns all registered parsers sorted by descriptor ID.
func (r *Registry) ListParsers() []Descriptor {
	r.mu.RLock()
	defer r.mu.RUnlock()

	list := make([]Descriptor, 0, len(r.parsers))
	for _, p := range r.parsers {
		list = append(list, p.Descriptor())
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID < list[j].ID
	})
	return list
}

// DetectParser finds the best matching parser for an incoming report.
// Ties among positive scores are broken deterministically by the smaller descriptor ID.
func (r *Registry) DetectParser(head []byte, filename string, contentType string) (ParserContract, int) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	var best ParserContract
	bestScore := 0
	bestID := ""

	for _, p := range r.parsers {
		score := p.Detect(head, filename, contentType)
		if score <= 0 {
			continue
		}
		id := p.Descriptor().ID
		if score > bestScore || (score == bestScore && id < bestID) {
			bestScore = score
			best = p
			bestID = id
		}
	}

	return best, bestScore
}
