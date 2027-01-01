package graph

import (
	"fmt"
	"sort"
	"strings"

	"rampart/internal/domain"
)

// DependencyGraph models the software supply chain components and their relationships.
type DependencyGraph struct {
	RootRef    string
	Nodes      map[string]*domain.SBOMComponent
	Parents    map[string][]string // child -> parents
	Children   map[string][]string // parent -> children
	Components []*domain.SBOMComponent
	Edges      []domain.DependencyEdge
}

// NewDependencyGraph builds a directed graph from components and dependency edges, sharing View's normalization
// (inferred root edges and deterministic root selection) so displayed graphs and path lookups stay consistent.
func NewDependencyGraph(components []domain.SBOMComponent, edges []domain.DependencyEdge, rootRef string) *DependencyGraph {
	view := BuildView(components, edges, rootRef, nil)
	normalizedEdges := make([]domain.DependencyEdge, 0, len(view.Edges))
	for _, e := range view.Edges {
		normalizedEdges = append(normalizedEdges, domain.DependencyEdge{FromRef: e.From, ToRef: e.To})
	}
	g := &DependencyGraph{
		RootRef:    view.Root,
		Nodes:      make(map[string]*domain.SBOMComponent),
		Parents:    make(map[string][]string),
		Children:   make(map[string][]string),
		Components: make([]*domain.SBOMComponent, len(components)),
		Edges:      normalizedEdges,
	}

	canonical := make(map[string]bool, len(components))
	for i := range components {
		c := components[i]
		g.Components[i] = &c
		if id := ComponentID(c); id != "" && !canonical[id] {
			canonical[id] = true
			g.Nodes[id] = g.Components[i]
		}
	}
	for _, comp := range g.Components {
		for _, key := range []string{comp.Ref, comp.Purl, nameVersion(*comp)} {
			if key != "" && !canonical[key] {
				if _, exists := g.Nodes[key]; !exists {
					g.Nodes[key] = comp
				}
			}
		}
	}

	for _, e := range normalizedEdges {
		from := e.FromRef
		to := e.ToRef
		if from == "" || to == "" {
			continue
		}

		g.Children[from] = append(g.Children[from], to)
		g.Parents[to] = append(g.Parents[to], from)
	}

	// Deterministic fallback if BuildView found no root (e.g. an inventory with no edges).
	if g.RootRef == "" && len(g.Children) > 0 {
		roots := make([]string, 0)
		for from := range g.Children {
			if len(g.Parents[from]) == 0 {
				roots = append(roots, from)
			}
		}
		sort.Strings(roots)
		if len(roots) > 0 {
			g.RootRef = roots[0]
		}
	}
	if g.RootRef == "" && len(components) > 0 {
		if components[0].Ref != "" {
			g.RootRef = components[0].Ref
		} else if components[0].Purl != "" {
			g.RootRef = components[0].Purl
		}
	}

	return g
}

// MarkDirectDependencies traverses the graph from the root and marks direct vs transitive components.
func (g *DependencyGraph) MarkDirectDependencies() {
	if len(g.Children) == 0 {
		// If no explicit edges exist, preserve components' existing direct flags regardless of RootRef.
		return
	}

	// 1. Direct children of root
	directSet := make(map[string]bool)
	for _, child := range g.Children[g.RootRef] {
		directSet[child] = true
	}

	// 2. Mark components
	for _, c := range g.Components {
		isDirect := false
		if c.Ref != "" && directSet[c.Ref] {
			isDirect = true
		} else if c.Purl != "" && directSet[c.Purl] {
			isDirect = true
		} else if directSet[c.Name+"@"+c.Version] {
			isDirect = true
		}

		c.Direct = isDirect
	}
}

// FindShortestPath performs BFS using a predecessor map to trace the exact dependency path from root to a target package.
// e.g. ["my-app@1.0.0", "express@4.18.2", "debug@4.3.4"]
func (g *DependencyGraph) FindShortestPath(targetRef string) []string {
	if g.RootRef == "" || targetRef == "" {
		return nil
	}

	queue := []string{g.RootRef}
	visited := map[string]bool{g.RootRef: true}
	parent := make(map[string]string)

	for head := 0; head < len(queue); head++ {
		current := queue[head]
		if g.matchesRef(current, targetRef) {
			var path []string
			for node := current; ; node = parent[node] {
				path = append(path, node)
				if node == g.RootRef {
					break
				}
			}
			for i, j := 0, len(path)-1; i < j; i, j = i+1, j-1 {
				path[i], path[j] = path[j], path[i]
			}
			return path
		}

		for _, child := range g.Children[current] {
			if !visited[child] {
				visited[child] = true
				parent[child] = current
				queue = append(queue, child)
			}
		}
	}

	return nil
}

// RenderMermaid writes the graph as a Mermaid flowchart, for the CLI to export. The output is the same on every call
// (nodes and edges are visited in sorted order) and a label can carry no Mermaid syntax.
func (g *DependencyGraph) RenderMermaid() string {
	var sb strings.Builder
	sb.WriteString("flowchart TD\n")

	nodeIDs := make(map[string]string)
	counter := 1
	getNodeID := func(ref string) string {
		if id, ok := nodeIDs[ref]; ok {
			return id
		}
		id := fmt.Sprintf("N%d", counter)
		counter++
		nodeIDs[ref] = id
		label := ref
		if node, ok := g.Nodes[ref]; ok {
			label = fmt.Sprintf("%s@%s", node.Name, node.Version)
		}
		fmt.Fprintf(&sb, "  %s[\"%s\"]\n", id, mermaidLabel(label))
		return id
	}

	froms := make([]string, 0, len(g.Children))
	for from := range g.Children {
		froms = append(froms, from)
	}
	sort.Strings(froms)
	type edgeKey struct{ from, to string }
	seenEdges := make(map[edgeKey]bool)
	for _, from := range froms {
		fromID := getNodeID(from)
		children := append([]string(nil), g.Children[from]...)
		sort.Strings(children)
		for _, to := range children {
			ek := edgeKey{from: from, to: to}
			if seenEdges[ek] {
				continue
			}
			seenEdges[ek] = true
			fmt.Fprintf(&sb, "  %s --> %s\n", fromID, getNodeID(to))
		}
	}
	return sb.String()
}

// mermaidLabel makes text safe inside a quoted Mermaid label: control characters (a newline would end the label and start a
// statement) become spaces, and the characters Mermaid reads as syntax become entities.
func mermaidLabel(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r < 0x20 || r == 0x7f:
			b.WriteByte(' ')
		case r == '"':
			b.WriteString("#quot;")
		case r == '<':
			b.WriteString("#lt;")
		case r == '>':
			b.WriteString("#gt;")
		case r == '&':
			b.WriteString("#amp;")
		case r == '#':
			b.WriteString("#35;")
		case r == '`' || r == '\\':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// RenderTextTree generates a hierarchical ASCII tree view of the dependency relationships.
func (g *DependencyGraph) RenderTextTree() string {
	if g.RootRef == "" {
		return "(empty dependency tree)"
	}

	var sb strings.Builder
	rootLabel := g.labelForRef(g.RootRef)
	sb.WriteString(rootLabel + "\n")

	visited := make(map[string]bool)
	g.renderSubTree(&sb, g.RootRef, "", visited)
	return sb.String()
}

func (g *DependencyGraph) renderSubTree(sb *strings.Builder, parentRef string, prefix string, visited map[string]bool) {
	children := g.Children[parentRef]
	sort.Strings(children)

	for i, child := range children {
		isLast := i == len(children)-1
		connector := "├── "
		childPrefix := prefix + "│   "
		if isLast {
			connector = "└── "
			childPrefix = prefix + "    "
		}

		childLabel := g.labelForRef(child)
		sb.WriteString(prefix + connector + childLabel + "\n")

		if !visited[child] {
			visited[child] = true
			g.renderSubTree(sb, child, childPrefix, visited)
		}
	}
}

func (g *DependencyGraph) labelForRef(ref string) string {
	if node, ok := g.Nodes[ref]; ok {
		return fmt.Sprintf("%s@%s", node.Name, node.Version)
	}
	return ref
}

func (g *DependencyGraph) matchesRef(a, b string) bool {
	if a == b {
		return true
	}
	nodeA, okA := g.Nodes[a]
	nodeB, okB := g.Nodes[b]
	if okA && okB && nodeA.Purl != "" && nodeA.Purl == nodeB.Purl {
		return true
	}
	return false
}
