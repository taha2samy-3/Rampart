package crosstool

import (
	"cmp"
	"slices"

	"github.com/google/uuid"

	"rampart/internal/domain"
)

// Member is a finding of a group: of one asset and track, with one correlation key.
type Member struct {
	Finding *domain.Finding
	// Ticketed says that a ticket is about it.
	Ticketed bool
}

// Change is what becomes of one member: a duplicate of another, or what it was before.
type Change struct {
	Finding *domain.Finding
	// Of is the finding that stands for it. Nil: it is no duplicate any more.
	Of *uuid.UUID
}

// Plan says what has to change so that one finding stands for the group, or none when the policy does not cover it. A group that is as it
// should be needs no change.
func Plan(p CrossTool, group []Member) []Change {
	var in []Member // what the policy put aside is weighed again with the rest, as it was before
	for _, m := range group {
		if m.Finding.CrossTool == domain.CrossToolApart {
			continue // a person said that it is an issue of its own
		}
		if m.Finding.PutAside() || m.Finding.State.IsActive() || decided(m.Finding) {
			in = append(in, m)
		} // one that is fixed, or that a person called a duplicate, stands for nothing and needs nothing
	}
	if len(in) == 0 {
		return nil
	}
	slices.SortStableFunc(in, before)
	first, covered := in[0], p.Covers(in[0].Finding.Category)
	var out []Change
	for _, m := range in {
		f := m.Finding
		switch {
		case covered && f != first.Finding && replaces(first, m, in):
			if !f.PutAside() || f.DuplicateOfID == nil || *f.DuplicateOfID != first.Finding.ID {
				id := first.Finding.ID
				out = append(out, Change{Finding: f, Of: &id})
			}
		case f.PutAside():
			out = append(out, Change{Finding: f})
		}
	}
	return out
}

// decided says whether somebody closed a finding with a decision. It holds although the tool stopped reporting: another tool's finding
// must not undo it.
func decided(f *domain.Finding) bool {
	return f.State == domain.StateNotAffected || f.State == domain.StateRiskAccepted || f.State == domain.StateOutOfScope
}

// touched says whether somebody works on a finding or decided about it. Such a finding is never put aside.
func touched(m Member) bool {
	f := m.Finding
	if m.Ticketed || f.SeverityOverrideReason != nil || f.OwnerSource == "manual" || f.TeamSource == "manual" {
		return true
	}
	return !f.PutAside() && f.State != domain.StateOpen
}

// before orders the members: what somebody decided, what somebody works on, the more severe, the older.
func before(a, b Member) int {
	rank := func(m Member) int {
		switch {
		case decided(m.Finding):
			return 0
		case touched(m):
			return 1
		}
		return 2
	}
	return cmp.Or(
		cmp.Compare(rank(a), rank(b)),
		cmp.Compare(b.Finding.Severity.Rank(), a.Finding.Severity.Rank()),
		a.Finding.FirstSeen.Compare(b.Finding.FirstSeen),
		slices.Compare(a.Finding.ID[:], b.Finding.ID[:]),
	)
}

// replaces says whether first can stand for m. One ticket is opened for a group, so a ticket about m is no reason against it when there is one
// about first. They are of two tools, nobody works on m, and m is not more severe, because a decision or a
// plan made for the lesser one was not made for it.
func replaces(first, m Member, in []Member) bool {
	a, b := first.Finding, m.Finding
	m.Ticketed = m.Ticketed && !first.Ticketed
	if a.RuleScannerFamily == b.RuleScannerFamily || touched(m) || b.Severity.Rank() > a.Severity.Rank() {
		return false
	}
	if b.Category != domain.CategorySAST {
		return true
	}
	// Of code only the function is compared. A tool that found two places in it says more than one that found one.
	if b.Location.Code == nil || b.Location.Code.LogicalLocation == "" {
		return false
	}
	of := map[string]int{}
	for _, g := range in {
		of[g.Finding.RuleScannerFamily]++
	}
	return of[a.RuleScannerFamily] == 1 && of[b.RuleScannerFamily] == 1
}
