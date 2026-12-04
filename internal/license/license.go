// Package license reads the licence strings an SBOM gives for a component as SPDX (docs/54 W6, docs/16 D158).
//
// The grammar and the licence list are those of github.com/github/go-spdx (spdxexp, with the SPDX licence list it
// embeds). This package adds three things on top: a short table of common names that are not SPDX ids and map to one
// id without doubt, the rule that several licence entries of one component are all required (AND), and the
// resolution of an expression to licence groups by its structure.
package license

import (
	"sort"
	"strings"

	"github.com/github/go-spdx/v2/spdxexp"
	"github.com/github/go-spdx/v2/spdxexp/spdxlicenses"
)

// Result is what a component's licence strings are, read as SPDX.
type Result struct {
	// Expression is one valid SPDX expression for all the entries (joined by AND), in canonical case. It is empty
	// when any entry is not recognised: a partial expression would read as the whole licence.
	Expression string
	// IDs are the SPDX licence ids the recognised entries name, sorted, without duplicates. LicenseRef- and
	// DocumentRef- references and exceptions are not ids and are left out.
	IDs []string
	// NotRecognised are the entries that are neither an SPDX expression nor a name mapped to one, as given.
	NotRecognised []string
	// recognised is the AND of the recognised entries only; group resolution reads it (see Groups).
	recognised string
}

// Normalize reads a component's raw licence entries. Each entry is an SPDX expression, an SPDX id in any case, or a
// name from the alias table; anything else is kept as not recognised. Empty entries and the SPDX words NOASSERTION
// and NONE say nothing about the licence and are not recognised either.
func Normalize(raw []string) Result {
	var r Result
	var parts []string
	seen := map[string]bool{}
	for _, entry := range raw {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		norm, ok := normalizeEntry(e)
		if !ok {
			r.NotRecognised = append(r.NotRecognised, e)
			continue
		}
		if !seen[norm] {
			seen[norm] = true
			parts = append(parts, norm)
		}
	}
	if len(parts) == 0 {
		return r
	}
	joined := parts[0]
	if len(parts) > 1 {
		wrapped := make([]string, len(parts))
		for i, p := range parts {
			wrapped[i] = "(" + p + ")"
		}
		joined = strings.Join(wrapped, " AND ")
		if n, bad := spdxexp.ValidateAndNormalizeLicensesWithOptions([]string{joined}, spdxexp.ValidateLicensesOptions{}); len(bad) == 0 && len(n) == 1 {
			joined = n[0]
		}
	}
	r.recognised = joined
	if len(r.NotRecognised) == 0 {
		r.Expression = joined
	}
	if tree, err := parseCanonical(joined); err == nil {
		ids := map[string]bool{}
		tree.collect(ids)
		for id := range ids {
			r.IDs = append(r.IDs, id)
		}
		sort.Strings(r.IDs)
	}
	return r
}

func normalizeEntry(e string) (string, bool) {
	if id, ok := aliasID(e); ok {
		return id, true
	}
	switch strings.ToUpper(e) {
	case "NOASSERTION", "NONE":
		return "", false
	}
	n, bad := spdxexp.ValidateAndNormalizeLicensesWithOptions([]string{e}, spdxexp.ValidateLicensesOptions{})
	if len(bad) > 0 || len(n) != 1 {
		return "", false
	}
	return n[0], true
}

// IsKnownID says whether id is a licence id of the SPDX licence list go-spdx embeds (active or deprecated), and
// returns it in the list's case. A LicenseRef- is not an id of the list.
func IsKnownID(id string) (string, bool) {
	id = strings.TrimSpace(id)
	if ok, canon := spdxlicenses.IsActiveLicense(id); ok {
		return canon, true
	}
	if ok, canon := spdxlicenses.IsDeprecatedLicense(id); ok {
		return canon, true
	}
	return id, false
}

// ListVersion is the version of the SPDX licence list the ids are checked against.
func ListVersion() string { return spdxlicenses.LicenseListVersion() }

// Group is a licence group in force: a name and the SPDX ids it lists.
type Group struct {
	Key      string // what the API calls it: the name, or namespace/name for a tenant's group
	Licenses []string
}

// Groups returns the keys of the groups the component is in, in the order given.
//
// A component is in group G when every way of complying with its licence involves a licence of G:
//   - a single licence is in G when G lists it (compared without regard to case; an exception after WITH is not
//     considered, and "X+" is compared as written);
//   - A OR B is in G only when both A and B are, since the user may choose either;
//   - A AND B is in G when A or B is, since both apply.
//
// Entries that are not recognised are left out of the AND: they can only add obligations, so a recognised entry in G
// still puts the component in G. A component with no recognised entry is in no group.
func (r Result) Groups(groups []Group) []string {
	if r.recognised == "" || len(groups) == 0 {
		return nil
	}
	tree, err := parseCanonical(r.recognised)
	if err != nil {
		return nil
	}
	var out []string
	for _, g := range groups {
		set := make(map[string]bool, len(g.Licenses))
		for _, l := range g.Licenses {
			set[strings.ToLower(strings.TrimSpace(l))] = true
		}
		if tree.in(set) {
			out = append(out, g.Key)
		}
	}
	return out
}
