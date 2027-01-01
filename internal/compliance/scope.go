package compliance

import "strings"

// Chosen says which frameworks an application has to answer to, by the complianceScope of its resource. unmet are the scopes that no
// framework here has.
//
//   - A framework with a scope is for the applications that list it (D102).
//   - One that the platform or the tenant installed without a scope is for all of them.
//   - A built-in one has no scope. It is for an application that lists none, and for one that names it: pci-dss is pci-dss-4.0.1-req6, and
//     iso-27001 is iso27001-2022-a8. A framework that was installed for that scope is taken instead, as somebody made it for this.
func Chosen(fws []Framework, scopes []string) (chosen []Framework, unmet []string) {
	in := map[string]bool{}
	for _, s := range scopes {
		take := func(fits func(Framework) bool) (found bool) {
			for _, f := range fws {
				if fits(f) {
					in[f.ID], found = true, true
				}
			}
			return found
		}
		if !take(func(f Framework) bool { return f.Scope == s }) && !take(func(f Framework) bool { return f.Origin == "builtin" && names(s, f.ID) }) {
			unmet = append(unmet, s)
		}
	}
	for _, f := range fws {
		if in[f.ID] || f.Scope == "" && (f.Origin != "builtin" || len(scopes) == 0) {
			chosen = append(chosen, f)
		}
	}
	return chosen, unmet
}

// names says whether a scope is the id of a framework or its beginning, up to the end of a word. How the words are held together does not
// count.
func names(scope, id string) bool {
	split := func(r rune) bool { return strings.ContainsRune("-._:", r) }
	want, have := strings.Join(strings.FieldsFunc(scope, split), ""), ""
	for _, w := range strings.FieldsFunc(id, split) {
		if have += w; have == want {
			return true
		}
	}
	return false
}
