package compliance

import (
	"slices"
	"testing"
)

func TestChosen(t *testing.T) {
	builtin, err := All()
	if err != nil {
		t.Fatal(err)
	}
	own := Framework{ID: "ours", Origin: "tenant"}
	pci := Framework{ID: "pci-extended", Origin: "cluster", Scope: "pci-dss"}
	soc := Framework{ID: "soc2-tsc", Origin: "cluster", Scope: "soc2"}
	ids := func(fs []Framework) (out []string) {
		for _, f := range fs {
			out = append(out, f.ID)
		}
		slices.Sort(out)
		return out
	}
	everyone := append(ids(builtin), "ours")
	slices.Sort(everyone)
	for name, c := range map[string]struct {
		more   []Framework
		scopes []string
		want   []string
		unmet  []string
	}{
		"nothing is said":                       {[]Framework{own, pci, soc}, nil, everyone, nil},
		"one that was installed":                {[]Framework{own, pci, soc}, []string{"soc2"}, []string{"ours", "soc2-tsc"}, nil},
		"an installed one before the built-in":  {[]Framework{pci, soc}, []string{"pci-dss"}, []string{"pci-extended"}, nil},
		"the built-in when nothing is":          {nil, []string{"pci-dss", "iso-27001"}, []string{"iso27001-2022-a8", "pci-dss-4.0.1-req6"}, nil},
		"by its whole id":                       {nil, []string{"owasp-top10-2025"}, []string{"owasp-top10-2025"}, nil},
		"every version of it":                   {nil, []string{"owasp-top10"}, []string{"owasp-top10-2021", "owasp-top10-2025"}, nil},
		"part of a word is not a name":          {nil, []string{"iso", "pc", "owasp-t"}, nil, []string{"iso", "pc", "owasp-t"}},
		"what nobody has, beside what is there": {[]Framework{own, soc}, []string{"sox", "soc2"}, []string{"ours", "soc2-tsc"}, []string{"sox"}},
		"only what nobody has":                  {nil, []string{"sox"}, nil, []string{"sox"}},
		"an installed one is not guessed":       {[]Framework{soc}, []string{"soc2-tsc"}, nil, []string{"soc2-tsc"}},
	} {
		got, unmet := Chosen(append(slices.Clone(builtin), c.more...), c.scopes)
		if !slices.Equal(ids(got), c.want) || !slices.Equal(unmet, c.unmet) {
			t.Errorf("%s: %v, not %v; nobody has %v, not %v", name, ids(got), c.want, unmet, c.unmet)
		}
	}
}
