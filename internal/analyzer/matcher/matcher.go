package matcher

import (
	"context"
	"fmt"
	"slices"

	"rampart/internal/domain"
)

// Advisory models a candidate vulnerability definition from the vulnerability knowledge base.
type Advisory struct {
	ID          string
	Aliases     []string
	Summary     string
	Description string
	Severity    string
	CVSSScore   float64
	CVSSVector  string
	CWEs        []int
	PurlBase    string
	Ecosystem   string
	PackageName string
	RangeType   string // "SEMVER", "ECOSYSTEM"
	Introduced  string
	Fixed       string
	// LastAffected ends a range at a version that is itself affected (OSV last_affected), where Fixed ends it before one.
	LastAffected string
	// Versions lists the exact versions of a VERSIONS range.
	Versions []string
}

// Affects reports whether a component version falls in the advisory's range.
func (a Advisory) Affects(version string) bool {
	if version == "" {
		return false
	}
	if a.RangeType == "VERSIONS" {
		for _, v := range a.Versions {
			if CompareVersions(version, v) == 0 {
				return true
			}
		}
		return false
	}
	if a.Fixed == "" && a.LastAffected != "" {
		return IsAffected(version, a.Introduced, "") && CompareVersions(version, a.LastAffected) <= 0
	}
	return IsAffected(version, a.Introduced, a.Fixed)
}

// AdvisoryStore defines the repository interface for querying vulnerability definitions by PURL base.
type AdvisoryStore interface {
	FindCandidatesByPurlBase(ctx context.Context, purlBases []string) ([]Advisory, error)
}

// Matcher performs in-process component-to-vulnerability matching.
type Matcher struct {
	store AdvisoryStore
}

// New creates a new in-process matcher.
func New(store AdvisoryStore) *Matcher {
	return &Matcher{store: store}
}

// Options narrow what the matcher looks at.
type Options struct {
	// DirectOnly leaves out the components that are not direct dependencies (rules.matchDirectOnly of the SBOMAnalyzer).
	DirectOnly bool
	// Comparison chooses the version comparator (docs/54 W1); empty is CompareEcosystem, as the server runs it (D157).
	Comparison Comparison
}

// MatchComponents evaluates a list of SBOM components against candidate advisories.
func (m *Matcher) MatchComponents(ctx context.Context, components []domain.SBOMComponent) ([]domain.RawFinding, error) {
	return m.MatchComponentsWith(ctx, components, Options{})
}

// MatchComponentsWith is MatchComponents under the given options.
func (m *Matcher) MatchComponentsWith(ctx context.Context, components []domain.SBOMComponent, opts Options) ([]domain.RawFinding, error) {
	findings, _, err := m.MatchComponentsReport(ctx, components, opts)
	return findings, err
}

// MatchComponentsReport is MatchComponentsWith, and also says how the version comparison went (docs/54 W1).
func (m *Matcher) MatchComponentsReport(ctx context.Context, components []domain.SBOMComponent, opts Options) ([]domain.RawFinding, Report, error) {
	mode := opts.Comparison
	if mode == "" {
		mode = CompareEcosystem
	}
	report := Report{Mode: mode}
	if opts.DirectOnly {
		direct := make([]domain.SBOMComponent, 0, len(components))
		for _, c := range components {
			if c.Direct {
				direct = append(direct, c)
			}
		}
		components = direct
	}
	if len(components) == 0 {
		return nil, report, nil
	}

	// 1. Group the components by the package URLs that advisories may know them by, for one lookup
	byBase := make(map[string][]target)
	var purlBases []string
	for _, comp := range components {
		if comp.PurlBase == "" {
			continue
		}
		for base, t := range targetsOf(comp) {
			if _, exists := byBase[base]; !exists {
				purlBases = append(purlBases, base)
			}
			byBase[base] = append(byBase[base], t)
		}
	}

	if len(purlBases) == 0 {
		return nil, report, nil
	}

	// 2. Query candidates from local knowledge base
	advisories, err := m.store.FindCandidatesByPurlBase(ctx, purlBases)
	if err != nil {
		return nil, report, fmt.Errorf("failed to query vulnerability candidates: %w", err)
	}

	// 3. Match candidate version ranges against installed component versions
	var findings []domain.RawFinding
	// Several advisories, or the range and the version list of one, may say the same of a package: that is one finding.
	type pair struct{ ref, purl, version, id string }
	found := map[pair]int{}
	for _, adv := range advisories {
		for _, t := range byBase[adv.PurlBase] {
			comp := t.comp
			if about, err := t.applies(adv); err != nil {
				report.notCompared(adv, comp.Purl, t.version, err)
				continue
			} else if !about || !report.decide(t.boundsFor(adv), comp.Purl, t.version) {
				continue
			}

			key := pair{comp.Ref, comp.Purl, comp.Version, adv.ID}
			if i, ok := found[key]; ok {
				f := &findings[i]
				for _, id := range adv.Aliases {
					if !slices.Contains(f.VulnIDs, id) {
						f.VulnIDs = append(f.VulnIDs, id)
					}
				}
				if f.Location.Package.FixedVersion == "" {
					f.Location.Package.FixedVersion = adv.Fixed
				}
				continue
			}
			found[key] = len(findings)

			sev := domain.ParseSeverity(adv.Severity)
			// An advisory that names no severity word is graded by its CVSS score. A word the parser does not know comes back as unknown.
			if (sev == domain.SeverityInfo || sev == domain.SeverityUnknown) && adv.CVSSScore > 0 {
				switch {
				case adv.CVSSScore >= 9.0:
					sev = domain.SeverityCritical
				case adv.CVSSScore >= 7.0:
					sev = domain.SeverityHigh
				case adv.CVSSScore >= 4.0:
					sev = domain.SeverityMedium
				default:
					sev = domain.SeverityLow
				}
			}

			title := adv.Summary
			if title == "" {
				title = fmt.Sprintf("Vulnerability %s in %s", adv.ID, comp.Name)
			}

			findings = append(findings, domain.RawFinding{
				RuleID:        adv.ID,
				Title:         title,
				ToolSeverity:  adv.Severity,
				Severity:      sev,
				CVSSVector:    adv.CVSSVector,
				CWEs:          adv.CWEs,
				VulnIDs:       append([]string{adv.ID}, adv.Aliases...),
				Description:   adv.Description,
				Category:      domain.CategorySCA,
				ScannerFamily: "rampart-sca",
				Location: domain.Location{
					Package: &domain.PackageLocation{
						Purl:             comp.Purl,
						PurlBase:         comp.PurlBase,
						ComponentName:    comp.Name,
						InstalledVersion: comp.Version,
						FixedVersion:     adv.Fixed,
					},
				},
			})
		}
	}

	return findings, report, nil
}
