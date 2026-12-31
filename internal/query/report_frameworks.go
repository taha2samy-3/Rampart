package query

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/compliance"
	"rampart/internal/domain"
	"rampart/internal/store"
)

// controlsByApp is a store that counts what bears on the controls for many applications at once.
type controlsByApp interface {
	ControlsByApplication(ctx context.Context, tenantID uuid.UUID, apps []uuid.UUID, controls []store.ControlMatch) (map[uuid.UUID]map[string]store.ControlReading, error)
}

// ReportFrameworks says where each application stands against the frameworks that it has to answer to (compliance.Chosen), for a security
// report (D284). Each one is read with the rule of the page of an application; but what it is read from is asked once for all of them.
func (a *API) ReportFrameworks(ctx context.Context, tenantID uuid.UUID, apps []uuid.UUID, now time.Time) (map[uuid.UUID]*domain.ReportCompliance, error) {
	rd, ok := a.store.(store.ComplianceReader)
	by, ok2 := a.store.(controlsByApp)
	if !ok || !ok2 {
		return nil, errUnsupported
	}
	out := map[uuid.UUID]*domain.ReportCompliance{}
	if len(apps) == 0 {
		return out, nil
	}
	fws, _, err := a.frameworks(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	slices.SortStableFunc(fws, func(x, y compliance.Framework) int {
		return strings.Compare(strings.ToLower(x.Name), strings.ToLower(y.Name))
	})
	scopes := map[uuid.UUID][]string{}
	if sl, ok := a.store.(scopeLister); ok {
		if scopes, err = sl.ApplicationComplianceScopes(ctx, tenantID); err != nil {
			return nil, err
		}
	}
	chosen := map[uuid.UUID]map[string]bool{}
	wanted := map[string]bool{}
	for _, app := range apps {
		fs, unmet := compliance.Chosen(fws, scopes[app])
		out[app], chosen[app] = &domain.ReportCompliance{Scope: scopes[app], Unmet: unmet}, map[string]bool{}
		for _, f := range fs {
			chosen[app][f.ID], wanted[f.ID] = true, true
		}
	}
	fws = slices.DeleteFunc(fws, func(f compliance.Framework) bool { return !wanted[f.ID] })
	// Two frameworks can have a control of the same name, so each is asked about under the name of both. PostgreSQL keeps no NUL in JSON.
	id := func(fw, control string) string { return fw + "\x1f" + control }
	var all []store.ControlMatch
	for _, fw := range fws {
		for _, m := range matchesOf(fw) {
			m.ID = id(fw.ID, m.ID)
			all = append(all, m)
		}
	}
	readings, err := by.ControlsByApplication(ctx, tenantID, apps, all)
	if err != nil {
		return nil, err
	}
	fromFindings, err := rd.FamilyFindingCategories(ctx, tenantID)
	if err != nil {
		return nil, err
	}
	extra := a.familyCategories(ctx, tenantID, fromFindings)
	scans := map[int][]store.ScanEvidence{} // by window
	levels := map[int]map[uuid.UUID]store.AppBuildLevel{}
	builds, levelsKept := a.store.(buildLevelReader)
	for _, fw := range fws {
		window := fw.Window()
		since := now.AddDate(0, 0, -window)
		if _, ok := scans[window]; !ok {
			if scans[window], err = rd.RecentScans(ctx, tenantID, apps, since); err != nil {
				return nil, err
			}
		}
		if _, ok := levels[window]; !ok && levelsKept && hasBuildLevels(fw) {
			if levels[window], err = builds.LatestBuildLevels(ctx, tenantID, apps, since); err != nil {
				return nil, err
			}
		}
		var atts []store.Attestation
		if hasManual(fw) {
			if atts, err = rd.Attestations(ctx, tenantID, fw.ID); err != nil {
				return nil, err
			}
		}
		for i := range apps {
			app := apps[i]
			if !chosen[app][fw.ID] {
				continue
			}
			facts := controlFacts{counts: map[string]store.ControlCount{}, deadlines: map[string]store.ControlDeadline{}, extra: extra, levels: levels[window], levelsKept: levelsKept, atts: atts}
			for _, c := range fw.Controls {
				if r, ok := readings[app][id(fw.ID, c.ID)]; ok {
					facts.counts[c.ID], facts.deadlines[c.ID] = r.Count, r.Deadline
				}
			}
			for _, s := range scans[window] {
				if s.App == app {
					facts.scans = append(facts.scans, s)
				}
			}
			out[app].Frameworks = append(out[app].Frameworks, reportFramework(readFramework(fw, &app, []uuid.UUID{app}, &facts, now)))
		}
	}
	return out, nil
}

// reportFramework is a reading as a report prints it.
func reportFramework(st *TaxonomyStatus) domain.ReportFramework {
	f := domain.ReportFramework{ID: st.ID, Name: st.Name, Version: st.Version}
	var atRisk []domain.ReportControl
	for _, c := range st.Controls {
		switch compliance.Status(c.Status) {
		case compliance.StatusClear:
			f.Met++
		case compliance.StatusAtRisk:
			f.AtRisk++
			atRisk = append(atRisk, domain.ReportControl{ID: c.ID, Name: c.Name, AtRisk: true, Why: c.Reason})
		case compliance.StatusOpen:
			f.NotMet++
			f.Broken = append(f.Broken, domain.ReportControl{ID: c.ID, Name: c.Name, Why: c.Reason})
		default:
			f.Unknown++
			i := slices.IndexFunc(f.Missing, func(m domain.ReportMissing) bool { return m.Why == c.Reason })
			if i < 0 {
				i, f.Missing = len(f.Missing), append(f.Missing, domain.ReportMissing{Why: c.Reason})
			}
			f.Missing[i].Controls = append(f.Missing[i].Controls, c.ID)
		}
	}
	f.Broken = append(f.Broken, atRisk...)
	return f
}
