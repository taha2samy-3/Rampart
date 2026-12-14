package store

import (
	"context"
	"encoding/json"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/compliance"
)

// ApplicationCoverageRow summarizes one application's scan coverage over the requested window (B6 + B4).
type ApplicationCoverageRow struct {
	ApplicationID     uuid.UUID         `json:"application_id"`
	Slug              string            `json:"slug"`
	Name              string            `json:"name"`
	Team              string            `json:"team,omitempty"`
	OnCall            string            `json:"on_call,omitempty"`
	Labels            map[string]string `json:"labels,omitempty"`
	CoveredCategories []string          `json:"covered_categories"`
	MissingCategories []string          `json:"missing_categories"`
	LastScanAt        *time.Time        `json:"last_scan_at,omitempty"`
}

// RequiredCoverageCategories are the core P1 scan categories tracked tenant-wide (docs/01 B6).
var RequiredCoverageCategories = []string{"sast", "sca", "secret", "container"}

// ListTenantCoverage returns scan coverage gaps for every application in the tenant over windowDays (B6).
func (s *PostgresStore) ListTenantCoverage(ctx context.Context, tenantID uuid.UUID, windowDays int) ([]ApplicationCoverageRow, error) {
	if windowDays <= 0 {
		windowDays = 30
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -windowDays)
	var rowsOut []ApplicationCoverageRow

	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		appRows, err := tx.Query(ctx, `
			SELECT id, slug, name, team, on_call, labels
			  FROM application
			 WHERE tenant_id = $1
			 ORDER BY name ASC`, tenantID)
		if err != nil {
			return err
		}
		defer appRows.Close()

		byApp := map[uuid.UUID]*ApplicationCoverageRow{}
		order := []uuid.UUID{}
		for appRows.Next() {
			var r ApplicationCoverageRow
			var labelsRaw []byte
			if err := appRows.Scan(&r.ApplicationID, &r.Slug, &r.Name, &r.Team, &r.OnCall, &labelsRaw); err != nil {
				return err
			}
			if len(labelsRaw) > 2 {
				_ = json.Unmarshal(labelsRaw, &r.Labels)
			}
			r.CoveredCategories = []string{}
			r.MissingCategories = []string{}
			byApp[r.ApplicationID] = &r
			order = append(order, r.ApplicationID)
		}
		if err := appRows.Err(); err != nil {
			return err
		}

		// Latest completed ingest run per (application_id, parser) within windowDays.
		runRows, err := tx.Query(ctx, `
			SELECT application_id, parser, MAX(completed_at)
			  FROM ingest_run
			 WHERE tenant_id = $1 AND status = 'completed' AND completed_at >= $2
			 GROUP BY application_id, parser`, tenantID, cutoff)
		if err != nil {
			return err
		}
		defer runRows.Close()

		coveredByApp := map[uuid.UUID]map[string]bool{}
		for runRows.Next() {
			var appID uuid.UUID
			var parser string
			var ts time.Time
			if err := runRows.Scan(&appID, &parser, &ts); err != nil {
				return err
			}
			r, ok := byApp[appID]
			if !ok {
				continue
			}
			if r.LastScanAt == nil || ts.After(*r.LastScanAt) {
				tCopy := ts
				r.LastScanAt = &tCopy
			}
			if coveredByApp[appID] == nil {
				coveredByApp[appID] = map[string]bool{}
			}
			for _, cat := range compliance.CategoriesOf(parser, nil) {
				if cat == "secrets" {
					cat = "secret"
				}
				coveredByApp[appID][cat] = true
			}
		}
		if err := runRows.Err(); err != nil {
			return err
		}

		for _, id := range order {
			r := byApp[id]
			cov := coveredByApp[id]
			for _, req := range RequiredCoverageCategories {
				if cov != nil && cov[req] {
					r.CoveredCategories = append(r.CoveredCategories, req)
				} else {
					r.MissingCategories = append(r.MissingCategories, req)
				}
			}
			sort.Strings(r.CoveredCategories)
			sort.Strings(r.MissingCategories)
			rowsOut = append(rowsOut, *r)
		}
		return nil
	})
	return rowsOut, err
}
