package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

)

// ApplicationCoverageRow is one application's scan coverage over the requested window (B6), with its owners (B4).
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

// ListCoverageApplications returns every application of the tenant with its team, on-call and labels, by name. Which
// scans each one had is read by the API from RecentScans, as the compliance page reads it, so both agree (B6).
func (s *PostgresStore) ListCoverageApplications(ctx context.Context, tenantID uuid.UUID) ([]ApplicationCoverageRow, error) {
	var out []ApplicationCoverageRow
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, slug, name, coalesce(team, ''), coalesce(on_call, ''), labels
			  FROM application
			 WHERE tenant_id = $1
			 ORDER BY name ASC, id ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ApplicationCoverageRow
			var labelsRaw []byte
			if err := rows.Scan(&r.ApplicationID, &r.Slug, &r.Name, &r.Team, &r.OnCall, &labelsRaw); err != nil {
				return err
			}
			if len(labelsRaw) > 2 {
				_ = json.Unmarshal(labelsRaw, &r.Labels)
			}
			r.CoveredCategories, r.MissingCategories = []string{}, []string{}
			out = append(out, r)
		}
		return rows.Err()
	})
	return out, err
}
