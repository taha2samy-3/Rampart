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
	ApplicationID uuid.UUID `json:"application_id"`
	Slug          string    `json:"slug"`
	Name          string    `json:"name"`
	Team          string    `json:"team,omitempty"`
	// TeamSource says where Team came from: "manual" (a person chose it in Rampart), "resource" (the Application resource) or "backstage" (the owner of its
	// catalog entity, used only when the resource names no team; D193).
	TeamSource        string            `json:"team_source,omitempty"`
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
			SELECT a.id, a.slug, a.name,
			       CASE WHEN a.assigned_team <> '' THEN a.assigned_team WHEN coalesce(a.team, '') <> '' THEN a.team ELSE coalesce(c.owner_ref, '') END,
			       CASE WHEN a.assigned_team <> '' THEN 'manual' WHEN coalesce(a.team, '') <> '' THEN 'resource' WHEN c.owner_ref IS NOT NULL THEN 'backstage' ELSE '' END,
			       coalesce(a.on_call, ''), a.labels
			  FROM application a
			  LEFT JOIN application_catalog_entity c ON c.tenant_id = a.tenant_id AND c.application_id = a.id
			 WHERE a.tenant_id = $1
			 ORDER BY a.name ASC, a.id ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var r ApplicationCoverageRow
			var labelsRaw []byte
			if err := rows.Scan(&r.ApplicationID, &r.Slug, &r.Name, &r.Team, &r.TeamSource, &r.OnCall, &labelsRaw); err != nil {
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
