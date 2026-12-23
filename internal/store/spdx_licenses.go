package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// SPDXLicense is what the SPDX licence list says of one licence (D204). FSFLibre is nil when the list does not say.
type SPDXLicense struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	OSIApproved bool   `json:"osi_approved"`
	FSFLibre    *bool  `json:"fsf_libre"`
	Deprecated  bool   `json:"deprecated"`
}

// SPDXLicenseList is the list the spdxLicenses feed read last; empty when the feed is off or has not run.
type SPDXLicenseList struct {
	Items      []SPDXLicense `json:"items"`
	Version    string        `json:"list_version"`
	ReleasedAt *time.Time    `json:"released_at"`
}

// ListSPDXLicenses reads the list, by id. It is the same for every tenant.
func (s *PostgresStore) ListSPDXLicenses(ctx context.Context) (SPDXLicenseList, error) {
	out := SPDXLicenseList{Items: []SPDXLicense{}}
	rows, err := s.pool.Query(ctx, `SELECT id, name, osi_approved, fsf_libre, deprecated, list_version, released_at FROM spdx_license ORDER BY id`)
	if err != nil {
		return out, err
	}
	var l SPDXLicense
	_, err = pgx.ForEachRow(rows, []any{&l.ID, &l.Name, &l.OSIApproved, &l.FSFLibre, &l.Deprecated, &out.Version, &out.ReleasedAt}, func() error {
		out.Items = append(out.Items, l)
		return nil
	})
	return out, err
}
