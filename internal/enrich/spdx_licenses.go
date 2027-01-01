package enrich

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// The SPDX licence list (docs/54 W6, D204): which licences the OSI approved and which the FSF calls free, as the list
// itself says. It is a feed like the others and not a table in the code, so a new release needs no new Rampart.

const (
	DefaultSPDXLicensesURL = "https://spdx.org/licenses/licenses.json"
	SourceSPDXLicenses     = "spdx_licenses"
	maxSPDXBytes           = 16 << 20 // the list of 2026-09 (3.29.0) is 0.3 MB
)

// SPDXLicense is one entry of the list. FSFLibre is nil when the list does not say.
type SPDXLicense struct {
	ID          string `json:"licenseId"`
	Name        string `json:"name"`
	OSIApproved bool   `json:"isOsiApproved"`
	FSFLibre    *bool  `json:"isFsfLibre"`
	Deprecated  bool   `json:"isDeprecatedLicenseId"`
}

// SPDXLicenseList is the published licenses.json.
type SPDXLicenseList struct {
	Version  string        `json:"licenseListVersion"`
	Released string        `json:"releaseDate"`
	Licenses []SPDXLicense `json:"licenses"`
}

// ParseSPDXLicenses reads licenses.json. A file that is not the list (no version, no licence, an entry without an id, an
// id twice) is an error, so the last good list stays.
func ParseSPDXLicenses(r io.Reader) (*SPDXLicenseList, error) {
	var l SPDXLicenseList
	dec := json.NewDecoder(r)
	if err := dec.Decode(&l); err != nil {
		return nil, fmt.Errorf("spdx licences: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("spdx licences: unexpected trailing data after JSON document")
	}
	if l.Version == "" || len(l.Licenses) == 0 {
		return nil, fmt.Errorf("spdx licences: the file has no licenseListVersion or no licences; it is not the SPDX licence list")
	}
	seen := make(map[string]bool, len(l.Licenses))
	for i := range l.Licenses {
		id := strings.TrimSpace(l.Licenses[i].ID)
		if id == "" || seen[strings.ToLower(id)] {
			return nil, fmt.Errorf("spdx licences: entry %d has no licenseId or repeats one (%q)", i, id)
		}
		seen[strings.ToLower(id)] = true
		l.Licenses[i].ID = id
	}
	return &l, nil
}

func (s *FeedSyncer) syncSPDXLicenses(ctx context.Context, cfg FeedConfig, src optionalSource) (int, error) {
	body, err := cfg.getWith(ctx, src.url, src.token, maxSPDXBytes)
	if err != nil {
		return 0, err
	}
	defer func() { _ = body.Close() }()
	l, err := ParseSPDXLicenses(body)
	if err != nil {
		return 0, err
	}
	var released *time.Time
	if t, err := time.Parse(time.RFC3339, l.Released); err == nil {
		released = &t
	} else if t, err := time.Parse(time.DateOnly, l.Released); err == nil { // how releases before 2024 wrote it
		released = &t
	}
	rows := make([][]any, len(l.Licenses))
	for i, x := range l.Licenses {
		rows[i] = []any{x.ID, x.Name, x.OSIApproved, x.FSFLibre, x.Deprecated, l.Version, released}
	}
	// One transaction: a reader sees the old list or the new one.
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM spdx_license`); err != nil {
			return err
		}
		_, err := tx.CopyFrom(ctx, pgx.Identifier{"spdx_license"},
			[]string{"id", "name", "osi_approved", "fsf_libre", "deprecated", "list_version", "released_at"}, pgx.CopyFromRows(rows))
		return err
	})
	if err != nil {
		return 0, fmt.Errorf("writing the spdx licences: %w", err)
	}
	return len(rows), nil
}
