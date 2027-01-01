package store

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// componentCols are the columns of sbom_component that make a domain.SBOMComponent, in the order scanComponent reads.
const componentCols = `ref, purl, purl_base, name, version, licenses, coalesce(scope, ''), direct, hashes,
	coalesce(cpe, ''), coalesce(supplier, ''), authors, coalesce(publisher, ''), coalesce(copyright, ''),
	coalesce(component_type, ''), external_refs`

// scanComponent reads one row of componentCols. The identity columns (docs/54 W7, D160) are NULL for a component whose
// reader did not state them, and stay empty.
func scanComponent(row pgx.Row) (domain.SBOMComponent, error) {
	var (
		c                    domain.SBOMComponent
		hashesJSON, refsJSON []byte
	)
	if err := row.Scan(&c.Ref, &c.Purl, &c.PurlBase, &c.Name, &c.Version, &c.Licenses, &c.Scope, &c.Direct, &hashesJSON,
		&c.CPE, &c.Supplier, &c.Authors, &c.Publisher, &c.Copyright, &c.Type, &refsJSON); err != nil {
		return c, err
	}
	if len(hashesJSON) > 0 {
		_ = json.Unmarshal(hashesJSON, &c.Hashes)
	}
	if len(refsJSON) > 0 {
		_ = json.Unmarshal(refsJSON, &c.ExternalRefs)
	}
	return c, nil
}

// nullText stores an empty value as NULL: the SBOM did not state it.
func nullText(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// nullTextArray stores an empty list as NULL.
func nullTextArray(v []string) []string {
	if len(v) == 0 {
		return nil
	}
	return v
}

// externalRefsJSON stores the references as a JSON list, or NULL when there are none.
func externalRefsJSON(refs []domain.ExternalRef) []byte {
	if len(refs) == 0 {
		return nil
	}
	b, err := json.Marshal(refs)
	if err != nil {
		return nil
	}
	return b
}

// SaveTenantInternalPackages stores Tenant.spec.internalPackages (docs/54 W7, D160). The list replaces the one stored:
// the resource is the truth, and an empty list clears it. Written by the operator role, as the rest of the tenant row.
func (s *PostgresStore) SaveTenantInternalPackages(ctx context.Context, tenantID uuid.UUID, patterns []string) error {
	if patterns == nil {
		patterns = []string{}
	}
	tag, err := s.pool.Exec(ctx, `UPDATE tenant SET internal_packages = $2 WHERE id = $1`, tenantID, patterns)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// TenantInternalPackages returns the internal package patterns of a tenant; none when the tenant lists none.
func (s *PostgresStore) TenantInternalPackages(ctx context.Context, tenantID uuid.UUID) ([]string, error) {
	var out []string
	err := s.pool.QueryRow(ctx, `SELECT internal_packages FROM tenant WHERE id = $1`, tenantID).Scan(&out)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return out, err
}
