package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// SaveTenantQuotas replaces the quotas of a tenant with those of its resource (Tenant.spec.quotas, D233).
func (s *PostgresStore) SaveTenantQuotas(ctx context.Context, tenantID uuid.UUID, q domain.TenantQuotas) error {
	raw, err := json.Marshal(q)
	if err != nil {
		return err
	}
	tag, err := s.pool.Exec(ctx, `UPDATE tenant SET quotas = $2 WHERE id = $1`, tenantID, raw)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// TenantQuotas returns the quotas of a tenant; none when it sets none.
func (s *PostgresStore) TenantQuotas(ctx context.Context, tenantID uuid.UUID) (domain.TenantQuotas, error) {
	var (
		q   domain.TenantQuotas
		raw []byte
	)
	err := s.pool.QueryRow(ctx, `SELECT quotas FROM tenant WHERE id = $1`, tenantID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return q, ErrNotFound
	}
	if err != nil {
		return q, err
	}
	if err := json.Unmarshal(raw, &q); err != nil {
		return domain.TenantQuotas{}, fmt.Errorf("the quotas of tenant %s cannot be read: %w", tenantID, err)
	}
	return q, nil
}
