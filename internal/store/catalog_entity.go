package store

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

// ApplicationCatalogEntity is the Backstage entity that describes an application, with the file it came from (D193).
type ApplicationCatalogEntity struct {
	Content   string               `json:"content"`
	Entity    domain.CatalogEntity `json:"entity"`
	UpdatedBy string               `json:"updated_by"`
	UpdatedAt time.Time            `json:"updated_at"`
}

// SaveApplicationCatalogEntity stores the file and the entity chosen from it, replacing the ones before. A nil
// entity removes them.
func (s *PostgresStore) SaveApplicationCatalogEntity(ctx context.Context, tenantID, appID uuid.UUID, content string, e *domain.CatalogEntity, by string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if e == nil {
			_, err := tx.Exec(ctx, `DELETE FROM application_catalog_entity WHERE tenant_id = $1 AND application_id = $2`, tenantID, appID)
			return err
		}
		// Only for an application of this tenant: the foreign key alone would take another tenant's id.
		tag, err := tx.Exec(ctx, `
			INSERT INTO application_catalog_entity (tenant_id, application_id, content, entity_ref, owner_ref, system_ref, lifecycle, updated_by, updated_at)
			SELECT $1, a.id, $3, $4, $5, $6, $7, $8, NOW() FROM application a WHERE a.tenant_id = $1 AND a.id = $2
			ON CONFLICT (tenant_id, application_id) DO UPDATE SET
				content = EXCLUDED.content, entity_ref = EXCLUDED.entity_ref, owner_ref = EXCLUDED.owner_ref,
				system_ref = EXCLUDED.system_ref, lifecycle = EXCLUDED.lifecycle, updated_by = EXCLUDED.updated_by, updated_at = NOW()`,
			tenantID, appID, content, e.Ref, e.Owner, e.System, e.Lifecycle, by)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

// GetApplicationCatalogEntity reads the stored entity; nil when the application has none.
func (s *PostgresStore) GetApplicationCatalogEntity(ctx context.Context, tenantID, appID uuid.UUID) (*ApplicationCatalogEntity, error) {
	var out *ApplicationCatalogEntity
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var c ApplicationCatalogEntity
		err := tx.QueryRow(ctx, `SELECT content, entity_ref, owner_ref, system_ref, lifecycle, updated_by, updated_at
			FROM application_catalog_entity WHERE tenant_id = $1 AND application_id = $2`, tenantID, appID).
			Scan(&c.Content, &c.Entity.Ref, &c.Entity.Owner, &c.Entity.System, &c.Entity.Lifecycle, &c.UpdatedBy, &c.UpdatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err == nil {
			out = &c
		}
		return err
	})
	return out, err
}
