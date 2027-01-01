package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

var _ domain.TicketTrackerStore = (*PostgresStore)(nil)

func (s *PostgresStore) SaveTicketTracker(ctx context.Context, tt domain.TicketTracker) error {
	if tt.ID == uuid.Nil {
		tt.ID = domain.NewID()
	}
	if tt.Generation == 0 {
		tt.Generation = 1
	}
	enabled := tt.Enabled
	if tt.Spec.Enabled != nil {
		enabled = *tt.Spec.Enabled
	}
	specJSON, err := json.Marshal(tt.Spec)
	if err != nil {
		return err
	}
	statusJSON, err := json.Marshal(tt.Status)
	if err != nil {
		return err
	}
	return s.withTenantTx(ctx, tt.TenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			INSERT INTO ticket_tracker (id, tenant_id, namespace, name, generation, enabled, spec, status, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), NOW())
			ON CONFLICT (tenant_id, namespace, name)
			DO UPDATE SET generation = EXCLUDED.generation, enabled = EXCLUDED.enabled,
			              spec = EXCLUDED.spec, status = EXCLUDED.status, updated_at = NOW()
			  WHERE (ticket_tracker.generation, ticket_tracker.enabled, ticket_tracker.spec, ticket_tracker.status)
			        IS DISTINCT FROM (EXCLUDED.generation, EXCLUDED.enabled, EXCLUDED.spec, EXCLUDED.status)`, // it is saved every minute (D289)
			tt.ID, tt.TenantID, tt.Namespace, tt.Name, tt.Generation, enabled, specJSON, statusJSON,
		)
		return err
	})
}

func (s *PostgresStore) DeleteTicketTracker(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM ticket_tracker WHERE tenant_id = $1 AND namespace = $2 AND name = $3`,
			tenantID, namespace, name)
		return err
	})
}

func (s *PostgresStore) ListTicketTrackers(ctx context.Context, tenantID uuid.UUID) ([]domain.TicketTracker, error) {
	var out []domain.TicketTracker
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, namespace, name, generation, enabled, spec, status, created_at, updated_at
			  FROM ticket_tracker
			 WHERE tenant_id = $1
			 ORDER BY name ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			tt, err := scanTicketTracker(rows)
			if err != nil {
				return err
			}
			out = append(out, tt)
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) GetTicketTracker(ctx context.Context, tenantID uuid.UUID, namespace, name string) (*domain.TicketTracker, error) {
	var out *domain.TicketTracker
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		row := tx.QueryRow(ctx, `
			SELECT id, tenant_id, namespace, name, generation, enabled, spec, status, created_at, updated_at
			  FROM ticket_tracker
			 WHERE tenant_id = $1 AND namespace = $2 AND name = $3`, tenantID, namespace, name)
		tt, err := scanTicketTracker(row)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		out = &tt
		return nil
	})
	return out, err
}

func scanTicketTracker(row interface{ Scan(dest ...any) error }) (domain.TicketTracker, error) {
	var (
		tt        domain.TicketTracker
		specRaw   []byte
		statusRaw []byte
		createdAt time.Time
		updatedAt time.Time
	)
	if err := row.Scan(&tt.ID, &tt.TenantID, &tt.Namespace, &tt.Name, &tt.Generation, &tt.Enabled, &specRaw, &statusRaw, &createdAt, &updatedAt); err != nil {
		return tt, err
	}
	if len(specRaw) > 0 {
		_ = json.Unmarshal(specRaw, &tt.Spec)
	}
	if len(statusRaw) > 0 {
		_ = json.Unmarshal(statusRaw, &tt.Status)
	}
	tt.CreatedAt = createdAt
	tt.UpdatedAt = updatedAt
	return tt, nil
}
