package store

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"rampart/internal/domain"
)

var _ domain.TrackerMappings = (*PostgresStore)(nil)

func (s *PostgresStore) ListTrackerMappings(ctx context.Context, tenantID uuid.UUID, connector string) ([]domain.TrackerMapping, error) {
	var out []domain.TrackerMapping
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT kind, source, target, target_name, chosen_by, chosen_at FROM tracker_mapping
			WHERE tenant_id = $1 AND connector = $2 ORDER BY kind, source`, tenantID, connector)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (domain.TrackerMapping, error) {
			m := domain.TrackerMapping{Origin: domain.MappingFromScreen}
			err := r.Scan(&m.Kind, &m.Source, &m.Target, &m.TargetName, &m.By, &m.At)
			return m, err
		})
		return err
	})
	return out, err
}

func (s *PostgresStore) SetTrackerMapping(ctx context.Context, tenantID uuid.UUID, connector string, m domain.TrackerMapping) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tracker_mapping (tenant_id, connector, kind, source, target, target_name, chosen_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7)
			ON CONFLICT (tenant_id, connector, kind, source) DO UPDATE SET target = EXCLUDED.target, target_name = EXCLUDED.target_name,
				chosen_by = EXCLUDED.chosen_by, chosen_at = NOW()`,
			tenantID, connector, m.Kind, domain.MappingKey(m.Kind, m.Source), m.Target, m.TargetName, m.By)
		return err
	})
}

func (s *PostgresStore) ClearTrackerMapping(ctx context.Context, tenantID uuid.UUID, connector, kind, source string) (bool, error) {
	found := false
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM tracker_mapping WHERE tenant_id = $1 AND connector = $2 AND kind = $3 AND source = $4`,
			tenantID, connector, kind, domain.MappingKey(kind, source))
		found = tag.RowsAffected() > 0
		return err
	})
	return found, err
}

func (s *PostgresStore) TrackerSources(ctx context.Context, tenantID uuid.UUID, kind string, limit int) ([]domain.TrackerSource, error) {
	value, join := "", ""
	switch kind {
	case domain.MapPerson:
		value = `lower(f.owner)`
	case domain.MapTeam:
		value = `f.team`
	case domain.MapApplication:
		value, join = `a.name`, `JOIN application a ON a.tenant_id = f.tenant_id AND a.id = f.application_id`
	case domain.MapSeverity:
		value = `f.severity`
	default:
		return nil, fmt.Errorf("no such kind of mapping: %q", kind)
	}
	var out []domain.TrackerSource
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT v, count(*) FROM (SELECT `+value+` AS v FROM finding f `+join+`
				WHERE f.tenant_id = $1 AND f.state IN `+activeStates+`) x
			WHERE coalesce(v, '') <> '' GROUP BY v ORDER BY count(*) DESC, v LIMIT $2`, tenantID, limit)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowToStructByPos[domain.TrackerSource])
		return err
	})
	return out, err
}
