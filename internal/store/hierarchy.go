package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"rampart/internal/domain"
	"rampart/internal/risk"
)

// EnsureHierarchyPath walks or creates nodes for segments (e.g. ["fintech", "payments"])
// ensuring each node exists with its path slug (e.g. "fintech", "fintech.payments") (D17, docs/04).
func (s *PostgresStore) EnsureHierarchyPath(ctx context.Context, tenantID uuid.UUID, segments []string) (*domain.HierarchyNode, error) {
	var lastNode *domain.HierarchyNode
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		lastNode, err = ensureHierarchyPathTx(ctx, tx, tenantID, segments)
		return err
	})
	return lastNode, err
}

// ensureHierarchyPathTx is EnsureHierarchyPath's logic against an already-open transaction, so a caller that is
// itself inside withTenantTx (e.g. SaveApplication) can create the hierarchy path atomically with its own write
// instead of opening a second, independent transaction via a fresh pool connection (D62: the two used to commit
// separately, so a rollback of the outer write could leave a hierarchy_node orphaned).
func ensureHierarchyPathTx(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, segments []string) (*domain.HierarchyNode, error) {
	if len(segments) == 0 {
		return nil, nil
	}

	var lastNode *domain.HierarchyNode
	var pathParts []string

	err := func() error {
		for _, seg := range segments {
			slug := slugifyHierarchy(seg)
			if slug == "" {
				continue
			}
			pathParts = append(pathParts, slug)
			currentPath := strings.Join(pathParts, ".")

			var parentID *uuid.UUID
			if lastNode != nil {
				parentID = &lastNode.ID
			}

			// Try to find existing node by path
			var existing domain.HierarchyNode
			var pID *uuid.UUID
			var tags []string
			var meta []byte
			row := tx.QueryRow(ctx, `
				SELECT id, tenant_id, parent_id, name, slug, path, tags, metadata, created_at, updated_at
				FROM hierarchy_node WHERE tenant_id = $1 AND path = $2`, tenantID, currentPath)
			err := row.Scan(&existing.ID, &existing.TenantID, &pID, &existing.Name, &existing.Slug,
				&existing.Path, &tags, &meta, &existing.CreatedAt, &existing.UpdatedAt)

			if err == nil {
				existing.ParentID = pID
				existing.Tags = tags
				if len(meta) > 0 {
					_ = json.Unmarshal(meta, &existing.Metadata)
				}
				lastNode = &existing
				continue
			} else if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}

			// Create new node
			newNode := domain.HierarchyNode{
				ID:        domain.NewID(),
				TenantID:  tenantID,
				ParentID:  parentID,
				Name:      capitalize(seg),
				Slug:      slug,
				Path:      currentPath,
				Tags:      []string{},
				Metadata:  map[string]any{},
				CreatedAt: time.Now().UTC(),
				UpdatedAt: time.Now().UTC(),
			}

			metaJSON, _ := json.Marshal(newNode.Metadata)
			_, err = tx.Exec(ctx, `
				INSERT INTO hierarchy_node (id, tenant_id, parent_id, name, slug, path, tags, metadata, created_at, updated_at)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
				ON CONFLICT (tenant_id, path) DO UPDATE SET updated_at = NOW()`,
				newNode.ID, tenantID, parentID, newNode.Name, newNode.Slug, newNode.Path,
				newNode.Tags, metaJSON, newNode.CreatedAt, newNode.UpdatedAt,
			)
			if err != nil {
				return fmt.Errorf("creating hierarchy node %q: %w", currentPath, err)
			}
			lastNode = &newNode
		}
		return nil
	}()

	return lastNode, err
}

// ListHierarchyNodes returns all hierarchy nodes for a tenant ordered by path.
func (s *PostgresStore) ListHierarchyNodes(ctx context.Context, tenantID uuid.UUID) ([]*domain.HierarchyNode, error) {
	var nodes []*domain.HierarchyNode
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			SELECT id, tenant_id, parent_id, name, slug, path, tags, metadata, created_at, updated_at, `+hierarchyResource+`
			FROM hierarchy_node n WHERE tenant_id = $1 ORDER BY path ASC`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()

		for rows.Next() {
			var n domain.HierarchyNode
			var pID *uuid.UUID
			var tags []string
			var meta []byte
			if err := rows.Scan(&n.ID, &n.TenantID, &pID, &n.Name, &n.Slug, &n.Path, &tags, &meta, &n.CreatedAt, &n.UpdatedAt, &n.Resource); err != nil {
				return err
			}
			n.ParentID = pID
			n.Tags = tags
			if len(meta) > 0 {
				_ = json.Unmarshal(meta, &n.Metadata)
			}
			nodes = append(nodes, &n)
		}
		return rows.Err()
	})
	return nodes, err
}

// hierarchyResource is "namespace/name" of the resource that declares a node n, or empty.
const hierarchyResource = `CASE WHEN n.managed_by = 'crd' THEN n.resource_namespace || '/' || n.resource_name ELSE '' END`

// underNode holds for an application a of the node n, or of anything under it. starts_with, not LIKE: a path holds
// underscores, which LIKE reads as any character.
const underNode = `(a.hierarchy_node_id = n.id OR a.hierarchy_path = n.path OR starts_with(a.hierarchy_path, n.path || '.'))`

// HierarchyRollups aggregates finding statistics and posture scores across hierarchy nodes (docs/06 section 2).
func (s *PostgresStore) HierarchyRollups(ctx context.Context, tenantID uuid.UUID) ([]domain.HierarchyRollup, error) {
	var rollups []domain.HierarchyRollup
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `
			WITH f AS (
				SELECT application_id,
				       count(*) FILTER (WHERE risk_band = 'critical') AS critical,
				       count(*) FILTER (WHERE risk_band = 'high') AS high,
				       count(*) FILTER (WHERE risk_band = 'medium') AS medium,
				       count(*) FILTER (WHERE coalesce(nullif(risk_band, ''), 'low') = 'low') AS low,
				       max(risk_score) AS risk,
				       count(*) FILTER (WHERE sla_breached_at IS NOT NULL) AS breached
				  FROM finding WHERE tenant_id = $1 AND application_id IS NOT NULL AND state IN `+activeStates+`
				 GROUP BY application_id
			), assets AS (
				SELECT application_id, count(*) AS n FROM asset WHERE tenant_id = $1 AND application_id IS NOT NULL GROUP BY application_id
			)
			SELECT n.id, n.tenant_id, n.parent_id, n.name, n.slug, n.path, n.tags, n.metadata, n.created_at, n.updated_at, `+hierarchyResource+`,
			       (SELECT count(*) FROM hierarchy_node c WHERE c.tenant_id = $1 AND c.parent_id = n.id),
			       count(a.id), coalesce(sum(f.critical), 0)::int, coalesce(sum(f.high), 0)::int, coalesce(sum(f.medium), 0)::int, coalesce(sum(f.low), 0)::int,
			       coalesce(max(f.risk), 0)::int, coalesce(sum(f.breached), 0)::int, coalesce(sum(assets.n), 0)::int
			  FROM hierarchy_node n
			  LEFT JOIN application a ON a.tenant_id = $1 AND `+underNode+`
			  LEFT JOIN f ON f.application_id = a.id
			  LEFT JOIN assets ON assets.application_id = a.id
			 WHERE n.tenant_id = $1
			 GROUP BY n.id
			 ORDER BY n.path`, tenantID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			r := domain.HierarchyRollup{Open: emptyBands()}
			var meta []byte
			var crit, high, med, low, assets int
			if err := rows.Scan(&r.ID, &r.TenantID, &r.ParentID, &r.Name, &r.Slug, &r.Path, &r.Tags, &meta, &r.CreatedAt, &r.UpdatedAt, &r.Resource,
				&r.ChildrenCount, &r.AppCount, &crit, &high, &med, &low, &r.RiskScore, &r.SLABreached, &assets); err != nil {
				return err
			}
			if len(meta) > 0 {
				_ = json.Unmarshal(meta, &r.Metadata)
			}
			r.Open["critical"], r.Open["high"], r.Open["medium"], r.Open["low"] = crit, high, med, low
			r.Exposure = crit + high
			// docs/06 section 2: by the assets of the subtree (D62).
			r.PostureScore = risk.CalculatePostureScore(r.Open, assets, nil, 0)
			rollups = append(rollups, r)
		}
		return rows.Err()
	})
	return rollups, err
}

// SaveHierarchyNode implements domain.HierarchyStore.
func (s *PostgresStore) SaveHierarchyNode(ctx context.Context, tenantID uuid.UUID, r domain.HierarchyResource) (domain.HierarchyState, error) {
	var out domain.HierarchyState
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var parentID *uuid.UUID
		path := r.Spec.Slug
		if r.Spec.Parent != "" {
			var parentPath string
			err := tx.QueryRow(ctx, `SELECT id, path FROM hierarchy_node WHERE tenant_id = $1 AND managed_by = 'crd' AND resource_namespace = $2 AND resource_name = $3 FOR SHARE`,
				tenantID, r.Namespace, r.Spec.Parent).Scan(&parentID, &parentPath)
			if errors.Is(err, pgx.ErrNoRows) {
				return fmt.Errorf("%w: no HierarchyNode %q is applied in namespace %q", domain.ErrHierarchyParent, r.Spec.Parent, r.Namespace)
			}
			if err != nil {
				return err
			}
			path = parentPath + "." + path
		}
		if err := domain.ValidateHierarchyScope(path); err != nil {
			return err
		}
		var have string
		err := tx.QueryRow(ctx, `SELECT path FROM hierarchy_node WHERE tenant_id = $1 AND managed_by = 'crd' AND resource_namespace = $2 AND resource_name = $3`,
			tenantID, r.Namespace, r.Name).Scan(&have)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if have != "" && have != path {
			return fmt.Errorf("%w: it is %s, and would be %s. Applications and access bindings name the path; make a new node, and let them name it", domain.ErrHierarchyMoved, have, path)
		}
		name := r.Spec.DisplayName
		if name == "" {
			name = capitalize(r.Name)
		}
		tags := r.Spec.Tags
		if tags == nil {
			tags = []string{}
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO hierarchy_node (id, tenant_id, parent_id, name, slug, path, tags, managed_by, resource_namespace, resource_name)
			VALUES ($1, $2, $3, $4, $5, $6, $7, 'crd', $8, $9)
			ON CONFLICT (tenant_id, path) DO UPDATE SET name = EXCLUDED.name, tags = EXCLUDED.tags, parent_id = EXCLUDED.parent_id,
				managed_by = 'crd', resource_namespace = EXCLUDED.resource_namespace, resource_name = EXCLUDED.resource_name,
				updated_at = CASE WHEN (hierarchy_node.name, hierarchy_node.tags, hierarchy_node.managed_by) IS DISTINCT FROM (EXCLUDED.name, EXCLUDED.tags, 'crd')
					THEN NOW() ELSE hierarchy_node.updated_at END
			WHERE hierarchy_node.managed_by = 'none' OR (hierarchy_node.resource_namespace, hierarchy_node.resource_name) = (EXCLUDED.resource_namespace, EXCLUDED.resource_name)`,
			domain.NewID(), tenantID, parentID, name, r.Spec.Slug, path, tags, r.Namespace, r.Name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			var other string
			if err := tx.QueryRow(ctx, `SELECT `+hierarchyResource+` FROM hierarchy_node n WHERE tenant_id = $1 AND path = $2`, tenantID, path).Scan(&other); err != nil {
				return err
			}
			return fmt.Errorf("%w: %s is the node of %s", domain.ErrHierarchyTaken, path, other)
		}
		out.Path = path
		return tx.QueryRow(ctx, `SELECT count(DISTINCT a.id), coalesce(max(f.risk_score), 0)
			FROM hierarchy_node n
			JOIN application a ON a.tenant_id = $1 AND `+underNode+`
			LEFT JOIN finding f ON f.tenant_id = $1 AND f.application_id = a.id AND f.state IN `+activeStates+`
			WHERE n.tenant_id = $1 AND n.path = $2`, tenantID, path).Scan(&out.Applications, &out.RiskScore)
	})
	return out, err
}

// OrphanHierarchyNode implements domain.HierarchyStore.
func (s *PostgresStore) OrphanHierarchyNode(ctx context.Context, tenantID uuid.UUID, namespace, name string) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE hierarchy_node SET managed_by = 'none', resource_namespace = NULL, resource_name = NULL, updated_at = NOW()
			WHERE tenant_id = $1 AND managed_by = 'crd' AND resource_namespace = $2 AND resource_name = $3`, tenantID, namespace, name)
		return err
	})
}

func slugifyHierarchy(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var out []rune
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' {
			out = append(out, r)
		} else if r == '-' || r == ' ' || r == '.' {
			out = append(out, '_')
		}
	}
	return strings.Trim(string(out), "_")
}

func capitalize(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
