package store

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"rampart/internal/domain"
)

// AccessBindings holds the scoped roles of docs/16 D48 and D213: the bindings made in the UI and the API, which are rows
// of access_binding, and those of the AccessBinding and ClusterAccessBinding resources, which are worked out from the
// stored resources when they are asked for.
type AccessBindings interface {
	// UpsertAccessBinding gives subject the role on the place; a second call for the same subject and place replaces the
	// role. ErrBindingTaken: the row there is for another kind of subject, or is not managed the same way.
	UpsertAccessBinding(ctx context.Context, tenantID uuid.UUID, b *domain.AccessBinding) error
	// ListAccessBindings lists the bindings of the tenant, or of one application, those of the resources included.
	ListAccessBindings(ctx context.Context, tenantID uuid.UUID, appID *uuid.UUID) ([]domain.AccessBinding, error)
	GetAccessBinding(ctx context.Context, tenantID, id uuid.UUID) (*domain.AccessBinding, error)
	// DeleteAccessBinding removes a row. What a resource grants is removed by changing the resource.
	DeleteAccessBinding(ctx context.Context, tenantID, id uuid.UUID) error
	// BindingsFor returns every binding that is for the caller (domain.BindingCaller.Is).
	BindingsFor(ctx context.Context, tenantID uuid.UUID, who domain.BindingCaller) ([]domain.AccessBinding, error)
	// CustomRoles returns the CustomRole resources of the tenant that are in force (D234).
	CustomRoles(ctx context.Context, tenantID uuid.UUID) (domain.CustomRoles, error)
	// ApplicationsUnder returns the applications under the hierarchy nodes, with the path of each.
	ApplicationsUnder(ctx context.Context, tenantID uuid.UUID, nodes []string) (map[uuid.UUID]string, error)
	// RetireAppliedBindings removes the rows that "rampart apply" wrote for these subjects before D213, when it kept no
	// resource: the resource that names them now says what they hold.
	RetireAppliedBindings(ctx context.Context, tenantID uuid.UUID, subjects []string) error
}

// AccessBindingsAuthorized performs check against the locked current row (or nil when absent)
// inside the same transaction as the upsert or delete so concurrent upgrades cannot be erased (02-004).
type AccessBindingsAuthorized interface {
	UpsertAccessBindingIf(ctx context.Context, tenantID uuid.UUID, b *domain.AccessBinding, check func(existing *domain.AccessBinding) error) error
	DeleteAccessBindingIf(ctx context.Context, tenantID, id uuid.UUID, check func(existing *domain.AccessBinding) error) error
}

const bindingCols = `b.id, b.subject, b.role, coalesce(b.application_id, '00000000-0000-0000-0000-000000000000'::uuid), coalesce(a.name, ''), b.managed_by, b.created_by, b.created_at, coalesce(b.hierarchy_path, ''), b.tenant_scope, b.subject_kind, b.idp`

// bindingSame keeps an upsert to the row of the same subject. The unique indexes know the name in lower case only, not
// its kind or its identity provider, so without this a group could take over the binding of a person of that name.
const bindingSame = ` WHERE access_binding.subject_kind = EXCLUDED.subject_kind AND access_binding.idp = EXCLUDED.idp
					AND access_binding.managed_by = EXCLUDED.managed_by
					AND (EXCLUDED.subject_kind <> 'group' OR access_binding.subject = EXCLUDED.subject)`

func scanBinding(row pgx.Row) (domain.AccessBinding, error) {
	var b domain.AccessBinding
	err := row.Scan(&b.ID, &b.Subject, &b.Role, &b.ApplicationID, &b.ApplicationName, &b.ManagedBy, &b.CreatedBy, &b.CreatedAt, &b.HierarchyPath, &b.TenantScope, &b.SubjectKind, &b.IdP)
	return b, err
}

func (s *PostgresStore) UpsertAccessBinding(ctx context.Context, tenantID uuid.UUID, b *domain.AccessBinding) error {
	return s.UpsertAccessBindingIf(ctx, tenantID, b, nil)
}

func (s *PostgresStore) UpsertAccessBindingIf(ctx context.Context, tenantID uuid.UUID, b *domain.AccessBinding, check func(existing *domain.AccessBinding) error) error {
	if b.ID == uuid.Nil {
		b.ID = domain.NewID()
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = time.Now().UTC()
	}
	if b.ManagedBy == "" {
		b.ManagedBy = "api"
	}
	if b.SubjectKind == "" {
		b.SubjectKind = "user"
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if check != nil {
			// Serialize absent-row creates for the same subject + place so concurrent writes cannot race past check.
			lockKey := tenantID.String() + "|" + strings.ToLower(b.Subject) + "|"
			switch {
			case b.TenantScope:
				lockKey += "tenant"
			case b.HierarchyPath != "":
				lockKey += "path:" + b.HierarchyPath
			default:
				lockKey += "app:" + b.ApplicationID.String()
			}
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
				return err
			}
			var cur domain.AccessBinding
			var qerr error
			if b.TenantScope {
				qerr = scanBindingInto(tx.QueryRow(ctx, `SELECT `+bindingCols+` FROM access_binding b LEFT JOIN application a ON a.id = b.application_id
					WHERE b.tenant_id = $1 AND lower(b.subject) = lower($2) AND b.tenant_scope = TRUE FOR UPDATE OF b`, tenantID, b.Subject), &cur)
			} else if b.HierarchyPath != "" {
				qerr = scanBindingInto(tx.QueryRow(ctx, `SELECT `+bindingCols+` FROM access_binding b LEFT JOIN application a ON a.id = b.application_id
					WHERE b.tenant_id = $1 AND lower(b.subject) = lower($2) AND b.hierarchy_path = $3 FOR UPDATE OF b`, tenantID, b.Subject, b.HierarchyPath), &cur)
			} else {
				qerr = scanBindingInto(tx.QueryRow(ctx, `SELECT `+bindingCols+` FROM access_binding b LEFT JOIN application a ON a.id = b.application_id
					WHERE b.tenant_id = $1 AND lower(b.subject) = lower($2) AND b.application_id = $3 FOR UPDATE OF b`, tenantID, b.Subject, b.ApplicationID), &cur)
			}
			var existing *domain.AccessBinding
			if qerr == nil {
				one := []domain.AccessBinding{cur}
				if rerr := resolveRoles(ctx, tx, tenantID, one); rerr != nil {
					return rerr
				}
				existing = &one[0]
			} else if !errors.Is(qerr, pgx.ErrNoRows) {
				return qerr
			}
			if cerr := check(existing); cerr != nil {
				return cerr
			}
		}
		var err error
		if b.TenantScope {
			err = tx.QueryRow(ctx, `INSERT INTO access_binding (id, tenant_id, subject, role, application_id, managed_by, created_by, created_at, tenant_scope, subject_kind, idp)
				VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,TRUE,$8,$9)
				ON CONFLICT (tenant_id, lower(subject)) WHERE tenant_scope = TRUE
				DO UPDATE SET role = EXCLUDED.role, created_by = EXCLUDED.created_by`+bindingSame+`
				RETURNING id`, b.ID, tenantID, b.Subject, string(b.Role), b.ManagedBy, b.CreatedBy, b.CreatedAt, b.SubjectKind, b.IdP).Scan(&b.ID)
		} else if b.HierarchyPath != "" {
			err = tx.QueryRow(ctx, `INSERT INTO access_binding (id, tenant_id, subject, role, application_id, managed_by, created_by, created_at, hierarchy_path, subject_kind, idp)
				VALUES ($1,$2,$3,$4,NULL,$5,$6,$7,$8,$9,$10)
				ON CONFLICT (tenant_id, lower(subject), hierarchy_path) WHERE hierarchy_path IS NOT NULL
				DO UPDATE SET role = EXCLUDED.role, created_by = EXCLUDED.created_by`+bindingSame+`
				RETURNING id`, b.ID, tenantID, b.Subject, string(b.Role), b.ManagedBy, b.CreatedBy, b.CreatedAt, b.HierarchyPath, b.SubjectKind, b.IdP).Scan(&b.ID)
		} else {
			err = tx.QueryRow(ctx, `INSERT INTO access_binding (id, tenant_id, subject, role, application_id, managed_by, created_by, created_at, subject_kind, idp)
				SELECT $1,$2,$3,$4,a.id,$6,$7,$8,$9,$10 FROM application a WHERE a.tenant_id = $2 AND a.id = $5
				ON CONFLICT (tenant_id, lower(subject), application_id) WHERE application_id IS NOT NULL
				DO UPDATE SET role = EXCLUDED.role, created_by = EXCLUDED.created_by`+bindingSame+`
				RETURNING id`, b.ID, tenantID, b.Subject, string(b.Role), b.ApplicationID, b.ManagedBy, b.CreatedBy, b.CreatedAt, b.SubjectKind, b.IdP).Scan(&b.ID)
			if errors.Is(err, pgx.ErrNoRows) {
				var exists bool
				if cerr := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM application WHERE tenant_id = $1 AND id = $2)`, tenantID, b.ApplicationID).Scan(&exists); cerr == nil && !exists {
					return ErrNotFound
				}
			}
		}
		var pg *pgconn.PgError
		if errors.As(err, &pg) && pg.Code == "23503" { // foreign key: the application is not there
			return ErrNotFound
		}
		if errors.Is(err, pgx.ErrNoRows) { // the row in the way is another subject's (bindingSame)
			return ErrBindingTaken
		}
		return err
	})
}

func (s *PostgresStore) ListAccessBindings(ctx context.Context, tenantID uuid.UUID, appID *uuid.UUID) ([]domain.AccessBinding, error) {
	out := []domain.AccessBinding{}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+bindingCols+` FROM access_binding b LEFT JOIN application a ON a.id = b.application_id
			WHERE b.tenant_id = $1 AND ($2::uuid IS NULL OR b.application_id = $2) ORDER BY a.name, lower(b.subject)`, tenantID, appID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			b, err := scanBinding(rows)
			if err != nil {
				return err
			}
			out = append(out, b)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		granted, err := resourceGrants(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		for _, g := range granted {
			if appID == nil || g.ApplicationID == *appID {
				out = append(out, g)
			}
		}
		return resolveRoles(ctx, tx, tenantID, out)
	})
	return out, err
}

func (s *PostgresStore) GetAccessBinding(ctx context.Context, tenantID, id uuid.UUID) (*domain.AccessBinding, error) {
	var out *domain.AccessBinding
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		b, err := scanBinding(tx.QueryRow(ctx, `SELECT `+bindingCols+` FROM access_binding b LEFT JOIN application a ON a.id = b.application_id
			WHERE b.tenant_id = $1 AND b.id = $2`, tenantID, id))
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		one := []domain.AccessBinding{b}
		if err := resolveRoles(ctx, tx, tenantID, one); err != nil {
			return err
		}
		out = &one[0]
		return nil
	})
	return out, err
}

func scanBindingInto(row pgx.Row, b *domain.AccessBinding) error {
	return row.Scan(&b.ID, &b.Subject, &b.Role, &b.ApplicationID, &b.ApplicationName, &b.ManagedBy, &b.CreatedBy, &b.CreatedAt, &b.HierarchyPath, &b.TenantScope, &b.SubjectKind, &b.IdP)
}

func (s *PostgresStore) DeleteAccessBinding(ctx context.Context, tenantID, id uuid.UUID) error {
	return s.DeleteAccessBindingIf(ctx, tenantID, id, nil)
}

func (s *PostgresStore) DeleteAccessBindingIf(ctx context.Context, tenantID, id uuid.UUID, check func(existing *domain.AccessBinding) error) error {
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		if check != nil {
			b, err := scanBinding(tx.QueryRow(ctx, `SELECT `+bindingCols+` FROM access_binding b LEFT JOIN application a ON a.id = b.application_id
				WHERE b.tenant_id = $1 AND b.id = $2 FOR UPDATE OF b`, tenantID, id))
			if errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			one := []domain.AccessBinding{b}
			if err := resolveRoles(ctx, tx, tenantID, one); err != nil {
				return err
			}
			if cerr := check(&one[0]); cerr != nil {
				return cerr
			}
		}
		tag, err := tx.Exec(ctx, `DELETE FROM access_binding WHERE tenant_id = $1 AND id = $2`, tenantID, id)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
}

func (s *PostgresStore) BindingsFor(ctx context.Context, tenantID uuid.UUID, who domain.BindingCaller) ([]domain.AccessBinding, error) {
	names := make([]string, 0, 3+len(who.Groups))
	for _, n := range append([]string{who.Email, who.Subject, who.IdPSubject}, who.Groups...) {
		if n != "" {
			names = append(names, strings.ToLower(n))
		}
	}
	out := []domain.AccessBinding{}
	if len(names) == 0 {
		return out, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		// The query finds the rows by name, with the index; who they are for is decided in one place, BindingCaller.Is.
		rows, err := tx.Query(ctx, `SELECT `+bindingCols+` FROM access_binding b LEFT JOIN application a ON a.id = b.application_id
			WHERE b.tenant_id = $1 AND lower(b.subject) = ANY($2)`, tenantID, names)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			b, err := scanBinding(rows)
			if err != nil {
				return err
			}
			if who.Is(&b) {
				out = append(out, b)
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
		granted, err := resourceGrants(ctx, tx, tenantID)
		if err != nil {
			return err
		}
		for i := range granted {
			if who.Is(&granted[i]) {
				out = append(out, granted[i])
			}
		}
		return resolveRoles(ctx, tx, tenantID, out)
	})
	return out, err
}

func (s *PostgresStore) ApplicationsUnder(ctx context.Context, tenantID uuid.UUID, nodes []string) (map[uuid.UUID]string, error) {
	out := map[uuid.UUID]string{}
	if len(nodes) == 0 {
		return out, nil
	}
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		// starts_with, not LIKE: a path may hold an underscore, which LIKE reads as any character.
		rows, err := tx.Query(ctx, `SELECT a.id, a.hierarchy_path FROM application a WHERE a.tenant_id = $1 AND EXISTS (
			SELECT 1 FROM unnest($2::text[]) n WHERE a.hierarchy_path = n OR starts_with(a.hierarchy_path, n || '.'))`, tenantID, nodes)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var path string
			if err := rows.Scan(&id, &path); err != nil {
				return err
			}
			out[id] = path
		}
		return rows.Err()
	})
	return out, err
}

func (s *PostgresStore) RetireAppliedBindings(ctx context.Context, tenantID uuid.UUID, subjects []string) error {
	lower := make([]string, 0, len(subjects))
	for _, n := range subjects {
		lower = append(lower, strings.ToLower(n))
	}
	return s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM access_binding WHERE tenant_id = $1 AND managed_by = $2 AND lower(subject) = ANY($3)`,
			tenantID, domain.ManagedByResource, lower)
		return err
	})
}

// resolveRoles fills in what each binding gives. The CustomRoles are read only when one is named.
func resolveRoles(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID, bs []domain.AccessBinding) error {
	var roles domain.CustomRoles
	for i := range bs {
		if roles == nil && strings.HasPrefix(bs[i].Role, domain.CustomRolePrefix) {
			var err error
			if roles, err = customRoles(ctx, tx, tenantID); err != nil {
				return err
			}
		}
		bs[i].Resolve(roles)
	}
	return nil
}

func customRoles(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) (domain.CustomRoles, error) {
	rows, err := tx.Query(ctx, `SELECT namespace, name, applied_spec FROM policy_object WHERE tenant_id = $1 AND kind = $2 AND applied_spec IS NOT NULL ORDER BY namespace, name`,
		tenantID, domain.CustomRoleKind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stored []domain.StoredCustomRole
	for rows.Next() {
		var r domain.StoredCustomRole
		if err := rows.Scan(&r.Namespace, &r.Name, &r.Spec); err != nil {
			return nil, err
		}
		stored = append(stored, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return domain.CustomRolesOf(stored), nil
}

// CustomRoles implements AccessBindings.
func (s *PostgresStore) CustomRoles(ctx context.Context, tenantID uuid.UUID) (domain.CustomRoles, error) {
	var out domain.CustomRoles
	err := s.withTenantTx(ctx, tenantID, func(tx pgx.Tx) error {
		var err error
		out, err = customRoles(ctx, tx, tenantID)
		return err
	})
	return out, err
}

// resourceGrants is what the AccessBinding resources of the tenant and the ClusterAccessBindings grant in the tenant.
func resourceGrants(ctx context.Context, tx pgx.Tx, tenantID uuid.UUID) ([]domain.AccessBinding, error) {
	rows, err := tx.Query(ctx, `
		SELECT 'cluster' AS origin, '' AS namespace, name, applied_spec, updated_at FROM cluster_policy WHERE kind = $2 AND applied_spec IS NOT NULL
		UNION ALL
		SELECT 'tenant', namespace, name, applied_spec, updated_at FROM policy_object WHERE tenant_id = $1 AND kind = $2 AND applied_spec IS NOT NULL
		ORDER BY 1, 2, 3`, tenantID, domain.AccessBindingKind)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var stored []domain.StoredAccessBinding
	var slugs []string
	for rows.Next() {
		r := domain.StoredAccessBinding{InForce: true}
		if err := rows.Scan(&r.Origin, &r.Namespace, &r.Name, &r.Spec, &r.UpdatedAt); err != nil {
			return nil, err
		}
		if r.Origin == "tenant" {
			if spec, err := domain.ParseAccessBindingSpec(r.Spec); err == nil {
				slugs = append(slugs, spec.Scope.Applications...)
			}
		}
		stored = append(stored, r)
	}
	if err := rows.Err(); err != nil || len(stored) == 0 {
		return nil, err
	}
	var tenantSlug string
	if err := tx.QueryRow(ctx, `SELECT slug FROM tenant WHERE id = $1`, tenantID).Scan(&tenantSlug); err != nil {
		return nil, err
	}
	type app struct {
		id   uuid.UUID
		name string
	}
	apps := map[string]app{}
	if len(slugs) > 0 {
		rows, err := tx.Query(ctx, `SELECT slug, id, name FROM application WHERE tenant_id = $1 AND slug = ANY($2)`, tenantID, slugs)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var slug string
			var a app
			if err := rows.Scan(&slug, &a.id, &a.name); err != nil {
				return nil, err
			}
			apps[slug] = a
		}
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return domain.GrantsOf(stored, tenantSlug, func(slug string) (uuid.UUID, string, bool) {
		a, ok := apps[slug]
		return a.id, a.name, ok
	}), nil
}
