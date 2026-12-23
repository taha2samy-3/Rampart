package store_test

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"rampart/internal/store"
)

// Every table with a tenant_id column has row-level security enabled and forced, and a policy (D4; the security
// review checklist, section 2). It reads the catalogue of the migrated database, so a new table that forgets its
// policy fails here and not in a review.
func TestEveryTenantTableHasForcedRowLevelSecurity(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	directURL, _ := getTestPostgresURLs(t)
	if err := store.AutoMigrate(ctx, directURL); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, directURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()

	// The only exceptions, each with its reason in its migration.
	exceptions := map[string]string{
		// 00039: enabled, not forced: the owner's migrations fire its trigger with no tenant set.
		// rampart_app and rampart_system do not own it, so the policy binds them.
		"live_event": "enabled",
		// 00001: control-plane map from namespace to tenant, written only by rampart_system (rampart_app's writes
		// are revoked). It is read to find the tenant before one is known.
		"tenant_namespace": "none",
	}

	rows, err := conn.Query(ctx, `
		SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
			EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid), c.relispartition,
			-- any privilege a runtime role holds on the table itself
			EXISTS (SELECT 1 FROM unnest(ARRAY['rampart_app', 'rampart_system', 'rampart_ro']) r(role),
			               unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER']) p(priv)
			        WHERE EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r.role) AND has_table_privilege(r.role, c.oid, p.priv))
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
		  AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var checked []string
	partitions := 0
	for rows.Next() {
		var name string
		var enabled, forced, policy, partition, granted bool
		if err := rows.Scan(&name, &enabled, &forced, &policy, &partition, &granted); err != nil {
			t.Fatal(err)
		}
		checked = append(checked, name)
		// A partition has no policies of its own that a query through the parent uses: PostgreSQL checks the
		// parent's privileges and policies only. So a partition must not be reachable by name at all (D191).
		if partition {
			partitions++
			if granted {
				t.Errorf("partition %s: a runtime role holds a privilege on it, so a query naming it bypasses the parent's policies", name)
			}
			continue
		}
		got := "none"
		switch {
		case enabled && forced && policy:
			got = "forced"
		case enabled && policy:
			got = "enabled"
		case enabled || forced || policy:
			got = "incomplete"
		}
		want := "forced"
		if e, ok := exceptions[name]; ok {
			want = e
			delete(exceptions, name)
		}
		if got != want {
			t.Errorf("table %s: row-level security is %q, want %q (enabled=%v forced=%v policy=%v)", name, got, want, enabled, forced, policy)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(checked) < 40 {
		sort.Strings(checked)
		t.Fatalf("only %d tables with tenant_id found; the query is wrong: %v", len(checked), checked)
	}
	for name := range exceptions {
		t.Errorf("exception %s no longer exists: remove it", name)
	}
	// finding_event and audit_event: the default partitions and the months MaintainPartitions keeps ahead
	if partitions < 4 {
		t.Errorf("only %d partitions checked; the query no longer sees them", partitions)
	}
}

// D191: the application role reads events through the parent, under its policy, and cannot name a partition. A
// month MaintainPartitions creates later is restricted the same way as the ones the migrations made.
func TestPartitionsAreReachedOnlyThroughTheParent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, _ = setupStores(t, ctx) // migrates, and gives rampart_app its login
	directURL, appURL := getTestPostgresURLs(t)
	owner, err := pgxpool.New(ctx, directURL)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	later := time.Date(2031, 5, 1, 0, 0, 0, 0, time.UTC)
	if err := store.MaintainPartitions(ctx, owner, later); err != nil { // 2031-05 .. 2031-08
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, appURL)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close(ctx) }()
	if _, err := conn.Exec(ctx, `SELECT count(*) FROM finding_event`); err != nil {
		t.Fatalf("the parent must stay readable: %v", err)
	}
	for _, part := range []string{"finding_event_default", "audit_event_default", "finding_event_y2031_m05", "audit_event_y2031_m08"} {
		_, err := conn.Exec(ctx, `SELECT count(*) FROM `+pgx.Identifier{part}.Sanitize())
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" { // insufficient_privilege
			t.Errorf("rampart_app reading %s directly: want permission denied, got %v", part, err)
		}
	}
	// the owner still reaches them: retention trims the default partitions and drops old months as the owner
	if _, err := owner.Exec(ctx, `DELETE FROM finding_event_default WHERE at < '1970-01-02'`); err != nil {
		t.Errorf("the owner trimming the default partition: %v", err)
	}
}
