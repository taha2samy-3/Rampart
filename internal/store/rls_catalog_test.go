package store_test

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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
			EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid)
		FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
		  AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var checked []string
	for rows.Next() {
		var name string
		var enabled, forced, policy bool
		if err := rows.Scan(&name, &enabled, &forced, &policy); err != nil {
			t.Fatal(err)
		}
		checked = append(checked, name)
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
}
