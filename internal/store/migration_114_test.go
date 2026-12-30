package store_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"

	"rampart/internal/store"
)

// Migration 114 on data of the version before it: run by an owner that is no superuser, as in a cluster, beside a transaction that reads
// findings and does not end. The old form waited for that transaction, and stopped every reader that came after it.
func TestMigration114BackfillsWithoutStoppingReaders(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	admin, _ := getTestPostgresURLs(t)
	tag := strings.ReplaceAll(uuid.NewString()[:13], "-", "")
	name, owner := "mig114_"+tag, "owner_"+tag
	root, err := pgxpool.New(ctx, admin)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	mustExec(t, root, `CREATE DATABASE `+name)
	mustExec(t, root, `CREATE ROLE `+owner+` LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD 'x'`)
	t.Cleanup(func() {
		p, err := pgxpool.New(context.Background(), admin)
		if err != nil {
			t.Error(err)
			return
		}
		defer p.Close()
		mustExec(t, p, `DROP DATABASE `+name+` WITH (FORCE)`)
		mustExec(t, p, `DROP ROLE `+owner)
	})
	u, err := url.Parse(admin)
	if err != nil {
		t.Fatal(err)
	}
	u.Path = "/" + name
	open := func(u url.URL) *sql.DB {
		db, err := sql.Open("pgx", u.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		return db
	}
	super := open(*u)
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatal(err)
	}
	goose.SetBaseFS(store.MigrationsFS)
	if err := goose.UpToContext(ctx, super, "migrations", 113); err != nil {
		t.Fatal(err)
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := super.ExecContext(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}

	// Two tenants. The first has more rows than one batch.
	const many = 2005
	tenants := []uuid.UUID{uuid.New(), uuid.New()}
	for i, tn := range tenants {
		n := 3
		if i == 0 {
			n = many
		}
		exec(`INSERT INTO tenant (id, slug, display_name) VALUES ($1, $2, 't')`, tn, fmt.Sprintf("t%d-%s", i, tag))
		exec(`INSERT INTO application (id, tenant_id, slug, name) VALUES ($1, $1, 'shop', 'Shop')`, tn)
		exec(`INSERT INTO asset (id, tenant_id, application_id, type, key) VALUES ($1, $1, $1, 'repository', 'github.com/acme/shop')`, tn)
		exec(`INSERT INTO ingest_run (id, tenant_id, scan_source_id, application_id, asset_id, track, scanner_family, format, status) VALUES ($1, $1, NULL, $1, $1, 'main', 's', 'f', 'completed')`, tn)
		exec(`INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id, title, tool_severity, severity, content_hash, location)
			SELECT gen_random_uuid(), $1, 'k' || g, $1, $1, 'sca', 's', 'r', 't', 'high', 'high', 'h',
			       jsonb_build_object('package', jsonb_build_object('purl', 'pkg:npm/@acme/lib' || g || '@1.0.0?x=1#sub')) FROM generate_series(1, $2::int) g`, tn, n)
		exec(`INSERT INTO occurrence (id, tenant_id, finding_id, ingest_run_id, occurrence_key, asset_id, scanner_family, scanner_name, tool_severity, location)
			SELECT gen_random_uuid(), tenant_id, id, tenant_id, finding_key, asset_id, 's', 's', 'high', location FROM finding WHERE tenant_id = $1`, tn)
	}
	add := func(key, location string, base any) {
		exec(`INSERT INTO finding (id, tenant_id, finding_key, asset_id, application_id, category, rule_scanner_family, rule_id, title, tool_severity, severity, content_hash, location, purl_base)
			VALUES (gen_random_uuid(), $1, $2, $1, $1, 'sca', 's', 'r', 't', 'high', 'high', 'h', $3, $4)`, tenants[1], key, location, base)
	}
	add("has the place, not the column", `{"package":{"purl":"pkg:deb/debian/curl@1?distro=debian-12","purl_base":"pkg:deb/debian/curl"}}`, nil)
	add("has both", `{"package":{"purl":"pkg:npm/a@1","purl_base":"pkg:npm/kept"}}`, "pkg:npm/column")
	add("no purl", `{"package":{"component_name":"x"}}`, nil)
	add("no package", `{"code":{"file_path":"a.go"}}`, nil)

	for _, q := range []string{
		`ALTER TABLE finding OWNER TO ` + owner, `ALTER TABLE occurrence OWNER TO ` + owner, `ALTER TABLE live_event OWNER TO ` + owner,
		`GRANT ALL ON ALL TABLES IN SCHEMA public TO ` + owner, `GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO ` + owner,
	} {
		exec(q)
	}
	reader, err := super.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Rollback() }()
	var seen int
	if err := reader.QueryRowContext(ctx, `SELECT count(*) FROM finding f JOIN occurrence o ON o.finding_id = f.id`).Scan(&seen); err != nil || seen != many+3 {
		t.Fatalf("seeded: %d %v", seen, err)
	}

	o := *u
	o.User = url.UserPassword(owner, "x")
	mctx, mcancel := context.WithTimeout(ctx, 30*time.Second)
	defer mcancel()
	if err := goose.UpToContext(mctx, open(o), "migrations", 114); err != nil {
		t.Fatalf("the migration beside an open read: %v", err)
	}

	check := func(what, q string, want int) {
		t.Helper()
		var n int
		if err := super.QueryRowContext(ctx, q).Scan(&n); err != nil || n != want {
			t.Errorf("%s: %d rows (%v), want %d", what, n, err, want)
		}
	}
	check("findings of both tenants", `SELECT count(*) FROM finding WHERE finding_key LIKE 'k%' AND purl_base = 'pkg:npm/%40acme/lib' || substr(finding_key, 2) AND location->'package'->>'purl_base' = purl_base`, many+3)
	check("occurrences of both tenants", `SELECT count(*) FROM occurrence WHERE location->'package'->>'purl_base' = 'pkg:npm/%40acme/lib' || substr(occurrence_key, 2)`, many+3)
	check("the column from the place", `SELECT count(*) FROM finding WHERE finding_key = 'has the place, not the column' AND purl_base = 'pkg:deb/debian/curl' AND location->'package'->>'purl_base' = 'pkg:deb/debian/curl'`, 1)
	check("what was there is kept", `SELECT count(*) FROM finding WHERE finding_key = 'has both' AND purl_base = 'pkg:npm/column' AND location->'package'->>'purl_base' = 'pkg:npm/kept'`, 1)
	check("nothing is invented", `SELECT count(*) FROM finding WHERE finding_key LIKE 'no %' AND purl_base IS NULL AND location->'package'->>'purl_base' IS NULL`, 2)
	check("row-level security is still forced", `SELECT count(*) FROM pg_class WHERE relname IN ('finding', 'occurrence') AND relrowsecurity AND relforcerowsecurity`, 2)
}
