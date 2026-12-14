//go:build ignore

// Phase 4 Query SLO validator for large PostgreSQL datasets (default 5M findings).
// Run only in CI (.github/workflows/perf-slo.yml) or a dedicated benchmark host.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	dbURL := flag.String("db-url", os.Getenv("DATABASE_URL"), "PostgreSQL URL")
	total := flag.Int("findings", 5_000_000, "Number of findings to seed")
	p95LimitMs := flag.Int64("p95-ms", 250, "Maximum allowed p95 latency in ms")
	samples := flag.Int("samples", 25, "Number of timed queries per benchmark")
	flag.Parse()

	if *dbURL == "" {
		fmt.Fprintln(os.Stderr, "DATABASE_URL or --db-url is required")
		os.Exit(2)
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, *dbURL)
	if err != nil {
		panic(err)
	}
	defer pool.Close()

	tenantID := uuid.New()
	appID := uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO tenant (id, slug, name) VALUES ($1, 'perf-slo', 'Perf SLO') ON CONFLICT DO NOTHING`, tenantID); err != nil {
		panic(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO application (id, tenant_id, slug, name) VALUES ($1, $2, 'perf-app', 'Perf App') ON CONFLICT DO NOTHING`, appID, tenantID); err != nil {
		panic(err)
	}

	fmt.Printf("Seeding %d findings via PostgreSQL COPY...\n", *total)
	startSeed := time.Now()
	const batch = 50_000
	sevs := []string{"critical", "high", "medium", "low", "info"}
	for done := 0; done < *total; done += batch {
		n := batch
		if done+n > *total {
			n = *total - done
		}
		rows := make([][]any, n)
		now := time.Now().UTC()
		for i := 0; i < n; i++ {
			idx := done + i
			rows[i] = []any{
				uuid.New(), tenantID, appID,
				fmt.Sprintf("rule-%d", idx%500),
				fmt.Sprintf("Finding %d", idx),
				"sast", sevs[idx%len(sevs)], "open",
				fmt.Sprintf("fp-%d", idx), now, now,
			}
		}
		_, err := pool.CopyFrom(
			ctx,
			pgx.Identifier{"finding"},
			[]string{"id", "tenant_id", "application_id", "rule_id", "title", "category", "severity", "status", "fingerprint", "first_seen", "last_seen"},
			pgx.CopyFromRows(rows),
		)
		if err != nil {
			panic(err)
		}
	}
	_, _ = pool.Exec(ctx, `ANALYZE finding`)
	fmt.Printf("Seeded %d findings in %s\n", *total, time.Since(startSeed).Round(time.Millisecond))

	queries := []struct {
		name string
		sql  string
		args []any
	}{
		{"list_open_page1", `SELECT id, title, severity FROM finding WHERE tenant_id = $1 AND status = 'open' ORDER BY id DESC LIMIT 50`, []any{tenantID}},
		{"filter_critical", `SELECT id, title FROM finding WHERE tenant_id = $1 AND status = 'open' AND severity = 'critical' ORDER BY id DESC LIMIT 50`, []any{tenantID}},
		{"count_by_severity", `SELECT severity, COUNT(*) FROM finding WHERE tenant_id = $1 AND status = 'open' GROUP BY severity`, []any{tenantID}},
	}

	failed := false
	for _, q := range queries {
		durs := make([]time.Duration, 0, *samples)
		for i := 0; i < *samples; i++ {
			t0 := time.Now()
			rows, err := pool.Query(ctx, q.sql, q.args...)
			if err != nil {
				panic(err)
			}
			for rows.Next() {
			}
			rows.Close()
			durs = append(durs, time.Since(t0))
		}
		sort.Slice(durs, func(i, j int) bool { return durs[i] < durs[j] })
		p50 := durs[len(durs)/2]
		p95 := durs[(len(durs)*95)/100]
		fmt.Printf("SLO %-20s p50=%s p95=%s (limit=%dms)\n", q.name, p50.Round(time.Microsecond), p95.Round(time.Microsecond), *p95LimitMs)
		if p95.Milliseconds() > *p95LimitMs {
			failed = true
		}
	}
	if failed {
		os.Exit(1)
	}
}
