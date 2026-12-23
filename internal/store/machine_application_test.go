package store_test

import (
	"context"
	"testing"

	"rampart/internal/domain"
)

// D207 on PostgreSQL: a host scanned before any resource names it waits in Unassigned and moves, with its findings, when
// an application of type machine is applied; later scans land there; the list and the page say which machine it is.
func TestMachineApplication_OnPostgreSQL(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	scan := func(host, rule string) {
		t.Helper()
		h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult(rule, "a.go", 3)), domain.UploadContext{Hostname: host}))
	}
	save := func(slug, host string) {
		t.Helper()
		app, err := domain.ApplicationSpec{Type: "machine", Machine: &domain.MachineSpec{Hostname: host}}.ToApplication(domain.NewID(), h.tenant, slug)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.sys.SaveApplication(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	scan("db-01.acme.internal", "rule.db")
	scan("web-01.acme.internal", "rule.web")
	if got := slugOf(t, h, appIDOf(t, h, "rule.db")); got != "unassigned" {
		t.Fatalf("a host nothing names landed in %q", got)
	}
	save("payments-db-01", "DB-01.acme.internal")
	if got := slugOf(t, h, appIDOf(t, h, "rule.db")); got != "payments-db-01" {
		t.Fatalf("the finding did not move with its host: %q", got)
	}
	if got := slugOf(t, h, appIDOf(t, h, "rule.web")); got != "unassigned" {
		t.Fatalf("another host moved to %q", got)
	}
	scan("db-01.acme.internal", "rule.db.next")
	if got := slugOf(t, h, appIDOf(t, h, "rule.db.next")); got != "payments-db-01" {
		t.Fatalf("a later scan landed in %q", got)
	}
	var hosts int
	if err := h.pool.QueryRow(ctx, `SELECT count(*) FROM asset WHERE tenant_id = $1 AND type = 'host' AND key = 'db-01.acme.internal'`, h.tenant).Scan(&hosts); err != nil || hosts != 1 {
		t.Fatalf("%d host assets, %v", hosts, err)
	}

	list, err := h.store.ApplicationSummaries(ctx, h.tenant)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, s := range list {
		if s.Slug == "payments-db-01" {
			found = true
			if s.Type != "machine" || s.Hostname != "db-01.acme.internal" || s.AssetCount != 1 {
				t.Fatalf("the list: %+v", s)
			}
			app, err := h.store.GetApplication(ctx, h.tenant, s.ID)
			if err != nil || app.Hostname != s.Hostname || app.Type != "machine" {
				t.Fatalf("read back: %v %+v", err, app)
			}
		} else if s.Hostname != "" {
			t.Fatalf("%s has a host name: %+v", s.Slug, s)
		}
	}
	if !found {
		t.Fatal("the machine is not listed")
	}
	// The resource now names another machine: the row follows it.
	save("payments-db-01", "db-09.acme.internal")
	claiming, err := h.store.ListClaimingApplications(ctx, h.tenant)
	if err != nil || len(claiming) != 1 || claiming[0].Hostname != "db-09.acme.internal" {
		t.Fatalf("%v %+v", err, claiming)
	}
}
