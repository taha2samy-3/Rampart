package store_test

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"rampart/internal/domain"
	"rampart/internal/enrich"
)

func resetOSV(ctx context.Context, t *testing.T, pool *pgxpool.Pool, feeds ...string) {
	t.Helper()
	if _, err := pool.Exec(ctx, `DELETE FROM feed_state WHERE feed = ANY($1)`, append(feeds, "osv")); err != nil {
		t.Fatal(err)
	}
}

func writeTemp(t *testing.T, b []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "all.zip")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// advisory is a record of the shape that Wolfi's archive has: no aliases, the CVE in upstream, two ecosystems.
func advisory(id, cve, pkg string) string {
	at := func(eco, purl string) string {
		return `{"package":{"ecosystem":"` + eco + `","name":"` + pkg + `","purl":"pkg:apk/` + purl + `/` + pkg + `?arch=x86_64"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.2-r0"}]}]}`
	}
	return `{"id":"` + id + `","upstream":["` + cve + `"],"modified":"2026-01-01T00:00:00Z","affected":[` + at("Chainguard", "chainguard") + `,` + at("Wolfi", "wolfi") + `]}`
}

// Thousands of advisories of a distribution may be about one CVE. Each one is found and has its ranges, and the row of the
// CVE is not written again for an advisory that adds nothing to it: on the first real installation that alone used up the
// time of the feed (D257).
func TestOSV_ManyAdvisoriesForOneCVE_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	pool := sys.Pool()
	n := strings.ToUpper(uuid.NewString()[:8])
	cve, count := "CVE-2096-"+n, 2500
	files := map[string]string{}
	for i := range count {
		id := fmt.Sprintf("CGA-%s-%05d", n, i)
		files[id+".json"] = advisory(id, cve, fmt.Sprintf("pkg-%s-%d", strings.ToLower(n), i))
	}
	path := writeTemp(t, osvArchive(t, files))
	syncer := enrich.NewFeedSyncer(pool)
	if got, err := syncer.SyncOSVZip(ctx, path); err != nil || got != count {
		t.Fatalf("%d records, %v", got, err)
	}
	var listed, aliases, ranges int
	var version string
	read := func() {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT cardinality(aliases), xmin::text,
			(SELECT count(*) FROM vulnerability_alias WHERE vulnerability_id = $1),
			(SELECT count(*) FROM vulnerability_affected WHERE vulnerability_id = $1) FROM vulnerability WHERE id = $1`, cve).Scan(&listed, &version, &aliases, &ranges); err != nil {
			t.Fatal(err)
		}
	}
	read()
	if listed != 100 || aliases != count || ranges != 2*count {
		t.Errorf("the row lists %d (want 100), %d aliases (want %d), %d ranges (want %d)", listed, aliases, count, ranges, 2*count)
	}
	before := version
	if _, err := syncer.SyncOSVZip(ctx, path); err != nil {
		t.Fatal(err)
	}
	if read(); version != before {
		t.Error("the row of the CVE was written again although no advisory had anything new for it")
	}
	if ranges != 2*count {
		t.Errorf("%d ranges after the same archive again, want %d", ranges, 2*count)
	}
	// An advisory that does have something new still gives it.
	news := strings.Replace(advisory("CGA-"+n+"-new", cve, "x-"+strings.ToLower(n)), `"modified"`, `"details":"what it is","published":"2026-01-02T00:00:00Z","modified"`, 1)
	if _, err := syncer.SyncOSVZip(ctx, writeTemp(t, osvArchive(t, map[string]string{"new.json": news}))); err != nil {
		t.Fatal(err)
	}
	var text *string
	if err := pool.QueryRow(ctx, `SELECT description FROM vulnerability WHERE id = $1`, cve).Scan(&text); err != nil || text == nil || *text != "what it is" {
		t.Errorf("the description that nobody had given: %v, %v", text, err)
	}
}

// One ecosystem that cannot be read does not stop the ones after it, what was read counts, and the next round reads only
// what is missing.
func TestOSV_OneEcosystemFailsAndTheOthersAreKept_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetOSV(ctx, t, sys.Pool())
	n := uuid.NewString()[:6]
	var broken atomic.Bool
	broken.Store(true)
	var sent atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eco := strings.Split(strings.Trim(r.URL.Path, "/"), "/")[0]
		if eco == "Wolfi" && broken.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		tag := `"` + eco + `"`
		w.Header().Set("ETag", tag)
		if r.Header.Get("If-None-Match") == tag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		sent.Add(1)
		_, _ = w.Write(osvZip(t, "GHSA-"+n+"-"+eco, strings.ToUpper("CVE-2096-"+n+eco)))
	}))
	defer srv.Close()
	syncer := enrich.NewFeedSyncer(sys.Pool())
	cfg := enrich.FeedConfig{AllowLoopback: true, Only: "osv", OSVBaseURL: srv.URL, OSVEcosystems: []string{"npm", "Wolfi", "Go"}}
	err := syncer.SyncAll(ctx, cfg, slog.Default())
	if err == nil || !strings.Contains(err.Error(), "1 of 3 ecosystems could not be read (Wolfi)") {
		t.Fatalf("the failure names what could not be read: %v", err)
	}
	got := feedStates(ctx, t, sys)["osv"]
	if got.Status != "error" || got.Records != 2 || got.LastSync != nil {
		t.Errorf("two of three are there, and it is not a sync that ended well: %+v", got)
	}
	if first, err := sys.FeedFirstSync(ctx, "osv"); err != nil || first != nil {
		t.Errorf("not all of it is there: %v, %v", first, err)
	}
	broken.Store(false)
	before := sent.Load()
	if err := syncer.SyncAll(ctx, cfg, slog.Default()); err != nil {
		t.Fatal(err)
	}
	if n := sent.Load() - before; n != 1 {
		t.Errorf("the next round downloaded %d archives, want only the missing one", n)
	}
	if got := feedStates(ctx, t, sys)["osv"]; got.Status != "success" || got.Records != 3 || got.LastSync == nil {
		t.Errorf("after the second round: %+v", got)
	}
}

// The limit of a step is counted from the last time it moved. A slow download that moves is not cut off; one that stopped
// is, says why, and does not keep the next ecosystem from being read.
func TestOSV_TheLimitIsForStandingStill_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetOSV(ctx, t, sys.Pool())
	n := uuid.NewString()[:6]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eco := strings.Split(strings.Trim(r.URL.Path, "/"), "/")[0]
		b := osvZip(t, "GHSA-"+n+"-"+eco, strings.ToUpper("CVE-2096-"+n+eco))
		if eco == "stuck" {
			_, _ = w.Write(b[:10])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		if eco == "slow" { // twelve parts, 250 ms apart: three times the limit
			for i := range 12 {
				_, _ = w.Write(b[i*len(b)/12 : (i+1)*len(b)/12])
				w.(http.Flusher).Flush()
				time.Sleep(250 * time.Millisecond)
			}
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	cfg := enrich.FeedConfig{AllowLoopback: true, Only: "osv", OSVBaseURL: srv.URL, OSVEcosystems: []string{"slow", "stuck", "Go"}, StepTimeout: time.Second}
	err := enrich.NewFeedSyncer(sys.Pool()).SyncAll(ctx, cfg, slog.Default())
	if err == nil || !strings.Contains(err.Error(), "1 of 3 ecosystems could not be read (stuck)") || !strings.Contains(err.Error(), "nothing was read or written for 1s") {
		t.Fatalf("only the one that stands still fails, and says why: %v", err)
	}
	if got := feedStates(ctx, t, sys)["osv"]; got.Records != 2 {
		t.Errorf("the slow one and the one behind the stuck one are there: %+v", got)
	}
}

// While OSV is read the state says which ecosystem, which of how many, and how much was read before it.
func TestOSV_SaysHowFarItIs_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetOSV(ctx, t, sys.Pool())
	n := uuid.NewString()[:6]
	inSecond, goOn := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eco := strings.Split(strings.Trim(r.URL.Path, "/"), "/")[0]
		if eco == "Go" {
			close(inSecond)
			<-goOn
		}
		_, _ = w.Write(osvZip(t, "GHSA-"+n+"-"+eco, strings.ToUpper("CVE-2096-"+n+eco)))
	}))
	defer srv.Close()
	cfg := enrich.FeedConfig{AllowLoopback: true, Only: "osv", OSVBaseURL: srv.URL, OSVEcosystems: []string{"npm", "Go"}}
	done := make(chan error, 1)
	go func() { done <- enrich.NewFeedSyncer(sys.Pool()).SyncAll(ctx, cfg, slog.Default()) }()
	select {
	case <-inSecond:
	case err := <-done:
		t.Fatalf("ended before the second ecosystem: %v", err)
	}
	p := feedStates(ctx, t, sys)["osv"].Progress
	if p == nil || p.Part != "Go" || p.Number != 2 || p.Parts != 2 || p.Records != 1 {
		t.Errorf("progress: %+v", p)
	}
	close(goOn)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// A later sync of the NVD reads only what changed. The page shows how many records there are, not how many changed: on
// the first real installation 453,875 became 36.
func TestNVD_TheCountIsWhatItHolds_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetOSV(ctx, t, sys.Pool(), "nvd")
	var silent atomic.Bool
	total := atomic.Int32{}
	total.Store(3)
	page := func(all int32, ids ...string) string {
		var v []string
		for _, id := range ids {
			v = append(v, `{"cve":{"id":"`+id+`","descriptions":[{"lang":"en","value":"d"}]}}`)
		}
		return fmt.Sprintf(`{"resultsPerPage":%d,"startIndex":0,"totalResults":%d,"vulnerabilities":[%s]}`, len(ids), all, strings.Join(v, ","))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case q.Has("lastModStartDate"):
			_, _ = w.Write([]byte(page(1, "CVE-2096-90001")))
		case q.Get("resultsPerPage") == "1" && silent.Load():
			http.Error(w, "no", http.StatusBadRequest)
		case q.Get("resultsPerPage") == "1":
			_, _ = w.Write([]byte(page(total.Load(), "CVE-2096-90001")))
		default:
			_, _ = w.Write([]byte(page(total.Load(), "CVE-2096-90001", "CVE-2096-90002", "CVE-2096-90003")))
		}
	}))
	defer srv.Close()
	syncer := enrich.NewFeedSyncer(sys.Pool())
	cfg := enrich.FeedConfig{AllowLoopback: true, Only: "nvd", NVDURL: srv.URL, NVDPageDelay: time.Millisecond}
	for _, step := range []struct {
		name   string
		total  int32
		silent bool
		want   int64
	}{{"the first sync", 3, false, 3}, {"one changed", 3, false, 3}, {"one is new", 4, false, 4}, {"it does not say", 9, true, 4}} {
		total.Store(step.total)
		silent.Store(step.silent)
		if err := syncer.SyncAll(ctx, cfg, slog.Default()); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		if got := feedStates(ctx, t, sys)["nvd"]; got.Status != "success" || got.Records != step.want {
			t.Errorf("%s: %d records (%s), want %d", step.name, got.Records, got.Status, step.want)
		}
	}
}

// A file that can be read and holds nothing (an error page, a changed layout) is a failure, and what the last good one said
// stays. It used to be "synced, 0 records", and for the exploitation sources it removed every row.
func TestFeeds_AnEmptyFileIsNoSync_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetOSV(ctx, t, sys.Pool(), "nvd", "cisa_kev", "first_epss", "exploitdb", "metasploit", "euvd", "vulnrichment", "spdx_licenses")
	cve := "CVE-2096-" + strings.ToUpper(uuid.NewString()[:6])
	syncer := enrich.NewFeedSyncer(sys.Pool())
	if _, err := syncer.ReplaceExploitation(ctx, "metasploit", []enrich.ExploitRow{{ID: cve, Exploited: true, Maturity: enrich.MaturityWeaponized}}); err != nil {
		t.Fatal(err)
	}
	empty := map[string]string{
		"/kev": `{"message":"maintenance"}`, "/epss": "cve,epss,percentile\n", "/nvd": `{}`, "/exploitdb": "id,codes,date_published\n", "/metasploit": `{}`,
		"/euvd/api/search": `{}`, "/vulnrichment": string(osvArchive(t, map[string]string{"readme.txt": "moved"})), "/spdx": `{}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(empty[r.URL.Path])) }))
	defer srv.Close()
	src := func(p string) *domain.FeedSource { return &domain.FeedSource{URL: srv.URL + p} }
	on := true
	mirror := &domain.FeedMirrorSpec{ExploitDB: src("/exploitdb"), Metasploit: src("/metasploit"), EUVD: src("/euvd"), Vulnrichment: src("/vulnrichment"), SPDXLicenses: src("/spdx"),
		NVD: &domain.NVDSource{URL: srv.URL + "/nvd", Enabled: &on}}
	cfg := enrich.FeedConfig{AllowLoopback: true, KEVURL: srv.URL + "/kev", EPSSURL: srv.URL + "/epss", NVDURL: srv.URL + "/nvd", NVDPageDelay: time.Millisecond,
		SourcePageDelay: time.Millisecond, Mirror: func(context.Context) (*domain.FeedMirrorSpec, error) { return mirror, nil }}
	if err := syncer.SyncAll(ctx, cfg, slog.Default()); err == nil {
		t.Fatal("a round of empty files ended well")
	}
	got := feedStates(ctx, t, sys)
	for _, f := range []string{"cisa_kev", "first_epss", "nvd", "exploitdb", "metasploit", "euvd", "vulnrichment", "spdx_licenses"} {
		if s := got[f]; s.Status != "error" || s.Error == nil || (f != "spdx_licenses" && !strings.Contains(*s.Error, "holds no record")) || s.LastSync != nil || (f == "nvd" && s.Cursor != nil) {
			why := ""
			if s.Error != nil {
				why = *s.Error
			}
			t.Errorf("%s: %+v (%s)", f, s, why)
		}
	}
	var kept int
	if err := sys.Pool().QueryRow(ctx, `SELECT count(*) FROM vulnerability_exploitation WHERE vulnerability_id = $1`, cve).Scan(&kept); err != nil || kept != 1 {
		t.Errorf("what the last good file said is gone: %d, %v", kept, err)
	}
}

// A vulnerability that CISA takes off its catalogue stops counting as exploited; a catalogue that was cut short takes off none.
func TestKEV_WhatIsNoLongerListed_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	pool := sys.Pool()
	n := strings.ToUpper(uuid.NewString()[:6])
	gone := "CVE-2096-GONE" + n
	for i := range 20 {
		if _, err := pool.Exec(ctx, `INSERT INTO vulnerability (id, kev_date_added) VALUES ($1, '2024-01-01') ON CONFLICT DO NOTHING`, fmt.Sprintf("CVE-2096-%s%02d", n, i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO vulnerability (id, kev_date_added, kev_due_date, kev_ransomware) VALUES ($1, '2024-01-01', '2024-02-01', true)`, gone); err != nil {
		t.Fatal(err)
	}
	marked := func() bool {
		var is bool
		if err := pool.QueryRow(ctx, `SELECT kev_date_added IS NOT NULL OR kev_due_date IS NOT NULL OR kev_ransomware IS NOT NULL FROM vulnerability WHERE id = $1`, gone).Scan(&is); err != nil {
			t.Fatal(err)
		}
		return is
	}
	entry := func(id string) string { return `{"cveID":"` + id + `","dateAdded":"2024-01-01"}` }
	syncer := enrich.NewFeedSyncer(pool)
	if _, err := syncer.SyncKEV(ctx, strings.NewReader(`{"vulnerabilities":[`+entry("CVE-2096-"+n+"00")+`]}`)); err != nil {
		t.Fatal(err)
	}
	if !marked() {
		t.Fatal("a catalogue with one entry took the mark off the others")
	}
	rows, err := pool.Query(ctx, `SELECT id FROM vulnerability WHERE kev_date_added IS NOT NULL AND id <> $1`, gone)
	if err != nil {
		t.Fatal(err)
	}
	var all []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		all = append(all, entry(id))
	}
	rows.Close()
	if _, err := syncer.SyncKEV(ctx, strings.NewReader(`{"vulnerabilities":[`+strings.Join(all, ",")+`]}`)); err != nil {
		t.Fatal(err)
	}
	if marked() {
		t.Error("CISA no longer lists it, and it is still marked as exploited")
	}
}

// The same EPSS file again writes no row; a new day writes it.
func TestEPSS_TheSameFileWritesNothing_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	cve := "CVE-2096-" + strings.ToUpper(uuid.NewString()[:6])
	syncer := enrich.NewFeedSyncer(sys.Pool())
	load := func(day, score string) (version string) {
		t.Helper()
		if n, err := syncer.SyncEPSS(ctx, strings.NewReader("#model_version:v1,score_date:"+day+"T00:00:00Z\ncve,epss,percentile\n"+cve+","+score+",0.7\n")); err != nil || n != 1 {
			t.Fatalf("%d, %v", n, err)
		}
		if err := sys.Pool().QueryRow(ctx, `SELECT xmin::text FROM vulnerability WHERE id = $1`, cve).Scan(&version); err != nil {
			t.Fatal(err)
		}
		return version
	}
	first := load("2026-12-01", "0.123456")
	if again := load("2026-12-01", "0.123456"); again != first {
		t.Error("the same file wrote the row again")
	}
	if next := load("2026-12-02", "0.123456"); next == first {
		t.Error("the scores of a new day were not written")
	}
}

// metricReader reads the metrics of this process. The instruments bind to the first provider that is set, so there is one.
var metricReader = sync.OnceValue(func() *metric.ManualReader {
	r := metric.NewManualReader()
	otel.SetMeterProvider(metric.NewMeterProvider(metric.WithReader(r)))
	return r
})

// The alert for a stale feed reads when each feed last synced. A feed that fails since is the one to be told about, so it is
// reported too, also by a server that started after its last good sync.
func TestFeeds_AFailingFeedStillSaysWhenItLastSynced_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetFeedState(ctx, t, sys.Pool())
	last := time.Now().Add(-20 * time.Hour).Truncate(time.Second)
	if _, err := sys.Pool().Exec(ctx, `INSERT INTO feed_state (feed, status, error, last_sync) VALUES ('cisa_kev', 'error', 'status 403', $1)`, last); err != nil {
		t.Fatal(err)
	}
	reader := metricReader()
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusForbidden) }))
	defer down.Close()
	run, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		enrich.RunScheduler(run, sys.Pool(), enrich.FeedConfig{AllowLoopback: true, NVDDisabled: true, Interval: time.Hour, KEVURL: down.URL, EPSSURL: down.URL}, slog.Default())
	}()
	defer func() { stop(); <-done }()
	reported := func() (at float64) {
		var rm metricdata.ResourceMetrics
		if err := reader.Collect(ctx, &rm); err != nil {
			t.Fatal(err)
		}
		for _, sm := range rm.ScopeMetrics {
			for _, m := range sm.Metrics {
				g, ok := m.Data.(metricdata.Gauge[float64])
				if m.Name != "rampart.feed.last.success" || !ok {
					continue
				}
				for _, p := range g.DataPoints {
					if v, _ := p.Attributes.Value("feed"); v.AsString() == "cisa_kev" {
						at = p.Value
					}
				}
			}
		}
		return at
	}
	for end := time.Now().Add(10 * time.Second); reported() != float64(last.Unix()); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the last good sync of a feed that fails is reported as %v, want %d", reported(), last.Unix())
		}
	}
}

// A server that stops during a sync asked for on the page: the feed being read failed, and one that was waiting is what it was.
func TestOnDemandRound_AServerThatStopsLeavesTheWaitingFeeds_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetFeedState(ctx, t, sys.Pool())
	if _, err := sys.Pool().Exec(ctx, `INSERT INTO feed_state (feed, status, records, last_sync) VALUES ('first_epss', 'success', 7, NOW())`); err != nil {
		t.Fatal(err)
	}
	inKEV := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(inKEV)
		<-r.Context().Done()
	}))
	defer srv.Close()
	server, stop := context.WithCancel(ctx)
	defer stop()
	od := enrich.NewOnDemand(server, sys.Pool(), enrich.FeedConfig{AllowLoopback: true, NVDDisabled: true, KEVURL: srv.URL, EPSSURL: srv.URL}, slog.Default())
	if err := od.Start(ctx, "", []string{"cisa_kev", "first_epss"}); err != nil {
		t.Fatal(err)
	}
	<-inKEV
	if e := feedStates(ctx, t, sys)["first_epss"]; e.Status != "queued" {
		t.Fatalf("it waits: %+v", e)
	}
	stop()
	for end := time.Now().Add(10 * time.Second); feedStates(ctx, t, sys)["first_epss"].Status == "queued"; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the feed is still in the queue of a server that stopped")
		}
	}
	got := feedStates(ctx, t, sys)
	if e := got["first_epss"]; e.Status != "success" || e.Error != nil || e.Records != 7 {
		t.Errorf("nothing happened to the one that waited: %+v", e)
	}
	if k := got["cisa_kev"]; k.Status != "error" {
		t.Errorf("the one being read was cut off: %+v", k)
	}
}

// D259: an ecosystem that is added is noted once, at the end of its round, so that the packages are compared again. A later round
// that reads the same ones is no reason to.
func TestOSV_AnAddedEcosystemIsNoted_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	_, sys := setupStores(t, ctx)
	resetOSV(ctx, t, sys.Pool())
	n := uuid.NewString()[:6]
	var broken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		eco := strings.Split(strings.Trim(r.URL.Path, "/"), "/")[0]
		if eco == "Go" && broken.Load() {
			http.Error(w, "down", http.StatusBadGateway)
			return
		}
		_, _ = w.Write(osvZip(t, "GHSA-"+n+"-"+eco, strings.ToUpper("CVE-2096-"+n+eco)))
	}))
	defer srv.Close()
	round := func(ecosystems ...string) (map[string]int, time.Time) {
		t.Helper()
		_ = enrich.NewFeedSyncer(sys.Pool()).SyncAll(ctx, enrich.FeedConfig{AllowLoopback: true, Only: "osv", OSVBaseURL: srv.URL, OSVEcosystems: ecosystems}, slog.Default())
		return enrich.OSVProgress(feedStates(ctx, t, sys)["osv"].Cursor)
	}
	read, first := round("npm")
	if len(read) != 1 || read["npm"] != 1 || first.IsZero() {
		t.Fatalf("after the first round: %v, %v", read, first)
	}
	if _, again := round("npm"); !again.Equal(first) {
		t.Errorf("the same ecosystem again is not an added one: %v, was %v", again, first)
	}
	// one is added while another fails: what was read counts
	broken.Store(true)
	read, second := round("npm", "Wolfi", "Go")
	if len(read) != 2 || !second.After(first) {
		t.Errorf("Wolfi was added: %v, %v", read, second)
	}
	broken.Store(false)
	if _, third := round("npm", "Wolfi", "Go"); !third.After(second) {
		t.Errorf("Go was added: %v", third)
	}
}

// The ecosystems are read from the index, each release of a distribution on its own, and none is left out.
func TestLoadedEcosystems_OnPostgreSQL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	appStore, sys := setupStores(t, ctx)
	n := uuid.NewString()[:8]
	want := []string{"T" + n, "T" + n + ":11", "T" + n + ":12"}
	for i, eco := range append(want, want[2], want[0]) {
		if _, err := sys.Pool().Exec(ctx, `INSERT INTO vulnerability_affected (vulnerability_id, source_id, ecosystem, package_name, package_name_normalised, range_type) VALUES ($1, $1, $2, 'p', 'p', 'ECOSYSTEM')`, fmt.Sprintf("T-%s-%d", n, i), eco); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = sys.Pool().Exec(context.Background(), `DELETE FROM vulnerability_affected WHERE source_id LIKE $1`, "T-"+n+"-%")
	})
	all, err := appStore.LoadedEcosystems(ctx) // the role of the API may read it
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range all {
		if strings.HasPrefix(e, "T"+n) {
			got = append(got, e)
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got %v, want %v", got, want)
	}
}
