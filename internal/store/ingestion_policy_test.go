package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"rampart/internal/domain"
	"rampart/internal/ingest"
)

// policySource saves a scan source with a policy, as the operator does.
func policySource(t *testing.T, h *uploadHarness, p domain.IngestionPolicy) string {
	t.Helper()
	id, err := h.store.SaveScanSourceRecord(context.Background(), &domain.ScanSource{
		TenantID: h.tenant, Name: "policy-" + uuid.NewString()[:8], Type: "ci", Categories: []string{"all"}, IngestionPolicy: &p,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id.String()
}

func (h *uploadHarness) count(sql string, args ...any) int {
	h.t.Helper()
	var n int
	if err := h.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

// send uploads a report through a source on the presigned path and gives the finished run.
func (h *uploadHarness) send(source, format string, report []byte, uctx domain.UploadContext) domain.IngestRun {
	h.t.Helper()
	code, body := h.call("POST", "/ingest/v1/uploads", ingest.CreateUploadRequest{ScanSourceID: source, FormatHint: format, SizeBytes: int64(len(report)), Context: uctx}, nil)
	if code != http.StatusCreated {
		h.t.Fatalf("create: %d %s", code, body)
	}
	var up ingest.CreateUploadResponse
	_ = json.Unmarshal(body, &up)
	h.mem.Put(strings.TrimPrefix(up.PutURL, h.mem.Base), report)
	code, body = h.call("POST", "/ingest/v1/uploads/"+up.UploadID+"/complete", ingest.CompleteUploadRequest{SHA256: sha(report)}, nil)
	if code != http.StatusAccepted {
		h.t.Fatalf("complete: %d %s", code, body)
	}
	var done ingest.CompleteUploadResponse
	_ = json.Unmarshal(body, &done)
	return h.waitRun(done.IngestRunID)
}

// direct sends a report in one request, without naming its format unless one is given.
func (h *uploadHarness) direct(source, format string, report []byte) (int, []byte) {
	h.t.Helper()
	q := url.Values{"source": {source}, "repository": {"github.com/acme/refused"}, "branch": {"main"}}
	if format != "" {
		q.Set("format", format)
	}
	req, err := http.NewRequest(http.MethodPost, h.server.URL+"/ingest/v1/reports?"+q.Encode(), bytes.NewReader(report))
	if err != nil {
		h.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+h.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

func policyReport(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/reports/sarif/semgrep.sarif")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// otherReport is the same tool's report with another finding instead.
func otherReport(t *testing.T) []byte {
	t.Helper()
	b := bytes.ReplaceAll(policyReport(t), []byte("rules.go.sql-injection"), []byte("rules.go.weak-hash"))
	return bytes.ReplaceAll(b, []byte("pkg/auth/store.go"), []byte("pkg/auth/hash.go"))
}

// D224, end to end on PostgreSQL: closeOldFindings false keeps what is gone open and says it is no longer detected.
func TestIngestionPolicy_CloseOldFindings_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	if h.mem == nil {
		t.Skip("the object store in memory is enough here")
	}
	no := false
	src := policySource(t, h, domain.IngestionPolicy{CloseOldFindings: &no})
	uctx := domain.UploadContext{Repository: "github.com/acme/keep-open", Branch: "main"}
	first := h.send(src, "sarif", policyReport(t), uctx)
	if first.Stats.Created == 0 {
		t.Fatalf("the report has findings: %+v", first)
	}
	second := h.send(src, "sarif", otherReport(t), uctx)
	if second.Status != domain.RunCompleted || second.Stats.Closed != 0 || second.Stats.Created == 0 {
		t.Fatalf("run %+v", second)
	}
	open := h.count(`SELECT count(*) FROM finding WHERE tenant_id = $1 AND state = 'open' AND detection = 'absent'`, h.tenant)
	present := h.count(`SELECT count(*) FROM occurrence WHERE tenant_id = $1 AND present`, h.tenant)
	if open != first.Stats.Created || present != second.Stats.Created {
		t.Errorf("%d findings open and absent, want %d; %d occurrences present, want %d", open, first.Stats.Created, present, second.Stats.Created)
	}
}

// D224: size and format are refused before an asset or a run exists, on both paths, and by the worker for a report that was
// left to detection.
func TestIngestionPolicy_SizeAndFormat_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	if h.mem == nil {
		t.Skip("the object store in memory is enough here")
	}
	report := policyReport(t)
	limit := int64(len(report)) - 1
	small := policySource(t, h, domain.IngestionPolicy{MaxReportBytes: &limit})
	trivyOnly := policySource(t, h, domain.IngestionPolicy{AcceptedFormats: []string{"trivy"}})
	sarif := policySource(t, h, domain.IngestionPolicy{AcceptedFormats: []string{"trivy", "sarif"}})
	uctx := domain.UploadContext{Repository: "github.com/acme/refused", Branch: "main"}
	rows := func() int {
		return h.count(`SELECT (SELECT count(*) FROM asset WHERE tenant_id = $1) + (SELECT count(*) FROM ingest_run WHERE tenant_id = $1)`, h.tenant)
	}

	for name, c := range map[string]struct {
		source, says string
		code         int
	}{
		"too large":    {small, "scan source accepts", http.StatusRequestEntityTooLarge},
		"not accepted": {trivyOnly, "not accept", http.StatusForbidden},
	} {
		code, body := h.call("POST", "/ingest/v1/uploads", ingest.CreateUploadRequest{ScanSourceID: c.source, FormatHint: "sarif", SizeBytes: int64(len(report)), Context: uctx}, nil)
		if code != c.code || !strings.Contains(string(body), c.says) {
			t.Errorf("%s, presigned: %d %s", name, code, body)
		}
		code, body = h.direct(c.source, "", report)
		if code != c.code || !strings.Contains(string(body), c.says) {
			t.Errorf("%s, direct: %d %s", name, code, body)
		}
	}
	if n := rows(); n != 0 {
		t.Errorf("a refused report left %d assets and runs", n)
	}

	run := h.send(trivyOnly, "", report, uctx) // the format is not named, so only the worker knows it
	if run.Status != domain.RunFailed || run.Error != ingest.ErrCodeFormatNotAccepted || run.Stats.Created != 0 {
		t.Errorf("a detected format that is not accepted: %+v", run)
	}
	if run := h.send(sarif, "", report, uctx); run.Status != domain.RunCompleted || run.Stats.Created == 0 {
		t.Errorf("an accepted format: %+v", run)
	}
	if code, body := h.direct(sarif, "", report); code != http.StatusCreated {
		t.Errorf("an accepted format, direct: %d %s", code, body)
	}
}

// D225 on PostgreSQL: a pull request of a repository on develop is compared with the application's own asset and branch.
func TestBaseline_OnPostgreSQL(t *testing.T) {
	h := newUploadHarness(t)
	if h.mem == nil {
		t.Skip("the object store in memory is enough here")
	}
	spec := domain.ApplicationSpec{DisplayName: "Shop", Type: "repo", Repository: "github.com/acme/shop", Branch: "develop"}
	app, err := spec.ToApplication(domain.NewID(), h.tenant, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.store.SaveApplication(context.Background(), app); err != nil {
		t.Fatal(err)
	}
	report := policyReport(t)
	base := h.send("default", "sarif", report, domain.UploadContext{Repository: "https://github.com/acme/shop", Branch: "develop"})
	if base.Stats.Created == 0 {
		t.Fatalf("run %+v", base)
	}
	pull := h.send("default", "sarif", report, domain.UploadContext{Repository: "git@github.com:acme/shop.git", Branch: "refs/pull/7/merge"})
	if pull.Stats.Created != 0 || pull.Stats.Untouched != base.Stats.Created || pull.Stats.Closed != 0 {
		t.Errorf("the same report on a pull request has nothing new: %+v", pull.Stats)
	}
	fixed := h.send("default", "sarif", otherReport(t), domain.UploadContext{Repository: "github.com/acme/shop", Branch: "refs/pull/8/merge"})
	if fixed.Stats.Closed != base.Stats.Created || fixed.Stats.Created == 0 {
		t.Errorf("what the pull request no longer has is fixed, what it adds is new: %+v", fixed.Stats)
	}

	// A repository no application names, on master.
	h.send("default", "sarif", report, domain.UploadContext{Repository: "github.com/acme/old", Branch: "master"})
	pull = h.send("default", "sarif", report, domain.UploadContext{Repository: "github.com/acme/old", Branch: "refs/pull/1/merge"})
	if pull.Stats.Created != 0 || pull.Stats.Untouched != base.Stats.Created {
		t.Errorf("master is the baseline: %+v", pull.Stats)
	}
	// Row-level security: another tenant's findings on a track are not seen.
	asset, err := h.store.LookupAsset(context.Background(), h.tenant, domain.AssetRepository, ingest.NormalizeRepositoryURL("github.com/acme/old"))
	if err != nil {
		t.Fatal(err)
	}
	for tenant, want := range map[uuid.UUID]bool{h.tenant: true, uuid.New(): false} {
		if got, err := h.store.TrackHasFindings(context.Background(), tenant, asset.ID, "master"); err != nil || got != want {
			t.Errorf("tenant %s: %v %v, want %v", tenant, got, err, want)
		}
	}
	if got, err := h.store.TrackHasFindings(context.Background(), h.tenant, asset.ID, "main"); err != nil || got {
		t.Errorf("main has none: %v %v", got, err)
	}
}
