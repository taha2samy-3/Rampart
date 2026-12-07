package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	trackerclient "rampart/internal/tracker/client"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

func TestGitHubTrackerContainer_Parity(t *testing.T) {
	var commented, closed bool

	ghAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/shop":
			_, _ = w.Write([]byte(`{"full_name":"acme/shop"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/shop/issues":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"number":17,"html_url":"https://github.com/acme/shop/issues/17"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/repos/acme/shop/issues":
			_, _ = w.Write([]byte(`[{"number":17,"html_url":"https://github.com/acme/shop/issues/17"}]`))
		case r.Method == http.MethodPost && r.URL.Path == "/repos/acme/shop/issues/17/comments":
			commented = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":99}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/acme/shop/issues/17":
			closed = true
			_, _ = w.Write([]byte(`{"number":17,"state":"closed"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghAPI.Close()

	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	trackerv1.RegisterTrackerServiceServer(srv, NewServer())
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	cli := trackerclient.NewFromConn(conn)
	cfgJSON, _ := json.Marshal(map[string]any{"apiBaseUrl": ghAPI.URL, "owner": "acme", "repo": "shop"})
	tr, err := connectors.NewGrpcTracker(domain.ExternalTrackerConnectorConfig{
		TrackerRef: domain.ExternalTrackerRef{Scope: "cluster", Name: "github-tracker"},
		Config:     cfgJSON,
	}, cli, map[string]string{"token": "ghp_tok"}, "https://rampart.example")
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := tr.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	f := &domain.Finding{ID: domain.NewID(), Title: "XSS", Severity: domain.SeverityCritical}
	ref, issueURL, err := tr.CreateIssue(ctx, f, "shop")
	if err != nil || ref != "17" || !strings.HasSuffix(issueURL, "/issues/17") {
		t.Fatalf("CreateIssue: ref=%q url=%q err=%v", ref, issueURL, err)
	}
	foundRef, _, err := tr.FindIssueByLabel(ctx, connectors.FindingLabel(f.ID))
	if err != nil || foundRef != "17" {
		t.Fatalf("FindIssueByLabel: ref=%q err=%v", foundRef, err)
	}
	if err := tr.Comment(ctx, "17", "reopened"); err != nil || !commented {
		t.Fatalf("Comment: commented=%v err=%v", commented, err)
	}
	if err := tr.Close(ctx, "17"); err != nil || !closed {
		t.Fatalf("Close: closed=%v err=%v", closed, err)
	}

	// Webhook parity
	body := []byte(`{"action":"closed","issue":{"number":17},"sender":{"login":"octocat"}}`)
	mac := hmac.New(sha256.New, []byte("whsec"))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	wh, err := cli.ParseWebhook(ctx, nil, map[string]string{"x-hub-signature-256": sig, "x-github-delivery": "del-1"}, body, "whsec")
	if err != nil || !wh.Verified || wh.EventAction != "closed" || wh.ExternalRef != "17" || wh.DeliveryId != "del-1" {
		t.Fatalf("ParseWebhook: %+v err=%v", wh, err)
	}
}
