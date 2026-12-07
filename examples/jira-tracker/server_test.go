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

func TestJiraTrackerContainer_Parity(t *testing.T) {
	var createdPayload map[string]any
	var commented, closed bool

	jiraAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/myself":
			_, _ = w.Write([]byte(`{"accountId":"acc-jira-1"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue":
			_ = json.NewDecoder(r.Body).Decode(&createdPayload)
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"key":"SEC-42"}`))
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/rest/api/3/search/jql"):
			_, _ = w.Write([]byte(`{"issues":[{"key":"SEC-42"}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue/SEC-42/comment":
			commented = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"c1"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/rest/api/3/issue/SEC-42/transitions":
			_, _ = w.Write([]byte(`{"transitions":[{"id":"31","name":"Done","to":{"name":"Done"}}]}`))
		case r.Method == http.MethodPost && r.URL.Path == "/rest/api/3/issue/SEC-42/transitions":
			closed = true
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer jiraAPI.Close()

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
	cfgJSON, _ := json.Marshal(map[string]any{"url": jiraAPI.URL, "defaultProject": "SEC"})
	tr, err := connectors.NewGrpcTracker(domain.ExternalTrackerConnectorConfig{
		TrackerRef:     domain.ExternalTrackerRef{Scope: "cluster", Name: "jira-tracker"},
		DefaultProject: "SEC",
		Config:         cfgJSON,
	}, cli, map[string]string{"token": "bot@example.com:tok"}, "https://rampart.example")
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	if err := tr.Check(ctx); err != nil {
		t.Fatalf("Check: %v", err)
	}
	f := &domain.Finding{ID: domain.NewID(), Title: "SQLi", Severity: domain.SeverityCritical}
	ref, issueURL, err := tr.CreateIssue(ctx, f, "shop")
	if err != nil || ref != "SEC-42" || !strings.HasSuffix(issueURL, "/browse/SEC-42") {
		t.Fatalf("CreateIssue: ref=%q url=%q err=%v", ref, issueURL, err)
	}
	foundRef, _, err := tr.FindIssueByLabel(ctx, connectors.FindingLabel(f.ID))
	if err != nil || foundRef != "SEC-42" {
		t.Fatalf("FindIssueByLabel: ref=%q err=%v", foundRef, err)
	}
	if err := tr.Comment(ctx, "SEC-42", "reopened"); err != nil || !commented {
		t.Fatalf("Comment: commented=%v err=%v", commented, err)
	}
	if err := tr.Close(ctx, "SEC-42"); err != nil || !closed {
		t.Fatalf("Close: closed=%v err=%v", closed, err)
	}

	// Webhook parity
	body := []byte(`{"webhookEvent":"jira:issue_updated","issue":{"key":"SEC-42","fields":{"status":{"name":"Done"}}},"user":{"accountId":"u1"}}`)
	mac := hmac.New(sha256.New, []byte("whsec"))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	wh, err := cli.ParseWebhook(ctx, nil, map[string]string{"x-hub-signature-256": sig}, body, "whsec")
	if err != nil || !wh.Verified || wh.EventAction != "closed" || wh.ExternalRef != "SEC-42" {
		t.Fatalf("ParseWebhook: %+v err=%v", wh, err)
	}
}
