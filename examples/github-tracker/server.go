package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

// Server implements Rampart's gRPC TrackerService contract for GitHub Issues.
type Server struct {
	trackerv1.UnimplementedTrackerServiceServer
	httpClient *http.Client
}

type githubConfig struct {
	APIBaseURL string `json:"apiBaseUrl"`
	Owner      string `json:"owner"`
	Repo       string `json:"repo"`
}

func NewServer() *Server {
	return &Server{httpClient: &http.Client{Timeout: 20 * time.Second}}
}

func parseGitHubTarget(t *trackerv1.TargetContext) (githubConfig, string, error) {
	var cfg githubConfig
	if len(t.GetConfigJson()) > 0 {
		if err := json.Unmarshal(t.GetConfigJson(), &cfg); err != nil {
			return cfg, "", fmt.Errorf("invalid config_json: %w", err)
		}
	}
	if strings.TrimSpace(cfg.Owner) == "" || strings.TrimSpace(cfg.Repo) == "" {
		return cfg, "", fmt.Errorf("github owner and repo are required")
	}
	cfg.APIBaseURL = strings.TrimRight(strings.TrimSpace(cfg.APIBaseURL), "/")
	if cfg.APIBaseURL == "" {
		cfg.APIBaseURL = "https://api.github.com"
	}
	tok := t.GetSecrets()["token"]
	if tok == "" {
		tok = t.GetSecrets()["credentials"]
	}
	if tok == "" {
		return cfg, "", fmt.Errorf("github token secret is required")
	}
	return cfg, "Bearer " + tok, nil
}

func (s *Server) doJSON(ctx context.Context, method, rawURL, authHeader string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", authHeader)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if n := waitSeconds(resp.StatusCode, resp.Header, time.Now()); n > 0 {
		return 0, nil, &waitError{seconds: n, msg: fmt.Sprintf("github returned %d and asks to wait %d seconds", resp.StatusCode, n)}
	}
	return resp.StatusCode, b, nil
}

// waitSeconds says how long GitHub wants to be left alone: Retry-After, or the end of the hour's limit when nothing of it is left. It answers
// 403 or 429 for both, and 403 for a missing right as well, which is no reason to wait.
func waitSeconds(status int, h http.Header, now time.Time) int {
	if status != http.StatusForbidden && status != http.StatusTooManyRequests {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After"))); err == nil && n > 0 {
		return n
	}
	if h.Get("X-RateLimit-Remaining") == "0" {
		if at, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			return max(int(at-now.Unix()), 1)
		}
	}
	return 0
}

// waitError is an answer that asks to come back later, with how long the platform wants to be left alone.
type waitError struct {
	seconds int
	msg     string
}

func (e *waitError) Error() string { return e.msg }

// callErr is an answer that never came, or one that asks to wait.
func callErr(err error) *trackerv1.TrackerCallError {
	var w *waitError
	if errors.As(err, &w) {
		return &trackerv1.TrackerCallError{HttpStatus: 429, Message: w.msg, RetryAfterSeconds: int32(w.seconds)}
	}
	return &trackerv1.TrackerCallError{Message: err.Error()}
}

func ghFatalErr(status int, msg string) *trackerv1.TrackerCallError {
	return &trackerv1.TrackerCallError{
		HttpStatus: int32(status),
		Fatal:      status >= 400 && status < 500 && status != 408 && status != 429,
		Message:    msg,
	}
}

func (s *Server) HealthCheck(context.Context, *trackerv1.HealthCheckRequest) (*trackerv1.HealthCheckResponse, error) {
	return &trackerv1.HealthCheckResponse{
		Status:  trackerv1.HealthCheckResponse_SERVING,
		Message: "github tracker container ready",
	}, nil
}

func (s *Server) GetMetadata(context.Context, *trackerv1.GetMetadataRequest) (*trackerv1.GetMetadataResponse, error) {
	return &trackerv1.GetMetadataResponse{
		Provider:         "github",
		DisplayName:      "GitHub Issues",
		Version:          "1.0.0",
		Description:      "Containerized GitHub Issues tracker implementing Rampart TrackerService.",
		Capabilities:     []string{"create_issue", "find_by_label", "comment", "close", "reopen", "two_way_webhook"},
		ConfigSchemaJson: `{"type":"object","required":["owner","repo"],"properties":{"owner":{"type":"string"},"repo":{"type":"string"},"apiBaseUrl":{"type":"string"}}}`,
		DeclaredSecrets: []*trackerv1.SecretDeclaration{
			{Name: "token", Holds: "GitHub PAT or installation token with issues:write", Purpose: "authenticates GitHub REST API calls", Required: true},
		},
		ExampleYaml: "apiVersion: rampart.aspm.dev/v1alpha1\nkind: ClusterExternalTracker\nmetadata:\n  name: github-tracker\nspec:\n  protocol: grpc\n  service: {name: github-tracker-svc, namespace: security-tools, port: 50051}\n",
	}, nil
}

func (s *Server) Check(ctx context.Context, req *trackerv1.CheckRequest) (*trackerv1.CheckResponse, error) {
	cfg, auth, err := parseGitHubTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CheckResponse{Ok: false, Error: ghFatalErr(400, err.Error())}, nil
	}
	u := fmt.Sprintf("%s/repos/%s/%s", cfg.APIBaseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo))
	code, body, err := s.doJSON(ctx, http.MethodGet, u, auth, nil)
	if err != nil {
		return &trackerv1.CheckResponse{Ok: false, Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CheckResponse{Ok: false, Error: ghFatalErr(code, fmt.Sprintf("github repo check returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.CheckResponse{Ok: true, AccountId: cfg.Owner + "/" + cfg.Repo}, nil
}

func (s *Server) CreateIssue(ctx context.Context, req *trackerv1.CreateIssueRequest) (*trackerv1.CreateIssueResponse, error) {
	cfg, auth, err := parseGitHubTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CreateIssueResponse{Error: ghFatalErr(400, err.Error())}, nil
	}
	iss := req.GetIssue()
	var labels []string
	if iss.GetIdempotencyLabel() != "" {
		labels = append(labels, iss.GetIdempotencyLabel())
	}
	bodyText := fmt.Sprintf("%s\n\n- **Severity:** %s\n- **Risk score:** %.0f (%s)\n- **Finding:** %s",
		iss.GetDescription(), iss.GetSeverity(), iss.GetRiskScore(), iss.GetRiskBand(), iss.GetFindingUrl())
	u := fmt.Sprintf("%s/repos/%s/%s/issues", cfg.APIBaseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo))
	code, body, err := s.doJSON(ctx, http.MethodPost, u, auth, map[string]any{
		"title":  iss.GetTitle(),
		"body":   bodyText,
		"labels": labels,
	})
	if err != nil {
		return &trackerv1.CreateIssueResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CreateIssueResponse{Error: ghFatalErr(code, fmt.Sprintf("github create issue returned %d: %s", code, string(body)))}, nil
	}
	var res struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.Number == 0 {
		return &trackerv1.CreateIssueResponse{Error: &trackerv1.TrackerCallError{Message: "github returned invalid issue number"}}, nil
	}
	return &trackerv1.CreateIssueResponse{
		TicketId:  strconv.Itoa(res.Number),
		TicketUrl: res.HTMLURL,
	}, nil
}

func (s *Server) FindIssueByLabel(ctx context.Context, req *trackerv1.FindIssueByLabelRequest) (*trackerv1.FindIssueByLabelResponse, error) {
	cfg, auth, err := parseGitHubTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.FindIssueByLabelResponse{Error: ghFatalErr(400, err.Error())}, nil
	}
	u := fmt.Sprintf("%s/repos/%s/%s/issues?state=all&per_page=1&labels=%s",
		cfg.APIBaseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.QueryEscape(req.GetLabel()))
	code, body, err := s.doJSON(ctx, http.MethodGet, u, auth, nil)
	if err != nil {
		return &trackerv1.FindIssueByLabelResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.FindIssueByLabelResponse{Error: ghFatalErr(code, fmt.Sprintf("github list issues returned %d: %s", code, string(body)))}, nil
	}
	var res []struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	_ = json.Unmarshal(body, &res)
	if len(res) == 0 {
		return &trackerv1.FindIssueByLabelResponse{Found: false}, nil
	}
	return &trackerv1.FindIssueByLabelResponse{
		Found:     true,
		TicketId:  strconv.Itoa(res[0].Number),
		TicketUrl: res[0].HTMLURL,
	}, nil
}

func (s *Server) Comment(ctx context.Context, req *trackerv1.CommentRequest) (*trackerv1.CommentResponse, error) {
	cfg, auth, err := parseGitHubTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CommentResponse{Error: ghFatalErr(400, err.Error())}, nil
	}
	u := fmt.Sprintf("%s/repos/%s/%s/issues/%s/comments",
		cfg.APIBaseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(req.GetTicketRef()))
	code, body, err := s.doJSON(ctx, http.MethodPost, u, auth, map[string]string{"body": req.GetBody()})
	if err != nil {
		return &trackerv1.CommentResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CommentResponse{Error: ghFatalErr(code, fmt.Sprintf("github comment returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.CommentResponse{}, nil
}

func (s *Server) Close(ctx context.Context, req *trackerv1.CloseRequest) (*trackerv1.CloseResponse, error) {
	cfg, auth, err := parseGitHubTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CloseResponse{Error: ghFatalErr(400, err.Error())}, nil
	}
	u := fmt.Sprintf("%s/repos/%s/%s/issues/%s",
		cfg.APIBaseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(req.GetTicketRef()))
	code, body, err := s.doJSON(ctx, http.MethodPatch, u, auth, map[string]string{"state": "closed"})
	if err != nil {
		return &trackerv1.CloseResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CloseResponse{Error: ghFatalErr(code, fmt.Sprintf("github close returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.CloseResponse{}, nil
}

// Reopen opens a closed issue again.
func (s *Server) Reopen(ctx context.Context, req *trackerv1.ReopenRequest) (*trackerv1.ReopenResponse, error) {
	cfg, auth, err := parseGitHubTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.ReopenResponse{Error: ghFatalErr(400, err.Error())}, nil
	}
	u := fmt.Sprintf("%s/repos/%s/%s/issues/%s",
		cfg.APIBaseURL, url.PathEscape(cfg.Owner), url.PathEscape(cfg.Repo), url.PathEscape(req.GetTicketRef()))
	code, body, err := s.doJSON(ctx, http.MethodPatch, u, auth, map[string]string{"state": "open", "state_reason": "reopened"})
	if err != nil {
		return &trackerv1.ReopenResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.ReopenResponse{Error: ghFatalErr(code, fmt.Sprintf("github reopen returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.ReopenResponse{}, nil
}

func (s *Server) ParseWebhook(_ context.Context, req *trackerv1.ParseWebhookRequest) (*trackerv1.ParseWebhookResponse, error) {
	if secret := req.GetWebhookSecret(); secret != "" {
		sig := req.GetHeaders()["x-hub-signature-256"]
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(req.GetBody())
		expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if !hmac.Equal([]byte(sig), []byte(expected)) {
			return &trackerv1.ParseWebhookResponse{Verified: false, RejectReason: "invalid signature"}, nil
		}
	}
	var payload struct {
		Action string `json:"action"`
		Issue  struct {
			Number int `json:"number"`
		} `json:"issue"`
		Sender struct {
			Login string `json:"login"`
		} `json:"sender"`
	}
	if err := json.Unmarshal(req.GetBody(), &payload); err != nil {
		return &trackerv1.ParseWebhookResponse{Verified: true, EventAction: "ignored"}, nil
	}
	action := "ignored"
	switch payload.Action {
	case "closed":
		action = "closed"
	case "reopened":
		action = "reopened"
	}
	return &trackerv1.ParseWebhookResponse{
		Verified:    true,
		DeliveryId:  req.GetHeaders()["x-github-delivery"],
		ExternalRef: strconv.Itoa(payload.Issue.Number),
		ActorId:     payload.Sender.Login,
		EventAction: action,
	}, nil
}

func main() {
	addr := ":50051"
	if v := os.Getenv("LISTEN_ADDR"); v != "" {
		addr = v
	}
	lis, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("listen %s: %v", addr, err)
	}
	grpcSrv := grpc.NewServer()
	trackerv1.RegisterTrackerServiceServer(grpcSrv, NewServer())
	hs := health.NewServer()
	hs.SetServingStatus("", healthpb.HealthCheckResponse_SERVING)
	healthpb.RegisterHealthServer(grpcSrv, hs)
	log.Printf("Rampart GitHub tracker service listening on %s", addr)
	if err := grpcSrv.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
