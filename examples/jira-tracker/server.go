package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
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

// Server implements Rampart's gRPC TrackerService contract for Jira Cloud / Jira Data Center.
type Server struct {
	trackerv1.UnimplementedTrackerServiceServer
	httpClient *http.Client
}

type jiraConfig struct {
	URL            string            `json:"url"`
	DefaultProject string            `json:"defaultProject"`
	IssueType      string            `json:"issueType"`
	CloseStatus    string            `json:"closeStatus"`
	CustomFields   map[string]string `json:"customFields"`
}

func NewServer() *Server {
	return &Server{httpClient: &http.Client{Timeout: 20 * time.Second}}
}

func parseJiraTarget(t *trackerv1.TargetContext) (jiraConfig, string, error) {
	var cfg jiraConfig
	if len(t.GetConfigJson()) > 0 {
		if err := json.Unmarshal(t.GetConfigJson(), &cfg); err != nil {
			return cfg, "", fmt.Errorf("invalid config_json: %w", err)
		}
	}
	cfg.URL = strings.TrimRight(strings.TrimSpace(cfg.URL), "/")
	if cfg.URL == "" {
		return cfg, "", fmt.Errorf("jira url is required")
	}
	if cfg.IssueType == "" {
		cfg.IssueType = "Bug"
	}
	if cfg.CloseStatus == "" {
		cfg.CloseStatus = "Done"
	}
	tok := t.GetSecrets()["token"]
	if tok == "" {
		tok = t.GetSecrets()["credentials"]
	}
	if tok == "" {
		return cfg, "", fmt.Errorf("jira token secret is required")
	}
	authHeader := "Bearer " + tok
	if strings.Contains(tok, ":") {
		authHeader = "Basic " + base64.StdEncoding.EncodeToString([]byte(tok))
	}
	return cfg, authHeader, nil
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
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
		if n, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && n > 0 {
			return 0, nil, &waitError{seconds: n, msg: fmt.Sprintf("jira returned %d and asks to wait %d seconds", resp.StatusCode, n)}
		}
	}
	return resp.StatusCode, b, nil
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

func fatalErr(status int, msg string) *trackerv1.TrackerCallError {
	return &trackerv1.TrackerCallError{
		HttpStatus: int32(status),
		Fatal:      status >= 400 && status < 500 && status != 408 && status != 429,
		Message:    msg,
	}
}

func (s *Server) HealthCheck(context.Context, *trackerv1.HealthCheckRequest) (*trackerv1.HealthCheckResponse, error) {
	return &trackerv1.HealthCheckResponse{
		Status:  trackerv1.HealthCheckResponse_SERVING,
		Message: "jira tracker container ready",
	}, nil
}

func (s *Server) GetMetadata(context.Context, *trackerv1.GetMetadataRequest) (*trackerv1.GetMetadataResponse, error) {
	return &trackerv1.GetMetadataResponse{
		Provider:         "jira",
		DisplayName:      "Jira Cloud / Data Center",
		Version:          "1.0.0",
		Description:      "Containerized Jira issue tracker implementing Rampart TrackerService.",
		Capabilities:     []string{"create_issue", "find_by_label", "comment", "close", "reopen", "two_way_webhook"},
		ConfigSchemaJson: `{"type":"object","required":["url","defaultProject"],"properties":{"url":{"type":"string"},"defaultProject":{"type":"string"},"issueType":{"type":"string"},"closeStatus":{"type":"string"}}}`,
		DeclaredSecrets: []*trackerv1.SecretDeclaration{
			{Name: "token", Holds: "Jira API token (email:token for Basic or PAT for Bearer)", Purpose: "authenticates Jira REST API calls", Required: true},
		},
		ExampleYaml: "apiVersion: rampart.aspm.dev/v1alpha1\nkind: ClusterExternalTracker\nmetadata:\n  name: jira-tracker\nspec:\n  protocol: grpc\n  service: {name: jira-tracker-svc, namespace: security-tools, port: 50051}\n",
	}, nil
}

func (s *Server) Check(ctx context.Context, req *trackerv1.CheckRequest) (*trackerv1.CheckResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CheckResponse{Ok: false, Error: fatalErr(400, err.Error())}, nil
	}
	code, body, err := s.doJSON(ctx, http.MethodGet, cfg.URL+"/rest/api/3/myself", auth, nil)
	if err != nil {
		return &trackerv1.CheckResponse{Ok: false, Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CheckResponse{Ok: false, Error: fatalErr(code, fmt.Sprintf("jira /myself returned %d: %s", code, string(body)))}, nil
	}
	var me struct {
		AccountID string `json:"accountId"`
	}
	_ = json.Unmarshal(body, &me)
	return &trackerv1.CheckResponse{Ok: true, AccountId: me.AccountID}, nil
}

func (s *Server) CreateIssue(ctx context.Context, req *trackerv1.CreateIssueRequest) (*trackerv1.CreateIssueResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CreateIssueResponse{Error: fatalErr(400, err.Error())}, nil
	}
	iss := req.GetIssue()
	project := iss.GetProject()
	if project == "" {
		project = cfg.DefaultProject
	}
	var labels []string
	if iss.GetIdempotencyLabel() != "" {
		labels = append(labels, iss.GetIdempotencyLabel())
	}
	fields := map[string]any{
		"project":   map[string]string{"key": project},
		"summary":   iss.GetTitle(),
		"issuetype": map[string]string{"name": cfg.IssueType},
		"labels":    labels,
		"description": map[string]any{
			"type": "doc", "version": 1,
			"content": []any{map[string]any{
				"type": "paragraph",
				"content": []any{map[string]any{
					"type": "text",
					"text": fmt.Sprintf("%s\nSeverity: %s | Score: %.0f (%s)\n%s", iss.GetDescription(), iss.GetSeverity(), iss.GetRiskScore(), iss.GetRiskBand(), iss.GetFindingUrl()),
				}},
			}},
		},
	}
	for _, cf := range iss.GetCustomFields() {
		switch cf.GetKind() {
		case "number":
			fields[cf.GetName()] = cf.GetNumberValue()
		case "bool":
			fields[cf.GetName()] = cf.GetBoolValue()
		default:
			fields[cf.GetName()] = cf.GetStringValue()
		}
	}
	code, body, err := s.doJSON(ctx, http.MethodPost, cfg.URL+"/rest/api/3/issue", auth, map[string]any{"fields": fields})
	if err != nil {
		return &trackerv1.CreateIssueResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		e := fatalErr(code, fmt.Sprintf("jira create issue returned %d: %s", code, string(body)))
		e.Scope = createScope(code, body)
		return &trackerv1.CreateIssueResponse{Error: e}, nil
	}
	var res struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.Key == "" {
		return &trackerv1.CreateIssueResponse{Error: &trackerv1.TrackerCallError{Message: "jira returned empty issue key"}}, nil
	}
	return &trackerv1.CreateIssueResponse{
		TicketId:  res.Key,
		TicketUrl: cfg.URL + "/browse/" + res.Key,
	}, nil
}

func (s *Server) FindIssueByLabel(ctx context.Context, req *trackerv1.FindIssueByLabelRequest) (*trackerv1.FindIssueByLabelResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.FindIssueByLabelResponse{Error: fatalErr(400, err.Error())}, nil
	}
	jql := fmt.Sprintf("labels = %q ORDER BY created DESC", req.GetLabel())
	u := cfg.URL + "/rest/api/3/search/jql?maxResults=1&jql=" + url.QueryEscape(jql)
	code, body, err := s.doJSON(ctx, http.MethodGet, u, auth, nil)
	if err != nil {
		return &trackerv1.FindIssueByLabelResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.FindIssueByLabelResponse{Error: fatalErr(code, fmt.Sprintf("jira search returned %d: %s", code, string(body)))}, nil
	}
	var res struct {
		Issues []struct {
			Key string `json:"key"`
		} `json:"issues"`
	}
	_ = json.Unmarshal(body, &res)
	if len(res.Issues) == 0 {
		return &trackerv1.FindIssueByLabelResponse{Found: false}, nil
	}
	key := res.Issues[0].Key
	return &trackerv1.FindIssueByLabelResponse{
		Found:     true,
		TicketId:  key,
		TicketUrl: cfg.URL + "/browse/" + key,
	}, nil
}

func (s *Server) Comment(ctx context.Context, req *trackerv1.CommentRequest) (*trackerv1.CommentResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CommentResponse{Error: fatalErr(400, err.Error())}, nil
	}
	payload := map[string]any{
		"body": map[string]any{
			"type": "doc", "version": 1,
			"content": []any{map[string]any{
				"type":    "paragraph",
				"content": []any{map[string]any{"type": "text", "text": req.GetBody()}},
			}},
		},
	}
	code, body, err := s.doJSON(ctx, http.MethodPost, cfg.URL+"/rest/api/3/issue/"+url.PathEscape(req.GetTicketRef())+"/comment", auth, payload)
	if err != nil {
		return &trackerv1.CommentResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CommentResponse{Error: fatalErr(code, fmt.Sprintf("jira comment returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.CommentResponse{}, nil
}

func (s *Server) Close(ctx context.Context, req *trackerv1.CloseRequest) (*trackerv1.CloseResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.CloseResponse{Error: fatalErr(400, err.Error())}, nil
	}
	base := cfg.URL + "/rest/api/3/issue/" + url.PathEscape(req.GetTicketRef()) + "/transitions"
	code, body, err := s.doJSON(ctx, http.MethodGet, base, auth, nil)
	if err != nil {
		return &trackerv1.CloseResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CloseResponse{Error: fatalErr(code, fmt.Sprintf("jira transitions returned %d: %s", code, string(body)))}, nil
	}
	var tr transitions
	_ = json.Unmarshal(body, &tr)
	tid := tr.toClose(cfg.CloseStatus)
	if tid == "" {
		return &trackerv1.CloseResponse{Error: fatalErr(400, fmt.Sprintf("no Jira transition leads from here to %q or to another status of the category done", cfg.CloseStatus))}, nil
	}
	code, body, err = s.doJSON(ctx, http.MethodPost, base, auth, map[string]any{"transition": map[string]string{"id": tid}})
	if err != nil {
		return &trackerv1.CloseResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.CloseResponse{Error: fatalErr(code, fmt.Sprintf("jira transition post returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.CloseResponse{}, nil
}

// Reopen moves a ticket that is done back to a status that is not.
func (s *Server) Reopen(ctx context.Context, req *trackerv1.ReopenRequest) (*trackerv1.ReopenResponse, error) {
	cfg, auth, err := parseJiraTarget(req.GetTarget())
	if err != nil {
		return &trackerv1.ReopenResponse{Error: fatalErr(400, err.Error())}, nil
	}
	base := cfg.URL + "/rest/api/3/issue/" + url.PathEscape(req.GetTicketRef()) + "/transitions"
	code, body, err := s.doJSON(ctx, http.MethodGet, base, auth, nil)
	if err != nil {
		return &trackerv1.ReopenResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.ReopenResponse{Error: fatalErr(code, fmt.Sprintf("jira transitions returned %d: %s", code, string(body)))}, nil
	}
	var tr transitions
	_ = json.Unmarshal(body, &tr)
	tid := tr.toReopen()
	if tid == "" {
		return &trackerv1.ReopenResponse{Error: fatalErr(400, "no Jira transition leads from here to a status that is not done")}, nil
	}
	code, body, err = s.doJSON(ctx, http.MethodPost, base, auth, map[string]any{"transition": map[string]string{"id": tid}})
	if err != nil {
		return &trackerv1.ReopenResponse{Error: callErr(err)}, nil
	}
	if code < 200 || code >= 300 {
		return &trackerv1.ReopenResponse{Error: fatalErr(code, fmt.Sprintf("jira transition post returned %d: %s", code, string(body)))}, nil
	}
	return &trackerv1.ReopenResponse{}, nil
}

// transitions are the ways out of the status a ticket is in. Every status of Jira belongs to one of three categories: new, indeterminate, done.
type transitions struct {
	Transitions []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		To   struct {
			Name           string `json:"name"`
			StatusCategory struct {
				Key string `json:"key"`
			} `json:"statusCategory"`
		} `json:"to"`
	} `json:"transitions"`
}

// toClose gives the way to the status with this name, or else to any status that is done: its name is chosen by whoever made the workflow.
func (t transitions) toClose(name string) string {
	for _, x := range t.Transitions {
		if strings.EqualFold(x.Name, name) || strings.EqualFold(x.To.Name, name) {
			return x.ID
		}
	}
	return t.to("done")
}

func (t transitions) toReopen() string {
	if id := t.to("new"); id != "" {
		return id
	}
	return t.to("indeterminate")
}

func (t transitions) to(category string) string {
	for _, x := range t.Transitions {
		if x.To.StatusCategory.Key == category {
			return x.ID
		}
	}
	return ""
}

// createScope says whether a refused ticket would be refused for every finding: an unknown project or issue type is in the settings.
func createScope(code int, body []byte) string {
	if code != http.StatusBadRequest {
		return ""
	}
	var res struct {
		Errors map[string]string `json:"errors"`
	}
	_ = json.Unmarshal(body, &res)
	for _, f := range []string{"project", "issuetype"} {
		if res.Errors[f] != "" {
			return "tracker"
		}
	}
	return "ticket"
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
		WebhookEvent string `json:"webhookEvent"`
		Issue        struct {
			Key    string `json:"key"`
			Fields struct {
				Status struct {
					Name string `json:"name"`
				} `json:"status"`
			} `json:"fields"`
		} `json:"issue"`
		User struct {
			AccountID string `json:"accountId"`
		} `json:"user"`
	}
	if err := json.Unmarshal(req.GetBody(), &payload); err != nil {
		return &trackerv1.ParseWebhookResponse{Verified: true, EventAction: "ignored"}, nil
	}
	action := "ignored"
	if strings.EqualFold(payload.Issue.Fields.Status.Name, "Done") || strings.EqualFold(payload.Issue.Fields.Status.Name, "Closed") {
		action = "closed"
	}
	return &trackerv1.ParseWebhookResponse{
		Verified:    true,
		ExternalRef: payload.Issue.Key,
		ActorId:     payload.User.AccountID,
		EventAction: action,
		Resolution:  payload.Issue.Fields.Status.Name,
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
	log.Printf("Rampart Jira tracker service listening on %s", addr)
	if err := grpcSrv.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
