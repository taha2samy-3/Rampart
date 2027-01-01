package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"slices"
	"strings"
	"sync"

	"google.golang.org/grpc"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

// Server implements Rampart's gRPC TrackerService contract as a standalone microservice.
// Replace the in-memory store with upstream Jira / GitHub / Linear HTTP API calls.
type Server struct {
	trackerv1.UnimplementedTrackerServiceServer
	mu     sync.Mutex
	seq    int
	byLbl  map[string]*trackerv1.CreateIssueResponse
	issues map[string]*issue
}

// issue is what this platform keeps. A real container keeps nothing: it asks the platform.
type issue struct {
	project, title string
	closed         bool
}

const address = "https://tracker.example.local/issues/"

func NewServer() *Server {
	return &Server{
		byLbl:  make(map[string]*trackerv1.CreateIssueResponse),
		issues: make(map[string]*issue),
	}
}

func (s *Server) HealthCheck(context.Context, *trackerv1.HealthCheckRequest) (*trackerv1.HealthCheckResponse, error) {
	return &trackerv1.HealthCheckResponse{
		Status:  trackerv1.HealthCheckResponse_SERVING,
		Message: "external tracker ready",
	}, nil
}

func (s *Server) GetMetadata(context.Context, *trackerv1.GetMetadataRequest) (*trackerv1.GetMetadataResponse, error) {
	return &trackerv1.GetMetadataResponse{
		Provider:         "reference-tracker",
		DisplayName:      "Reference Issue Tracker Container",
		Version:          "1.0.0",
		Description:      "Standalone gRPC TrackerService reference implementation.",
		Capabilities:     []string{"create_issue", "find_by_label", "comment", "close", "reopen", "find_ticket", "poll", "two_way_webhook"},
		ConfigSchemaJson: `{"type":"object","properties":{"defaultProject":{"type":"string"}}}`,
		DeclaredSecrets: []*trackerv1.SecretDeclaration{
			{Name: "credentials", Holds: "API token for the upstream issue tracker", Purpose: "authenticates API writes", Required: true},
		},
		ExampleYaml: "apiVersion: rampart.aspm.dev/v1alpha1\nkind: ClusterExternalTracker\nmetadata:\n  name: reference-tracker\nspec:\n  protocol: grpc\n  service: {name: external-tracker-svc, namespace: security-tools, port: 50051}\n  tls: {insecure: true}\n" +
			"---\napiVersion: v1\nkind: Secret\nmetadata:\n  name: reference-tracker\n  namespace: acme\nstringData:\n  token: example-token\n" +
			"---\napiVersion: rampart.aspm.dev/v1alpha1\nkind: TicketTracker\nmetadata:\n  name: tickets\n  namespace: acme\nspec:\n  trackerRef: {scope: cluster, name: reference-tracker}\n  config: {defaultProject: SEC}\n  credentialsSecretRef: {name: reference-tracker, key: token}\n",
	}, nil
}

// exampleToken is the only one that this platform knows. k8s-manifest.yaml has it in the Secret of the TicketTracker.
const exampleToken = "example-token"

// signIn stands for the platform, which refuses a token that it does not know. It is about every ticket, so the scope is the tracker.
func signIn(t *trackerv1.TargetContext) *trackerv1.TrackerCallError {
	switch strings.TrimSpace(t.GetSecrets()["credentials"]) {
	case "":
		return &trackerv1.TrackerCallError{HttpStatus: 401, Fatal: true, Scope: "tracker", Code: "missing_token", Message: "a token is required, in credentialsSecretRef"}
	case exampleToken:
		return nil
	}
	return &trackerv1.TrackerCallError{HttpStatus: 401, Fatal: true, Scope: "tracker", Code: "bad_token", Message: "the token was refused"}
}

// defaultProject is where an issue goes that names no project.
func defaultProject(t *trackerv1.TargetContext) string {
	var c struct {
		DefaultProject string `json:"defaultProject"`
	}
	_ = json.Unmarshal(t.GetConfigJson(), &c) // Check says what is wrong with the settings
	if c.DefaultProject == "" {
		return "SEC"
	}
	return c.DefaultProject
}

// known gives an issue. The caller holds the lock.
func (s *Server) known(key string) (*issue, *trackerv1.TrackerCallError) {
	if i := s.issues[key]; i != nil {
		return i, nil
	}
	return nil, &trackerv1.TrackerCallError{HttpStatus: 404, Fatal: true, Scope: "ticket", Code: "no_such_issue", Message: "there is no issue " + key}
}

func (s *Server) Check(_ context.Context, req *trackerv1.CheckRequest) (*trackerv1.CheckResponse, error) {
	if e := signIn(req.GetTarget()); e != nil {
		return &trackerv1.CheckResponse{Error: e}, nil
	}
	return &trackerv1.CheckResponse{
		Ok:             true,
		AccountId:      "rampart-bot",
		AcceptedFields: []string{"summary", "description", "labels", "priority"},
	}, nil
}

func (s *Server) CreateIssue(_ context.Context, req *trackerv1.CreateIssueRequest) (*trackerv1.CreateIssueResponse, error) {
	if e := signIn(req.GetTarget()); e != nil {
		return &trackerv1.CreateIssueResponse{Error: e}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	lbl := req.GetIssue().GetIdempotencyLabel()
	if existing, ok := s.byLbl[lbl]; ok && lbl != "" {
		return existing, nil
	}
	s.seq++
	proj := req.GetIssue().GetProject()
	if proj == "" {
		proj = defaultProject(req.GetTarget())
	}
	key := fmt.Sprintf("%s-%d", proj, s.seq)
	res := &trackerv1.CreateIssueResponse{
		TicketId:  key,
		TicketUrl: address + key,
	}
	if lbl != "" {
		s.byLbl[lbl] = res
	}
	s.issues[key] = &issue{project: proj, title: req.GetIssue().GetTitle()}
	return res, nil
}

func (s *Server) FindIssueByLabel(_ context.Context, req *trackerv1.FindIssueByLabelRequest) (*trackerv1.FindIssueByLabelResponse, error) {
	if e := signIn(req.GetTarget()); e != nil { // not "there is none": Rampart would open a second ticket
		return &trackerv1.FindIssueByLabelResponse{Error: e}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, ok := s.byLbl[req.GetLabel()]
	if !ok {
		return &trackerv1.FindIssueByLabelResponse{Found: false}, nil
	}
	return &trackerv1.FindIssueByLabelResponse{
		Found:     true,
		TicketId:  res.GetTicketId(),
		TicketUrl: res.GetTicketUrl(),
	}, nil
}

// Comment writes nothing down here. It still says when it could not.
func (s *Server) Comment(_ context.Context, req *trackerv1.CommentRequest) (*trackerv1.CommentResponse, error) {
	return &trackerv1.CommentResponse{Error: s.change(req.GetTarget(), req.GetTicketRef(), func(*issue) {})}, nil
}

// Close is a success for an issue that is closed already: Rampart asks again after an answer that was lost.
func (s *Server) Close(_ context.Context, req *trackerv1.CloseRequest) (*trackerv1.CloseResponse, error) {
	return &trackerv1.CloseResponse{Error: s.change(req.GetTarget(), req.GetTicketRef(), func(i *issue) { i.closed = true })}, nil
}

// Reopen opens a closed issue again. A tracker that cannot leaves this method out: Rampart then opens another ticket that goes on from it.
func (s *Server) Reopen(_ context.Context, req *trackerv1.ReopenRequest) (*trackerv1.ReopenResponse, error) {
	return &trackerv1.ReopenResponse{Error: s.change(req.GetTarget(), req.GetTicketRef(), func(i *issue) { i.closed = false })}, nil
}

// change does something with an issue that is there, for somebody who may.
func (s *Server) change(t *trackerv1.TargetContext, key string, do func(*issue)) *trackerv1.TrackerCallError {
	if e := signIn(t); e != nil {
		return e
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, e := s.known(key)
	if e == nil {
		do(i)
	}
	return e
}

// FindTicket finds an issue by its key or its address, so that a person can link it to a finding. It must be in a project that this connection
// uses, because Rampart will comment on it and close it.
func (s *Server) FindTicket(_ context.Context, req *trackerv1.FindTicketRequest) (*trackerv1.FindTicketResponse, error) {
	if e := signIn(req.GetTarget()); e != nil {
		return &trackerv1.FindTicketResponse{Error: e}, nil
	}
	key := strings.TrimPrefix(strings.TrimSpace(req.GetText()), address)
	if strings.Contains(key, "/") {
		return &trackerv1.FindTicketResponse{Reason: "This is not an address of this tracker."}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, e := s.known(key)
	if e != nil {
		return &trackerv1.FindTicketResponse{}, nil
	}
	if i.project != defaultProject(req.GetTarget()) && !slices.Contains(req.GetPlaces(), i.project) {
		return &trackerv1.FindTicketResponse{Reason: i.project + " is not a project of this connection."}, nil
	}
	return &trackerv1.FindTicketResponse{Found: true, TicketId: key, TicketUrl: address + key, Title: i.title}, nil
}

// PollStates says how issues are now. This is how what people do on the platform reaches the finding.
func (s *Server) PollStates(_ context.Context, req *trackerv1.PollStatesRequest) (*trackerv1.PollStatesResponse, error) {
	if e := signIn(req.GetTarget()); e != nil { // and not "missing": the issues are there
		return &trackerv1.PollStatesResponse{Error: e}, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res := &trackerv1.PollStatesResponse{}
	for _, key := range req.GetTicketRefs() {
		st := &trackerv1.PolledTicketState{TicketRef: key, ExternalStatus: "Open", Category: "todo", TicketUrl: address + key}
		switch i, e := s.known(key); {
		case e != nil:
			st = &trackerv1.PolledTicketState{TicketRef: key, Missing: true}
		case i.closed:
			st.ExternalStatus, st.Closed, st.Category, st.Reason = "Closed", true, "done", "fixed"
		}
		res.States = append(res.States, st)
	}
	return res, nil
}

func (s *Server) ParseWebhook(_ context.Context, req *trackerv1.ParseWebhookRequest) (*trackerv1.ParseWebhookResponse, error) {
	if req.GetWebhookSecret() == "" { // anybody can sign with a key that is empty
		return &trackerv1.ParseWebhookResponse{RejectReason: "Rampart has no secret for this webhook"}, nil
	}
	sig := strings.TrimSpace(req.GetHeaders()["x-tracker-signature"])
	mac := hmac.New(sha256.New, []byte(req.GetWebhookSecret()))
	mac.Write(req.GetBody())
	expected := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(sig), []byte(expected)) {
		return &trackerv1.ParseWebhookResponse{Verified: false, RejectReason: "HMAC mismatch"}, nil
	}
	var payload struct {
		DeliveryID string `json:"deliveryId"`
		TicketID   string `json:"ticketId"`
		Actor      string `json:"actor"`
		Action     string `json:"action"`
		Resolution string `json:"resolution"`
	}
	if err := json.Unmarshal(req.GetBody(), &payload); err != nil {
		return &trackerv1.ParseWebhookResponse{Verified: true, EventAction: "ignored"}, nil
	}
	return &trackerv1.ParseWebhookResponse{
		Verified:    true,
		DeliveryId:  payload.DeliveryID,
		ExternalRef: payload.TicketID,
		ActorId:     payload.Actor,
		EventAction: payload.Action,
		Resolution:  payload.Resolution,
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

	log.Printf("Rampart external tracker service listening on %s", addr)
	if err := grpcSrv.Serve(lis); err != nil {
		log.Fatalf("serve: %v", err)
	}
}
