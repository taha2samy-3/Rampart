package connectors_test

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	"rampart/internal/store"
	trackerclient "rampart/internal/tracker/client"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

type captureTrackerSrv struct {
	trackerv1.UnimplementedTrackerServiceServer
	got *trackerv1.IssuePayload
}

func (s *captureTrackerSrv) CreateIssue(_ context.Context, req *trackerv1.CreateIssueRequest) (*trackerv1.CreateIssueResponse, error) {
	s.got = req.GetIssue()
	return &trackerv1.CreateIssueResponse{TicketId: "SEC-9", TicketUrl: "https://tracker.example/SEC-9"}, nil
}

// The ticket to renew an attestation is a compliance notice on whichever tracker container the tenant uses:
// kind is "attestation" and the link points to the Compliance page, not a finding.
func TestGrpcTracker_RenewalNoticeIsNotAVulnerability(t *testing.T) {
	srv := &captureTrackerSrv{}
	lis := bufconn.Listen(1 << 20)
	gs := grpc.NewServer()
	trackerv1.RegisterTrackerServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()
	defer gs.Stop()

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = conn.Close() }()

	tr, err := connectors.NewGrpcTracker(domain.ExternalTrackerConnectorConfig{
		TrackerRef:     domain.ExternalTrackerRef{Scope: "cluster", Name: "jira-tracker"},
		DefaultProject: "SEC",
	}, trackerclient.NewFromConn(conn), map[string]string{"token": "tok"}, "https://rampart.example.com")
	if err != nil {
		t.Fatal(err)
	}
	tr.SetTenantSlug("acme")

	issue := connectors.AttestationIssue(store.AttestationTicketWork{
		TenantID: uuid.New(), AttestationID: uuid.New(), FrameworkID: "acme-policy", ControlID: "TM-1",
		Application: "payments", Owner: "team:appsec", ExpiresAt: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC),
	})
	if _, _, err := tr.CreateIssue(context.Background(), issue, "payments"); err != nil {
		t.Fatal(err)
	}
	if srv.got == nil || srv.got.Kind != "attestation" {
		t.Fatalf("expected kind=attestation, got %+v", srv.got)
	}
	if strings.Contains(srv.got.FindingUrl, "/findings/") || !strings.Contains(srv.got.FindingUrl, "/t/acme/compliance") {
		t.Errorf("expected compliance URL, got %q", srv.got.FindingUrl)
	}
}
