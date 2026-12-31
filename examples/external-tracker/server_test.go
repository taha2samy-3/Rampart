package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/health"
	healthpb "google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/test/bufconn"
	"sigs.k8s.io/yaml"

	trackerclient "rampart/internal/tracker/client"
	"rampart/internal/tracker/conformance"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

func TestReferenceTrackerContainer(t *testing.T) {
	ctx := context.Background()
	lis := bufconn.Listen(1024 * 1024)
	srv := grpc.NewServer()
	trackerv1.RegisterTrackerServiceServer(srv, NewServer())
	healthpb.RegisterHealthServer(srv, health.NewServer())
	go func() { _ = srv.Serve(lis) }()
	defer func() {
		srv.Stop()
		_ = lis.Close()
	}()

	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return lis.Dial() }),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		t.Fatal(err)
	}
	cli := trackerclient.NewFromConn(conn)
	defer func() { _ = cli.Close() }()

	probe, err := trackerclient.ProbeClient(ctx, cli)
	if err != nil || !probe.Serving || probe.Provider != "reference-tracker" {
		t.Fatalf("ProbeClient failed: probe=%+v err=%v", probe, err)
	}

	// The test that every container has to pass. A container in a repository of its own runs it with hack/tracker-check.
	for _, r := range conformance.Run(ctx, conn, conformance.Options{Config: []byte(`{"defaultProject":"SEC"}`), Secrets: map[string]string{"credentials": "example-token"}, Write: true}) {
		if r.Problem != "" {
			t.Errorf("%s: %s", r.Name, r.Problem)
		}
	}

	target := &trackerv1.TargetContext{BindingName: "b1", Secrets: map[string]string{"credentials": "example-token"}}
	chk, err := cli.Check(ctx, target)
	if err != nil || !chk.GetOk() {
		t.Fatalf("Check failed: chk=%+v err=%v", chk, err)
	}

	created, err := cli.CreateIssue(ctx, target, &trackerv1.IssuePayload{
		Project:          "SEC",
		Title:            "RCE",
		IdempotencyLabel: "rampart-f-123",
	})
	if err != nil || created.GetTicketId() != "SEC-2" {
		t.Fatalf("CreateIssue failed: %+v err=%v", created, err)
	}

	found, err := cli.FindIssueByLabel(ctx, target, "rampart-f-123", nil)
	if err != nil || !found.GetFound() || found.GetTicketId() != "SEC-2" {
		t.Fatalf("FindIssueByLabel failed: %+v err=%v", found, err)
	}

	if res, err := cli.CloseIssue(ctx, target, "SEC-2", "fixed"); err != nil || res.GetError() != nil {
		t.Fatalf("Close failed: %+v err=%v", res, err)
	}
	if res, err := cli.Reopen(ctx, target, "SEC-2"); err != nil || res.GetError() != nil {
		t.Fatalf("Reopen failed: %+v err=%v", res, err)
	}
	if res, err := cli.Reopen(ctx, target, "SEC-9"); err != nil || res.GetError().GetHttpStatus() != 404 {
		t.Fatalf("Reopen of an issue that is not there: %+v err=%v", res, err)
	}

	body := []byte(`{"deliveryId":"d1","ticketId":"SEC-2","actor":"alice","action":"closed","resolution":"Fixed"}`)
	mac := hmac.New(sha256.New, []byte("whsec"))
	mac.Write(body)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	wh, err := cli.ParseWebhook(ctx, target, map[string]string{"x-tracker-signature": sig}, body, "whsec")
	if err != nil || !wh.GetVerified() || wh.GetExternalRef() != "SEC-2" {
		t.Fatalf("ParseWebhook failed: %+v err=%v", wh, err)
	}
}

// What the common test cannot know about this container.
func TestReferenceTrackerRefuses(t *testing.T) {
	ctx, s := context.Background(), NewServer()
	target := func(token, project string) *trackerv1.TargetContext {
		return &trackerv1.TargetContext{Secrets: map[string]string{"credentials": token}, ConfigJson: []byte(`{"defaultProject":"` + project + `"}`)}
	}
	good := target(exampleToken, "SEC")
	made, err := s.CreateIssue(ctx, &trackerv1.CreateIssueRequest{Target: good, Issue: &trackerv1.IssuePayload{Title: "RCE", Project: "PAY"}})
	if err != nil || made.GetTicketId() != "PAY-1" {
		t.Fatalf("%v %v", made, err)
	}
	if made, _ := s.CreateIssue(ctx, &trackerv1.CreateIssueRequest{Target: target(exampleToken, "OPS"), Issue: &trackerv1.IssuePayload{}}); made.GetTicketId() != "OPS-2" {
		t.Errorf("the default project is not used: %v", made)
	}

	for _, c := range []struct {
		name   string
		target *trackerv1.TargetContext
		places []string
		found  bool
	}{
		{"a project that nobody chose", good, []string{"OPS"}, false}, {"a chosen project", good, []string{"OPS", "PAY"}, true}, {"the default project", target(exampleToken, "PAY"), nil, true},
	} {
		res, _ := s.FindTicket(ctx, &trackerv1.FindTicketRequest{Target: c.target, Text: address + "PAY-1", Places: c.places})
		if res.GetFound() != c.found || !c.found && res.GetReason() == "" {
			t.Errorf("%s: %v", c.name, res)
		}
	}

	type answer interface {
		GetError() *trackerv1.TrackerCallError
	}
	for name, call := range map[string]func(*trackerv1.TargetContext, string) answer{
		"Comment": func(t *trackerv1.TargetContext, ref string) answer {
			res, _ := s.Comment(ctx, &trackerv1.CommentRequest{Target: t, TicketRef: ref})
			return res
		},
		"Close": func(t *trackerv1.TargetContext, ref string) answer {
			res, _ := s.Close(ctx, &trackerv1.CloseRequest{Target: t, TicketRef: ref})
			return res
		},
		"Reopen": func(t *trackerv1.TargetContext, ref string) answer {
			res, _ := s.Reopen(ctx, &trackerv1.ReopenRequest{Target: t, TicketRef: ref})
			return res
		},
	} {
		if e := call(good, "PAY-1").GetError(); e != nil {
			t.Errorf("%s: %v", name, e)
		}
		if e := call(target("another", "SEC"), "PAY-1").GetError(); e.GetHttpStatus() != 401 || e.GetScope() != "tracker" {
			t.Errorf("%s with a wrong token: %v", name, e)
		}
		if e := call(good, "PAY-9").GetError(); e.GetHttpStatus() != 404 || e.GetScope() != "ticket" {
			t.Errorf("%s of an issue that is not there: %v", name, e)
		}
	}
	if len(s.issues) != 2 {
		t.Errorf("a call for an issue that is not there made one: %v", s.issues)
	}
}

// What is applied to a cluster and what the container shows as its example both have to work as they are.
func TestReferenceTrackerExamplesHoldTheToken(t *testing.T) {
	file, err := os.ReadFile("k8s-manifest.yaml")
	if err != nil {
		t.Fatal(err)
	}
	meta, _ := NewServer().GetMetadata(context.Background(), nil)
	for name, text := range map[string]string{"k8s-manifest.yaml": string(file), "example_yaml": meta.GetExampleYaml()} {
		token, ref := "", map[string]any{}
		for _, doc := range strings.Split(text, "\n---\n") {
			var o struct {
				Kind       string
				StringData map[string]string `json:"stringData"`
				Spec       map[string]any
			}
			if err := yaml.Unmarshal([]byte(doc), &o); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			switch o.Kind {
			case "Secret":
				token = o.StringData["token"]
			case "TicketTracker":
				ref, _ = o.Spec["credentialsSecretRef"].(map[string]any)
			}
		}
		if token != exampleToken || ref["name"] != "reference-tracker" || ref["key"] != "token" {
			t.Errorf("%s: token %q, credentialsSecretRef %v", name, token, ref)
		}
	}
}
