package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

func TestOnlyThisMachineIsSpokenToWithoutTLS(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1:50051": true, "127.9.9.9:1": true, "[::1]:50051": true, "localhost:50051": true, "unix:///run/x.sock": true, "unix-abstract:x": true,
		"10.0.0.7:50051": false, "tracker.example.com:50051": false, "0.0.0.0:50051": false, "localhost.example.com:1": false, "127.0.0.1.example.com:1": false,
		"dns:///127.0.0.1:50051": false, "passthrough:///x": false, "": false, "tracker": false, ":50051": false,
	} {
		if got := local(addr); got != want {
			t.Errorf("local(%q) = %v", addr, got)
		}
		creds, err := transport(addr, "", false)
		if err != nil || (creds.Info().SecurityProtocol == "insecure") != want {
			t.Errorf("transport of %q: %v %v", addr, creds, err)
		}
	}
	if creds, err := transport("127.0.0.1:1", "", true); err != nil || creds.Info().SecurityProtocol != "tls" {
		t.Errorf("-tls: %v %v", creds, err)
	}
	empty := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(empty, []byte("nothing"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ca := range []string{empty, empty + ".gone"} {
		if _, err := transport("127.0.0.1:1", ca, false); err == nil {
			t.Errorf("%s is taken as a certificate", ca)
		}
	}
}

type container struct {
	trackerv1.UnimplementedTrackerServiceServer
}

func (container) HealthCheck(context.Context, *trackerv1.HealthCheckRequest) (*trackerv1.HealthCheckResponse, error) {
	return &trackerv1.HealthCheckResponse{Status: trackerv1.HealthCheckResponse_SERVING}, nil
}

// The program against a server that speaks TLS: it talks to it only when the certificate is one that it was given.
func TestTheProgram(t *testing.T) {
	web := httptest.NewUnstartedServer(nil) // it has a certificate for 127.0.0.1
	web.StartTLS()
	defer web.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: web.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	serve := func(creds credentials.TransportCredentials) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		srv := grpc.NewServer(grpc.Creds(creds))
		trackerv1.RegisterTrackerServiceServer(srv, container{})
		go func() { _ = srv.Serve(l) }()
		t.Cleanup(srv.Stop)
		return l.Addr().String()
	}
	secure := serve(credentials.NewTLS(&tls.Config{Certificates: web.TLS.Certificates, MinVersion: tls.VersionTLS12}))
	plain := serve(insecure.NewCredentials())
	for name, c := range map[string]struct {
		args   []string
		serves bool
	}{
		"without TLS": {[]string{"-addr", plain}, true}, "its certificate": {[]string{"-addr", secure, "-ca", ca}, true},
		"an unknown certificate": {[]string{"-addr", secure, "-tls"}, false}, "TLS and a server without": {[]string{"-addr", plain, "-tls"}, false},
	} {
		var out bytes.Buffer
		err := run(context.Background(), c.args, &out)
		if err == nil || strings.Contains(out.String(), "ok    HealthCheck says that it serves") != c.serves { // it lacks the rest either way
			t.Errorf("%s: %v\n%s", name, err, out.String())
		}
	}
	for _, args := range [][]string{{"-write"}, {"more"}, {"-secret", "x"}, {"-config", ca + ".gone"}} {
		if err := run(context.Background(), args, &bytes.Buffer{}); err == nil {
			t.Errorf("%v is taken", args)
		}
	}
}
