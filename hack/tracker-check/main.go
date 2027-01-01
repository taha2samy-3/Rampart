// Command tracker-check tests a tracker container of any platform as Rampart uses it (docs/59, section 10). Its author runs it from a checkout
// of Rampart:
//
//	go run ./hack/tracker-check -addr 127.0.0.1:50051
//	go run ./hack/tracker-check -addr 127.0.0.1:50051 -config config.json -secret credentials=token.txt -write
//
// The first form needs no platform. The second signs in with the settings of a TicketTracker, and -write lets it open one ticket, which it closes.
//
// The secrets travel to the container. Only an address of this machine is spoken to without TLS; every other one has to show a certificate that is
// trusted here, or that -ca signed. A container in a cluster without TLS is reached with kubectl port-forward.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"

	"rampart/internal/tracker/conformance"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	context.AfterFunc(ctx, stop) // the first one closes the ticket of the test, the second one ends the program at once
	err := run(ctx, os.Args[1:], os.Stdout)
	stop()
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "tracker-check:", err)
		os.Exit(1)
	}
}

// transport is TLS, except for this machine.
func transport(addr, ca string, always bool) (credentials.TransportCredentials, error) {
	if local(addr) && ca == "" && !always {
		return insecure.NewCredentials(), nil
	}
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if ca != "" {
		pem, err := os.ReadFile(ca)
		if err != nil {
			return nil, err
		}
		if c.RootCAs = x509.NewCertPool(); !c.RootCAs.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no certificate", ca)
		}
	}
	return credentials.NewTLS(c), nil
}

// local says whether what is sent to an address stays on this machine. An address that is not understood does not.
func local(addr string) bool {
	if strings.HasPrefix(addr, "unix:") || strings.HasPrefix(addr, "unix-abstract:") {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return strings.EqualFold(host, "localhost") || ip != nil && ip.IsLoopback()
}

func run(ctx context.Context, args []string, out io.Writer) error {
	flags := flag.NewFlagSet("tracker-check", flag.ContinueOnError)
	o := conformance.Options{Secrets: map[string]string{}}
	addr := flags.String("addr", "127.0.0.1:50051", "where the container listens. Another machine than this one is spoken to with TLS")
	ca := flags.String("ca", "", "a file with the certificate, as PEM, that signed the one of the container")
	always := flags.Bool("tls", false, "use TLS on this machine too")
	config := flags.String("config", "", "a file with spec.config of a TicketTracker, as JSON. Without it only what needs no platform is tested")
	flags.Func("secret", "a secret as name=file, as often as needed. credentials is the one of credentialsSecretRef", func(s string) error {
		name, file, ok := strings.Cut(s, "=")
		if !ok || name == "" {
			return fmt.Errorf("it is name=file")
		}
		b, err := os.ReadFile(file)
		o.Secrets[name] = strings.TrimSpace(string(b))
		return err
	})
	flags.StringVar(&o.SignIn, "sign-in", "credentials", "the secret that signs in. It is replaced with a wrong one to see what the container says")
	places := flags.String("places", "", "the projects that were chosen for teams and applications, with commas")
	flags.BoolVar(&o.Write, "write", false, "open one ticket on the platform, work with it, and close it")
	flags.StringVar(&o.Note, "note", "", "a line for the text of that ticket, as which run opened it")
	flags.DurationVar(&o.Patience, "patience", time.Minute, "how long the platform may take to know a new ticket")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unknown argument %q", flags.Arg(0))
	}
	if o.Write && *config == "" {
		return fmt.Errorf("-write needs -config")
	}
	if *config != "" {
		b, err := os.ReadFile(*config)
		if err != nil {
			return err
		}
		o.Config = b
	}
	if *places != "" {
		o.Places = strings.Split(*places, ",")
	}
	creds, err := transport(*addr, *ca, *always)
	if err != nil {
		return err
	}
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(creds))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	results := conformance.Run(ctx, conn, o)
	for _, r := range results {
		switch {
		case r.Problem != "":
			_, _ = fmt.Fprintf(out, "FAIL  %s\n      %s\n", r.Name, r.Problem)
		case r.Skipped:
			_, _ = fmt.Fprintf(out, "skip  %s: %s\n", r.Name, r.Note)
		default:
			_, _ = fmt.Fprintf(out, "ok    %s\n", r.Name)
		}
	}
	return conformance.Failed(results)
}
