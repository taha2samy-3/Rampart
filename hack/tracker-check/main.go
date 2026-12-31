// Command tracker-check tests a tracker container of any platform as Rampart uses it (docs/59, section 10). Its author runs it from a checkout
// of Rampart:
//
//	go run ./hack/tracker-check -addr 127.0.0.1:50051
//	go run ./hack/tracker-check -addr 127.0.0.1:50051 -config config.json -secret credentials=token.txt -write
//
// The first form needs no platform. The second signs in with the settings of a TicketTracker, and -write lets it open one ticket, which it closes.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"rampart/internal/tracker/conformance"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "tracker-check:", err)
		os.Exit(1)
	}
}

func run() error {
	o := conformance.Options{Secrets: map[string]string{}}
	addr := flag.String("addr", "127.0.0.1:50051", "where the container listens, without TLS")
	config := flag.String("config", "", "a file with spec.config of a TicketTracker, as JSON. Without it only what needs no platform is tested")
	flag.Func("secret", "a secret as name=file, as often as needed. credentials is the one of credentialsSecretRef", func(s string) error {
		name, file, ok := strings.Cut(s, "=")
		if !ok || name == "" {
			return fmt.Errorf("it is name=file")
		}
		b, err := os.ReadFile(file)
		o.Secrets[name] = strings.TrimSpace(string(b))
		return err
	})
	flag.StringVar(&o.SignIn, "sign-in", "credentials", "the secret that signs in. It is replaced with a wrong one to see what the container says")
	places := flag.String("places", "", "the projects that were chosen for teams and applications, with commas")
	flag.BoolVar(&o.Write, "write", false, "open one ticket on the platform, work with it, and close it")
	flag.StringVar(&o.Note, "note", "", "a line for the text of that ticket, as which run opened it")
	flag.DurationVar(&o.Patience, "patience", time.Minute, "how long the platform may take to know a new ticket")
	flag.Parse()
	if flag.NArg() > 0 {
		return fmt.Errorf("unknown argument %q", flag.Arg(0))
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
	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	results := conformance.Run(ctx, conn, o)
	for _, r := range results {
		switch {
		case r.Problem != "":
			fmt.Printf("FAIL  %s\n      %s\n", r.Name, r.Problem)
		case r.Skipped:
			fmt.Printf("skip  %s: %s\n", r.Name, r.Note)
		default:
			fmt.Printf("ok    %s\n", r.Name)
		}
	}
	return conformance.Failed(results)
}
