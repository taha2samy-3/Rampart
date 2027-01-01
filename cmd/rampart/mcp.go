package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"rampart/internal/mcpserver"
)

// runMCP serves an AI assistant on this machine over standard input and output, with the sign-in of `rampart login` (D242). It writes nothing
// else to standard output: that belongs to the protocol.
func runMCP(args []string) error {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	server := fs.String("server", "", "Rampart server URL")
	token := fs.String("token", "", "API token (default: RAMPART_TOKEN, or the one from rampart login)")
	write := fs.Bool("write", false, "let the assistant change findings, as far as you may")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("mcp: unexpected argument %q", fs.Arg(0))
	}
	tok := resolveToken(*token)
	if tok == "" {
		return errors.New("mcp: sign in first with: rampart login --server <url>")
	}
	base := resolveServer(*server)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	s := mcpserver.New(&mcpserver.Remote{Server: base, Token: tok, Client: &http.Client{Timeout: time.Minute}},
		mcpserver.Options{Version: Version, Web: base, MayWrite: *write})
	if err := s.Run(ctx, &mcp.StdioTransport{}); err != nil && ctx.Err() == nil {
		return fmt.Errorf("mcp: %w", err)
	}
	return nil
}
