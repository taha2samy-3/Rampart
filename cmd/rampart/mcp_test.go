package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestRunMCP_AsAnAssistantStartsIt starts the command as an assistant does, and speaks the protocol over its input and output.
func TestRunMCP_AsAnAssistantStartsIt(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked = append(asked, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []any{map[string]any{"finding": map[string]any{"id": "f1", "title": "Old library"}}}, "total": 1, "updated": 1})
	}))
	defer srv.Close()

	start := func(args ...string) *mcp.ClientSession {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, os.Args[0], args...)
		cmd.Env = append(os.Environ(), "RAMPART_TEST_RUN_MAIN=1", "RAMPART_SERVER="+srv.URL, "RAMPART_TOKEN=tok-1", "HOME="+t.TempDir())
		s, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	call := func(s *mcp.ClientSession, tool string, args map[string]any) (string, bool) {
		t.Helper()
		res, err := s.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: args})
		if err != nil {
			t.Fatal(err)
		}
		return res.Content[0].(*mcp.TextContent).Text, res.IsError
	}
	s := start("mcp")
	if text, bad := call(s, "search_findings", map[string]any{"query": "is:open"}); bad || !strings.Contains(text, "Old library") || !strings.Contains(text, srv.URL+"/findings/f1") {
		t.Errorf("search: %s", text)
	}
	change := map[string]any{"ids": []string{"01931f6a-0000-7000-8000-000000000001"}, "note": "n"}
	if text, bad := call(s, "update_findings", change); !bad {
		t.Errorf("it changed a finding without --write: %s", text)
	}
	if text, bad := call(start("mcp", "--write"), "update_findings", change); bad {
		t.Errorf("with --write: %s", text)
	}
	mu.Lock()
	defer mu.Unlock()
	if got := strings.Join(asked, ", "); got != "GET /api/v1/findings Bearer tok-1, POST /api/v1/findings/bulk Bearer tok-1" {
		t.Errorf("asked %s", got)
	}
}

func TestRunMCP_Refusals(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("RAMPART_TOKEN", "")
	if err := runMCP(nil); err == nil || !strings.Contains(err.Error(), "rampart login") {
		t.Errorf("without a sign-in: %v", err)
	}
	if err := runMCP([]string{"--token", "x", "extra"}); err == nil || !strings.Contains(err.Error(), "extra") {
		t.Errorf("an argument too many: %v", err)
	}
	if err := runMCP([]string{"--no-such-flag"}); err == nil {
		t.Error("a flag that is not there")
	}
}
