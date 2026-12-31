package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	trackerv1 "rampart/pkg/api/tracker/v1"
)

func ghTarget(t *testing.T, h http.HandlerFunc) *trackerv1.TargetContext {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	raw, _ := json.Marshal(map[string]any{"apiBaseUrl": srv.URL, "owner": "acme", "repo": "shop"})
	return &trackerv1.TargetContext{ConfigJson: raw, Secrets: map[string]string{"token": "tok"}}
}

func TestGitHub_Reopen(t *testing.T) {
	var sent string
	target := ghTarget(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sent = r.Method + " " + r.URL.Path + " " + string(b)
		if r.URL.Path != "/repos/acme/shop/issues/17" {
			http.NotFound(w, r)
		}
	})
	res, err := NewServer().Reopen(context.Background(), &trackerv1.ReopenRequest{Target: target, TicketRef: "17"})
	if err != nil || res.GetError() != nil {
		t.Fatalf("%v %v", res, err)
	}
	if want := `PATCH /repos/acme/shop/issues/17 {"state":"open","state_reason":"reopened"}`; sent != want {
		t.Fatalf("sent %s", sent)
	}
	if res, _ = NewServer().Reopen(context.Background(), &trackerv1.ReopenRequest{Target: target, TicketRef: "18"}); res.GetError().GetHttpStatus() != 404 {
		t.Fatalf("an issue that is not there: %v", res)
	}
}

// GitHub answers 403 both for a missing right and for a used-up limit. Only the second passes by itself.
func TestGitHub_WaitSeconds(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	h := func(kv ...string) http.Header {
		out := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			out.Set(kv[i], kv[i+1])
		}
		return out
	}
	for _, c := range []struct {
		name   string
		status int
		h      http.Header
		want   int
	}{
		{"no right", 403, h("X-RateLimit-Remaining", "4990", "X-RateLimit-Reset", "1800000600"), 0},
		{"limit used up", 403, h("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1800000600"), 600},
		{"the hour has just ended", 429, h("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1799999990"), 1},
		{"second limit", 403, h("Retry-After", "60"), 60},
		{"Retry-After goes first", 429, h("Retry-After", "5", "X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1800000600"), 5},
		{"no headers", 429, h(), 0},
		{"another failure", 500, h("Retry-After", "60"), 0},
		{"success on the last call", 200, h("X-RateLimit-Remaining", "0", "X-RateLimit-Reset", "1800000600"), 0},
	} {
		if got := waitSeconds(c.status, c.h, now); got != c.want {
			t.Errorf("%s: %d, expected %d", c.name, got, c.want)
		}
	}
}

func TestGitHub_AUsedUpLimitIsNotARefusal(t *testing.T) {
	target := ghTarget(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusForbidden)
	})
	res, err := NewServer().CreateIssue(context.Background(), &trackerv1.CreateIssueRequest{Target: target, Issue: &trackerv1.IssuePayload{Title: "RCE"}})
	if e := res.GetError(); err != nil || e.GetHttpStatus() != 429 || e.GetRetryAfterSeconds() != 60 || e.GetFatal() {
		t.Fatalf("%v %v", res, err)
	}
}
