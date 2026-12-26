package connectors

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"strings"
	"testing"
	"time"

	"rampart/internal/domain"
	"rampart/internal/integrations/declarative"
	"rampart/internal/store"
)

func TestSendReason(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"nothing":                         {nil, ""},
		"401":                             {fmt.Errorf("x: %w", StatusError(401)), domain.SendCredentials},
		"403":                             {StatusError(403), domain.SendCredentials},
		"404":                             {StatusError(404), domain.SendRefused},
		"429":                             {fmt.Errorf("rate limited: %w", StatusError(429)), domain.SendRefused},
		"500":                             {StatusError(500), domain.SendRefused},
		"503":                             {StatusError(503), domain.SendNotReachable},
		"504":                             {StatusError(504), domain.SendTimedOut},
		"a package, 401":                  {fmt.Errorf("x: %w", declarative.AnswerError(401)), domain.SendCredentials},
		"a package, 400":                  {declarative.AnswerError(400), domain.SendRefused},
		"a package that may not call it":  {fmt.Errorf("%w: a.example", declarative.ErrEgress), domain.SendNotAllowed},
		"slack, a token that was revoked": {slackError("token_revoked"), domain.SendCredentials},
		"slack, no such channel":          {slackError("channel_not_found"), domain.SendRefused},
		"mail, a wrong password":          {fmt.Errorf("smtp auth failed: %w", &textproto.Error{Code: 535}), domain.SendCredentials},
		"mail, no such person":            {fmt.Errorf("x: %w", &textproto.Error{Code: 550}), domain.SendRefused},
		"a secret that is not there":      {secretMissing(store.ErrNotFound), domain.SendCredentials},
		"a secret that cannot be read":    {secretMissing(errors.New("conn closed")), domain.SendOther},
		"no time left":                    {fmt.Errorf("x: %w", context.DeadlineExceeded), domain.SendTimedOut},
		"a dial that timed out":           {&net.OpError{Op: "dial", Err: &net.DNSError{IsTimeout: true}}, domain.SendTimedOut},
		"no such name":                    {fmt.Errorf("%w: x: %w", ErrSSRFDialBlocked, &net.DNSError{IsNotFound: true}), domain.SendNotReachable},
		"nobody listens":                  {&url.Error{Op: "Post", URL: "x", Err: &net.OpError{Op: "dial", Err: errors.New("connection refused")}}, domain.SendNotReachable},
		"an address inside the network":   {fmt.Errorf("x: %w", ErrSSRFDialBlocked), domain.SendNotAllowed},
		"a mail server inside":            {fmt.Errorf("x: %w", domain.ErrSSRFBlocked), domain.SendNotAllowed},
		"anything else":                   {errors.New("x"), domain.SendOther},
	} {
		if got := SendReason(c.err); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

// The reason survives what the notifiers do to an error, and the address of the webhook does not.
func TestSendReason_ThroughTheNotifiers(t *testing.T) {
	answer := func(code int) *httptest.Server {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code) }))
		t.Cleanup(s.Close)
		return s
	}
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	// The server only sees that the caller left once the body is read.
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(slow.Close)
	client := NewSafeClientWithConfig(SafeClientConfig{AllowLoopback: true})
	for name, c := range map[string]struct {
		url, want string
		client    *SafeClient
	}{
		"refused":                  {answer(410).URL, domain.SendRefused, client},
		"credentials":              {answer(403).URL, domain.SendCredentials, client},
		"nobody there":             {gone.URL, domain.SendNotReachable, client},
		"no answer":                {slow.URL, domain.SendTimedOut, client},
		"a name that is not there": {"https://nobody.invalid", domain.SendNotReachable, NewSafeClient()},
		"inside the network":       {"https://10.1.2.3", domain.SendNotAllowed, NewSafeClient()},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			for kind, n := range map[string]Notifier{
				"webhook": NewWebhookNotifier(c.client, c.url+"/hook?token=s3cr3t", nil, "", nil),
				"teams":   NewTeamsNotifier(c.client, c.url+"/hook?token=s3cr3t"),
			} {
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				if c.want == domain.SendTimedOut {
					cancel()
					ctx, cancel = context.WithTimeout(context.Background(), 200*time.Millisecond)
				}
				err := n.Send(ctx, NotificationMessage{Title: "x"})
				cancel()
				if got := SendReason(err); got != c.want {
					t.Errorf("%s: %q, want %q: %v", kind, got, c.want, err)
				}
				if err != nil && strings.Contains(err.Error(), "s3cr3t") {
					t.Errorf("%s: the error holds the token: %v", kind, err)
				}
			}
		})
	}
}
