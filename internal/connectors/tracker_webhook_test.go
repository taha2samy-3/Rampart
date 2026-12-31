package connectors_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/connectors"
	"rampart/internal/domain"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// hookBench is an ingest gateway with one tracker, and a container that knows which messages are real.
type hookBench struct {
	domain.ScreenTracker // what the handler does not use
	hook                 *domain.TrackerHook
	secret               string
	msg                  *trackerv1.ParseWebhookResponse

	lookupErr, openErr, parseErr, ticketErr, noteErr error

	tickets map[string]bool
	marked  []string
	notes   []string
	headers map[string]string
	parsed  int
	opened  int
	handler http.Handler
	id      uuid.UUID
}

func newHookBench(perMinute int) *hookBench {
	b := &hookBench{id: uuid.New(), secret: "s3cret", tickets: map[string]bool{"SEC-1": true}, msg: &trackerv1.ParseWebhookResponse{Verified: true, ExternalRef: "SEC-1"}}
	b.hook = &domain.TrackerHook{TenantID: uuid.New(), Name: "jira", Enabled: true}
	mux := http.NewServeMux()
	mux.Handle("POST /hooks/tracker/{id}", connectors.NewTrackerWebhook(b, b, perMinute, slog.New(slog.NewTextHandler(io.Discard, nil))))
	b.handler = mux
	return b
}

func (b *hookBench) TrackerByHook(_ context.Context, id uuid.UUID) (*domain.TrackerHook, error) {
	if b.lookupErr != nil || id != b.id {
		return nil, b.lookupErr
	}
	return b.hook, nil
}

func (b *hookBench) HookTicket(_ context.Context, tenant uuid.UUID, connector, ref string) (bool, error) {
	if tenant != b.hook.TenantID || connector != b.hook.Name {
		return false, errors.New("another tracker")
	}
	b.marked = append(b.marked, ref)
	return b.tickets[ref], b.ticketErr
}

func (b *hookBench) NoteHook(_ context.Context, tenant uuid.UUID, connector, refused string, at time.Time) error {
	if tenant != b.hook.TenantID || connector != b.hook.Name || at.IsZero() {
		return errors.New("another tracker")
	}
	b.notes = append(b.notes, refused)
	return b.noteErr
}

func (b *hookBench) OpenTracker(_ context.Context, tenant uuid.UUID, name string) (domain.ScreenTracker, error) {
	b.opened++
	if b.openErr != nil || tenant != b.hook.TenantID || name != b.hook.Name {
		return nil, b.openErr
	}
	return b, nil
}

func (b *hookBench) OpenForTickets(ctx context.Context, tenant uuid.UUID, name string) (domain.Tracker, error) {
	return b.OpenTracker(ctx, tenant, name)
}

func (b *hookBench) WebhookSecret() string { return b.secret }

func (b *hookBench) ParseWebhook(_ context.Context, h map[string]string, _ []byte, secret string) (*trackerv1.ParseWebhookResponse, error) {
	b.parsed++
	b.headers = h
	if secret != "s3cret" {
		return nil, errors.New("another secret")
	}
	return b.msg, b.parseErr
}

func (b *hookBench) post(path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("X-Hub-Signature", "sha256=1")
	w := httptest.NewRecorder()
	b.handler.ServeHTTP(w, r)
	return w
}

func (b *hookBench) url() string { return domain.TrackerHookPath(b.id.String()) }

func TestAWebhookHasItsTicketReadAgain(t *testing.T) {
	for name, c := range map[string]struct {
		msg    *trackerv1.ParseWebhookResponse
		said   string
		marked []string
	}{
		"a ticket of Rampart": {&trackerv1.ParseWebhookResponse{Verified: true, ExternalRef: " SEC-1 ", EventAction: "closed", Resolution: "False Positive"}, "the ticket is read again", []string{"SEC-1"}},
		"another ticket":      {&trackerv1.ParseWebhookResponse{Verified: true, ExternalRef: "HR-7"}, "not a ticket of Rampart", []string{"HR-7"}},
		"a ping":              {&trackerv1.ParseWebhookResponse{Verified: true}, "nothing to read", nil},
	} {
		b := newHookBench(600)
		b.msg = c.msg
		for range 2 { // the platform may send it twice
			w := b.post(b.url(), "{}")
			var got map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || w.Code != http.StatusAccepted || got["status"] != c.said {
				t.Errorf("%s: %d %s", name, w.Code, w.Body)
			}
		}
		if !slices.Equal(slices.Compact(b.marked), c.marked) || !slices.Equal(b.notes, []string{"", ""}) {
			t.Errorf("%s: marked %v, notes %q", name, b.marked, b.notes)
		}
		if b.headers["x-hub-signature"] != "sha256=1" {
			t.Errorf("%s: headers %v", name, b.headers)
		}
	}
}

func TestAWebhookThatIsRefused(t *testing.T) {
	for name, c := range map[string]struct {
		do     func(*hookBench)
		status int
		note   string // empty: none is written
		parsed int
	}{
		"nobody has this id":            {func(b *hookBench) { b.id = uuid.New(); b.hook = nil }, 404, "", 0},
		"the database is away":          {func(b *hookBench) { b.lookupErr = errors.New("conn refused at 10.0.0.1") }, 500, "", 0},
		"webhooks are off":              {func(b *hookBench) { b.hook.Enabled = false }, 403, "the tracker does not take webhooks: twoWaySync.enabled is not set", 0},
		"the tracker is not set up":     {func(b *hookBench) { b.openErr = errors.New("secret team/x key y") }, 503, "the tracker cannot be set up", 0},
		"no secret":                     {func(b *hookBench) { b.secret = "" }, 503, "webhookSecretRef is not set", 0},
		"the container does not answer": {func(b *hookBench) { b.parseErr = errors.New("rpc: 10.0.0.1") }, 502, "the container of the tracker gave no answer", 1},
		"a wrong signature":             {func(b *hookBench) { b.msg = &trackerv1.ParseWebhookResponse{ExternalRef: "SEC-1"} }, 401, "the signature is missing or wrong", 1},
		"and the container says why":    {func(b *hookBench) { b.msg = &trackerv1.ParseWebhookResponse{RejectReason: "it is too old"} }, 401, "it is too old", 1},
		"the ticket cannot be marked":   {func(b *hookBench) { b.ticketErr = errors.New("deadlock") }, 500, "-", 1},
	} {
		b := newHookBench(600)
		c.do(b)
		url := b.url()
		w := b.post(url, "{}")
		if w.Code != c.status || b.parsed != c.parsed {
			t.Errorf("%s: %d %s, parsed %d", name, w.Code, w.Body, b.parsed)
		}
		for _, secret := range []string{"10.0.0.1", "team/x", "deadlock"} {
			if strings.Contains(w.Body.String(), secret) {
				t.Errorf("%s: a stranger reads %q", name, w.Body)
			}
		}
		switch {
		case c.note == "" && len(b.notes) != 0, c.note == "-" && !slices.Equal(b.notes, []string{""}), c.note != "" && c.note != "-" && !slices.Equal(b.notes, []string{c.note}):
			t.Errorf("%s: notes %q", name, b.notes)
		}
		if name != "the ticket cannot be marked" && len(b.marked) != 0 {
			t.Errorf("%s: marked %v", name, b.marked)
		}
	}
}

func TestAWebhookOfAStranger(t *testing.T) {
	b := newHookBench(600)
	for _, path := range []string{"/hooks/tracker/not-an-id", "/hooks/tracker/" + uuid.Nil.String()} {
		if w := b.post(path, "{}"); w.Code != http.StatusNotFound {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	if w := b.post(b.url(), strings.Repeat("x", connectors.MaxWebhookBody+1)); w.Code != http.StatusRequestEntityTooLarge || b.opened != 0 {
		t.Errorf("too large: %d, tracker opened %d times", w.Code, b.opened)
	}
	if w := b.post(b.url(), strings.Repeat("x", connectors.MaxWebhookBody)); w.Code != http.StatusAccepted {
		t.Errorf("as large as allowed: %d", w.Code)
	}
	b.noteErr = errors.New("conn refused") // what the page shows is not worth a lost message
	if w := b.post(b.url(), "{}"); w.Code != http.StatusAccepted {
		t.Errorf("without a note: %d", w.Code)
	}

	b = newHookBench(1) // five at once, then one a minute
	codes := map[int]int{}
	for range 8 {
		codes[b.post(b.url(), "{}").Code]++
	}
	if codes[http.StatusAccepted] != 5 || codes[http.StatusTooManyRequests] != 3 || b.parsed != 5 {
		t.Errorf("too many: %v, parsed %d", codes, b.parsed)
	}
}

type plainTracker struct{ domain.ScreenTracker }

type plainOpener struct{}

func (plainOpener) OpenTracker(context.Context, uuid.UUID, string) (domain.ScreenTracker, error) {
	return plainTracker{}, nil
}

func (plainOpener) OpenForTickets(context.Context, uuid.UUID, string) (domain.Tracker, error) {
	return plainTracker{}, nil
}

func TestATrackerThatReadsNoWebhooks(t *testing.T) {
	b := newHookBench(600)
	mux := http.NewServeMux()
	mux.Handle("POST /hooks/tracker/{id}", connectors.NewTrackerWebhook(b, plainOpener{}, 0, slog.New(slog.NewTextHandler(io.Discard, nil))))
	b.handler = mux
	if w := b.post(b.url(), "{}"); w.Code != http.StatusNotImplemented {
		t.Errorf("%d %s", w.Code, w.Body)
	}
}
