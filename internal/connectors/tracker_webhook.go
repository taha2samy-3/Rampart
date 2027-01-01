package connectors

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"

	"rampart/internal/clientip"
	"rampart/internal/domain"
	"rampart/internal/httpjson"
	"rampart/internal/ratelimit"
	"rampart/internal/store"
	trackerv1 "rampart/pkg/api/tracker/v1"
)

// MaxWebhookBody is the largest webhook that is read (docs/16 D69).
const MaxWebhookBody = 1 << 20

// webhookVerifier is a tracker whose container can prove that a message came from its platform.
type webhookVerifier interface {
	WebhookSecret() string
	ParseWebhook(ctx context.Context, headers map[string]string, body []byte, secret string) (*trackerv1.ParseWebhookResponse, error)
}

// TrackerWebhook handles POST /hooks/tracker/{id} on the ingest gateway (D287). The id is the only thing that names the tracker; the tenant is
// read from its row. The caller is a stranger, so the order matters: how often, how big, whether the tracker takes webhooks, and whether the
// platform really sent it. Then the ticket is read again. What the message says is not believed, so one that is repeated, late or lost does no
// harm.
type TrackerWebhook struct {
	hooks    store.TrackerHooks
	trackers domain.TrackerOpener
	log      *slog.Logger
	limiter  *ratelimit.Limiter
	rate     float64
	burst    int
	now      func() time.Time
}

// NewTrackerWebhook makes the handler. perMinute limits the calls of one address about one tracker.
func NewTrackerWebhook(hooks store.TrackerHooks, trackers domain.TrackerOpener, perMinute int, log *slog.Logger) *TrackerWebhook {
	if perMinute <= 0 {
		perMinute = 60
	}
	h := &TrackerWebhook{hooks: hooks, trackers: trackers, log: log, rate: float64(perMinute) / 60, burst: max(5, perMinute/10), now: time.Now}
	h.limiter = ratelimit.NewLimiter(h.rate, h.burst)
	return h
}

func (h *TrackerWebhook) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil || id == uuid.Nil {
		http.Error(w, "no such tracker", http.StatusNotFound)
		return
	}
	ip := clientip.Of(r)
	if ok, wait, _, _ := h.limiter.Allow("webhook-ip:"+ip, h.rate*2, h.burst*2); !ok {
		ratelimit.Problem429(w, "rate-limit-exceeded", "Too Many Requests", "Webhook rate limit exceeded for client address", wait)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxWebhookBody))
	if err != nil {
		var big *http.MaxBytesError
		if errors.As(err, &big) {
			http.Error(w, "payload too large", http.StatusRequestEntityTooLarge)
			return
		}
		http.Error(w, "the body could not be read", http.StatusBadRequest)
		return
	}
	hook, err := h.hooks.TrackerByHook(r.Context(), id)
	if errors.Is(err, store.ErrAmbiguousTrackerHook) {
		http.Error(w, "ambiguous tracker binding name: rename the conflicting TicketTracker or Connector", http.StatusConflict)
		return
	}
	if err != nil {
		h.log.Error("tracker webhook: looking the tracker up failed", "error", err)
		http.Error(w, "try again later", http.StatusInternalServerError)
		return
	}
	if hook == nil {
		http.Error(w, "no such tracker", http.StatusNotFound)
		return
	}
	if ok, wait, _, _ := h.limiter.Allow("webhook:"+ip+":"+id.String(), h.rate, h.burst); !ok {
		ratelimit.Problem429(w, "rate-limit-exceeded", "Too Many Requests", "Webhook rate limit exceeded for client address", wait)
		return
	}
	if !hook.Enabled {
		h.refuse(r.Context(), w, hook, http.StatusForbidden, "the tracker does not take webhooks: twoWaySync.enabled is not set")
		return
	}
	var tracker domain.ScreenTracker
	if byID, ok := h.trackers.(interface {
		OpenTrackerByID(ctx context.Context, tenantID uuid.UUID, kind string, id uuid.UUID, name string) (domain.ScreenTracker, error)
	}); ok && hook.ID != uuid.Nil && hook.Kind != "" {
		tracker, err = byID.OpenTrackerByID(r.Context(), hook.TenantID, hook.Kind, hook.ID, hook.Name)
	} else {
		tracker, err = h.trackers.OpenTracker(r.Context(), hook.TenantID, hook.Name)
	}
	if err != nil {
		h.log.Warn("tracker webhook: the tracker could not be set up", "tenant", hook.TenantID, "tracker", hook.Name, "error", err)
		h.refuse(r.Context(), w, hook, http.StatusServiceUnavailable, "the tracker cannot be set up")
		return
	}
	v, ok := tracker.(webhookVerifier)
	if !ok {
		h.refuse(r.Context(), w, hook, http.StatusNotImplemented, "this tracker reads no webhooks")
		return
	}
	secret := v.WebhookSecret()
	if secret == "" { // without one nobody can tell the platform from anybody else
		h.refuse(r.Context(), w, hook, http.StatusServiceUnavailable, "webhookSecretRef is not set")
		return
	}
	headers := make(map[string]string, len(r.Header))
	for k, vals := range r.Header {
		if len(vals) > 0 {
			headers[strings.ToLower(k)] = vals[0]
		}
	}
	msg, err := v.ParseWebhook(r.Context(), headers, body, secret)
	if err != nil {
		h.log.Warn("tracker webhook: the container did not read it", "tenant", hook.TenantID, "tracker", hook.Name, "error", err)
		h.refuse(r.Context(), w, hook, http.StatusBadGateway, "the container of the tracker gave no answer")
		return
	}
	if !msg.GetVerified() {
		h.note(r.Context(), hook, firstNonEmpty(screenText(msg.GetRejectReason()), "the signature is missing or wrong"))
		http.Error(w, "the signature is missing or wrong", http.StatusUnauthorized)
		return
	}
	h.note(r.Context(), hook, "")
	said := "nothing to read"
	if ref := strings.TrimSpace(msg.GetExternalRef()); ref != "" {
		found, err := h.hooks.HookTicket(r.Context(), hook.TenantID, hook.Name, ref)
		if errors.Is(err, store.ErrAmbiguousTrackerHook) {
			http.Error(w, "ambiguous tracker binding name: rename the conflicting TicketTracker or Connector", http.StatusConflict)
			return
		}
		if err != nil {
			h.log.Error("tracker webhook: the ticket could not be marked", "tenant", hook.TenantID, "tracker", hook.Name, "error", err)
			http.Error(w, "try again later", http.StatusInternalServerError)
			return
		}
		if said = "not a ticket of Rampart"; found {
			said = "the ticket is read again"
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	_ = httpjson.Encode(w, map[string]string{"status": said})
}

// refuse answers, and keeps the reason for the page of the tracker: whoever set the webhook up sees there what is wrong.
func (h *TrackerWebhook) refuse(ctx context.Context, w http.ResponseWriter, hook *domain.TrackerHook, status int, why string) {
	h.note(ctx, hook, why)
	http.Error(w, why, status)
}

func (h *TrackerWebhook) note(ctx context.Context, hook *domain.TrackerHook, refused string) {
	if err := h.hooks.NoteHook(ctx, hook.TenantID, hook.Name, refused, h.now().UTC()); err != nil && !errors.Is(err, store.ErrAmbiguousTrackerHook) {
		h.log.Warn("tracker webhook: noting that it came failed", "tenant", hook.TenantID, "tracker", hook.Name, "error", err)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// FindingLabel is the label a ticket carries, so a person looking at it can tell which finding it is, and so that Rampart finds it again when
// the answer of the platform was lost. 42 characters: within the 50 that GitHub allows a label name.
func FindingLabel(findingID uuid.UUID) string {
	return "rampart-f-" + strings.ReplaceAll(findingID.String(), "-", "")
}
