package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"rampart/internal/auth"
	"rampart/internal/domain"
)

// routedMessages keeps what is given to the connectors, and fails every send: that must not undo what was decided.
type routedMessages struct{ sent []routedMessage }

type routedMessage struct {
	note          domain.Notification
	severity, app string
	names         []string
}

func (m *routedMessages) RoutePolicyNotification(_ context.Context, _ uuid.UUID, n *domain.Notification, severity, app string, names []string) []error {
	m.sent = append(m.sent, routedMessage{*n, severity, app, names})
	return []error{errors.New("the connector is down")}
}

func (m *routedMessages) messages() []routedMessage { return m.sent }

// notes are the notifications of a kind that a person sees, newest first.
func (h *uploadHarness) notes(user, kind string) []domain.Notification {
	h.t.Helper()
	list, _, err := h.store.ListNotifications(context.Background(), h.tenant, "user:"+user, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []domain.Notification
	for _, n := range list {
		if n.Kind == kind {
			out = append(out, n)
		}
	}
	return out
}

// D251: who can decide on a risk acceptance is told that one waits, and who asked is told what was decided.
func TestRiskAcceptance_TellsWhoDecidesAndWhoAsked(t *testing.T) {
	h := newUploadHarness(t)
	out := &routedMessages{}
	h.api.SetNotificationRouter(out)
	h.scan(miniSARIF(map[string]string{"rule.a": "9.5", "rule.b": "5.0", "rule.c": "3.0", "rule.d": "3.0"}), "main", "c1")
	ids := findingIDs(t, h)
	sara, boss := h.tokenFor(auth.RoleTriager, "Sara@acme.example"), h.tokenFor(auth.RoleAdmin, "boss@acme.example")
	ask := func(want int, rules ...string) uuid.UUID {
		t.Helper()
		var list []string
		for _, r := range rules {
			list = append(list, ids[r].String())
		}
		code, b := h.callAs(sara, "POST", "/api/v1/risk-acceptances", map[string]any{"findingIds": list, "justification": "behind the VPN", "expiresAt": days(30)}, nil)
		if code != want {
			t.Fatalf("request: %d %s", code, b)
		}
		var o struct {
			Acceptance struct {
				ID uuid.UUID `json:"id"`
			} `json:"acceptance"`
		}
		_ = json.Unmarshal(b, &o)
		return o.Acceptance.ID
	}
	decide := func(token string, id uuid.UUID, action, note string, want int) {
		t.Helper()
		if code, b := h.callAs(token, "POST", "/api/v1/risk-acceptances/"+id.String()+"/"+action, map[string]any{"note": note}, nil); code != want {
			t.Fatalf("%s: %d %s", action, code, b)
		}
	}

	ask(http.StatusCreated, "rule.d") // approved at once: nobody has to do anything
	if n := h.notes("boss@acme.example", domain.NotifyAcceptanceAsked); len(n) != 0 || len(out.messages()) != 0 {
		t.Fatalf("an acceptance that does not wait was announced: %+v", n)
	}

	h.requireApproval()
	first := ask(http.StatusCreated, "rule.a", "rule.b")
	ask(http.StatusBadRequest, "rule.a") // refused: already covered
	n := h.notes("boss@acme.example", domain.NotifyAcceptanceAsked)
	if len(n) != 1 || !strings.HasPrefix(n[0].Title, "Sara@acme.example asks to accept the risk of 2 findings in ") ||
		n[0].Link != "/workflow?sel="+first.String() || !strings.Contains(n[0].Body, "behind the VPN") {
		t.Fatalf("what the approver sees: %+v", n)
	}
	sent := out.messages()
	if len(sent) != 1 || sent[0].note.Kind != domain.NotifyAcceptanceAsked || sent[0].severity != "critical" || sent[0].app == "" || len(sent[0].names) != 0 {
		t.Fatalf("what the connectors are given: %+v", sent)
	}

	decide(sara, first, "approve", "", http.StatusForbidden)
	if n := h.notes("sara@acme.example", domain.NotifyAcceptanceDecided); len(n) != 0 {
		t.Fatalf("a refused decision was announced: %+v", n)
	}
	decide(boss, first, "approve", "", http.StatusOK)
	second := ask(http.StatusCreated, "rule.c")
	decide(boss, second, "reject", "Update it instead", http.StatusOK)
	decide(boss, first, "revoke", "The VPN is gone", http.StatusOK)
	third := ask(http.StatusCreated, "rule.c")
	decide(sara, third, "revoke", "", http.StatusOK) // her own: she knows

	n = h.notes("sara@acme.example", domain.NotifyAcceptanceDecided)
	var titles []string
	for _, x := range n {
		titles = append(titles, x.Title)
	}
	if got := strings.Join(titles, "; "); got != "Your risk acceptance was revoked by boss@acme.example; Your risk acceptance was rejected by boss@acme.example; Your risk acceptance was approved by boss@acme.example" {
		t.Fatalf("what she is told: %s", got)
	}
	if n[1].Link != "/workflow?sel="+second.String() || !strings.Contains(n[1].Body, "Update it instead") {
		t.Fatalf("the rejection: %+v", n[1])
	}
	if other := h.notes("boss@acme.example", domain.NotifyAcceptanceDecided); len(other) != 0 {
		t.Fatalf("somebody else reads her message: %+v", other)
	}
	for _, m := range out.messages() {
		if m.note.Kind != domain.NotifyAcceptanceAsked {
			t.Fatalf("a message for one person went to a connector: %+v", m)
		}
	}
}

// D251: an exception that waits for approval is announced once, however often it is looked at, and again when it is changed.
func TestException_ThatWaitsIsAnnouncedOnce(t *testing.T) {
	h := newUploadHarness(t)
	h.member("sara@acme.example")
	h.requireApproval()
	h.scan(miniSARIF(map[string]string{"rule.a": "3.0", "rule.b": "3.0", "rule.c": "9.5"}), "main", "c1")
	out := &routedMessages{}
	svc := h.workflow()
	svc.SetNotificationRouter(out)
	sync := func() {
		t.Helper()
		if err := svc.SyncExceptions(context.Background(), h.tenant); err != nil {
			t.Fatal(err)
		}
	}
	h.exception("low", nil)
	sync()
	sync()
	n := h.notes("boss@acme.example", domain.NotifyAcceptanceAsked)
	if len(n) != 1 || !strings.HasPrefix(n[0].Title, "The exception team/low asks to accept the risk of 2 findings") || len(out.messages()) != 1 || out.messages()[0].severity != "low" {
		t.Fatalf("notifications: %+v, sent: %+v", n, out.messages())
	}
	h.exception("low", map[string]any{"justification": "another reason"})
	sync()
	if n := h.notes("boss@acme.example", domain.NotifyAcceptanceAsked); len(n) != 2 || len(out.messages()) != 2 {
		t.Fatalf("after the change: %+v", n)
	}
	h.exception("refused", map[string]any{"owner": "nobody@acme.example"})
	sync()
	if len(out.messages()) != 2 {
		t.Fatalf("an exception that asks for nothing was announced: %+v", out.messages())
	}
}

// D251: the end of an acceptance reaches the connectors too.
func TestRiskAcceptance_ItsEndReachesTheConnectors(t *testing.T) {
	h := newUploadHarness(t)
	h.scan(miniSARIF(map[string]string{"rule.a": "7.5"}), "main", "c1")
	sara := h.tokenFor(auth.RoleTriager, "sara@acme.example")
	if code, b := h.callAs(sara, "POST", "/api/v1/risk-acceptances", map[string]any{"findingIds": []string{findingIDs(t, h)["rule.a"].String()}, "justification": "behind the VPN", "expiresAt": days(10)}, nil); code != http.StatusCreated {
		t.Fatalf("request: %d %s", code, b)
	}
	out := &routedMessages{}
	svc := h.workflow()
	svc.SetNotificationRouter(out)
	for range 2 { // the second time there is nothing left to end
		if _, err := svc.ExpireDue(context.Background(), h.tenant, time.Now().Add(11*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	sent := out.messages()
	if len(sent) != 1 || sent[0].note.Kind != domain.NotifyAcceptanceEnded || sent[0].severity != "high" || !strings.Contains(sent[0].note.Body, "back in the queue") {
		t.Fatalf("sent: %+v", sent)
	}
}
