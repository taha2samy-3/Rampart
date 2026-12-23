package store_test

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"rampart/internal/auth"
	"rampart/internal/domain"
)

// Mentions (C8, D188): a note that names a member as @<e-mail> notifies that member, in their own notifications only.
// A stranger, yourself, or a bulk note notifies nobody; a notification for everyone still reaches everyone.
func TestNoteMentionsNotifyTheMember(t *testing.T) {
	ctx := context.Background()
	h := newUploadHarness(t)
	h.formatHint = "semgrep"
	h.waitRun(h.uploadAndComplete(semgrepReport(semgrepResult("rule.a", "a.go", 3), semgrepResult("rule.b", "b.go", 4)),
		domain.UploadContext{Repository: "github.com/acme/shop", Branch: "main"}))
	for _, u := range []auth.User{
		{Issuer: "https://idp.example", Subject: "mona-1", Email: "Mona@Acme.example"},
		{Issuer: "https://idp.example", Subject: "sara-1", Email: "sara@acme.example"},
	} {
		uid, err := h.sys.UpsertUser(ctx, u)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.sys.UpsertMember(ctx, h.tenant, uid, auth.RoleTriager); err != nil {
			t.Fatal(err)
		}
	}
	sara := h.tokenFor(auth.RoleTriager, "sara@acme.example")
	mona := h.tokenFor(auth.RoleViewer, "mona@acme.example")
	vic := h.tokenFor(auth.RoleViewer, "vic@acme.example")
	a := findingByRule(t, h, "rule.a")

	type list struct {
		Items  []domain.Notification `json:"items"`
		Unread int                   `json:"unread"`
	}
	notes := func(token string) (mentions []domain.Notification, unread int) {
		t.Helper()
		code, raw := h.callAs(token, "GET", "/api/v1/notifications", nil, nil)
		var l list
		if err := json.Unmarshal(raw, &l); err != nil || code != http.StatusOK {
			t.Fatalf("notifications: %d %s", code, raw)
		}
		for _, n := range l.Items {
			if n.Kind == domain.NotifyMention {
				mentions = append(mentions, n)
			}
		}
		return mentions, l.Unread
	}
	patch := func(token, id string, body map[string]any) []string {
		t.Helper()
		code, raw := h.callAs(token, "PATCH", "/api/v1/findings/"+id, body, nil)
		var res struct {
			Mentioned []string `json:"mentioned"`
		}
		if err := json.Unmarshal(raw, &res); err != nil || code != http.StatusOK {
			t.Fatalf("patch: %d %s", code, raw)
		}
		return res.Mentioned
	}

	// Mona (any case), a stranger, and sara herself: only mona is notified, once though named twice.
	note := "Is this reachable? @MONA@acme.example, also @stranger@elsewhere.example and @sara@acme.example; cc @mona@acme.example"
	if got := patch(sara, a.ID.String(), map[string]any{"note": note}); !slices.Equal(got, []string{"mona@acme.example"}) {
		t.Fatalf("mentioned: %v", got)
	}
	got, unread := notes(mona)
	if len(got) != 1 || unread < 1 {
		t.Fatalf("mona's mentions: %+v unread %d", got, unread)
	}
	m := got[0]
	if !strings.HasPrefix(m.Title, "sara@acme.example mentioned you on ") || m.Body != note || m.Link != "/findings?sel="+a.ID.String() || !m.Unread {
		t.Fatalf("the mention: %+v", m)
	}
	// The note is on the timeline as written.
	events, _ := h.store.GetFindingEvents(ctx, h.tenant, a.ID)
	if last := events[len(events)-1]; last.Type != "note_added" || last.Note != note {
		t.Fatalf("timeline: %+v", last)
	}

	// Nobody else sees it: not sara who wrote it, not another member.
	for name, token := range map[string]string{"sara": sara, "vic": vic} {
		if got, _ := notes(token); len(got) != 0 {
			t.Fatalf("%s sees a mention of mona: %+v", name, got)
		}
	}
	// A notification for everyone still reaches everyone, mona and vic alike.
	if err := h.store.CreateNotification(ctx, h.tenant, &domain.Notification{Kind: "feed_sync", Title: "for everyone"}); err != nil {
		t.Fatal(err)
	}
	for name, token := range map[string]string{"mona": mona, "vic": vic} {
		code, raw := h.callAs(token, "GET", "/api/v1/notifications", nil, nil)
		if code != http.StatusOK || !strings.Contains(string(raw), `"title":"for everyone"`) {
			t.Fatalf("%s misses a notification for everyone: %d %s", name, code, raw)
		}
	}
	// Vic's unread count does not count mona's mention.
	_, vicUnread := notes(vic)
	_, monaUnread := notes(mona)
	if monaUnread != vicUnread+1 {
		t.Fatalf("unread: mona %d, vic %d; mona's mention must count for mona only", monaUnread, vicUnread)
	}
	// Reading clears it for mona.
	if code, raw := h.callAs(mona, "POST", "/api/v1/notifications/read", nil, nil); code/100 != 2 {
		t.Fatalf("read: %d %s", code, raw)
	}
	if got, unread := notes(mona); len(got) != 1 || got[0].Unread || unread != 0 {
		t.Fatalf("after reading: %+v unread %d", got, unread)
	}

	// A note with no mention, and a bulk note that names mona, notify nobody.
	if got := patch(sara, a.ID.String(), map[string]any{"note": "mail mona@acme.example about it"}); len(got) != 0 {
		t.Fatalf("an address alone is not a mention: %v", got)
	}
	b := findingByRule(t, h, "rule.b")
	code, raw := h.callAs(sara, "POST", "/api/v1/findings/bulk", map[string]any{"ids": []string{a.ID.String(), b.ID.String()},
		"patch": map[string]any{"note": "@mona@acme.example bulk"}}, nil)
	if code != http.StatusOK {
		t.Fatalf("bulk: %d %s", code, raw)
	}
	if got, _ := notes(mona); len(got) != 1 {
		t.Fatalf("a bulk note notified: %d mentions", len(got))
	}
}
