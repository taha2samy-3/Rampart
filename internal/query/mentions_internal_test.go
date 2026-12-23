package query

import (
	"context"
	"slices"
	"testing"

	"github.com/google/uuid"

	"rampart/internal/auth"
	"rampart/internal/domain"
	"rampart/internal/ingest"
)

type mentionStore struct {
	*ingest.MemoryStore
	members map[string]bool
	sent    []domain.Notification
}

func (m *mentionStore) CreateNotification(_ context.Context, _ uuid.UUID, n *domain.Notification) error {
	m.sent = append(m.sent, *n)
	return nil
}

func (m *mentionStore) IsTenantMemberEmail(_ context.Context, _ uuid.UUID, email string) (bool, error) {
	return m.members[email], nil
}

// D188: a note never notifies its own author. The author is who the notification list reads for (actorOf): the
// e-mail, or the subject of an API token that has no e-mail. Comparing with the e-mail alone let a token whose
// subject is an address mention itself (the PostgreSQL test caught it in CI).
func TestNotifyMentionsSkipsTheAuthor(t *testing.T) {
	note := "@mona@acme.example @SARA@acme.example @stranger@else.example"
	f := &domain.Finding{ID: uuid.New(), Title: "SQL injection"}
	for name, tc := range map[string]struct {
		user auth.ContextUser
		want []string
	}{
		"a token whose subject is sara":     {auth.ContextUser{Subject: "sara@acme.example"}, []string{"mona@acme.example"}},
		"a session with sara's e-mail":      {auth.ContextUser{Subject: "sara-1", Email: "Sara@Acme.example"}, []string{"mona@acme.example"}},
		"someone else mentions both":        {auth.ContextUser{Subject: "vic@acme.example"}, []string{"mona@acme.example", "sara@acme.example"}},
		"an e-mail wins over the subject":   {auth.ContextUser{Subject: "sara@acme.example", Email: "vic@acme.example"}, []string{"mona@acme.example", "sara@acme.example"}},
		"no identity at all is not anybody": {auth.ContextUser{}, []string{"mona@acme.example", "sara@acme.example"}},
	} {
		st := &mentionStore{MemoryStore: ingest.NewMemoryStore(), members: map[string]bool{"mona@acme.example": true, "sara@acme.example": true}}
		a := &API{store: st}
		got := a.notifyMentions(context.Background(), uuid.New(), &tc.user, f, note)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: mentioned %v, want %v", name, got, tc.want)
		}
		if len(st.sent) != len(tc.want) {
			t.Errorf("%s: %d notifications for %d mentions", name, len(st.sent), len(tc.want))
		}
		for i, n := range st.sent {
			if n.Recipient != domain.NotificationRecipient(tc.want[i]) || n.Kind != domain.NotifyMention {
				t.Errorf("%s: notification %d = %+v", name, i, n)
			}
		}
	}
}
