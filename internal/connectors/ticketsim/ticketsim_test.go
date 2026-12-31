package ticketsim_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"

	"rampart/internal/connectors/ticketsim"
	"rampart/internal/domain"
)

var start = time.Date(2027, 1, 4, 8, 0, 0, 0, time.UTC)

func finding(title string, s domain.Severity) *domain.Finding {
	return &domain.Finding{ID: uuid.NewSHA1(uuid.Nil, []byte(title)), Title: title, Severity: s, State: domain.StateOpen, LastSeen: start}
}

// Tokens end, the platform goes down, calls fail, answers are lost, the server restarts, and findings are fixed and come back. In the end each
// open finding has one open ticket, and no other ticket is open (docs/58 section 7).
func TestTicketsFollowTheirFindingsWhateverHappens(t *testing.T) {
	runs := 500
	if testing.Short() {
		runs = 60
	}
	for _, kind := range ticketsim.Kinds {
		t.Run(kind.Name, func(t *testing.T) {
			t.Parallel()
			for seed := range uint64(runs) {
				m := newMemory(start)
				var fs []*domain.Finding
				for i := range 12 {
					fs = append(fs, finding(fmt.Sprintf("F%d", i), domain.SeverityCritical))
				}
				p := ticketsim.NewPlatform(kind, seed)
				problems, err := ticketsim.Run(context.Background(), m, p, m.tenant, fs, seed, start)
				if err != nil {
					t.Fatal(err)
				}
				for _, x := range problems {
					t.Errorf("seed %d: %s", seed, x)
				}
				if t.Failed() {
					return
				}
				if p.Calls == 0 {
					t.Fatal("the platform was never called")
				}
			}
		})
	}
}
