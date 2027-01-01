package domain

import (
	"context"
	"fmt"

	"github.com/google/uuid"
)

// What a person does with a ticket from Rampart: link one that is there, comment on it, give it to somebody (docs/58, D292).

// ErrTicketNotFound is the answer for a text that names no ticket this connection may work with. What wraps it says why.
var ErrTicketNotFound = fmt.Errorf("the tracker has no such ticket")

// FoundTicket is a ticket that was on the platform before Rampart knew it.
type FoundTicket struct {
	Ref        string
	URL        string
	Title      string
	PlatformID string
	Closed     bool
	Status     string // the name of its status on the platform
}

// TicketFinder is a Tracker that finds a ticket by what a person typed or pasted: its key, its number or its address.
type TicketFinder interface {
	FindTicket(ctx context.Context, text string) (FoundTicket, error)
	// LinkNote is what the people of the platform read when Rampart begins to follow their ticket for these findings.
	LinkNote(findings []*Finding) string
}

// TrackerHands is what a person can do with the tickets of a tracker from Rampart, besides a comment.
type TrackerHands struct {
	Find   bool // link a ticket that is there. It takes both finding it and saying whether it is open
	Assign bool // give one to somebody
}

// HandyTracker is a Tracker that says which of the two it can do. One that does not say can do neither.
type HandyTracker interface {
	Hands(ctx context.Context) (TrackerHands, error)
}

// TicketAssignment is what became of giving a ticket to somebody.
type TicketAssignment struct {
	Assigned bool   `json:"assigned"`
	Name     string `json:"name,omitempty"` // who has it now, as the platform calls them
	Why      string `json:"why,omitempty"`  // why it was not assigned
}

// TicketAssigner is a Tracker that gives a ticket to a member of Rampart, or to nobody when email is empty.
type TicketAssigner interface {
	AssignTicket(ctx context.Context, ref, email string) (TicketAssignment, error)
}

// TicketsByHand stores what a person does with tickets.
type TicketsByHand interface {
	// TicketWithFindings gives a ticket of the tenant and its findings, or nil.
	TicketWithFindings(ctx context.Context, tenantID, ticketID uuid.UUID) (*TicketSummary, []uuid.UUID, error)
	// LinkTicket has Rampart follow a ticket for these findings, and gives those that were linked. A finding that is not open, has a ticket or
	// waits for one is left out. When none is left nothing is stored and the ticket is nil.
	LinkTicket(ctx context.Context, tenantID uuid.UUID, connector string, t FoundTicket, findings []uuid.UUID) (*TicketSummary, []uuid.UUID, error)
	// UnlinkTicket takes a finding off its ticket, and no other one is opened for it by itself. A ticket without findings is left as it is on
	// the platform. It says whether they belonged together.
	UnlinkTicket(ctx context.Context, tenantID, ticketID, findingID uuid.UUID) (bool, error)
	// TicketGivenTo notes who has a ticket, and has it read again.
	TicketGivenTo(ctx context.Context, tenantID, ticketID uuid.UUID, name string) error
}
