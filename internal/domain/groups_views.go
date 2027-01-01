package domain

import (
	"time"

	"github.com/google/uuid"
)

// FindingGroup aggregates findings for ownership, correlation, or bulk action (docs/21 §6.1).
type FindingGroup struct {
	ID          uuid.UUID `json:"id"`
	TenantID    uuid.UUID `json:"tenant_id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Owner       string    `json:"owner,omitempty"`
	// ApplicationID scopes the group to one application; nil is a tenant-wide group, which only an admin may
	// create (docs/16 D90).
	ApplicationID *uuid.UUID `json:"application_id,omitempty"`
	MemberCount   int        `json:"member_count,omitempty"`
	// Progress counts the findings by what became of them.
	Progress GroupProgress `json:"progress"`
	// DueOn makes the group a campaign: the day it is to be finished (2006-01-02), at the end of that day in UTC (D240).
	DueOn string `json:"due_on,omitempty"`
	// Contact is a link to the people who answer questions about it.
	Contact string `json:"contact,omitempty"`
	// Query is the filter its findings were chosen with. New findings that match it are added when somebody asks for it.
	Query    string     `json:"query,omitempty"`
	ClosedAt *time.Time `json:"closed_at,omitempty"`
	ClosedBy string     `json:"closed_by,omitempty"`
	// Ticket is the group's one outbound ticket, once requested (D90).
	Ticket    *GroupTicket `json:"ticket,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	UpdatedAt time.Time    `json:"updated_at"`
}

// GroupProgress counts the findings of a group. A duplicate counts as the finding that stands for it. Gone are those deleted with their
// application or asset.
type GroupProgress struct {
	Open       int `json:"open"`        // nobody has looked at it
	InProgress int `json:"in_progress"` // under investigation, or known to affect us
	Fixed      int `json:"fixed"`
	Dismissed  int `json:"dismissed"` // not affected, out of scope, or the risk is accepted
	Gone       int `json:"gone,omitempty"`
}

// GroupApplication is how far one application is with its findings of a group.
type GroupApplication struct {
	ID       uuid.UUID     `json:"id"`
	Name     string        `json:"name"`
	Slug     string        `json:"slug"`
	Progress GroupProgress `json:"progress"`
}

// GroupPatch changes a group; a nil field stays as it is, and an empty text empties it.
type GroupPatch struct {
	Name        *string `json:"name,omitempty"`
	Description *string `json:"description,omitempty"`
	Owner       *string `json:"owner,omitempty"`
	DueOn       *string `json:"due_on,omitempty"`
	Contact     *string `json:"contact,omitempty"`
	Closed      *bool   `json:"closed,omitempty"`
	By          string  `json:"-"`
}

// CampaignNotice is what there is to tell about a campaign: it started, it ends in DaysLeft days, or it is late (Late).
type CampaignNotice struct {
	Group    FindingGroup
	Started  bool
	Late     bool
	DaysLeft int
	// Applications is how many still have an open finding of it.
	Applications int
}

// GroupTicket is the state of a group's ticket: reserved by the API, opened by the ticket sweeper.
type GroupTicket struct {
	Status      string     `json:"status"` // reserved | done | failed
	Attempts    int        `json:"attempts,omitempty"`
	Error       string     `json:"error,omitempty"`
	RequestedBy string     `json:"requested_by,omitempty"`
	TicketID    *uuid.UUID `json:"ticket_id,omitempty"`
	ExternalRef string     `json:"external_ref,omitempty"`
	URL         string     `json:"url,omitempty"`
}

// SavedView persists reusable search and filter criteria (docs/21 §6.2).
type SavedView struct {
	ID        uuid.UUID `json:"id"`
	TenantID  uuid.UUID `json:"tenant_id"`
	Owner     string    `json:"owner"`
	Name      string    `json:"name"`
	Query     string    `json:"query"`
	Sort      string    `json:"sort,omitempty"`
	Scope     string    `json:"scope"` // tenant | user
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// LiveEvent says that something on a topic changed for an application (nil: tenant-wide). It carries no data:
// the client refetches what it shows, under its own permissions (docs/16 D91).
type LiveEvent struct {
	ID            int64      `json:"id"`
	TenantID      uuid.UUID  `json:"tenant_id"`
	Topic         string     `json:"topic"` // ingests | findings | operations
	ApplicationID *uuid.UUID `json:"application_id,omitempty"`
	At            time.Time  `json:"at"`
}
