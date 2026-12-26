package domain

import (
	"time"

	"github.com/google/uuid"
)

// SignIn is a browser session that is open (D268).
type SignIn struct {
	ID     uuid.UUID `json:"id"`
	Person string    `json:"person"` // the e-mail
	// Provider is the identity provider of the sign-in; empty for the local administrator.
	Provider   string    `json:"provider,omitempty"`
	SignedInAt time.Time `json:"signed_in_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	ExpiresAt  time.Time `json:"expires_at"`
	// Current is the session that asks.
	Current bool `json:"current"`
}

// AccessTokenKind is who uses a token.
type AccessTokenKind string

const (
	TokenOfPerson   AccessTokenKind = "person"   // `rampart login`
	TokenOfPipeline AccessTokenKind = "pipeline" // exchanged by a CI run
	TokenOfServer   AccessTokenKind = "server"   // the first administrator token, or one from before D268
)

// AccessToken is an API token that is good now (D268). The token itself is never kept, and its hash is never sent.
type AccessToken struct {
	ID   uuid.UUID       `json:"id"`
	Kind AccessTokenKind `json:"kind"`
	// Name is the e-mail of the person, or the provider and the repository of the pipeline.
	Name string `json:"name"`
	// Role is what it may do now: a person's token never does more than the person.
	Role       string     `json:"role"`
	ScanSource string     `json:"scan_source,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"` // up to five minutes behind
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	// Current is the token that asks.
	Current bool `json:"current"`
}
