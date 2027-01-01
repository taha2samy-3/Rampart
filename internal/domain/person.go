package domain

import (
	"time"

	"github.com/google/uuid"
)

// Person is somebody of a tenant: a member, or somebody an identity provider sent (D235).
type Person struct {
	ID   uuid.UUID `json:"id"`
	Name string    `json:"name"`
	// Email is the address, or the name they sign in with when there is none.
	Email string `json:"email"`
	// Role is the role in the tenant. Access bindings add to it. Empty for somebody who is not a member.
	Role string `json:"role,omitempty"`
	// State is active (a member), waiting (sent by the provider, and has not signed in), or off (switched off by the provider).
	State string `json:"state"`
	// Provider is the identity provider they come from, when it is known.
	Provider string `json:"provider,omitempty"`
	// Groups are the groups their identity provider gave them, as access bindings name them.
	Groups []string `json:"groups"`
	// LastSignIn is when they last signed in to this tenant.
	LastSignIn *time.Time `json:"last_sign_in,omitempty"`
}

// PersonPosition is a place in the list of people.
type PersonPosition struct {
	Key string
	ID  uuid.UUID
}
