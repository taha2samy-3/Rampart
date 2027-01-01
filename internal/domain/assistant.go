package domain

import (
	"time"

	"github.com/google/uuid"
)

// Assistant is an AI assistant that a person connected (D242).
type Assistant struct {
	ID     uuid.UUID `json:"id"`
	Client string    `json:"client"` // what it calls itself
	// Address is where it was sent back to: unlike its name, that is checked.
	Address    string     `json:"address"`
	Person     string     `json:"person"`
	MayWrite   bool       `json:"may_write"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  time.Time  `json:"expires_at"`
}
