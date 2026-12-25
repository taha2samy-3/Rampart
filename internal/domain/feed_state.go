package domain

import "time"

// FeedState records the synchronization status of an external threat intelligence feed.
type FeedState struct {
	Feed     string     `json:"feed"`
	Cursor   *string    `json:"cursor,omitempty"`
	LastSync *time.Time `json:"last_sync,omitempty"` // the last sync that ended well
	Records  int64      `json:"records"`
	Status   string     `json:"status"` // idle | queued | syncing | success | error
	Error    *string    `json:"error,omitempty"`

	QueuePosition *int       `json:"queue_position,omitempty"` // 1 is the next one to run; nil when the feed is not waiting
	StartedAt     *time.Time `json:"started_at,omitempty"`     // when its newest sync began
	FinishedAt    *time.Time `json:"finished_at,omitempty"`    // when its newest sync ended, well or badly
	DurationMs    *int64     `json:"duration_ms,omitempty"`    // how long the last sync that ended well took

	Progress *FeedProgress `json:"progress,omitempty"` // how far the sync that runs is; of an earlier one when none runs
}

// FeedProgress is how far the sync of a feed is.
type FeedProgress struct {
	Part    string `json:"part,omitempty"`    // what is read now: an ecosystem of OSV
	Number  int    `json:"number,omitempty"`  // which part it is, from 1
	Parts   int    `json:"parts,omitempty"`   // how many there are
	Records int64  `json:"records,omitempty"` // read so far, in all parts
	Total   int64  `json:"total,omitempty"`   // how many there will be, when the source says so
}
