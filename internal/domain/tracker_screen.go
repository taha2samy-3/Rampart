package domain

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// The screen of a tracker inside Rampart (docs/58, D282). The container describes it and Rampart draws it. What is chosen on it is kept by
// Rampart: a container stores nothing.

// What of Rampart can have a counterpart on a platform.
const (
	MapPerson      = "person"      // an e-mail address
	MapTeam        = "team"        // the name of a team
	MapApplication = "application" // the name of an application
	MapSeverity    = "severity"
)

// MappingKinds are the kinds that Rampart knows, in the order of the screen. What else a container describes is left out.
var MappingKinds = []string{MapPerson, MapTeam, MapApplication, MapSeverity}

// TicketMappings are the counterparts that the TicketTracker resource names. They count before what is chosen on the screen. The project of
// an application is in ticketing.projects.
type TicketMappings struct {
	People     map[string]string `json:"people,omitempty"`
	Teams      map[string]string `json:"teams,omitempty"`
	Severities map[string]string `json:"severities,omitempty"`
}

// MappingKey gives a value of Rampart as it is compared: addresses and severities without regard to case.
func MappingKey(kind, value string) string {
	value = strings.TrimSpace(value)
	if kind == MapPerson || kind == MapSeverity {
		return strings.ToLower(value)
	}
	return value
}

// Where a counterpart comes from.
const (
	MappingFromResource = "resource"
	MappingFromScreen   = "screen"
)

// TrackerMapping is the counterpart of one value of Rampart on the platform. An empty Target means that somebody chose none.
type TrackerMapping struct {
	Kind       string     `json:"kind"`
	Source     string     `json:"source"`
	Target     string     `json:"target"`
	TargetName string     `json:"target_name,omitempty"`
	Origin     string     `json:"origin"`
	By         string     `json:"by,omitempty"`
	At         *time.Time `json:"at,omitempty"`
}

// TrackerSource is a value of Rampart that could have a counterpart, and how many open findings have it.
type TrackerSource struct {
	Value string `json:"value"`
	Open  int    `json:"open"`
}

// The longest values that a mapping may hold.
const (
	MaxMappingValue = 320 // the longest e-mail address
	MaxMappingName  = 200
)

// CheckMapping says what is wrong with a mapping that a person sent.
func CheckMapping(m TrackerMapping) error {
	known := false
	for _, k := range MappingKinds {
		known = known || k == m.Kind
	}
	switch {
	case !known:
		return fmt.Errorf("kind is one of %s", strings.Join(MappingKinds, ", "))
	case m.Source == "":
		return fmt.Errorf("source is required")
	case len(m.Source) > MaxMappingValue || len(m.Target) > MaxMappingValue:
		return fmt.Errorf("source and target have at most %d characters", MaxMappingValue)
	case len(m.TargetName) > MaxMappingName*4:
		return fmt.Errorf("target_name has at most %d characters", MaxMappingName)
	case strings.ContainsFunc(m.Source+m.Target+m.TargetName, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return fmt.Errorf("a value holds a character that is not text")
	case m.Kind == MapSeverity && Severity(m.Source).Rank() < SeverityLow.Rank():
		return fmt.Errorf("a severity is one of critical, high, medium, low")
	}
	return nil
}

// TrackerMappings keeps what was chosen on the screens of the trackers.
type TrackerMappings interface {
	ListTrackerMappings(ctx context.Context, tenantID uuid.UUID, connector string) ([]TrackerMapping, error)
	SetTrackerMapping(ctx context.Context, tenantID uuid.UUID, connector string, m TrackerMapping) error
	// ClearTrackerMapping takes a decision back. It says whether there was one.
	ClearTrackerMapping(ctx context.Context, tenantID uuid.UUID, connector, kind, source string) (bool, error)
	// TrackerSources lists the values that open findings have, the most frequent first.
	TrackerSources(ctx context.Context, tenantID uuid.UUID, kind string, limit int) ([]TrackerSource, error)
}

// TrackerScreen is what a container says about its screen.
type TrackerScreen struct {
	Place   string               `json:"place,omitempty"`
	Preview bool                 `json:"preview"`
	Kinds   []TrackerMappingKind `json:"kinds"`
	Pages   []ScreenPage         `json:"pages"`
}

// TrackerMappingKind is one table of the screen.
type TrackerMappingKind struct {
	Kind      string `json:"kind"`
	Title     string `json:"title"`
	Help      string `json:"help,omitempty"`
	WhenEmpty string `json:"when_empty,omitempty"`
	Automatic bool   `json:"automatic"`
}

// TrackerChoice is something on the platform that can be chosen. Exact: it fits the value of Rampart for certain.
type TrackerChoice struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Hint  string `json:"hint,omitempty"`
	Exact bool   `json:"exact"`
}

// TicketPreview is a ticket as the platform would get it.
type TicketPreview struct {
	Title  string               `json:"title"`
	Body   string               `json:"body"`
	Fields []TicketPreviewField `json:"fields"`
	Notes  []string             `json:"notes"`
}

// TicketPreviewField is one field of such a ticket and where its value comes from.
type TicketPreviewField struct {
	Name    string `json:"name"`
	Value   string `json:"value"`
	Because string `json:"because,omitempty"`
}

// TestTicket is a ticket that was opened to see whether it works, and closed again.
type TestTicket struct {
	Ref        string `json:"ref"`
	URL        string `json:"url,omitempty"`
	Closed     bool   `json:"closed"`
	CloseError string `json:"close_error,omitempty"`
}

// ScreenTracker is a tracker that has a screen. Every call answers ErrTrackerCannot when the container is older than the screens.
type ScreenTracker interface {
	Tracker
	Describe(ctx context.Context) (TrackerScreen, error)
	Lookup(ctx context.Context, kind, search, forValue string, limit int) (choices []TrackerChoice, more bool, err error)
	Preview(ctx context.Context, f *Finding, appName string) (TicketPreview, error)
	OpenTestTicket(ctx context.Context, f *Finding, appName string) (TestTicket, error)
	// Show gives a page of the container's own, and Act does what a button on it says.
	Show(ctx context.Context, page string) (PageContent, error)
	Act(ctx context.Context, call PageCall) (PageResult, error)
	// ResourceMappings are the counterparts that the resource names.
	ResourceMappings() []TrackerMapping
}

// ErrNoSuchTracker is the answer for a name that no tracker of the tenant has.
var ErrNoSuchTracker = fmt.Errorf("no tracker of this tenant has this name")

// TrackerOpener gives a tracker of a tenant by its name, also one that opens no tickets by itself yet.
type TrackerOpener interface {
	OpenTracker(ctx context.Context, tenantID uuid.UUID, name string) (ScreenTracker, error)
	// OpenForTickets gives it for work on its tickets: also one without a screen, such as a package of requests.
	OpenForTickets(ctx context.Context, tenantID uuid.UUID, name string) (Tracker, error)
}
