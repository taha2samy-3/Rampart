package domain

import (
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// Pages of a container's own (D282). A container adds what only its platform has: it says what is on the page and which buttons there are,
// Rampart draws it, and nobody changes the web app for it.

// ScreenPage is a page that a container adds to its screen.
type ScreenPage struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Help  string `json:"help,omitempty"`
}

// PageContent is what is on such a page now.
type PageContent struct {
	Blocks  []PageBlock  `json:"blocks"`
	Actions []PageAction `json:"actions"`
}

// PageBlock holds a text, facts, a table, or more than one of them.
type PageBlock struct {
	Title string               `json:"title,omitempty"`
	Text  string               `json:"text,omitempty"`
	Facts []TicketPreviewField `json:"facts,omitempty"`
	Table *PageTable           `json:"table,omitempty"`
}

// PageTable has as many cells in each row as it has columns.
type PageTable struct {
	Columns []string  `json:"columns"`
	Rows    []PageRow `json:"rows"`
	Empty   string    `json:"empty,omitempty"`
	More    bool      `json:"more"` // the container sent more rows than are shown
}

// PageRow is a row, with the actions it has.
type PageRow struct {
	ID      string     `json:"id"`
	Cells   []PageCell `json:"cells"`
	Actions []string   `json:"actions,omitempty"`
}

// PageCell is a text. Tone is good, warning, bad or nothing.
type PageCell struct {
	Text string `json:"text"`
	Link string `json:"link,omitempty"`
	Tone string `json:"tone,omitempty"`
}

// PageAction is a button of a page, or of the rows that name it.
type PageAction struct {
	ID      string        `json:"id"`
	Title   string        `json:"title"`
	Help    string        `json:"help,omitempty"`
	Confirm string        `json:"confirm,omitempty"`
	OnRow   bool          `json:"on_row"`
	Fields  []ActionField `json:"fields"`
}

// What a field of an action can be.
const (
	FieldText     = "text"
	FieldLongText = "long_text"
	FieldNumber   = "number"
	FieldYesNo    = "yes_no"
	FieldChoice   = "choice" // one of Choices
	FieldLookup   = "lookup" // searched on the platform
)

// ActionField is one value that a person gives before the action is done.
type ActionField struct {
	Name     string          `json:"name"`
	Title    string          `json:"title"`
	Help     string          `json:"help,omitempty"`
	Kind     string          `json:"kind"`
	Required bool            `json:"required"`
	Value    string          `json:"value,omitempty"`
	Choices  []TrackerChoice `json:"choices,omitempty"`
	Lookup   string          `json:"lookup,omitempty"`
}

// PageCall is a button that was pressed.
type PageCall struct {
	Page, Action, Row string
	Values            map[string]string
}

// PageResult is what the container says about it.
type PageResult struct {
	Message string `json:"message"`
	Link    string `json:"link,omitempty"`
}

// What a container may send for its screen. More than this is cut (docs/59, section 6).
const (
	MaxPages         = 8
	MaxPageBlocks    = 20
	MaxPageFacts     = 40
	MaxPageColumns   = 10
	MaxPageRows      = 200
	MaxPageActions   = 20
	MaxActionFields  = 20 // an action with more is left out
	MaxPageText      = 4000
	MaxScreenText    = 400
	MaxLookupChoices = 100
)

// TrackerScreenTimeout is how long a person waits for a container: for its screen, and for what is done with a ticket by hand.
const TrackerScreenTimeout = 25 * time.Second

// OneLine is a text of a container as Rampart shows it, before it is cut.
func OneLine(s string) string {
	return strings.Join(strings.Fields(strings.ToValidUTF8(s, "")), " ")
}

// The most that one press of a button may send.
const (
	maxActionValues = 40
	maxActionValue  = 4000
)

var screenID = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,39}$`)

// ScreenID says whether a container may use this name for a page, an action, a field or a kind of lookup.
func ScreenID(s string) bool { return screenID.MatchString(s) }

// Check says what is wrong with a call. What the values mean, only the container knows.
func (c PageCall) Check() error {
	switch {
	case !ScreenID(c.Page) || !ScreenID(c.Action):
		return fmt.Errorf("a page and an action are named in small letters, digits, - and _")
	case len(c.Row) > MaxMappingValue || !plainText(c.Row):
		return fmt.Errorf("row is not the id of a row")
	case len(c.Values) > maxActionValues:
		return fmt.Errorf("an action has at most %d values", maxActionValues)
	}
	for name, v := range c.Values {
		if !ScreenID(name) {
			return fmt.Errorf("a field is named in small letters, digits, - and _")
		}
		if utf8.RuneCountInString(v) > maxActionValue || !plainText(v) {
			return fmt.Errorf("%s is a text of at most %d characters", name, maxActionValue)
		}
	}
	return nil
}

// plainText allows line breaks and tabs, and no other control character.
func plainText(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' && r != '\n' && r != '\t' && r != '\r' || r == 0x7f })
}
