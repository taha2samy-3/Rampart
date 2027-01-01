package domain

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

// ReportFacts are the numbers and the lists of a security report (D241, D284), for all the applications of a tenant or for some.
type ReportFacts struct {
	Open       map[string]int // by band
	OpenBefore int            // at the start of the period
	Changes    Changes
	Posture    int
	Loss       PostureLoss
	Assets     int
	SLA        SLAStanding
	MTTR       []MTTR
	Trend      []BandTrendPoint
	// Ages counts the open findings by how long ago they were first seen, in the steps of ReportAges, and by band.
	Ages [4]map[string]int
	// Exploited are open findings in a catalogue of known exploited vulnerabilities, the worst first.
	Exploited      []ReportFinding
	ExploitedTotal int
	Overdue        []ReportFinding
	OverdueTotal   int
	Top            []ReportFinding
	Applications   []ReportApplication
	Accepted       []ReportAcceptance
	Campaigns      []FindingGroup // not closed
	Feeds          []ReportFeed
	// NotScanned is how many applications had no scan for 14 days.
	NotScanned int
}

// ReportAges are the days that end each step of ReportFacts.Ages; the last step has no end.
var ReportAges = [3]int{7, 30, 90}

// OpenTotal is how many findings are open.
func (f *ReportFacts) OpenTotal() int { return Total(f.Open) }

// Total adds up the counts of the bands.
func Total(bands map[string]int) int {
	n := 0
	for _, c := range bands {
		n += c
	}
	return n
}

// ReportApplication is one application in a report: what it is, who scanned it and when, and what is open in it.
type ReportApplication struct {
	AppSummary
	Team    string
	Loss    PostureLoss
	Sources []ReportSource
	Kinds   []ReportKind
	// Findings are the open ones, the highest score first. There can be more: Open has the number of them.
	Findings []ReportFinding
	// Compliance is where it stands against the frameworks, and Assets what of it was tested. Nil: nobody asked.
	Compliance *ReportCompliance
	Assets     *ReportAssets
	// Listed is false for those that come after the most that a report describes. Such a one has its numbers only.
	Listed bool
}

// ReportCompliance is where an application stands against the frameworks that it has to answer to.
type ReportCompliance struct {
	// Scope is the complianceScope of the application, and Unmet the part of it that no framework here has.
	Scope, Unmet []string
	Frameworks   []ReportFramework
}

// ReportFramework is where an application stands against a framework, in controls. The four counts are all of them.
type ReportFramework struct {
	ID, Name, Version string
	Met               int // read, and nothing is open
	AtRisk            int // something is open, and none of it is past its deadline
	NotMet            int
	Unknown           int // no scan and no person says anything about it
	// Broken are the controls that are not met, and then those at risk.
	Broken []ReportControl
	// Missing says what would have to be there to know the others.
	Missing []ReportMissing
}

// ReportControl is a control that something open counts against.
type ReportControl struct {
	ID, Name string
	AtRisk   bool // not broken yet
	Why      string
}

// ReportMissing is why some controls cannot be read.
type ReportMissing struct {
	Why      string
	Controls []string // their ids
}

// ReportAssetDays is how recent a scan has to be to say something about an asset: as for a control.
const ReportAssetDays = 30

// ReportAssets are the repositories, images, addresses and so on of an application.
type ReportAssets struct {
	Total int
	// Lacking is how many of them lack a scan, or a kind of testing that an asset of their type needs. Gaps are the first of these.
	Lacking int
	Gaps    []ReportAsset
}

// ReportAsset is an asset that was not tested for all that it should be.
type ReportAsset struct {
	Name, Type string
	Last       *time.Time // the last scan of any kind
	Missing    []string   // kinds of testing; empty when any scan at all would do
}

// ReportSource is one tool that reports about an application through one scan source, and its last run.
type ReportSource struct {
	Tool    string // as people call it
	Version string // what the last report said of itself; empty when it said nothing
	Parser  string // what read the report; empty when an analyzer looked at the SBOM instead
	SBOM    bool   // it brought the list of packages
	Source  string // the scan source it came through
	Kinds   []string
	// Scanned is when the tool ran, when its report says so. Received is when Rampart got it.
	Scanned  *time.Time
	Received *time.Time
	Runs     int // in the period
	Open     int
	// Failed is when a later report could not be read, and Error why.
	Failed *time.Time
	Error  string
}

// The states of a kind of testing (D258).
const (
	KindOpen   = "open"   // something is open
	KindClean  = "clean"  // a tool looked for it, and nothing is open
	KindUnsure = "unsure" // a tool ran that can look for it, and nothing shows that it did
	KindNone   = "none"   // nothing ran
)

// ReportKind is one kind of testing of an application.
type ReportKind struct {
	Kind  string
	State string
	Open  map[string]int
	Last  *time.Time
}

// ReportFinding is a line about one finding.
type ReportFinding struct {
	ID          uuid.UUID
	Title       string
	Band        string
	Score       int
	Application string
	Due         *time.Time
	Paused      bool // the deadline does not count while a risk is accepted

	Severity  string // what the score starts from
	Tool      string
	Rule      string
	CVE       string
	Package   string // with its version
	Fixed     string // the version that repairs it
	Place     string // file and line, address or image
	Kind      string
	FirstSeen time.Time
	Exploited bool
	// Points are the parts of the score. Empty when they do not add up to it: something became known that the score is not worked out with yet.
	Points []ReportPoints
	// Stored is the finding as it is kept, which the points are worked out from.
	Stored *Finding
}

// ReportPoints is one part of a score.
type ReportPoints struct {
	What   string
	Group  string // severity, threat, context or reduction
	Points int
}

// ReportAcceptance is a risk that somebody accepted, and until when.
type ReportAcceptance struct {
	Reason   string
	Findings int
	Worst    string // band
	Owner    string
	Approver string
	Until    time.Time
}

// ReportFeed is a source of what is known about vulnerabilities.
type ReportFeed struct {
	Name    string
	Gives   string
	Records int64
	Synced  *time.Time
	Error   string
}

// Report is a report that was made and kept.
type Report struct {
	ID uuid.UUID `json:"id"`
	// Reference is what the report calls itself on its first page (D284).
	Reference string `json:"reference"`
	// Source is the ScheduledReport it was made for, as namespace/name.
	Source       string    `json:"source"`
	Title        string    `json:"title"`
	DueAt        time.Time `json:"due_at"`
	From         time.Time `json:"from"`
	To           time.Time `json:"to"`
	Applications []string  `json:"applications,omitempty"`
	Connectors   []string  `json:"connectors"`
	Size         int       `json:"size"`
	// Error says what stopped it: an application that is not there, or a connector.
	Error     string    `json:"error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ReportReference names a report by its day and the end of its id, which is the part that differs between two reports of one day.
func ReportReference(id uuid.UUID, made time.Time) string {
	s := id.String()
	return "SR-" + made.UTC().Format(time.DateOnly) + "-" + strings.ToUpper(s[len(s)-8:])
}
