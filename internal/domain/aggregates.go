package domain

import (
	"time"

	"github.com/google/uuid"
)

// Bands are the risk bands, from the worst.
var Bands = []string{"critical", "high", "medium", "low"}

// AppSummary is what an application looks like from its active findings (docs/13: the Applications list and the
// summary of the application page).
type AppSummary struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
	// Version is the tag of the latest release (D173, D205); empty when the application has none.
	Version        string   `json:"version,omitempty"`
	Tags           []string `json:"tags,omitempty"`
	Criticality    string   `json:"business_criticality"`
	InternetFacing bool     `json:"internet_facing"`
	// What the application is and where it runs (D140): type repo has a repository and a branch, type machine a host name.
	Type        string `json:"type,omitempty"`
	Repository  string `json:"repository,omitempty"`
	Branch      string `json:"branch,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Environment string `json:"environment,omitempty"`
	// Open counts the active findings (open, under investigation, affected) by risk band.
	Open map[string]int `json:"open"`
	// AssetCount is how many assets belong to this application; the posture score normalizes weighted open risk
	// by it (docs/06 section 2, D62), so an application is not penalized for having more assets than another at
	// the same absolute risk.
	AssetCount int `json:"asset_count"`
	// RiskScore is the highest score of an active finding (docs/06: application risk is the max).
	RiskScore int `json:"risk_score"`
	// Exposure counts the active critical and high findings.
	Exposure     int        `json:"exposure_count"`
	SLABreached  int        `json:"sla_breached"`
	PostureScore int        `json:"posture_score"`
	LastScan     *time.Time `json:"last_scan,omitempty"`
}

// HierarchyNode is a business unit, portfolio or team node in an N-level organizational tree (docs/01 B1, docs/03).
type HierarchyNode struct {
	ID       uuid.UUID      `json:"id"`
	TenantID uuid.UUID      `json:"tenant_id"`
	ParentID *uuid.UUID     `json:"parent_id,omitempty"`
	Name     string         `json:"name"`
	Slug     string         `json:"slug"`
	Path     string         `json:"path"`
	Tags     []string       `json:"tags,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
	// Resource is the HierarchyNode that declares the node, "namespace/name"; empty when an application's spec.hierarchy made it (D244).
	Resource  string    `json:"resource,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// HierarchyRollup aggregates findings and posture for a hierarchy node and all its descendant children (docs/06 section 2).
type HierarchyRollup struct {
	HierarchyNode
	ChildrenCount int            `json:"children_count"`
	AppCount      int            `json:"app_count"`
	Open          map[string]int `json:"open"`
	RiskScore     int            `json:"risk_score"`
	Exposure      int            `json:"exposure_count"`
	SLABreached   int            `json:"sla_breached"`
	PostureScore  int            `json:"posture_score"`
}

// SLAStanding says how a set of findings did against their deadlines over the last 90 days: those resolved in time,
// those resolved late, and those still open past their deadline. Adherence is within / (within + late + breached),
// and absent when none of them has had a deadline yet.
type SLAStanding struct {
	Within    int      `json:"within"`
	Late      int      `json:"late"`
	Breached  int      `json:"breached"`
	Adherence *float64 `json:"adherence,omitempty"`
}

// MTTR is the mean days from first seen to fixed, over the findings fixed in the last 90 days, by risk band.
type MTTR struct {
	Band  string  `json:"band"`
	Days  float64 `json:"days"`
	Fixed int     `json:"fixed"`
}

// CoverageRow is the last completed scan of one asset by one scanner (docs/13: the Coverage tab).
type CoverageRow struct {
	AssetID uuid.UUID `json:"asset_id"`
	Asset   string    `json:"asset"`
	// AssetType is repository, image, workload and so on: a scan of an image is what tests container images.
	AssetType string    `json:"asset_type,omitempty"`
	Scanner   string    `json:"scanner"`
	LastScan  time.Time `json:"last_scan"`
}

// PostureLoss is the points that are taken off the posture score, and for what. With the score they are 1000.
type PostureLoss struct {
	OpenFindings int `json:"open_findings"`
	Deadlines    int `json:"deadlines"`
	NotScanned   int `json:"not_scanned"`
}

// AppDetail is the summary of one application with what the application page adds to it.
type AppDetail struct {
	AppSummary
	PostureLoss PostureLoss   `json:"posture_loss"`
	SLA         SLAStanding   `json:"sla"`
	MTTR        []MTTR        `json:"mttr"`
	Coverage    []CoverageRow `json:"coverage"`
	// OpenByCategory counts the open findings by category and band: category -> band -> count.
	OpenByCategory map[string]map[string]int `json:"open_by_category"`
	// OpenPackagesOnImages is the part of OpenByCategory["sca"] that is in container images, by band.
	OpenPackagesOnImages map[string]int `json:"-"`
	// FamilyCategories is what each scanner family produced for this application, open or not: the categories a
	// family Rampart does not classify (a generic upload, a parser package) is counted for.
	FamilyCategories map[string][]string `json:"-"`
}

// Changes counts what moved since a point in time (docs/13: "what changed since yesterday").
type Changes struct {
	Since    time.Time `json:"since"`
	New      int       `json:"new"`
	Reopened int       `json:"reopened"`
	Fixed    int       `json:"fixed"`
}

// OverdueFinding is an active finding past its SLA deadline.
type OverdueFinding struct {
	ID              uuid.UUID `json:"id"`
	Title           string    `json:"title"`
	Band            string    `json:"band"`
	Due             time.Time `json:"due"`
	AppSlug         string    `json:"app_slug"`
	AppName         string    `json:"app_name"`
	Severity        string    `json:"severity"`
	VulnerabilityID *string   `json:"vulnerability_id,omitempty"`
	RuleID          string    `json:"rule_id,omitempty"`
}

// Overview is the opening screen: what changed, what is overdue, how the deadlines are going, where the risk is.
type Overview struct {
	Changes      Changes          `json:"changes"`
	Open         map[string]int   `json:"open"`
	Overdue      []OverdueFinding `json:"overdue"`
	OverdueTotal int              `json:"overdue_total"`
	SLA          SLAStanding      `json:"sla"`
	PostureScore int              `json:"posture_score"`
	PostureLoss  PostureLoss      `json:"posture_loss"`
	TopApps      []AppSummary     `json:"top_apps"`
	// Gaps are applications that have not been scanned for 14 days, or never.
	Gaps []AppSummary `json:"coverage_gaps"`
}

// TrendPoint is the state of the inventory at the end of one day.
type TrendPoint struct {
	Day    time.Time `json:"day"`
	Open   int       `json:"open"`   // active at the end of the day
	New    int       `json:"new"`    // first seen that day
	Closed int       `json:"closed"` // fixed that day
}

// BandTrendPoint is the end of one day: the open findings by risk band, how many were first seen that day and how many
// were fixed.
type BandTrendPoint struct {
	Day      string `json:"day"` // UTC, 2006-01-02
	Critical int    `json:"critical"`
	High     int    `json:"high"`
	Medium   int    `json:"medium"`
	Low      int    `json:"low"`
	New      int    `json:"new"`
	Fixed    int    `json:"fixed"`
}

// AgeBuckets counts the open findings by how long they have been open (docs/06 section 4: past 90 days is its own
// problem).
type AgeBuckets struct {
	Under30 int `json:"under_30"`
	To90    int `json:"d30_90"`
	To180   int `json:"d90_180"`
	Over180 int `json:"over_180"`
}

// DueBuckets counts the open findings by when they have to be fixed. Every open finding is in exactly one of them.
type DueBuckets struct {
	Overdue int `json:"overdue"`
	Week    int `json:"in_7_days"`
	Month   int `json:"in_30_days"` // after the 7 days
	Later   int `json:"later"`
	Paused  int `json:"paused"` // the clock stands still
	None    int `json:"none"`   // no deadline
}

// LateGroup is an application or a team with open findings past their deadline. ID and Slug are an application's; the
// team without a name stands for the applications that name none.
type LateGroup struct {
	ID   *uuid.UUID `json:"id,omitempty"`
	Slug string     `json:"slug,omitempty"`
	Name string     `json:"name"`
	Late int        `json:"late"`
	Open int        `json:"open"`
}

// RiskHistory is what the charts of a tenant or of one application are drawn from (D93, D247).
type RiskHistory struct {
	Days   int              `json:"days"`
	Points []BandTrendPoint `json:"points"`
	Aging  AgeBuckets       `json:"aging"`
	Due    DueBuckets       `json:"due"`
}

// TenantCharts is the history of a tenant with its time to fix and where the late findings are.
type TenantCharts struct {
	RiskHistory
	MTTR     []MTTR      `json:"mttr"`
	LateApps []LateGroup `json:"late_applications"` // the ten with the most late findings
	// LateTeams are the ten teams with the most, by the finding's team; one without a team yet counts for its application's (D264).
	LateTeams []LateGroup `json:"late_teams"`
}
