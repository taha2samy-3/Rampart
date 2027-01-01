package wasm

import "regexp"

// The codes by which a module says why it could not read a record. An unknown one reads as no code. They are kept here and not in
// internal/domain/contract.go, which the parser repositories hold a copy of (docs/16 D223).
const (
	reasonWrongShape   = "wrong_shape"   // the record is not built as this tool writes it
	reasonMissingField = "missing_field" // something the record cannot do without is not there
	reasonUnsupported  = "unsupported"   // the record is of a kind or version that the parser does not read
	reasonIncomplete   = "incomplete"    // the report says that results are missing from it
	reasonScanFailed   = "scan_failed"   // the scanner says that it could not check this
)

var recordReasons = map[string]string{
	reasonWrongShape:   "the record does not have the shape this tool writes",
	reasonMissingField: "the record lacks a field it must have",
	reasonUnsupported:  "the record is of a kind or version this parser does not read",
	reasonIncomplete:   "the report does not hold all results",
	reasonScanFailed:   "the scanner could not check this",
}

// recordReason is what a person is told about a record that a module could not read: the server's own sentence for its code. What the
// module wrote is never part of it, since it may quote the report, and a report can hold secrets.
func recordReason(code string) string {
	if m, ok := recordReasons[code]; ok {
		return m
	}
	return "unreadable record reported by parser"
}

// place is how a module may say where a record is: a number ("record 3"), a path in the report or in the repository
// ("$.results[3]", "web/src/app.ts"), or a Kubernetes object ("VulnerabilityReport shop/api").
var place = regexp.MustCompile(`^([A-Za-z]{1,40} )?[A-Za-z0-9_.\[\]$/-]{1,128}$`)

// isPlace is false for anything else, which may be a piece of the report: the server then names the line of the module's output.
func isPlace(where string) bool { return len(where) <= 128 && place.MatchString(where) }
