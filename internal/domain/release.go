package domain

import (
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
)

// ReleaseTrack is the one track every release of an application is merged on (D173). A release replaces the one
// before it there, as a new commit replaces the one before it on a branch: the inventory and the posture show the
// latest release, a finding fixed in the new release closes, and each older release stays in the SBOM history and
// in application_release. One track per tag would keep every release current forever (docs/56 R5).
const ReleaseTrack = "release"

// RefKind is what kind of git ref an upload was made from.
type RefKind string

const (
	RefBranch RefKind = "branch"
	RefTag    RefKind = "tag"
	RefPull   RefKind = "pull" // a pull or merge request: always ephemeral (D10)
)

// Ref is the git ref of an upload, read from UploadContext.Branch and UploadContext.RefType.
type Ref struct {
	Kind RefKind
	Name string
}

// ParseRef reads the ref of an upload. A full ref says its own kind (refs/heads/main, refs/tags/v1.2, refs/pull/7/merge);
// a short name is a branch unless refType is "tag". GitHub's OIDC token carries the full ref, and the GitLab binding
// writes refs/tags/<name> for a tag (federation_binding.go), so a federated upload never depends on the client's refType.
func ParseRef(ref, refType string) Ref {
	r := strings.TrimSpace(ref)
	lower := strings.ToLower(r)
	switch {
	case r == "":
		return Ref{}
	case strings.HasPrefix(r, "refs/tags/"):
		return Ref{Kind: RefTag, Name: strings.TrimPrefix(r, "refs/tags/")}
	case strings.HasPrefix(r, "refs/heads/"):
		return Ref{Kind: RefBranch, Name: strings.TrimPrefix(r, "refs/heads/")}
	case strings.HasPrefix(lower, "refs/pull/"), strings.HasPrefix(lower, "pull/"), strings.HasPrefix(lower, "pr/"),
		strings.HasPrefix(lower, "merge-requests/"), strings.HasPrefix(lower, "refs/merge-requests/"):
		return Ref{Kind: RefPull, Name: r}
	}
	if strings.EqualFold(strings.TrimSpace(refType), string(RefTag)) {
		return Ref{Kind: RefTag, Name: r}
	}
	return Ref{Kind: RefBranch, Name: r}
}

// RefTypes are the values UploadContext.RefType may take; empty means branch.
var RefTypes = []string{"branch", "tag"}

// ValidRefType says whether a client's ref type is one Rampart reads.
func ValidRefType(t string) bool {
	t = strings.ToLower(strings.TrimSpace(t))
	return t == "" || t == "branch" || t == "tag"
}

// ReleaseSpec names the tags of an application's repository that are its releases (Application.spec.releases, D173).
type ReleaseSpec struct {
	// Tags are tag names or patterns with one trailing *: "v*" is every tag starting with v, "v2.*" only the 2.x line.
	Tags []string `json:"tags,omitempty"`
}

// maxReleasePatterns bounds the list; a family of releases needs a pattern, not a list of every tag.
const maxReleasePatterns = 20

func (s ReleaseSpec) validate() error {
	if len(s.Tags) > maxReleasePatterns {
		return fmt.Errorf("releases.tags has %d entries; at most %d patterns, use a trailing * for a family of tags", len(s.Tags), maxReleasePatterns)
	}
	for _, p := range s.Tags {
		p = strings.TrimSpace(p)
		if p == "" {
			return fmt.Errorf("releases.tags has an empty entry")
		}
		if strings.ContainsAny(p, " \t") {
			return fmt.Errorf("releases.tags %q: no spaces", p)
		}
		if p == "*" {
			return fmt.Errorf("releases.tags \"*\" would make every tag a release; name a prefix, such as v*")
		}
		if i := strings.Index(p, "*"); i >= 0 && i != len(p)-1 {
			return fmt.Errorf("releases.tags %q: * is allowed only at the end", p)
		}
		if strings.HasPrefix(p, "refs/") {
			return fmt.Errorf("releases.tags %q: write the tag name, without refs/tags/", p)
		}
	}
	return nil
}

// ReleaseMatch scores how a tag matches the patterns: 0 for no match, the prefix length for a pattern, and more than
// any pattern for an exact name, so the most specific application wins when two name the same tag.
func ReleaseMatch(patterns []string, tag string) int {
	best := 0
	for _, p := range patterns {
		p = strings.TrimSpace(p)
		if prefix, ok := strings.CutSuffix(p, "*"); ok {
			if strings.HasPrefix(tag, prefix) && len(prefix)+1 > best {
				best = len(prefix) + 1
			}
			continue
		}
		if p == tag {
			return 1 << 20
		}
	}
	return best
}

// ApplicationRelease is one release of an application: a tag of its repository that matched spec.releases (D173).
type ApplicationRelease struct {
	ApplicationID uuid.UUID `json:"applicationId"`
	Tag           string    `json:"tag"`
	Commit        string    `json:"commit,omitempty"`
	IngestRunID   uuid.UUID `json:"ingestRunId"` // the latest run that reported on this release
	FirstSeen     time.Time `json:"firstSeen"`   // when Rampart first saw the release: the order of releases
	LastSeen      time.Time `json:"lastSeen"`
	Latest        bool      `json:"latest"` // the release the inventory and the posture show
	// SBOMID is the newest SBOM of this release on the release track, for GET .../sboms/diff; nil when none was
	// uploaded or retention removed it.
	SBOMID *uuid.UUID `json:"sbomId,omitempty"`
}
