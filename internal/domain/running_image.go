package domain

import (
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

// RunningImage is an image that a container of a workload runs, as the cluster says (D238). A workload that is being updated runs two
// versions of one container.
type RunningImage struct {
	TenantID  uuid.UUID `json:"-"`
	Workload  Workload  `json:"workload"`
	Container string    `json:"container"`
	// Reference is the image as the pod names it: registry/repository:tag.
	Reference string `json:"reference"`
	// Digest is of the manifest that the node pulled. Empty: the node does not say one.
	Digest string `json:"digest,omitempty"`
	// Application is the one that the label of the workload or of its namespace names. Empty: none.
	Application string `json:"-"`
	Pods        int    `json:"pods"`
}

var manifestDigest = regexp.MustCompile(`@(sha256:[0-9a-f]{64})$`)

// ManifestDigest reads the digest out of the imageID of a container's status: registry/repository@sha256:<hex>. An imageID without a
// repository is the digest of the image's configuration, which no registry and no provenance knows, so it gives none.
func ManifestDigest(imageID string) string {
	if m := manifestDigest.FindStringSubmatch(strings.TrimSpace(imageID)); m != nil {
		return m[1]
	}
	return ""
}

// ImageBuild is where an image comes from: the build that made the manifest with this digest.
type ImageBuild struct {
	// Verified is true when a signed provenance says it (D194). Else the build said it itself, with an upload that named the digest and the commit.
	Verified   bool      `json:"verified"`
	Level      int       `json:"level,omitempty"` // the SLSA Build level; 0 when it is not verified
	Repository string    `json:"repository,omitempty"`
	Commit     string    `json:"commit,omitempty"`
	Ref        string    `json:"ref,omitempty"`
	Run        string    `json:"run,omitempty"` // the address of the build
	At         time.Time `json:"at"`
}

// RunningImageView is a running image with where it comes from.
type RunningImageView struct {
	RunningImage
	Source    string      `json:"source"` // the ClusterScanSource that saw it
	FirstSeen time.Time   `json:"first_seen"`
	SeenAt    time.Time   `json:"seen_at"`
	Build     *ImageBuild `json:"build,omitempty"`
}
