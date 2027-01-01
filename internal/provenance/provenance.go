// Package provenance verifies SLSA build provenance as the SLSA specification asks a consumer to (G3, D194):
// the signature against roots of trust, the subject against the artifact's digest, the predicate type, the
// expectations of the package, and then a level that the roots of trust allow, never one the provenance claims.
//
// SLSA v1.0, "Verifying artifacts": https://slsa.dev/spec/v1.0/verifying-artifacts
// The signature is checked with sigstore-go, as the GitHub CLI's "gh attestation verify" does.
package provenance

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"

	"rampart/internal/domain"
)

const (
	// PredicateSLSAv1 is the only predicate read: SLSA v1.0 provenance. v0.2 is not a Build track level.
	PredicateSLSAv1 = "https://slsa.dev/provenance/v1"
	// BuildTypeGitHubWorkflow is the build type GitHub's attest actions write (actions/toolkit, packages/attest).
	BuildTypeGitHubWorkflow = "https://actions.github.io/buildtypes/workflow/v1"
	// IssuerGitHubActions is the OIDC issuer of GitHub Actions on github.com.
	IssuerGitHubActions = "https://token.actions.githubusercontent.com"

	// MaxBundleBytes bounds a bundle. A GitHub provenance bundle is about 14 KB.
	MaxBundleBytes = 256 << 10
	// MaxTrustedRootsBytes bounds the trusted roots file. "gh attestation trusted-root" prints about 40 KB.
	MaxTrustedRootsBytes = 4 << 20

	issuerOrgPublicGood = "sigstore.dev"
	issuerOrgGitHub     = "GitHub, Inc."
)

// ErrRefused is a provenance that does not verify or does not meet the expectations. The message says which step.
var ErrRefused = errors.New("provenance refused")

func refused(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, a...))
}

// Verifier holds the roots of trust: one Sigstore verifier per certificate issuer, as "gh attestation verify" keeps
// them.
type Verifier struct {
	byIssuer map[string]*verify.Verifier
}

// NewVerifier reads trusted roots in the JSON lines "gh attestation trusted-root" prints, one Sigstore trusted root
// per line. Each root's issuer gets the checks the GitHub CLI applies to it: Sigstore's public-good instance needs a
// certificate timestamp, a transparency log entry and an observed time; GitHub's own instance a signed timestamp;
// any other root an observed time, and a transparency log entry when it has logs.
func NewVerifier(trustedRoots []byte) (*Verifier, error) {
	if len(trustedRoots) > MaxTrustedRootsBytes {
		return nil, fmt.Errorf("trusted roots: more than %d bytes", MaxTrustedRootsBytes)
	}
	v := &Verifier{byIssuer: map[string]*verify.Verifier{}}
	sc := bufio.NewScanner(bytes.NewReader(trustedRoots))
	sc.Buffer(make([]byte, 0, 64<<10), MaxTrustedRootsBytes)
	line := 0
	for sc.Scan() {
		line++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}
		tr, err := root.NewTrustedRootFromJSON(raw)
		if err != nil {
			return nil, fmt.Errorf("trusted roots, line %d: %w", line, err)
		}
		org, err := issuerOrgOf(tr)
		if err != nil {
			return nil, fmt.Errorf("trusted roots, line %d: %w", line, err)
		}
		if _, dup := v.byIssuer[org]; dup {
			return nil, fmt.Errorf("trusted roots, line %d: a second root for %q", line, org)
		}
		var opts []verify.VerifierOption
		switch org {
		case issuerOrgPublicGood:
			opts = []verify.VerifierOption{verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1)}
		case issuerOrgGitHub:
			opts = []verify.VerifierOption{verify.WithSignedTimestamps(1)}
		default:
			opts = []verify.VerifierOption{verify.WithObserverTimestamps(1)}
			if len(tr.RekorLogs()) > 0 {
				opts = append(opts, verify.WithTransparencyLog(1))
			}
		}
		sv, err := verify.NewVerifier(tr, opts...)
		if err != nil {
			return nil, fmt.Errorf("trusted roots, line %d: %w", line, err)
		}
		v.byIssuer[org] = sv
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("trusted roots: %w", err)
	}
	if len(v.byIssuer) == 0 {
		return nil, errors.New("trusted roots: none")
	}
	return v, nil
}

// Issuers lists the certificate issuers the roots trust, for the status a server reports.
func (v *Verifier) Issuers() []string {
	out := make([]string, 0, len(v.byIssuer))
	for k := range v.byIssuer {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func issuerOrgOf(tr *root.TrustedRoot) (string, error) {
	org := ""
	for _, ca := range tr.FulcioCertificateAuthorities() {
		f, ok := ca.(*root.FulcioCertificateAuthority)
		if !ok || f.Root == nil || len(f.Root.Subject.Organization) != 1 {
			return "", errors.New("a certificate authority without one organization")
		}
		o := f.Root.Subject.Organization[0]
		if org != "" && o != org {
			return "", fmt.Errorf("certificate authorities of two organizations, %q and %q", org, o)
		}
		org = o
	}
	if org == "" {
		return "", errors.New("no certificate authority: keyless signatures cannot be verified with it")
	}
	return org, nil
}

// Expectations are what the consumer expects of the package (SLSA "Check expectations").
type Expectations struct {
	// Repository is the application's repository, e.g. github.com/acme/shop. When set, the provenance must say the
	// build ran from it. Empty accepts any repository; the one read is recorded and shown.
	Repository string
	// SignerWorkflows are reusable workflows the owner trusts to build in isolation:
	// "github.com/acme/build/.github/workflows/build.yml", or with "@<ref>" to pin a ref. A build signed by one of them
	// on a GitHub-hosted runner is Build L3 (GitHub's documentation for SLSA v1 Build Level 3).
	SignerWorkflows []string
}

// Result is a verified provenance and the level the roots of trust give it.
type Result struct {
	Level             int       `json:"level"`
	LevelReason       string    `json:"level_reason"`
	ArtifactName      string    `json:"artifact_name"`
	ArtifactDigest    string    `json:"artifact_digest"` // sha256:<hex>
	BuildType         string    `json:"build_type"`
	Builder           string    `json:"builder"`      // the workflow that signed: the certificate's Build Signer URI
	BuildConfig       string    `json:"build_config"` // the workflow that ran: the certificate's Build Config URI
	SourceRepository  string    `json:"source_repository"`
	SourceDigest      string    `json:"source_digest"`
	SourceRef         string    `json:"source_ref"`
	RunnerEnvironment string    `json:"runner_environment"`
	Invocation        string    `json:"invocation,omitempty"`
	IssuerOrg         string    `json:"issuer_org"`
	SignedAt          time.Time `json:"signed_at"`
}

var digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Verify follows SLSA's steps for a GitHub Actions build. digest is the artifact's, "sha256:<hex>".
func (v *Verifier) Verify(bundleJSON []byte, digest string, exp Expectations) (*Result, error) {
	digest = strings.ToLower(strings.TrimSpace(digest))
	if !digestRe.MatchString(digest) {
		return nil, refused(`the artifact digest must be "sha256:" and 64 hex characters`)
	}
	if len(bundleJSON) > MaxBundleBytes {
		return nil, refused("the bundle is larger than %d bytes", MaxBundleBytes)
	}
	repo, err := normalRepository(exp.Repository)
	if err != nil {
		return nil, err
	}
	signers, err := signerPatterns(exp.SignerWorkflows)
	if err != nil {
		return nil, err
	}
	var b bundle.Bundle
	if err := b.UnmarshalJSON(bundleJSON); err != nil {
		return nil, refused("not a Sigstore bundle: %v", err)
	}
	if !b.MinVersion("0.2") {
		return nil, refused("Sigstore bundle %q is older than v0.2", b.MediaType)
	}
	vc, err := b.VerificationContent()
	if err != nil {
		return nil, refused("the bundle has no verification material: %v", err)
	}
	cert := vc.Certificate()
	if cert == nil {
		return nil, refused("the bundle is signed with a key, not a certificate: no builder identity can be read")
	}
	if len(cert.Issuer.Organization) != 1 {
		return nil, refused("the signing certificate's issuer names %d organizations", len(cert.Issuer.Organization))
	}
	org := cert.Issuer.Organization[0]
	sv, ok := v.byIssuer[org]
	if !ok {
		return nil, refused("no trusted root for certificates issued by %q", org)
	}
	raw, _ := hex.DecodeString(strings.TrimPrefix(digest, "sha256:"))
	// The identity: GitHub Actions on github.com. Other builders need their own root of trust and expectations.
	id, err := verify.NewShortCertificateIdentity(IssuerGitHubActions, "", "", `^https://github\.com/`)
	if err != nil {
		return nil, err
	}
	res, err := sv.Verify(&b, verify.NewPolicy(verify.WithArtifactDigest("sha256", raw), verify.WithCertificateIdentity(id)))
	if err != nil {
		return nil, refused("%v", err)
	}
	if res.Statement == nil {
		return nil, refused("the bundle signs no in-toto statement")
	}
	c := res.Signature.Certificate
	if c == nil {
		return nil, refused("no certificate summary")
	}
	out := &Result{
		ArtifactDigest:    digest,
		Builder:           c.BuildSignerURI,
		BuildConfig:       c.BuildConfigURI,
		SourceRepository:  c.SourceRepositoryURI,
		SourceDigest:      c.SourceRepositoryDigest,
		SourceRef:         c.SourceRepositoryRef,
		RunnerEnvironment: c.RunnerEnvironment,
		IssuerOrg:         org,
	}
	for _, s := range res.Statement.Subject {
		if strings.EqualFold(s.GetDigest()["sha256"], strings.TrimPrefix(digest, "sha256:")) {
			out.ArtifactName = s.GetName()
			break
		}
	}
	for _, ts := range res.VerifiedTimestamps {
		if out.SignedAt.IsZero() || ts.Timestamp.Before(out.SignedAt) {
			out.SignedAt = ts.Timestamp.UTC()
		}
	}
	pj, err := res.Statement.GetPredicate().MarshalJSON()
	if err != nil {
		return nil, refused("the predicate cannot be read: %v", err)
	}
	if err := checkSigned(out, res.Statement.PredicateType, pj, repo); err != nil {
		return nil, err
	}
	out.Level, out.LevelReason = levelOf(out, signers)
	return out, nil
}

// levelOf is the level the roots of trust allow (SLSA "Verifying artifacts", step 5), never one the provenance claims:
//   - L3: signed by a reusable workflow the owner listed, on a GitHub-hosted runner. GitHub documents that reusable
//     workflows isolate the build from the calling workflow, which meets Build L3; the owner says which ones do.
//   - L2: on a GitHub-hosted runner. GitHub documents artifact attestations alone as Build L2.
//   - L1: signed provenance from a runner GitHub does not host. SLSA L2 needs a hosted build platform.
func levelOf(r *Result, signers []signerPattern) (int, string) {
	if r.RunnerEnvironment != "github-hosted" {
		return 1, fmt.Sprintf("built on a %q runner, not one GitHub hosts: provenance exists (L1); L2 needs a hosted build platform", r.RunnerEnvironment)
	}
	for _, s := range signers {
		if s.match(r.Builder) {
			return 3, "signed by " + s.text + ", a reusable workflow the application trusts to build in isolation, on a GitHub-hosted runner"
		}
	}
	if len(signers) > 0 {
		return 2, "built on a GitHub-hosted runner; the signing workflow is not one the application lists for L3"
	}
	return 2, "built on a GitHub-hosted runner; the application lists no reusable workflow it trusts for L3"
}

type signerPattern struct {
	text, path, ref string
}

func (s signerPattern) match(uri string) bool {
	rest, ok := strings.CutPrefix(uri, "https://")
	if !ok {
		return false
	}
	path, ref, _ := strings.Cut(rest, "@")
	// Only host and repository owner/name are case-insensitive; workflow file paths and refs are exact.
	wantSegs := strings.SplitN(s.path, "/", 4)
	gotSegs := strings.SplitN(path, "/", 4)
	if len(wantSegs) != len(gotSegs) {
		return false
	}
	for i := range wantSegs {
		if i < 3 {
			if !strings.EqualFold(gotSegs[i], wantSegs[i]) {
				return false
			}
		} else if gotSegs[i] != wantSegs[i] {
			return false
		}
	}
	return s.ref == "" || ref == s.ref
}

func signerPatterns(in []string) ([]signerPattern, error) {
	norm, err := domain.NormalSignerWorkflows(in)
	if err != nil {
		return nil, err
	}
	out := make([]signerPattern, 0, len(norm))
	for _, t := range norm {
		path, ref, _ := strings.Cut(t, "@")
		out = append(out, signerPattern{text: t, path: path, ref: ref})
	}
	return out, nil
}

func normalRepository(r string) (string, error) {
	r = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(r), "https://"), ".git")
	if r == "" {
		return "", nil
	}
	if !strings.HasPrefix(strings.ToLower(r), "github.com/") {
		// The built-in root of trust is GitHub Actions: a build of another host's repository cannot match it.
		return "", refused("the application's repository %s is not on github.com, the only builder Rampart trusts by default", r)
	}
	return r, nil
}

// checkSigned checks what the signature covers once it has verified: the predicate type, the build type, and that the
// predicate, which the build wrote, agrees with the certificate, which Fulcio wrote from the OIDC token. Then the
// application's repository.
func checkSigned(out *Result, predicateType string, predicate []byte, repo string) error {
	if predicateType != PredicateSLSAv1 {
		return refused("the predicate is %q, not SLSA v1.0 provenance (%s)", predicateType, PredicateSLSAv1)
	}
	if out.Builder == "" || out.SourceRepository == "" {
		return refused("the signing certificate names no build signer or source repository")
	}
	var pred struct {
		BuildDefinition struct {
			BuildType          string `json:"buildType"`
			ExternalParameters struct {
				Workflow struct {
					Repository string `json:"repository"`
				} `json:"workflow"`
			} `json:"externalParameters"`
		} `json:"buildDefinition"`
		RunDetails struct {
			Builder struct {
				ID string `json:"id"`
			} `json:"builder"`
			Metadata struct {
				InvocationID string `json:"invocationId"`
			} `json:"metadata"`
		} `json:"runDetails"`
	}
	if err := json.Unmarshal(predicate, &pred); err != nil {
		return refused("the predicate is not SLSA v1.0 provenance: %v", err)
	}
	out.BuildType = pred.BuildDefinition.BuildType
	out.Invocation = pred.RunDetails.Metadata.InvocationID
	if out.BuildType != BuildTypeGitHubWorkflow {
		return refused("build type %q is not GitHub Actions' (%s)", out.BuildType, BuildTypeGitHubWorkflow)
	}
	if pred.RunDetails.Builder.ID != out.Builder {
		return refused("the provenance names builder %q, the certificate %q", pred.RunDetails.Builder.ID, out.Builder)
	}
	if !strings.EqualFold(pred.BuildDefinition.ExternalParameters.Workflow.Repository, out.SourceRepository) {
		return refused("the provenance names repository %q, the certificate %q", pred.BuildDefinition.ExternalParameters.Workflow.Repository, out.SourceRepository)
	}
	if repo != "" && !strings.EqualFold(strings.TrimPrefix(out.SourceRepository, "https://"), repo) {
		return refused("built from %s, but the application's repository is %s", out.SourceRepository, repo)
	}
	return nil
}
