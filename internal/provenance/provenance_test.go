package provenance

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// The fixtures are real and public:
//   - trusted_root.jsonl: "gh attestation trusted-root" (gh 2.x), on 2026-12-23: Sigstore public-good and GitHub's
//     own instance;
//   - gh-2.108.0-slsa.sigstore.json: the SLSA v1.0 provenance GitHub stores for cli/cli's release asset
//     gh_2.108.0_linux_amd64.tar.gz ("gh attestation download ... -R cli/cli"), signed with public-good Sigstore;
//   - gh-2.108.0-release.sigstore.json: the release attestation for the same asset, signed by GitHub's instance.
const ghTarball = "sha256:09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e"

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func verifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := NewVerifier(fixture(t, "trusted_root.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestVerifyARealGitHubProvenance(t *testing.T) {
	v := verifier(t)
	if got := strings.Join(v.Issuers(), ","); got != "GitHub, Inc.,sigstore.dev" {
		t.Fatalf("issuers: %s", got)
	}
	r, err := v.Verify(fixture(t, "gh-2.108.0-slsa.sigstore.json"), ghTarball, Expectations{Repository: "github.com/cli/cli"})
	if err != nil {
		t.Fatal(err)
	}
	want := Result{
		Level:             2,
		ArtifactName:      "gh_2.108.0_linux_amd64.tar.gz",
		ArtifactDigest:    ghTarball,
		BuildType:         BuildTypeGitHubWorkflow,
		Builder:           "https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk",
		BuildConfig:       "https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk",
		SourceRepository:  "https://github.com/cli/cli",
		SourceDigest:      "2f28d66fec4786d7e0fe6e549407932b73435b81",
		SourceRef:         "refs/heads/trunk",
		RunnerEnvironment: "github-hosted",
		IssuerOrg:         "sigstore.dev",
	}
	if r.Level != want.Level || r.ArtifactName != want.ArtifactName || r.ArtifactDigest != want.ArtifactDigest || r.BuildType != want.BuildType ||
		r.Builder != want.Builder || r.BuildConfig != want.BuildConfig || r.SourceRepository != want.SourceRepository ||
		r.SourceDigest != want.SourceDigest || r.SourceRef != want.SourceRef || r.RunnerEnvironment != want.RunnerEnvironment || r.IssuerOrg != want.IssuerOrg {
		t.Fatalf("got %+v", r)
	}
	if !strings.HasPrefix(r.Invocation, "https://github.com/cli/cli/actions/runs/") || r.SignedAt.Year() != 2026 || r.SignedAt.Location() != time.UTC {
		t.Fatalf("invocation and time: %q %v", r.Invocation, r.SignedAt)
	}
	if !strings.Contains(r.LevelReason, "lists no reusable workflow") {
		t.Fatalf("reason: %s", r.LevelReason)
	}
	// the digest's case and spaces do not matter; no repository expected accepts any
	if r, err := v.Verify(fixture(t, "gh-2.108.0-slsa.sigstore.json"), "  "+strings.ToUpper(ghTarball[7:])+" ", Expectations{}); err == nil {
		t.Fatalf("a digest without sha256: was taken: %+v", r)
	}
	if _, err := v.Verify(fixture(t, "gh-2.108.0-slsa.sigstore.json"), " sha256:"+strings.ToUpper(ghTarball[7:])+" ", Expectations{}); err != nil {
		t.Fatal(err)
	}
}

// L3 only for a signer the application lists; the build here was signed by the workflow that ran (no reusable
// workflow), so listing that workflow is what an owner who trusts it would do.
func TestLevelsComeFromTheRootsOfTrust(t *testing.T) {
	v := verifier(t)
	b := fixture(t, "gh-2.108.0-slsa.sigstore.json")
	cases := []struct {
		signers []string
		level   int
	}{
		{nil, 2},
		{[]string{"github.com/cli/cli/.github/workflows/deployment.yml"}, 3},
		{[]string{"https://github.com/cli/cli/.github/workflows/deployment.yml"}, 3},
		{[]string{"github.com/CLI/cli/.github/workflows/deployment.yml"}, 3},
		{[]string{"github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk"}, 3},
		{[]string{"github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/main"}, 2}, // another ref
		{[]string{"github.com/cli/cli/.github/workflows/release.yml"}, 2},                    // another workflow
		{[]string{"github.com/cli/cli2/.github/workflows/deployment.yml"}, 2},                // another repository
		{[]string{"github.com/acme/build/.github/workflows/build.yml", "github.com/cli/cli/.github/workflows/deployment.yml"}, 3},
	}
	for _, c := range cases {
		r, err := v.Verify(b, ghTarball, Expectations{SignerWorkflows: c.signers})
		if err != nil {
			t.Fatalf("%v: %v", c.signers, err)
		}
		if r.Level != c.level {
			t.Errorf("%v: level %d, want %d (%s)", c.signers, r.Level, c.level, r.LevelReason)
		}
	}
}

func TestLevelOfARunnerGitHubDoesNotHost(t *testing.T) {
	signers, _ := signerPatterns([]string{"github.com/acme/build/.github/workflows/build.yml"})
	r := &Result{RunnerEnvironment: "self-hosted", Builder: "https://github.com/acme/build/.github/workflows/build.yml@refs/heads/main"}
	if l, why := levelOf(r, signers); l != 1 || !strings.Contains(why, "self-hosted") {
		t.Fatalf("self-hosted: %d %s", l, why)
	}
	r.RunnerEnvironment = ""
	if l, _ := levelOf(r, signers); l != 1 {
		t.Fatalf("no runner environment: %d", l)
	}
	r.RunnerEnvironment = "github-hosted"
	if l, _ := levelOf(r, signers); l != 3 {
		t.Fatalf("listed signer, hosted: %d", l)
	}
	r.Builder = "http://github.com/acme/build/.github/workflows/build.yml@refs/heads/main"
	if l, _ := levelOf(r, signers); l != 2 {
		t.Fatalf("not https: %d", l)
	}
	r.Builder = "https://github.com/acme/build/.github/workflows/build.yml.evil@refs/heads/main"
	if l, _ := levelOf(r, signers); l != 2 {
		t.Fatalf("a longer path: %d", l)
	}
}

func TestVerifyRefusals(t *testing.T) {
	v := verifier(t)
	good := fixture(t, "gh-2.108.0-slsa.sigstore.json")
	other := "sha256:" + strings.Repeat("ab", 32)
	cases := []struct {
		name   string
		bundle []byte
		digest string
		exp    Expectations
		want   string
	}{
		{"another artifact", good, other, Expectations{}, "digest"},
		{"another repository", good, ghTarball, Expectations{Repository: "github.com/acme/shop"}, "application's repository is github.com/acme/shop"},
		{"a repository off github.com", good, ghTarball, Expectations{Repository: "gitlab.com/cli/cli"}, "not on github.com"},
		{"no digest", good, "", Expectations{}, "sha256"},
		{"sha512", good, "sha512:" + strings.Repeat("ab", 64), Expectations{}, "sha256"},
		{"short digest", good, "sha256:abcd", Expectations{}, "sha256"},
		{"not JSON", []byte("not a bundle"), ghTarball, Expectations{}, "not a Sigstore bundle"},
		{"empty", nil, ghTarball, Expectations{}, "not a Sigstore bundle"},
		{"too big", append(bytes.Repeat([]byte(" "), MaxBundleBytes), good...), ghTarball, Expectations{}, "larger than"},
		{"a release attestation, not provenance, by GitHub's instance", fixture(t, "gh-2.108.0-release.sigstore.json"), ghTarball, Expectations{}, ""},
		{"a changed payload", tamperPayload(t, good, func(st map[string]any) {
			st["predicate"].(map[string]any)["runDetails"].(map[string]any)["builder"].(map[string]any)["id"] = "https://github.com/acme/evil/.github/workflows/x.yml@refs/heads/main"
		}), ghTarball, Expectations{}, ""},
		{"a changed predicate type", tamperPayload(t, good, func(st map[string]any) { st["predicateType"] = "https://slsa.dev/provenance/v0.2" }), ghTarball, Expectations{}, ""},
		{"a changed signature", tamperSignature(t, good), ghTarball, Expectations{}, ""},
		{"no transparency log entry", dropField(t, good, "tlogEntries"), ghTarball, Expectations{}, ""},
		{"no certificate", dropField(t, good, "certificate"), ghTarball, Expectations{}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, err := v.Verify(c.bundle, c.digest, c.exp)
			if err == nil {
				t.Fatalf("accepted: %+v", r)
			}
			if !errors.Is(err, ErrRefused) {
				t.Fatalf("not a refusal: %v", err)
			}
			if c.want != "" && !strings.Contains(err.Error(), c.want) {
				t.Fatalf("message %q does not say %q", err, c.want)
			}
		})
	}
	if _, err := v.Verify(good, ghTarball, Expectations{SignerWorkflows: []string{"github.com/acme/*"}}); err == nil || errors.Is(err, ErrRefused) {
		t.Fatalf("a bad signer list is the configuration's fault, not the provenance's: %v", err)
	}
}

// Only the issuers whose root is configured are trusted: without public-good, a public-good bundle is refused.
func TestOnlyConfiguredRootsAreTrusted(t *testing.T) {
	lines := strings.Split(strings.TrimSpace(string(fixture(t, "trusted_root.jsonl"))), "\n")
	var githubOnly []byte
	for _, l := range lines {
		if strings.Contains(l, "GitHub, Inc.") {
			githubOnly = []byte(l)
		}
	}
	v, err := NewVerifier(githubOnly)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(fixture(t, "gh-2.108.0-slsa.sigstore.json"), ghTarball, Expectations{}); err == nil || !strings.Contains(err.Error(), `no trusted root for certificates issued by "sigstore.dev"`) {
		t.Fatalf("%v", err)
	}
}

func TestNewVerifierRefusals(t *testing.T) {
	root := strings.Split(strings.TrimSpace(string(fixture(t, "trusted_root.jsonl"))), "\n")[0]
	cases := map[string]string{
		"empty":         "",
		"blank lines":   "\n\n",
		"not JSON":      "{nope",
		"a second root": root + "\n" + root,
		"too big":       strings.Repeat(" ", MaxTrustedRootsBytes+1),
		"no authority":  `{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`,
	}
	for name, in := range cases {
		if _, err := NewVerifier([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestValidateSignerWorkflows(t *testing.T) {
	ok := [][]string{
		nil,
		{"github.com/acme/build/.github/workflows/build.yml"},
		{"https://github.com/acme/build/.github/workflows/build.yaml"},
		{"github.com/acme/build/.github/workflows/build.yml@refs/tags/v1.2.0"},
		{"github.com/acme/build/.github/workflows/build.yml@refs/heads/release/2026"},
	}
	for _, in := range ok {
		if err := validateSigners(in); err != nil {
			t.Errorf("%v: %v", in, err)
		}
	}
	bad := [][]string{
		{""},
		{"acme/build/.github/workflows/build.yml"},
		{"gitlab.com/acme/build/.github/workflows/build.yml"},
		{"github.com/acme/build/.github/workflows/*.yml"},
		{"github.com/acme/build/.github/workflows/build.yml@main"},
		{"github.com/acme/build/.github/workflows/build.yml@refs/pull/1/merge"},
		{"github.com/acme/build/.github/workflows/build.json"},
		{"github.com/acme/build/ci/build.yml"},
		{"github.com/acme/../.github/workflows/build.yml"},
		{"github.com/acme/build/.github/workflows/build.yml@refs/heads/../x"},
		make([]string, 21),
	}
	for _, in := range bad {
		if err := validateSigners(in); err == nil {
			t.Errorf("%v: accepted", in)
		}
	}
}

func tamperPayload(t *testing.T, b []byte, edit func(map[string]any)) []byte {
	t.Helper()
	var bundle map[string]any
	if err := json.Unmarshal(b, &bundle); err != nil {
		t.Fatal(err)
	}
	env := bundle["dsseEnvelope"].(map[string]any)
	raw, _ := base64.StdEncoding.DecodeString(env["payload"].(string))
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	edit(st)
	raw, _ = json.Marshal(st)
	env["payload"] = base64.StdEncoding.EncodeToString(raw)
	out, _ := json.Marshal(bundle)
	return out
}

func tamperSignature(t *testing.T, b []byte) []byte {
	t.Helper()
	var bundle map[string]any
	_ = json.Unmarshal(b, &bundle)
	sig := bundle["dsseEnvelope"].(map[string]any)["signatures"].([]any)[0].(map[string]any)
	raw, _ := base64.StdEncoding.DecodeString(sig["sig"].(string))
	raw[len(raw)/2] ^= 0x01
	sig["sig"] = base64.StdEncoding.EncodeToString(raw)
	out, _ := json.Marshal(bundle)
	return out
}

func dropField(t *testing.T, b []byte, field string) []byte {
	t.Helper()
	var bundle map[string]any
	_ = json.Unmarshal(b, &bundle)
	delete(bundle["verificationMaterial"].(map[string]any), field)
	out, _ := json.Marshal(bundle)
	return out
}

// What the signature covers is checked after it verifies. Signed bundles that break these cannot be made without
// Fulcio, so the checks are tested on their own, with the real predicate's shape.
func TestCheckSigned(t *testing.T) {
	const builder = "https://github.com/acme/shop/.github/workflows/build.yml@refs/heads/main"
	pred := func(buildType, repo, id string) []byte {
		b, _ := json.Marshal(map[string]any{
			"buildDefinition": map[string]any{"buildType": buildType, "externalParameters": map[string]any{"workflow": map[string]any{"repository": repo, "path": ".github/workflows/build.yml", "ref": "refs/heads/main"}}},
			"runDetails":      map[string]any{"builder": map[string]any{"id": id}, "metadata": map[string]any{"invocationId": "https://github.com/acme/shop/actions/runs/1/attempts/1"}},
		})
		return b
	}
	good := pred(BuildTypeGitHubWorkflow, "https://github.com/acme/shop", builder)
	cert := func() *Result {
		return &Result{Builder: builder, SourceRepository: "https://github.com/acme/shop"}
	}
	r := cert()
	if err := checkSigned(r, PredicateSLSAv1, good, "github.com/acme/shop"); err != nil {
		t.Fatal(err)
	}
	if r.BuildType != BuildTypeGitHubWorkflow || r.Invocation != "https://github.com/acme/shop/actions/runs/1/attempts/1" {
		t.Fatalf("read: %+v", r)
	}
	if err := checkSigned(cert(), PredicateSLSAv1, pred(BuildTypeGitHubWorkflow, "https://github.com/ACME/Shop", builder), "github.com/acme/SHOP"); err != nil {
		t.Fatalf("case: %v", err)
	}
	cases := []struct {
		name, ptype string
		pred        []byte
		cert        *Result
		repo, want  string
	}{
		{"SLSA v0.2", "https://slsa.dev/provenance/v0.2", good, cert(), "", "not SLSA v1.0"},
		{"another predicate", "https://in-toto.io/attestation/release/v0.2", good, cert(), "", "not SLSA v1.0"},
		{"another build type", PredicateSLSAv1, pred("https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1", "https://github.com/acme/shop", builder), cert(), "", "build type"},
		{"no build type", PredicateSLSAv1, []byte(`{}`), cert(), "", "build type"},
		{"builder differs from the certificate", PredicateSLSAv1, pred(BuildTypeGitHubWorkflow, "https://github.com/acme/shop", "https://github.com/acme/other/.github/workflows/x.yml@refs/heads/main"), cert(), "", "names builder"},
		{"repository differs from the certificate", PredicateSLSAv1, pred(BuildTypeGitHubWorkflow, "https://github.com/acme/other", builder), cert(), "", "names repository"},
		{"not the application's repository", PredicateSLSAv1, good, cert(), "github.com/acme/shop-api", "application's repository"},
		{"a certificate with no signer", PredicateSLSAv1, good, &Result{SourceRepository: "https://github.com/acme/shop"}, "", "no build signer"},
		{"a certificate with no repository", PredicateSLSAv1, good, &Result{Builder: builder}, "", "no build signer"},
		{"a predicate that is not an object", PredicateSLSAv1, []byte(`[1]`), cert(), "", "not SLSA v1.0"},
	}
	for _, c := range cases {
		err := checkSigned(c.cert, c.ptype, c.pred, c.repo)
		if err == nil || !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

func validateSigners(in []string) error {
	_, err := signerPatterns(in)
	return err
}
