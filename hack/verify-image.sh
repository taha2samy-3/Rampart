#!/usr/bin/env bash
# Checks a published image as someone outside would, with what the registry and Sigstore's public log hold (docs/16 D220):
#
#   hack/verify-image.sh <image@sha256:...> <owner/repository> <commit> [<git ref>]
#
#   1. It is signed by the CI workflow of the repository, at that ref.
#   2. Its CycloneDX SBOM is attested by the same workflow, and lists components.
#   3. Its SLSA provenance is signed by the SLSA generator, not by our workflow, and names the repository and the commit.
#   4. The same checks refuse another signer, so a check that accepts everything is noticed.
#
# Needs cosign and jq. Read only: nothing is pushed and no login is used.
set -euo pipefail
image="${1:?image@digest}" repo="${2:?owner/repository}" commit="${3:?commit}" ref="${4:-refs/heads/main}"
[[ "$image" =~ @sha256:[0-9a-f]{64}$ ]] || { echo "name the image by its digest: $image" >&2; exit 2; }
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "name the whole commit: $commit" >&2; exit 2; }

issuer=(--certificate-oidc-issuer https://token.actions.githubusercontent.com)
ci="https://github.com/$repo/.github/workflows/ci.yml@$ref"
generator='^https://github\.com/slsa-framework/slsa-github-generator/\.github/workflows/generator_container_slsa3\.yml@refs/tags/v[0-9]+\.[0-9]+\.[0-9]+$'
fail() { echo "FAIL $*" >&2; exit 1; }

# cosign 3 reads the older signature format only with this flag; cosign 2 reads it by default.
legacy=()
if cosign version 2>/dev/null | grep -qE 'GitVersion:\s+v3'; then legacy=(--new-bundle-format=false); fi

# attested <type> <identity flag> <identity>: the predicates of the attestations that verify, one JSON document a line
attested() {
  cosign verify-attestation "${legacy[@]}" "${issuer[@]}" --type "$1" "$2" "$3" "$image" 2>/dev/null | jq -r '.payload' | while read -r p; do base64 -d <<<"$p"; echo; done
}

cosign verify "${legacy[@]}" "${issuer[@]}" --certificate-identity "$ci" "$image" >/dev/null 2>&1 || fail "no signature by $ci"
echo "ok   signed by $ci"

components="$(attested cyclonedx --certificate-identity "$ci" | jq -s 'map(.predicate.components | length) | max // 0')"
[ "$components" -gt 50 ] || fail "the SBOM that $ci attested lists $components components"
echo "ok   SBOM attested by the same workflow, $components components"

digest="${image##*@sha256:}"
attested slsaprovenance --certificate-identity-regexp "$generator" | jq -s -e --arg uri "git+https://github.com/$repo@$ref" --arg commit "$commit" --arg digest "$digest" '
  any(.[]; .predicate.invocation.configSource.uri == $uri and .predicate.invocation.configSource.digest.sha1 == $commit and any(.subject[]; .digest.sha256 == $digest))' >/dev/null ||
  fail "no SLSA provenance by the generator names $repo at $commit"
echo "ok   SLSA provenance by the generator names $repo at $commit"

other="https://github.com/$repo/.github/workflows/another.yml@$ref"
if cosign verify "${legacy[@]}" "${issuer[@]}" --certificate-identity "$other" "$image" >/dev/null 2>&1; then fail "a signature by $other was accepted"; fi
if [ -n "$(attested cyclonedx --certificate-identity "$other" || true)" ]; then fail "an SBOM attested by $other was accepted"; fi
echo "ok   another signer is refused"
