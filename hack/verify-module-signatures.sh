#!/usr/bin/env bash
# A18, D185: every parser module the chart pins is signed, keyless, by the CI of the repository that builds it.
#
# The chart pins each module image by digest (values-parsers-v1.yaml, values-parsers-v1-init.yaml), and the server
# refuses a parser.wasm whose SHA-256 is not the pinned one. A digest names its bytes, so checking the signature
# here, when the digest is pinned, covers every cluster that installs the chart. A pin without a signature from
# Rampart-Aspm/parsers or Rampart-Aspm/sbom-parsers (ci.yml on main) fails CI.
#
# Needs cosign and network access to ghcr.io and Sigstore's public instance. Read only.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
ISSUER=https://token.actions.githubusercontent.com

# cosign 3 reads the older signature format these images carry only with this flag; cosign 2 reads it by default.
legacy=()
if cosign version 2>/dev/null | grep -qE 'GitVersion:\s+v3'; then legacy=(--new-bundle-format=false); fi

identity_for() { # the only workflow allowed to sign a module of this repository
  case "$1" in
    ghcr.io/rampart-aspm/parsers/*) echo "https://github.com/Rampart-Aspm/parsers/.github/workflows/ci.yml@refs/heads/main" ;;
    ghcr.io/rampart-aspm/sbom-parsers/*) echo "https://github.com/Rampart-Aspm/sbom-parsers/.github/workflows/ci.yml@refs/heads/main" ;;
    *) return 1 ;;
  esac
}

verify() { # verify <image@digest> <identity>
  cosign verify "${legacy[@]}" --certificate-oidc-issuer "$ISSUER" --certificate-identity "$2" "$1" >/dev/null 2>&1
}

command -v yq >/dev/null || { echo "yq is required" >&2; exit 2; }
pinned_re='^ghcr\.io/rampart-aspm/(parsers|sbom-parsers)/[^[:space:]@]+@sha256:[0-9a-f]{64}$'
raw_images=()
bad=0
for vf in "$CHART"/values-parsers-v1.yaml "$CHART"/values-parsers-v1-init.yaml; do
  [ -f "$vf" ] || { echo "missing values file: $vf" >&2; exit 1; }
  while IFS=$'\t' read -r mod img; do
    if [[ -z "$img" || "$img" == "null" ]]; then
      echo "FAIL $vf: parsers.modules.$mod.image is missing or empty" >&2; bad=1; continue
    fi
    if [[ ! "$img" =~ $pinned_re ]]; then
      echo "FAIL $vf: parsers.modules.$mod.image ($img) must use ghcr.io/rampart-aspm/(parsers|sbom-parsers)/ and be pinned by @sha256:<64 hex>" >&2; bad=1; continue
    fi
    raw_images+=("$img")
  done < <(yq -r '.parsers.modules | to_entries[] | [.key, (.value.image // "")] | @tsv' "$vf")
done
mapfile -t images < <(printf '%s\n' "${raw_images[@]}" | sort -u)
[ "${#images[@]}" -ge 10 ] || { echo "found ${#images[@]} pinned modules; the values files changed shape" >&2; exit 1; }

for img in "${images[@]}"; do
  if ! id="$(identity_for "$img")"; then
    echo "FAIL $img: not from a known module repository" >&2; bad=1; continue
  fi
  if verify "$img" "$id"; then echo "ok   $img"; else echo "FAIL $img: no signature by $id" >&2; bad=1; fi
done

# The check pins the identity: the same signature does not pass as another repository's.
first="${images[0]}"
other="https://github.com/Rampart-Aspm/sbom-parsers/.github/workflows/ci.yml@refs/heads/main"
[[ "$first" == ghcr.io/rampart-aspm/sbom-parsers/* ]] && other="https://github.com/Rampart-Aspm/parsers/.github/workflows/ci.yml@refs/heads/main"
if verify "$first" "$other"; then echo "FAIL: $first verified under the wrong identity; the check is not pinned" >&2; bad=1; else echo "ok   wrong identity refused"; fi

[ "$bad" = 0 ] || exit 1
echo "${#images[@]} pinned modules signed by their repositories' CI"
