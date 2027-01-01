#!/usr/bin/env bash
# The air-gap bundle's images, saved and pushed to a registry by its mirror.sh, keep the digests the chart pins (H12,
# D196). Needs crane and a registry at MIRROR (CI: a registry:2 service on localhost:5000).
#
# A few images are enough (IMAGE_FILTER): a module pinned by the digest of a multi-platform index, and a Docker Hub
# image pinned by tag. Every image goes through the same two commands.
set -euo pipefail
MIRROR="${MIRROR:-localhost:5000}"
FILTER="${IMAGE_FILTER:-seaweedfs|/parsers/(sarif|trivy)@|/sbom-parsers/sbom-cyclonedx@}"
OUT="${OUT:-$(mktemp -d)}"
pass=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { pass=$((pass + 1)); echo "ok   $*"; }

SAVE_IMAGES=1 IMAGE_FILTER="$FILTER" VERSION=mirror-test hack/airgap-bundle.sh "$OUT" >/dev/null
b="$OUT/rampart-airgap-mirror-test"
n="$(wc -l < "$b/images/index.txt")"
[ "$n" -ge 2 ] || fail "the filter saved $n images"
if [ -z "${IMAGE_FILTER:-}" ]; then # the default filter covers both kinds of reference
  grep -q 'seaweedfs' "$b/images/index.txt" || fail "no Docker Hub image saved"
  grep -q '@sha256:' "$b/images/index.txt" || fail "no digest-pinned image saved"
fi
ok "$n images saved as OCI layouts"

MIRROR="$MIRROR" "$b/mirror.sh" > "$OUT/pushed.txt"
[ "$(grep -c " -> " "$OUT/pushed.txt")" -eq "$n" ] || fail "mirror.sh pushed $(grep -c " -> " "$OUT/pushed.txt") of $n"
ok "mirror.sh pushed every saved image"

while IFS=$'\t' read -r _ img; do
  target="$(grep -F "$img -> " "$OUT/pushed.txt" | sed 's/.* -> //')"
  [ -n "$target" ] || fail "no target for $img"
  case "$img" in
    chrislusf/*) [[ "$target" == "$MIRROR/chrislusf/"* ]] || fail "the Docker Hub organisation was dropped: $target" ;;
  esac
  src="$(crane digest "$img")"
  got="$(crane digest "$target")" || fail "the mirror does not serve $target"
  [ "$src" = "$got" ] || fail "$img: the mirror serves $got, the source $src"
  if [[ "$img" == *@sha256:* ]]; then
    [ "$got" = "${img##*@}" ] || fail "$img: the pinned digest is not the mirror's ($got)"
    # The index is pushed whole: every platform of the source is there.
    [ "$(crane manifest "$img" | sha256sum | cut -d' ' -f1)" = "$(crane manifest "$target" | sha256sum | cut -d' ' -f1)" ] ||
      fail "$img: the mirror's manifest differs"
  fi
  ok "$img -> $target ($got)"
done < "$b/images/index.txt"

echo "$pass passed"
