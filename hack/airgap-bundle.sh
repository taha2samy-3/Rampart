#!/usr/bin/env bash
# H12, docs/56 B7, D181: an air-gap bundle. The chart with its dependencies, the CRDs, the air-gap values, and every image
# the chart will pull, read from the rendered chart (not from values lines), so tags and digests are the ones a cluster
# would ask for. With SAVE_IMAGES=1 the images themselves are saved next to it (crane), and mirror.sh pushes them to
# an internal registry.
#
#   hack/airgap-bundle.sh [out-dir]                 # chart, CRDs, images.txt, SHA256SUMS
#   SAVE_IMAGES=1 hack/airgap-bundle.sh [out-dir]   # and images/*.tar
#
# The parser modules reach the pod as image volumes (values-parsers-v1.yaml) or through an init container
# (values-parsers-v1-init.yaml). Both lists are written, and the bundle carries the images of both.
set -euo pipefail

OUT_DIR="${1:-dist/airgap}"
VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
BUNDLE_DIR="${OUT_DIR}/rampart-airgap-${VERSION}"
CHART=deploy/helm/rampart

command -v helm >/dev/null || { echo "helm is required" >&2; exit 2; }

rm -rf "${BUNDLE_DIR}"
mkdir -p "${BUNDLE_DIR}/crds" "${BUNDLE_DIR}/chart"

cp deploy/rampart-crds.yaml "${BUNDLE_DIR}/crds/rampart-crds.yaml"
cp "$CHART/values-airgap.yaml" "$CHART/values-parsers-v1.yaml" "$CHART/values-parsers-v1-init.yaml" "${BUNDLE_DIR}/"
cp docs/runbooks/disaster-recovery.md "${BUNDLE_DIR}/disaster-recovery.md"

# The dependencies (policies, parsers) are OCI charts: packaged inside the chart, so the cluster never pulls them.
helm dependency update "$CHART" >/dev/null
helm package "$CHART" --destination "${BUNDLE_DIR}/chart" >/dev/null
pkg="$(ls "${BUNDLE_DIR}"/chart/rampart-*.tgz)"

# images_of <values...>: every image reference in the rendered manifests. The keys are image (containers),
# reference (image volumes) and imageName (the CNPG cluster). In the init-container profile the module images are not
# fields: the fetch container pulls each one, named on a `fetch "<name>" "<image>" "<sha256>"` line of its script.
images_of() {
  local args=()
  for v in "$@"; do args+=(-f "$v"); done
  # The NetworkPolicy names no image, and offline it cannot learn the API server's addresses (D196): left out here.
  helm template rampart "$pkg" --namespace rampart-system "${args[@]}" --set networkPolicy.enabled=false |
    sed -nE -e 's/^[[:space:]-]*(image|reference|imageName):[[:space:]]*"?([^"[:space:]]+)"?[[:space:]]*$/\2/p' \
      -e 's/^[[:space:]]*fetch "[^"]+" "([^"]+)" "[0-9a-f]{64}"[[:space:]]*$/\1/p' |
    sort -u
}
images_of "$CHART/values-airgap.yaml" "$CHART/values-parsers-v1.yaml" > "${BUNDLE_DIR}/images-imagevolume.txt"
images_of "$CHART/values-airgap.yaml" "$CHART/values-parsers-v1-init.yaml" > "${BUNDLE_DIR}/images-initcontainer.txt"
sort -u "${BUNDLE_DIR}"/images-*.txt > "${BUNDLE_DIR}/images.txt"

# Every image is pinned: a tag that is not "latest", or a digest. An unpinned image cannot be mirrored once and trusted.
bad=0
while read -r img; do
  last="${img##*/}"
  case "$img" in
    *@sha256:*) ;;
    *) if [[ "$last" != *:* || "$last" == *:latest ]]; then echo "not pinned: $img" >&2; bad=1; fi ;;
  esac
done < "${BUNDLE_DIR}/images.txt"
[ "$bad" = 0 ] || { echo "every image in the bundle must have a tag or a digest" >&2; exit 1; }
# The parser modules are part of the install: without them the server refuses to start (D141).
grep -q '/parsers/' "${BUNDLE_DIR}/images-imagevolume.txt" || { echo "no parser module image in the rendered chart" >&2; exit 1; }
grep -q '/parsers/' "${BUNDLE_DIR}/images-initcontainer.txt" || { echo "no parser module image in the init-container profile" >&2; exit 1; }

if [ "${SAVE_IMAGES:-0}" = 1 ]; then
  command -v crane >/dev/null || { echo "SAVE_IMAGES=1 needs crane" >&2; exit 2; }
  mkdir -p "${BUNDLE_DIR}/images"
  : > "${BUNDLE_DIR}/images/index.txt"
  # IMAGE_FILTER (an extended regex) saves only the images it matches; the others must already be in the mirror.
  # Each image is saved as an OCI layout, the whole index with every platform: a tarball keeps one platform in the
  # docker format, and its digest is then not the one the chart pins (D196).
  while read -r img; do
    if [ -n "${IMAGE_FILTER:-}" ] && ! grep -qE -- "$IMAGE_FILTER" <<<"$img"; then continue; fi
    dir="$(printf '%s' "$img" | tr '/:@' '___')"
    crane pull --format=oci "$img" "${BUNDLE_DIR}/images/$dir"
    printf '%s\t%s\n' "$dir" "$img" >> "${BUNDLE_DIR}/images/index.txt"
  done < "${BUNDLE_DIR}/images.txt"
  [ -s "${BUNDLE_DIR}/images/index.txt" ] || { echo "SAVE_IMAGES=1 saved no image (IMAGE_FILTER matches none?)" >&2; exit 1; }
  cat > "${BUNDLE_DIR}/mirror.sh" <<'MIRROR'
#!/usr/bin/env bash
# Push the saved images to an internal registry, keeping each path: MIRROR=registry.internal:5000 ./mirror.sh
# Then install with image.repository and the module images pointing at $MIRROR. Each image is pushed as it was saved
# (the index, every platform), so its digest is the source's, and the pinned references keep working with only the
# registry host replaced. A reference pinned by digest is pushed by digest, not under a tag.
set -euo pipefail
: "${MIRROR:?the internal registry, e.g. registry.internal:5000}"
cd "$(dirname "$0")/images"
while IFS=$'\t' read -r dir img; do
  # The source registry is the first part only when it names a host (a dot, a port, or localhost):
  # chrislusf/seaweedfs:4.53 is Docker Hub's, and keeps "chrislusf".
  first="${img%%/*}"
  if [[ "$img" == */* && ( "$first" == *.* || "$first" == *:* || "$first" == localhost ) ]]; then path="${img#*/}"; else path="$img"; fi
  if [[ "$path" == *@sha256:* ]]; then
    digest="${path##*@}"
    repo="${path%@*}"
    repo="${repo%:*}"   # a tag next to the digest is not needed: the digest is what is pulled
    target="$MIRROR/$repo@$digest"
  else
    target="$MIRROR/$path"
  fi
  crane push "$dir" "$target"
  echo "$img -> $target"
done < index.txt
MIRROR
  chmod +x "${BUNDLE_DIR}/mirror.sh"
fi

(cd "${BUNDLE_DIR}" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > ../SHA256SUMS.tmp && mv ../SHA256SUMS.tmp SHA256SUMS)
tar -czf "${OUT_DIR}/rampart-airgap-${VERSION}.tar.gz" -C "${OUT_DIR}" "rampart-airgap-${VERSION}"
echo "Created air-gap bundle: ${OUT_DIR}/rampart-airgap-${VERSION}.tar.gz ($(wc -l < "${BUNDLE_DIR}/images.txt") images)"
