#!/usr/bin/env bash
# H12: Packages a self-contained air-gapped Rampart bundle (Helm chart, CRDs,
# values-airgap.yaml, image list, and SHA256SUMS).
set -euo pipefail

OUT_DIR="${1:-dist/airgap}"
VERSION="${VERSION:-$(git describe --tags --always 2>/dev/null || echo dev)}"
BUNDLE_DIR="${OUT_DIR}/rampart-airgap-${VERSION}"

rm -rf "${BUNDLE_DIR}"
mkdir -p "${BUNDLE_DIR}/crds" "${BUNDLE_DIR}/chart"

cp deploy/rampart-crds.yaml "${BUNDLE_DIR}/crds/rampart-crds.yaml"
cp deploy/helm/rampart/values-airgap.yaml "${BUNDLE_DIR}/values-airgap.yaml"
cp docs/runbooks/disaster-recovery.md "${BUNDLE_DIR}/disaster-recovery.md"

if command -v helm >/dev/null 2>&1; then
  helm package deploy/helm/rampart --destination "${BUNDLE_DIR}/chart"
else
  cp -r deploy/helm/rampart "${BUNDLE_DIR}/chart/rampart"
fi

# Record required container images from values.yaml for offline mirroring (skopeo/crane/oras).
grep -E "^\s*(repository|image):" deploy/helm/rampart/values.yaml deploy/helm/rampart/values-parsers-v1.yaml \
  | sort -u > "${BUNDLE_DIR}/images.txt"

(cd "${BUNDLE_DIR}" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -czf "${OUT_DIR}/rampart-airgap-${VERSION}.tar.gz" -C "${OUT_DIR}" "rampart-airgap-${VERSION}"
echo "Created air-gap bundle: ${OUT_DIR}/rampart-airgap-${VERSION}.tar.gz"
