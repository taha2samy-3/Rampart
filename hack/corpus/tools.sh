#!/usr/bin/env bash
# Installs the named tools for linux/amd64 into a directory: hack/corpus/tools.sh <dir> syft|grype|trivy|osv-scanner ...
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
. "$here/tools.env"
dir=$1; shift
mkdir -p "$dir"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

fetch() { # url sha256 file
  curl -sSfL --retry 3 --max-time 300 "$1" -o "$tmp/$3"
  echo "$2  $tmp/$3" | sha256sum -c --quiet
}
gh=https://github.com
for tool in "$@"; do
  case $tool in
    syft)  fetch "$gh/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz" "$SYFT_SHA256" syft.tgz
           tar -xzf "$tmp/syft.tgz" -C "$dir" syft ;;
    grype) fetch "$gh/anchore/grype/releases/download/v$GRYPE_VERSION/grype_${GRYPE_VERSION}_linux_amd64.tar.gz" "$GRYPE_SHA256" grype.tgz
           tar -xzf "$tmp/grype.tgz" -C "$dir" grype ;;
    trivy) fetch "$gh/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "$TRIVY_SHA256" trivy.tgz
           tar -xzf "$tmp/trivy.tgz" -C "$dir" trivy ;;
    osv-scanner)
           fetch "$gh/google/osv-scanner/releases/download/v$OSV_SCANNER_VERSION/osv-scanner_linux_amd64" "$OSV_SCANNER_SHA256" osv-scanner
           install -m 0755 "$tmp/osv-scanner" "$dir/osv-scanner" ;;
    *) echo "unknown tool $tool" >&2; exit 2 ;;
  esac
done
