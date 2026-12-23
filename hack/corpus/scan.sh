#!/usr/bin/env bash
# Runs the three reference scanners on every SBOM of the corpus: hack/corpus/scan.sh <tools dir> <out dir>
# Writes <out>/<name>.{grype,trivy,osv-scanner}.json. A scanner that fails is an error, never an empty answer.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
tools=$(cd "$1" && pwd); mkdir -p "$2"; out=$(cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GRYPE_CHECK_FOR_APP_UPDATE=false GRYPE_DB_AUTO_UPDATE=false TRIVY_DISABLE_VEX_NOTICE=true

"$tools/grype" db update
"$tools/trivy" image --download-db-only --quiet
"$tools/grype" version | grep -i '^Version'; "$tools/trivy" version; "$tools/osv-scanner" --version

for gz in "$root"/internal/testdata/sbom-corpus/*.cdx.json.gz; do
  name=$(basename "$gz" .cdx.json.gz)
  doc="$work/$name.cdx.json"
  gunzip -c "$gz" > "$doc"
  "$tools/grype" --quiet "sbom:$doc" -o json > "$out/$name.grype.json"
  "$tools/trivy" sbom --quiet --skip-db-update --scanners vuln --format json --output "$out/$name.trivy.json" "$doc"
  code=0
  "$tools/osv-scanner" scan source --format json -L "$doc" > "$out/$name.osv-scanner.json" 2> "$work/err" || code=$?
  if [ "$code" -gt 1 ]; then # 1 says that something was found
    cat "$work/err" >&2; echo "osv-scanner failed on $name with $code" >&2; exit 1
  fi
  echo "$name: $(stat -c %s "$out/$name".*.json | tr '\n' ' ')bytes"
done
