#!/usr/bin/env bash
# Makes the SBOMs of the corpus from sources.tsv: hack/corpus/generate.sh <tools dir> <out dir> [name ...]
# The documents are kept in internal/testdata/sbom-corpus. Run this again only to add a source: a new Syft or Trivy writes
# another document of the same image. It downloads the images (several gigabytes).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tools=$(cd "$1" && pwd); mkdir -p "$2"; out=$(cd "$2" && pwd); shift 2
want=" $* "
export SYFT_CHECK_FOR_APP_UPDATE=false SYFT_FILE_METADATA_SELECTION=none SYFT_FORMAT_CYCLONEDX_JSON_PRETTY=false
failed=0
while IFS=$'\t' read -r name tool kind source _; do
  case "$name" in ''|'#'*) continue ;; esac
  if [ "$want" != "  " ] && [[ "$want" != *" $name "* ]]; then continue; fi
  work=$(mktemp -d)
  doc="$work/doc.json"
  ok=1
  case "$tool/$kind" in
    syft/image)  "$tools/syft" scan --quiet --platform linux/amd64 -o "cyclonedx-json=$doc" "registry:$source" || { ok=0; failed=1; } ;;
    trivy/image) "$tools/trivy" image --quiet --platform linux/amd64 --image-src remote --format cyclonedx --output "$doc" "$source" || { ok=0; failed=1; } ;;
    syft/repo)
      mkdir "$work/src"
      curl -sSfL --retry 3 "https://codeload.github.com/${source%@*}/tar.gz/${source#*@}" | tar -xz -C "$work/src" --strip-components=1 \
        && "$tools/syft" scan --quiet --source-name "${source%@*}" --source-version "${source#*@}" -o "cyclonedx-json=$doc" "dir:$work/src" || { ok=0; failed=1; } ;;
    *) echo "$name: unknown $tool/$kind" >&2; ok=0; failed=1 ;;
  esac
  if [ "$ok" -eq 1 ] && [ -s "$doc" ] && python3 -c 'import json,sys; json.load(open(sys.argv[1]))' "$doc" 2>/dev/null; then
    tmp_gz="$(mktemp "$out/$name.cdx.json.gz.XXXXXX")"
    if gzip -9 -n -c "$doc" > "$tmp_gz"; then
      mv "$tmp_gz" "$out/$name.cdx.json.gz"
      echo "$name: $(grep -o '"purl"' "$doc" | wc -l) package URLs, $(stat -c %s "$out/$name.cdx.json.gz") bytes"
    else
      rm -f "$tmp_gz"
      echo "$name: compression failed" >&2; failed=1
    fi
  else
    echo "$name: scan failed or produced invalid document (keeping previous fixture)" >&2; failed=1
  fi
  rm -rf "$work"
done < "$here/sources.tsv"
exit $failed
