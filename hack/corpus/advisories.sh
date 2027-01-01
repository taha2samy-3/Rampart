#!/usr/bin/env bash
# Downloads the OSV archives of the ecosystems that the corpus has packages of: hack/corpus/advisories.sh <out dir>
# They are the files the server's OSV feed reads (<ecosystem>/all.zip).
set -euo pipefail
mkdir -p "$1"
base=https://osv-vulnerabilities.storage.googleapis.com
for eco in Debian Ubuntu Alpine "Red Hat" "Rocky Linux" AlmaLinux Go npm PyPI Maven crates.io NuGet Packagist RubyGems; do
  printf '%s\0%s\0' "$base/${eco// /%20}/all.zip" "$1/$eco.zip"
done | xargs -0 -n 2 -P 4 sh -c 'curl -sSfL --retry 3 --max-time 900 "$1" -o "$2"' _
ls -l "$1"
