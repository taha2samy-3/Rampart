#!/usr/bin/env bash
# What a released chart installs must exist (docs/16 D254).
# usage: release.sh <owner/repo> <git ref>
set -euo pipefail

repo="${1:?owner/repo}"
ref="${2:-}"
chart="${CHART_DIR:-deploy/helm/rampart}"

# ci.yml publishes the image to ghcr.io/<owner>/<repo>, in lower case.
want="ghcr.io/$(tr '[:upper:]' '[:lower:]' <<<"$repo")"
got="$(awk '/^image:/{on=1;next} on&&/^[^ #]/{exit} on&&$1=="repository:"{print $2;exit}' "$chart/values.yaml")"
if [[ "$got" != "$want" ]]; then
  echo "::error::the chart's image.repository is '$got', and CI publishes '$want': an install with the defaults could not pull its image"
  exit 1
fi

# A tag releases the number written in Chart.yaml, for the chart and for the image.
if [[ "$ref" == refs/tags/v* ]]; then
  tag="${ref#refs/tags/v}"
  for key in version appVersion; do
    have="$(awk -v k="$key:" '$1==k{gsub(/"/,"",$2);print $2;exit}' "$chart/Chart.yaml")"
    if [[ "$have" != "$tag" ]]; then
      echo "::error::the tag is v$tag and $key in Chart.yaml is $have"
      exit 1
    fi
  done
fi
echo "release: ok ($got)"
