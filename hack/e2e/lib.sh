# shellcheck shell=bash
# Shared by the scripts of this directory: what they fetch from the network is asked for again when a registry answers with an error.
# A run failed on a 502 of GitHub's (D278). The tests themselves are never tried again: that would hide a real fault.

retry() { # retry <command...>: up to 5 times, with 5, 10, 20 and 40 seconds between
  local wait=${RETRY_WAIT:-5} n
  for n in 1 2 3 4; do
    if "$@"; then return 0; fi
    echo "attempt $n failed, again in ${wait}s: $*" >&2
    sleep "$wait"
    wait=$((wait * 2))
  done
  "$@"
}

fetch_chart() { # fetch_chart <repo/chart> <version>: prints the path of the downloaded chart
  local dir
  dir="$(mktemp -d)"
  retry helm pull "$1" --version "$2" --destination "$dir" >&2 || return 1
  ls "$dir"/*.tgz
}
