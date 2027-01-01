#!/usr/bin/env bash
# Render tests of packageRegistries (D263). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
fail() { echo "FAIL: $*" >&2; exit 1; }
render() { helm template t "$CHART" --namespace rampart "$@"; }

grep -q 'kind: ClusterPackageRegistry' <<<"$(render)" && fail "a default installation asks a registry"
echo "ok   nobody is asked by default"

out="$(render --set 'packageRegistries[0].ecosystem=npm' --set 'packageRegistries[1].name=acme-npm' --set 'packageRegistries[1].ecosystem=npm' \
  --set 'packageRegistries[1].internal=true' --set 'packageRegistries[1].url=https://npm.acme.example' --set 'packageRegistries[1].packages[0]=@acme/*')"
got="$(yq -o=json -I=0 'select(.kind == "ClusterPackageRegistry") | [.metadata.name, .spec]' <<<"$out" | grep -vxE -e '---|\[\]' | sort)"
want='["acme-npm",{"ecosystem":"npm","internal":true,"packages":["@acme/*"],"url":"https://npm.acme.example"}]
["npm",{"ecosystem":"npm"}]'
[ "$got" = "$want" ] || fail "got $got"
echo "ok   one resource for each entry, named after its ecosystem or as written"

for bad in 'packageRegistries[0].ecosystem=deb' 'packageRegistries[0].url=https://x.example' 'packageRegistries[0].ecosystem=npm,packageRegistries[0].internal=true' \
  'packageRegistries[0].ecosystem=npm,packageRegistries[0].password=x'; do
  if render --set "$bad" >/dev/null 2>&1; then fail "taken: $bad"; fi
done
echo "ok   an unknown ecosystem, none, an internal registry without an address, and an unknown key are refused"
