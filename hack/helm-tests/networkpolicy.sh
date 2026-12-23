#!/usr/bin/env bash
# Render tests of the NetworkPolicy and the air-gapped profile (H12, D196). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
AIRGAP="$CHART/values-airgap.yaml"
pass=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { pass=$((pass + 1)); echo "ok   $*"; }
render() { helm template t "$CHART" --namespace rampart "$@"; }
np() { render --show-only templates/networkpolicy.yaml "$@"; }
api=(--set 'networkPolicy.kubeApiCidrs={10.96.0.1/32}')

# The egress rules of the allow policy, one JSON line each.
egress() { yq -o=json -I=0 'select(.metadata.name == "t-rampart-allow") | .spec.egress[]'; }

# 1. Off by default: no policy at all.
if np >/dev/null 2>&1; then fail "a NetworkPolicy rendered while networkPolicy.enabled is false"; fi
ok "off by default"

# 2. The air-gapped profile without the API's addresses fails, naming the value to set: it never opens 443/6443 to all.
if out="$(render -f "$AIRGAP" 2>&1)"; then fail "the air-gapped profile rendered without networkPolicy.kubeApiCidrs"; fi
grep -q 'Set networkPolicy.kubeApiCidrs' <<<"$out" || fail "the failure does not name networkPolicy.kubeApiCidrs: $out"
ok "air-gapped without the API's addresses fails"

# 3. The air-gapped profile with them: every egress rule has a destination, and the API rule is exactly the given block.
rules="$(np -f "$AIRGAP" "${api[@]}" | egress)"
[[ -n "$rules" ]] || fail "no egress rules in the air-gapped profile"
while IFS= read -r r; do
  [[ "$(yq -p=json '.to | length' <<<"$r")" -ge 1 ]] || fail "an egress rule without a destination: $r"
done <<<"$rules"
grep -q '"cidr":"10.96.0.1/32"' <<<"$rules" || fail "the API rule does not name 10.96.0.1/32"
grep -q '"cidr":"0.0.0.0/0"' <<<"$rules" && fail "an open ipBlock in the air-gapped profile"
apirule="$(grep '10.96.0.1/32' <<<"$rules")"
grep -q '"port":443' <<<"$apirule" || fail "the API rule lacks 443"
grep -q '"port":6443' <<<"$apirule" || fail "the API rule lacks 6443"
ok "air-gapped with the API's addresses: every rule has a destination"

# 4. Several addresses, IPv6 included, each become an ipBlock; the same one twice is listed once.
rules="$(np -f "$AIRGAP" --set 'networkPolicy.kubeApiCidrs={10.0.0.1/32,10.0.0.2/32,10.0.0.1/32,fd00::1/128}' | egress)"
for c in 10.0.0.1/32 10.0.0.2/32 fd00::1/128; do grep -q "\"cidr\":\"$c\"" <<<"$rules" || fail "no ipBlock for $c"; done
[[ "$(grep -o '"cidr":"10.0.0.1/32"' <<<"$rules" | wc -l)" -eq 1 ]] || fail "a repeated address is listed twice"
ok "several addresses, IPv6 included, without repeats"

# 5. An address without its prefix is refused rather than rendered as an invalid ipBlock.
for bad in 10.0.0.1 'kubernetes.default' '10.0.0.1/32 ' ''; do
  if out="$(render -f "$AIRGAP" --set-string "networkPolicy.kubeApiCidrs[0]=$bad" 2>&1)"; then fail "accepted kubeApiCidrs '$bad'"; fi
  grep -q 'is not a CIDR' <<<"$out" || fail "'$bad' refused for another reason: $out"
done
ok "an address without its prefix is refused"

# 6. The default profile with the policy on: HTTPS egress is open, so the API rule may stay without addresses.
rules="$(np --set networkPolicy.enabled=true | egress)"
grep -q '"port":443' <<<"$rules" || fail "no HTTPS rule while allowHttpsEgress is true"
ok "default with the policy on renders"

# 7. No operator, no API rule: nothing on 6443, and the air-gapped profile needs no addresses.
rules="$(np -f "$AIRGAP" --set operator.enabled=false | egress)" || fail "the air-gapped profile without the operator failed"
grep -q '"port":6443' <<<"$rules" && fail "an API rule without the operator"
grep -q '"port":443' <<<"$rules" && fail "a 443 rule in the air-gapped profile without the operator"
ok "no operator, no API rule"
rules="$(np -f "$AIRGAP" "${api[@]}" --set operator.enabled=false --set collector.enabled=true | egress)"
grep -q '"port":6443' <<<"$rules" || fail "the collector cannot reach the Kubernetes API"
ok "the collector has the API rule without the operator"

# 8. egressExtra is appended as given (an internal mirror).
rules="$(np -f "$AIRGAP" "${api[@]}" --set 'networkPolicy.egressExtra[0].to[0].ipBlock.cidr=10.20.0.0/16' \
  --set 'networkPolicy.egressExtra[0].ports[0].port=8443' | egress)"
grep -q '"cidr":"10.20.0.0/16"' <<<"$rules" || fail "egressExtra not rendered"
ok "egressExtra appended"

# 9. The profile's feeds: egress deny, every public source off.
cf="$(render -f "$AIRGAP" "${api[@]}" | yq -o=json -I=0 'select(.kind == "ClusterFeed")')"
[[ -n "$cf" ]] || fail "no ClusterFeed in the air-gapped profile"
[[ "$(yq -p=json '.spec.egress' <<<"$cf")" == "deny" ]] || fail "the ClusterFeed's egress is not deny"
on="$(yq -p=json '[.spec | to_entries[] | select(.value | type == "!!map") | select(.value.enabled == true) | .key] | join(",")' <<<"$cf")"
[[ -z "$on" ]] || fail "sources still on in the air-gapped profile: $on"
ok "air-gapped feeds: egress deny, every source off"

# 10. The profile switches off the vendor logos (no fetch from a public CDN).
grep -q 'logos: false' "$AIRGAP" || fail "the profile keeps the compliance logos"
ok "logos off"

echo "$pass passed"
