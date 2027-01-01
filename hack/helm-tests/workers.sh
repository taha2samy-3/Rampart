#!/usr/bin/env bash
# Render tests of the workers and of autoscaling (D243). helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { echo "ok   $*"; }
render() { helm template t "$CHART" --namespace rampart "$@"; }
# q <kind> <name> <expression>: one value of one rendered object, from stdin
q() {
  local one; one="$(yq "select(.kind == \"$1\" and .metadata.name == \"$2\")")"
  [ -z "$one" ] || yq -o=json -I=0 "$3" <<<"$one"
}
is() { [ "$1" = "$2" ] || fail "$3: got $1, want $2"; }
env_names() { q Deployment "$1" '[.spec.template.spec.containers[0].env[].name] | sort'; }

out="$(render)"
is "$(q Deployment t-rampart '.spec.template.spec.containers[0].args[0]' <<<"$out")" '"-target=all"' "the server of a default installation"
is "$(q Deployment t-rampart .spec.replicas <<<"$out")" 1 "its replicas"
is "$(q Deployment t-rampart-worker .metadata.name <<<"$out")" "" "workers in a default installation"
grep -qE 'kind: (ScaledObject|HorizontalPodAutoscaler)' <<<"$out" && fail "a default installation scales by itself"
ok "off by default"

out="$(render --set workers.enabled=true --set workers.replicas=3 --set auth.oidc.issuer=https://id.example.com --set auth.oidc.clientId=c --set auth.oidc.clientSecretName=s)"
is "$(q Deployment t-rampart '.spec.template.spec.containers[0].args[0]' <<<"$out")" '"-target=ingest-gateway,query-api,web-ui,operator,collector"' "the server beside workers"
is "$(q Deployment t-rampart-worker '.spec.template.spec.containers[0].args[0]' <<<"$out")" '"-target=worker"' "the worker"
is "$(q Deployment t-rampart-worker .spec.replicas <<<"$out")" 3 "the number of workers"
is "$(q Deployment t-rampart-worker '[.spec.template.spec.containers[0].ports[].name]' <<<"$out")" '["ops"]' "the worker's ports"
is "$(q Deployment t-rampart-worker .spec.template.spec.automountServiceAccountToken <<<"$out")" false "the worker's access to the Kubernetes API"
is "$(q Deployment t-rampart-worker .spec.template.spec.terminationGracePeriodSeconds <<<"$out")" 330 "the time a worker gets to stop"
is "$(q Deployment t-rampart-worker '.spec.template.spec.containers[0].env[] | select(.name == "RAMPART_JOBS_STOP_TIMEOUT") | .value' <<<"$out")" '"300s"' "the time its jobs get"
is "$(q Deployment t-rampart-worker '.spec.template.spec.containers[0].env[] | select(.name == "RAMPART_JOBS_PARALLEL_REPORTS") | .value' <<<"$out")" '"5"' "the reports it reads at once"
is "$(q Deployment t-rampart-worker '.spec.template.spec.containers[0].env[] | select(.name == "RAMPART_OPERATOR_MODE") | .value' <<<"$out")" '"off"' "the operator in a worker"
names="$(env_names t-rampart-worker <<<"$out")"
for n in RAMPART_DATABASE_URL RAMPART_DATABASE_SYSTEM_URL RAMPART_OBJECT_STORAGE_ENDPOINT RAMPART_ANALYSIS_ENABLED RAMPART_AUTH_SESSION_KEY_FILE RAMPART_SERVER_PUBLIC_URL; do
  grep -q "\"$n\"" <<<"$names" || fail "a worker lacks $n"
done
grep -qE 'OIDC|BOOTSTRAP|FEEDS|MCP|RETENTION|PROVENANCE' <<<"$names" && fail "a worker is given settings that are the server's: $names"
is "$(q Deployment t-rampart-worker '[.spec.template.spec.volumes[] | select(.name == "secrets") | .projected.sources[].secret.name]' <<<"$out")" '["t-rampart-session","t-rampart-objectstore"]' "the Secrets a worker holds"
ok "workers beside the server, with what they need and no more"

# The Service, the PodDisruptionBudget and the server's Deployment must not take a worker for a server.
out="$(render --set workers.enabled=true --set podDisruptionBudget.enabled=true)"
want='{"app.kubernetes.io/name":"rampart","app.kubernetes.io/instance":"t"}'
is "$(q Service t-rampart .spec.selector <<<"$out")" "$want" "the Service's pods"
is "$(q PodDisruptionBudget t-rampart .spec.selector.matchLabels <<<"$out")" "$want" "the budget's pods"
is "$(q Deployment t-rampart-worker '.spec.template.metadata.labels["app.kubernetes.io/name"]' <<<"$out")" '"rampart-worker"' "a worker's name label"
is "$(q Deployment t-rampart-worker '.spec.selector.matchLabels["app.kubernetes.io/name"]' <<<"$out")" '"rampart-worker"' "the worker Deployment's pods"
ok "a worker is never taken for a server"

for mode in values-parsers-v1.yaml values-parsers-v1-init.yaml; do
  out="$(render -f "$CHART/$mode" --set workers.enabled=true)"
  for part in volumes initContainers 'containers[0].volumeMounts'; do
    a="$(q Deployment t-rampart "[.spec.template.spec.${part}[] | select(.name | test(\"wasm\"))]" <<<"$out")"
    b="$(q Deployment t-rampart-worker "[.spec.template.spec.${part}[] | select(.name | test(\"wasm\"))]" <<<"$out")"
    is "$b" "$a" "$mode: the parser modules of a worker ($part)"
  done
done
ok "workers have the server's parser modules"

out="$(render --set workers.enabled=true --set workers.keda.enabled=true --set workers.keda.minReplicas=0 --set workers.keda.maxReplicas=8 --set workers.parallelReports=3)"
is "$(q Deployment t-rampart-worker '.spec | has("replicas")' <<<"$out")" false "a fixed number of workers beside KEDA"
so() { q ScaledObject t-rampart-worker "$1" <<<"$out"; }
is "$(so .spec.scaleTargetRef.name)" '"t-rampart-worker"' "what KEDA scales"
is "$(so '[.spec.minReplicaCount, .spec.maxReplicaCount, .spec.fallback.replicas]')" '[0,8,1]' "least, most, and with no answer"
is "$(so '[.spec.triggers[].metadata.url] | unique')" '["http://t-rampart-ops.rampart.svc:9090/backlog"]' "where KEDA asks"
is "$(so '[.spec.triggers[].metadata | [.valueLocation, .targetValue]]')" '[["reports","3"],["other","40"]]' "what KEDA reads"
ok "KEDA"

np=(--set networkPolicy.enabled=true --set 'networkPolicy.kubeApiCidrs={10.96.0.1/32}' --set workers.enabled=true)
out="$(render "${np[@]}")"
is "$(q NetworkPolicy t-rampart-worker '[.spec.ingress[].ports[].port]' <<<"$out")" '["ops"]' "what may reach a worker"
grep -q '10.96.0.1/32' <<<"$(q NetworkPolicy t-rampart-worker .spec.egress <<<"$out")" && fail "a worker may reach the Kubernetes API"
is "$(q NetworkPolicy t-rampart-worker '.spec.egress[0:3]' <<<"$out")" "$(q NetworkPolicy t-rampart-allow '.spec.egress[0:3]' <<<"$out")" "DNS, database and object store of a worker"
grep -q '"keda"' <<<"$(q NetworkPolicy t-rampart-allow .spec.ingress <<<"$out")" && fail "KEDA may reach the ops port though it is not used"
out="$(render "${np[@]}" --set workers.keda.enabled=true)"
is "$(q NetworkPolicy t-rampart-allow '[.spec.ingress[] | select(.from[0].namespaceSelector.matchLabels["kubernetes.io/metadata.name"] == "keda") | .ports[].port]' <<<"$out")" '["ops"]' "what KEDA may reach"
out="$(render -f "$CHART/values-airgap.yaml" "${np[@]}")"
grep -qE '"port":443' <<<"$(q NetworkPolicy t-rampart-worker .spec.egress <<<"$out")" && fail "an air-gapped worker may reach the internet"
ok "network policies"

out="$(render --set workers.enabled=true --set metrics.serviceMonitor.enabled=true)"
is "$(q Service t-rampart-worker .spec.clusterIP <<<"$out")" '"None"' "the workers' Service for Prometheus"
is "$(q ServiceMonitor t-rampart '.spec.selector.matchExpressions[0].values' <<<"$out")" '["rampart","rampart-worker"]' "what Prometheus reads"
ok "metrics of the workers"

out="$(render --set autoscaling.enabled=true)"
is "$(q Deployment t-rampart '.spec | has("replicas")' <<<"$out")" false "a fixed number of servers beside the autoscaler"
is "$(q HorizontalPodAutoscaler t-rampart '[.spec.scaleTargetRef.name, .spec.minReplicas, .spec.maxReplicas, .spec.metrics[0].resource.target.averageUtilization]' <<<"$out")" '["t-rampart",2,5,70]' "the servers' autoscaler"
ok "servers by processor time"

refused() { # refused <what> <word of the reason> <helm arguments...>
  local what="$1" why="$2" said; shift 2
  if said="$(render "$@" 2>&1)"; then fail "$what accepted"; fi
  grep -qF -- "$why" <<<"$said" || fail "$what: the reason does not name $why: $said"
  ok "$what refused"
}
refused "more workers at least than at most" workers.keda.minReplicas --set workers.enabled=true --set workers.keda.enabled=true --set workers.keda.minReplicas=6
refused "more servers at least than at most" autoscaling.minReplicas --set autoscaling.enabled=true --set autoscaling.minReplicas=6
refused "KEDA without workers" workers.enabled --set workers.keda.enabled=true
refused "no server at all" minReplicas --set autoscaling.enabled=true --set autoscaling.minReplicas=0
refused "jobs longer than a job may run" stopTimeoutSeconds --set workers.stopTimeoutSeconds=1801
refused "an unknown setting" keda --set workers.keda.on=true
echo "PASS: workers"
