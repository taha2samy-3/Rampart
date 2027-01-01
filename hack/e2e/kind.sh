#!/usr/bin/env bash
# End-to-end test of the Helm chart and the operator on a throwaway kind cluster. It runs in CI.
#
# It refuses to run unless the current kubectl context is a local kind cluster, so it can never
# touch a real cluster even if someone starts it on a laptop by mistake.
#
# Required: IMAGE_REPO and IMAGE_TAG (the image already loaded into kind).
# E2E_PART: "core" is everything but the reports of the cluster, "cluster-reports" is those alone on their own installation, and
# "all" (the default) is both on one. CI runs the two parts side by side: the reports take as long as the rest together.
set -euo pipefail
# shellcheck source=hack/e2e/lib.sh
. "$(dirname "$0")/lib.sh"

: "${IMAGE_REPO:?set IMAGE_REPO}" "${IMAGE_TAG:?set IMAGE_TAG}"
PART="${E2E_PART:-all}"
case "$PART" in all|core|cluster-reports) ;; *) echo "E2E_PART is all, core or cluster-reports, not '$PART'" >&2; exit 2 ;; esac
NS=rampart-system
REL=rampart
CHART="$(cd "$(dirname "$0")/../.." && pwd)/deploy/helm/rampart"
SA="$REL"                       # the chart names the service account after the release
TEAM_NS=e2e-team
SECRET_VALUE="e2e-super-secret-token"

# --- safety guard -------------------------------------------------------------------------------
ctx="$(kubectl config current-context)"
server="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
case "$ctx" in kind-*) ;; *) echo "refusing to run on context '$ctx': this test only runs on a kind cluster" >&2; exit 2 ;; esac
case "$server" in https://127.0.0.1:*|https://localhost:*|https://\[::1\]:*) ;; *) echo "refusing to run against '$server': not a local API server" >&2; exit 2 ;; esac

db() { kubectl -n "$NS" exec "$REL-postgres-1" -c postgres -- psql -U postgres -d rampart -Atc "$1"; }
as="--as=system:serviceaccount:$NS:$SA"
log() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; }
assert_contains() { case "$1" in *"$2"*) ;; *) fail "$3: '$1' does not contain '$2'" ;; esac; }

dump() {
  echo; echo "##### diagnostics #####"
  kubectl get all,jobs,pvc,clusters.postgresql.cnpg.io -A 2>&1 | tail -60 || true
  kubectl -n "$NS" describe pods 2>&1 | tail -120 || true
  for r in "deploy/$REL" "job/$REL-migrate-1"; do
    echo "--- logs $r"
    kubectl -n "$NS" logs "$r" --all-containers --tail=80 2>&1 || true
    echo "--- previous logs $r"
    kubectl -n "$NS" logs "$r" --all-containers --previous --tail=80 2>&1 || true
  done
  echo "--- logs rampart app pod"
  kubectl -n "$NS" logs -l "app.kubernetes.io/name=rampart,app.kubernetes.io/instance=$REL,app.kubernetes.io/component!=migrate" --all-containers --tail=80 2>&1 || true
  kubectl -n "$NS" logs -l "app.kubernetes.io/name=rampart,app.kubernetes.io/instance=$REL,app.kubernetes.io/component!=migrate" --all-containers --previous --tail=80 2>&1 || true
  kubectl -n "$NS" get events --sort-by=.lastTimestamp 2>&1 | tail -40 || true
}
trap 'dump' ERR

wait_until() { # wait_until <seconds> <description> <command...>
  local t=$1 d=$2; shift 2
  for _ in $(seq 1 "$t"); do if "$@" >/dev/null 2>&1; then return 0; fi; sleep 1; done
  fail "timed out waiting for: $d"
}

helm_args=(
  --namespace "$NS" --set "image.repository=$IMAGE_REPO" --set "image.tag=$IMAGE_TAG" --set image.pullPolicy=Never
  --set database.cnpg.instances=1 --set database.cnpg.storage.size=1Gi --set seaweedfs.persistence.size=1Gi
  --set "operator.clusterIdentityProviderSecrets={e2e-cluster-oidc}"
  -f "$CHART/values-parsers-v1-init.yaml" # the published modules, for the reports of the cluster (D236)
  --set collector.enabled=true --set collector.runningImages=true --set 'collector.reports[0].group=aquasecurity.github.io' --set 'collector.reports[0].resources={vulnerabilityreports,configauditreports}'
)

log "Install the CloudNativePG operator (the chart's bundled database needs it)"
retry helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null
retry helm repo update cnpg >/dev/null
chart="$(fetch_chart cnpg/cloudnative-pg "${CNPG_CHART_VERSION:-0.30.0}")"
helm upgrade --install cnpg "$chart" --namespace cnpg-system --create-namespace --wait --timeout 5m  # pinned: operator 1.31.0 (D183)

log "Update chart dependencies"
retry helm dependency update "$CHART"

log "helm install (plain Job for migrations on install, D4)"
helm install "$REL" "$CHART" "${helm_args[@]}" --create-namespace --wait --wait-for-jobs --timeout 10m

log "Installed objects"
for crd in tenants applications scansources connectors clusterfeeds; do kubectl get crd "$crd.rampart.aspm.dev" >/dev/null || fail "CRD $crd missing"; done
kubectl -n "$NS" wait --for=condition=complete "job/$REL-migrate-1" --timeout=60s
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=120s
kubectl -n "$NS" get secret "$REL-db-app" "$REL-db-system" "$REL-session" "$REL-objectstore" >/dev/null

log "Pod hardening (non-root, read-only root filesystem, no privilege escalation)"
pod="$(kubectl -n "$NS" get pod -l "app.kubernetes.io/name=rampart,app.kubernetes.io/instance=$REL,app.kubernetes.io/component!=migrate" -o jsonpath='{.items[0].metadata.name}')"
assert_eq "$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.spec.securityContext.runAsNonRoot}')" "true" "runAsNonRoot"
assert_eq "$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.spec.containers[0].securityContext.readOnlyRootFilesystem}')" "true" "readOnlyRootFilesystem"
assert_eq "$(kubectl -n "$NS" get pod "$pod" -o jsonpath='{.spec.containers[0].securityContext.allowPrivilegeEscalation}')" "false" "allowPrivilegeEscalation"

log "HTTP surface through the Service"
kubectl -n "$NS" port-forward "svc/$REL" 18080:8080 >/tmp/pf.log 2>&1 &
pf=$!
kubectl -n "$NS" port-forward "svc/$REL-ops" 19090:9090 >/tmp/pf-ops.log 2>&1 &
pf_ops=$!; trap 'kill $pf $pf_ops 2>/dev/null || true; dump' ERR
wait_until 30 "port-forward" curl -fsS http://127.0.0.1:19090/healthz
assert_eq "$(curl -fsS http://127.0.0.1:19090/readyz)" "ready" "/readyz"
assert_contains "$(curl -fsS http://127.0.0.1:19090/metrics)" "go_goroutines" "/metrics is real"
assert_contains "$(curl -fsS http://127.0.0.1:18080/api/v1/ui-config)" '"product":"Rampart"' "ui-config"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/api/v1/findings)" "401" "findings without credentials"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H 'X-Tenant-ID: 01931f6a-0000-7000-8000-000000000001' http://127.0.0.1:18080/api/v1/findings)" "401" "a forged tenant header is not credentials"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/)" "200" "the embedded web UI is served"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:18080/mcp)" "404" "no assistant may connect unless somebody turned it on (D242)"
csp="$(curl -sI http://127.0.0.1:18080/ | tr -d '\r' | grep -i '^content-security-policy' || true)"
assert_contains "$csp" "default-src 'self'" "CSP"

log "The first administrator: the password is in a Secret, sign-in works, and it is audited (D3)"
admin_pw="$(kubectl -n "$NS" get secret "$REL-admin" -o jsonpath='{.data.password}' | base64 -d)"
[ "${#admin_pw}" -ge 20 ] || fail "the generated administrator password is too short (${#admin_pw})"
assert_eq "$(kubectl -n "$NS" get secret "$REL-admin" -o jsonpath='{.data.username}' | base64 -d)" "admin" "administrator username"
assert_contains "$(curl -fsS http://127.0.0.1:18080/api/v1/ui-config)" '"type":"password"' "ui-config offers password sign-in (no identity provider is configured)"
jar="$(mktemp)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/json' -d '{"username":"admin","password":"definitely-not-it-123"}' http://127.0.0.1:18080/auth/local/login)" "401" "a wrong password"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -c "$jar" -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$admin_pw\"}" http://127.0.0.1:18080/auth/local/login)" "204" "the generated password signs in"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H 'Content-Type: application/x-www-form-urlencoded' -d "username=admin&password=$admin_pw" http://127.0.0.1:18080/auth/local/login)" "415" "a form post (cross-site forms cannot send JSON)"
assert_contains "$(curl -fsS -b "$jar" http://127.0.0.1:18080/auth/session)" '"name":"Local administrator"' "the session belongs to the local administrator"
assert_contains "$(curl -fsS -b "$jar" http://127.0.0.1:18080/api/v1/me/permissions)" '"role":"admin"' "the local administrator is an admin"

log "The operator started in-cluster and has no errors"
logs="$(kubectl -n "$NS" logs "deploy/$REL" -c rampart --tail=500)"
assert_contains "$logs" "operator starting" "operator log"
case "$logs" in *'level=ERROR'*|*'"level":"ERROR"'*) fail "errors in the application log:\n$logs" ;; esac

log "Applying a Tenant, an Application and a ScanSource shows Ready=True (Phase 0 exit criterion)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata: {name: e2e}
spec: {displayName: "E2E", namespaces: ["$TEAM_NS"], quotas: {maxIngestsPerHour: 900}}
YAML
kubectl wait --for=condition=Ready tenant/e2e --timeout=120s
assert_eq "$(kubectl get tenant e2e -o jsonpath='{.spec.quotas.maxIngestsPerHour}')" "900" "the tenant's quota is part of the resource (D233)"
if kubectl patch tenant e2e --type merge -p '{"spec":{"quotas":{"maxIngestsPerHour":0}}}' 2>/dev/null; then fail "a quota of zero was accepted"; fi
kubectl get namespace "$TEAM_NS" >/dev/null || fail "the operator did not create the tenant namespace"
kubectl -n "$TEAM_NS" get rolebinding rampart-secret-reader >/dev/null || fail "the secret-reader binding is missing"
assert_eq "$(kubectl -n "$TEAM_NS" get rolebinding rampart-secret-reader -o jsonpath='{.roleRef.kind}/{.roleRef.name}')" "ClusterRole/$REL-tenant-secret-reader" "binding references only the reader role"

kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Application
metadata: {name: checkout, namespace: $TEAM_NS}
spec: {displayName: "Checkout", businessCriticality: critical, internetFacing: true}
---
apiVersion: v1
kind: Secret
metadata: {name: gh, namespace: $TEAM_NS}
stringData: {token: "$SECRET_VALUE"}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ScanSource
metadata: {name: github, namespace: $TEAM_NS}
spec: {scannerFamily: semgrep, secretRef: {name: gh, key: token}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: Connector
metadata: {name: e2e-webhook, namespace: $TEAM_NS}
spec:
  type: webhook
  direction: outbound
  webhook:
    url: "https://example.com/webhook"
    secretRef: {name: gh, key: token}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/checkout scansource/github connector/e2e-webhook --timeout=120s
[ -n "$(kubectl -n "$TEAM_NS" get application checkout -o jsonpath='{.status.applicationId}')" ] || fail "status.applicationId is empty"
# Written as v1alpha1, shown as v1beta1, and the other way round (D245).
assert_eq "$(kubectl -n "$TEAM_NS" get application checkout -o jsonpath='{.apiVersion}')" "rampart.aspm.dev/v1beta1" "kubectl shows the newer version"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1beta1
kind: Application
metadata: {name: written-as-beta, namespace: $TEAM_NS}
spec: {displayName: "Written as v1beta1"}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/written-as-beta --timeout=120s
assert_eq "$(kubectl -n "$TEAM_NS" get applications.v1alpha1.rampart.aspm.dev written-as-beta -o jsonpath='{.apiVersion}/{.spec.displayName}')" "rampart.aspm.dev/v1alpha1/Written as v1beta1" "the older version shows it too"

if [ "$PART" != cluster-reports ]; then

log "Everyone sees what works in the background: the queue, and every scheduled task with how it went (D261)" # with the session of the first administrator
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/api/v1/jobs)" "401" "the jobs without credentials"
jobs_state() { # what is not well: a task that never ran, failed or is late, or a kind of job that is missing
  curl -fsS -b "$jar" http://127.0.0.1:18080/api/v1/jobs | python3 -c '
import json, sys
d = json.load(sys.stdin)
want = set("deadlines acceptances exceptions dedup tickets reports analyses package_versions report_ingest cluster_reports retention compliance".split())
ran = {t["id"]: t for t in d["schedule"] if "last_ok" in t}
bad = ["%s: not run" % i for i in sorted(want - set(ran))] + ["%s: %s %s" % (i, t["state"], t.get("reason", "")) for i, t in ran.items() if i in want and (not t["last_ok"] or t["state"] == "late")]
bad += [] if [l["kind"] for l in d["lanes"]] == ["report", "analysis", "notification"] else ["lanes: %s" % d["lanes"]]
print("; ".join(bad) or "all well")'
}
for _ in $(seq 1 30); do [ "$(jobs_state)" = "all well" ] && break; sleep 3; done
assert_eq "$(jobs_state)" "all well" "the scheduled tasks of a new installation"
rm -f "$jar"

log "A ScanSource bound to an application with categories becomes Ready=True (D140)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: ScanSource
metadata: {name: checkout-sast, namespace: $TEAM_NS}
spec:
  applicationRef: {name: checkout}
  categories: [sast, secret]
  auth:
    federation:
      issuer: "https://token.actions.githubusercontent.com"
      provider: github
      boundClaims:
        repository_id: "123456789"
        repository_owner_id: "987654"
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready scansource/checkout-sast --timeout=60s

log "A federation that binds neither the repository nor the branch is refused with InvalidFederation (D151)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: ScanSource
metadata: {name: unbound-federation, namespace: $TEAM_NS}
spec:
  applicationRef: {name: checkout}
  categories: [sast]
  auth:
    federation:
      issuer: "https://token.actions.githubusercontent.com"
      boundClaims:
        repository: "acme/checkout"
YAML
wait_until 60 "InvalidFederation" bash -c "[ \"\$(kubectl -n $TEAM_NS get scansource unbound-federation -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = InvalidFederation ]"

log "A ScanSource referencing a non-existent Application gets Ready=False with ApplicationNotFound (D140)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: ScanSource
metadata: {name: missing-app-source, namespace: $TEAM_NS}
spec:
  applicationRef: {name: non-existent-app}
  categories: [sast]
YAML
wait_until 60 "ApplicationNotFound" bash -c "[ \"\$(kubectl -n $TEAM_NS get scansource missing-app-source -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = ApplicationNotFound ]"

log "An Application in a namespace no Tenant lists is not ready, and says why (D17, D20)"
kubectl create namespace orphan-ns >/dev/null
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Application
metadata: {name: lost, namespace: orphan-ns}
spec: {displayName: "Lost"}
YAML
wait_until 60 "TenantNotFound" bash -c "[ \"\$(kubectl -n orphan-ns get application lost -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = TenantNotFound ]"

log "RBAC: Secrets are readable only inside tenant namespaces (D1)"
assert_eq "$(kubectl auth can-i get secrets -n "$TEAM_NS" "$as")" "yes" "operator reads Secrets in a tenant namespace"
assert_eq "$(kubectl auth can-i get secrets -n kube-system "$as")" "no" "operator must not read kube-system Secrets"
assert_eq "$(kubectl auth can-i get secrets -n "$NS" "$as")" "no" "operator must not read its own namespace's Secrets"
assert_eq "$(kubectl auth can-i list secrets --all-namespaces "$as")" "no" "operator must not list Secrets cluster-wide"
assert_eq "$(kubectl auth can-i delete namespaces "$as")" "no" "operator must not delete namespaces"
assert_eq "$(kubectl auth can-i create clusterroles "$as")" "no" "operator must not create ClusterRoles"

log "Identity providers read their Secrets and keep them sealed (D198)"
IDP_SECRET="e2e-oidc-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
idp_dir="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=rampart-e2e-sp" \
  -keyout "$idp_dir/tls.key" -out "$idp_dir/tls.crt" >/dev/null 2>&1 || fail "openssl could not make the SP key pair"
kubectl -n "$TEAM_NS" create secret generic e2e-oidc --from-literal=client-secret="$IDP_SECRET" >/dev/null
kubectl -n "$TEAM_NS" create secret tls e2e-sp --cert="$idp_dir/tls.crt" --key="$idp_dir/tls.key" >/dev/null
kubectl -n "$NS" create secret generic e2e-cluster-oidc --from-literal=client-secret="$IDP_SECRET" >/dev/null
kubectl -n "$NS" create secret generic e2e-cluster-unlisted --from-literal=client-secret="$IDP_SECRET" >/dev/null
rm -rf "$idp_dir"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: IdentityProvider
metadata: {name: corp-oidc, namespace: $TEAM_NS}
spec:
  type: oidc
  oidc: {issuer: "https://idp.example.com", clientId: rampart, clientSecretRef: {name: e2e-oidc, key: client-secret}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: IdentityProvider
metadata: {name: corp-saml, namespace: $TEAM_NS}
spec:
  type: saml
  saml: {metadataURL: "https://idp.example.com/saml/metadata", spKeyPairRef: {name: e2e-sp}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: IdentityProvider
metadata: {name: no-secret, namespace: $TEAM_NS}
spec:
  type: oidc
  oidc: {issuer: "https://idp.example.com", clientId: rampart, clientSecretRef: {name: does-not-exist, key: client-secret}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterIdentityProvider
metadata: {name: e2e-cluster}
spec:
  type: oidc
  oidc: {issuer: "https://idp.example.com", clientId: rampart, clientSecretRef: {name: e2e-cluster-oidc, key: client-secret}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterIdentityProvider
metadata: {name: e2e-cluster-unlisted}
spec:
  type: oidc
  oidc: {issuer: "https://idp.example.com", clientId: rampart, clientSecretRef: {name: e2e-cluster-unlisted, key: client-secret}}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready identityprovider/corp-oidc identityprovider/corp-saml --timeout=120s
kubectl wait --for=condition=Ready clusteridentityprovider/e2e-cluster --timeout=120s
reason_of() { kubectl get "$@" -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}'; }
wait_until 60 "SecretNotFound for a missing Secret" bash -c "[ \"\$(kubectl -n $TEAM_NS get identityprovider no-secret -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = SecretNotFound ]"
wait_until 60 "SecretNotFound for a Secret the values do not list" bash -c "[ \"\$(kubectl get clusteridentityprovider e2e-cluster-unlisted -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = SecretNotFound ]"
assert_eq "$(reason_of -n "$TEAM_NS" identityprovider corp-oidc)" "Reconciled" "the OIDC provider's reason"
assert_eq "$(kubectl auth can-i get secret/e2e-cluster-oidc -n "$NS" "$as")" "yes" "the operator reads a Secret the values list"
assert_eq "$(kubectl auth can-i get secret/e2e-cluster-unlisted -n "$NS" "$as")" "no" "the operator must not read an unlisted Secret in its namespace"
assert_eq "$(kubectl auth can-i get "secret/$REL-session" -n "$NS" "$as")" "no" "the operator must not read the session key"
pg_idp() { kubectl -n "$NS" exec "$REL-postgres-1" -c postgres -- psql -U postgres -d rampart -Atc "$1"; }
assert_eq "$(pg_idp "select count(*) from identity_provider where name in ('corp-oidc','corp-saml','e2e-cluster') and sealed_secrets is not null")" "3" "the three ready providers are stored with sealed Secrets"
assert_eq "$(pg_idp "select count(*) from identity_provider where name in ('no-secret','e2e-cluster-unlisted')")" "0" "a provider whose Secret cannot be read is not stored"
assert_eq "$(pg_idp "select count(*) from identity_provider where position('$IDP_SECRET'::bytea in sealed_secrets) > 0 or spec::text like '%$IDP_SECRET%'")" "0" "no client secret is stored in plaintext"
assert_eq "$(pg_idp "select count(*) from identity_provider where position('PRIVATE KEY'::bytea in sealed_secrets) > 0 or spec::text like '%PRIVATE KEY%'")" "0" "no SP private key is stored in plaintext"
case "$(kubectl -n "$NS" logs "deploy/$REL" -c rampart --tail=2000)" in *"$IDP_SECRET"*) fail "the client secret is in the application log" ;; esac

log "The identity provider sends a person and switches them off (SCIM, D235)"
SCIM_TOKEN="$(openssl rand -hex 32)"
kubectl -n "$TEAM_NS" create secret generic e2e-scim --from-literal=token="$SCIM_TOKEN" --from-literal=short=too-short >/dev/null
scim() { # scim <method> <path> [body]: the status, then the answer
  curl -s -w '\n%{http_code}' -X "$1" -H "Authorization: Bearer $SCIM_TOKEN" -H 'Content-Type: application/scim+json' ${3:+-d "$3"} "http://127.0.0.1:18080/scim/v2/e2e/corp-oidc$2"
}
assert_eq "$(scim GET /Users | tail -1)" "401" "a provider without scim"
kubectl -n "$TEAM_NS" patch identityprovider corp-oidc --type merge -p '{"spec":{"provisioning":{"scim":{"tokenSecretRef":{"name":"e2e-scim","key":"short"}}}}}'
wait_until 60 "a short token is refused" bash -c "[ \"\$(kubectl -n $TEAM_NS get identityprovider corp-oidc -o jsonpath='{.status.conditions[?(@.type==\"Ready\")].reason}')\" = SCIMTokenTooShort ]"
kubectl -n "$TEAM_NS" patch identityprovider corp-oidc --type merge -p '{"spec":{"provisioning":{"scim":{"tokenSecretRef":{"name":"e2e-scim","key":"token"}}}}}'
kubectl -n "$TEAM_NS" wait --for=condition=Ready identityprovider/corp-oidc --timeout=120s
assert_contains "$(scim GET /ServiceProviderConfig)" '"patch":{"supported":true}' "the server says what it can do"
made="$(scim POST /Users '{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"userName":"e2e@example.com","externalId":"e2e-1","active":true}')"
assert_eq "$(tail -1 <<<"$made")" "201" "a person is created"
scim_id="$(head -1 <<<"$made" | grep -o '"id":"[^"]*"' | head -1 | cut -d'"' -f4)"
assert_contains "$(scim GET '/Users?filter=userName%20eq%20%22e2e@example.com%22')" "$scim_id" "the person is found by name"
off='{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}'
assert_contains "$(scim PATCH "/Users/$scim_id" "$off")" '"active":false' "the person is switched off"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer ${SCIM_TOKEN}x" http://127.0.0.1:18080/scim/v2/e2e/corp-oidc/Users)" "401" "another token"
assert_eq "$(pg_idp "select string_agg(action, ',' order by at) from audit_event where resource_id='$scim_id'")" "scim.user.create,scim.user.deactivate" "the changes were audited"
assert_eq "$(pg_idp "select count(*) from identity_provider where position('$SCIM_TOKEN'::bytea in sealed_secrets) > 0 or spec::text like '%$SCIM_TOKEN%'")" "0" "the SCIM token is not stored in plaintext"
case "$(kubectl -n "$NS" logs "deploy/$REL" -c rampart --tail=2000)" in *"$SCIM_TOKEN"*) fail "the SCIM token is in the application log" ;; esac

log "A component policy is compiled when it is applied: a misspelt field is refused and says so (D202)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: ComponentPolicy
metadata: {name: outdated, namespace: $TEAM_NS}
spec: {mode: enforce, severity: high, condition: 'component.outdated == "major" && app.criticality == "critical"'}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ComponentPolicy
metadata: {name: misspelt, namespace: $TEAM_NS}
spec: {condition: 'component.licenceGroups.size() > 0'}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready componentpolicy/outdated --timeout=120s
kubectl -n "$TEAM_NS" wait --for=condition=Ready=false componentpolicy/misspelt --timeout=120s
assert_contains "$(kubectl -n "$TEAM_NS" get componentpolicy misspelt -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')" "licenceGroups" "the refusal names the field"

log "An automation policy starts as a simulation, and one that could not run is refused with the reason (D228)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: AutomationPolicy
metadata: {name: test-code, namespace: $TEAM_NS}
spec: {condition: 'finding.file.startsWith("test/")', actions: {setState: {state: out_of_scope, note: test code}}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: AutomationPolicy
metadata: {name: misspelt, namespace: $TEAM_NS}
spec: {condition: 'finding.severty == "high"', actions: {addTags: [x]}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterAutomationPolicy
metadata: {name: e2e-kev}
spec: {condition: finding.kev, triggers: [finding.created, finding.reopened, finding.sla_breached], actions: {addTags: [kev], notify: {message: Known to be exploited}, failGate: {reason: Known to be exploited}}}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready automationpolicy/test-code --timeout=120s
kubectl wait --for=condition=Ready clusterautomationpolicy/e2e-kev --timeout=120s
kubectl -n "$TEAM_NS" wait --for=condition=Ready=false automationpolicy/misspelt --timeout=120s
assert_contains "$(kubectl -n "$TEAM_NS" get automationpolicy misspelt -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')" "severty" "the refusal names the field"
assert_eq "$(kubectl -n "$TEAM_NS" get automationpolicy test-code -o jsonpath='{.spec.mode}')" "simulate" "a policy that names no mode changes nothing"

log "A dedup policy makes one issue of what several tools report, and one that asks for what is not there is refused (D237)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: DedupPolicy
metadata: {name: one-issue, namespace: $TEAM_NS}
spec: {crossTool: {enabled: true, categories: [sca, sast]}}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterDedupPolicy
metadata: {name: e2e-one-issue}
spec: {crossTool: {enabled: true}}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready deduppolicy/one-issue --timeout=120s
kubectl wait --for=condition=Ready clusterdeduppolicy/e2e-one-issue --timeout=120s
if kubectl -n "$TEAM_NS" patch deduppolicy one-issue --type merge -p '{"spec":{"crossTool":{"categories":["secret"]}}}' 2>/dev/null; then fail "a category that no tool can be compared in was accepted"; fi

log "An exception becomes a risk acceptance, and one that cannot says why (D231)"
db "with u as (insert into app_user (id, issuer, subject, email) values (gen_random_uuid(), 'e2e', 'risk-owner', 'risk-owner@example.com') returning id)
  insert into tenant_member (tenant_id, user_id, role) select n.tenant_id, u.id, 'triager' from u, tenant_namespace n where n.namespace = '$TEAM_NS'" >/dev/null
ends=$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Exception
metadata: {name: sandbox, namespace: $TEAM_NS}
spec: {condition: 'finding.file.startsWith("sandbox/")', justification: Never deployed, owner: risk-owner@example.com, expiresAt: "$ends"}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: Exception
metadata: {name: stranger, namespace: $TEAM_NS}
spec: {condition: finding.kev, justification: Never deployed, owner: stranger@example.com, expiresAt: "$ends"}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: Exception
metadata: {name: misspelt, namespace: $TEAM_NS}
spec: {condition: 'finding.severty == "low"', justification: Never deployed, owner: risk-owner@example.com, expiresAt: "$ends"}
YAML
ready() { kubectl -n "$TEAM_NS" get exception "$1" -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}: {.status.conditions[?(@.type=="Ready")].message}'; }
kubectl -n "$TEAM_NS" wait --for=condition=Ready exception/sandbox --timeout=180s
kubectl -n "$TEAM_NS" wait --for=condition=Ready=false exception/stranger exception/misspelt --timeout=180s
assert_contains "$(ready sandbox)" "Approved: 0 findings are accepted until" "the exception is in force"
assert_contains "$(ready stranger)" "NotAccepted: the owner must be a member" "the owner is checked by the server"
assert_contains "$(ready misspelt)" "severty" "the refusal names the field"
assert_eq "$(db "select status from risk_acceptance where exception_ref = '$TEAM_NS/sandbox'")" "approved" "it is a risk acceptance"
kubectl -n "$TEAM_NS" delete exception sandbox --timeout=60s
for _ in $(seq 1 30); do [ "$(db "select status from risk_acceptance where exception_ref = '$TEAM_NS/sandbox'")" = revoked ] && break; sleep 3; done
assert_eq "$(db "select status from risk_acceptance where exception_ref = '$TEAM_NS/sandbox'")" "revoked" "deleting the resource ends it"

log "A role of the tenant's own: a binding waits for it, and an unknown permission is refused (D234)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: AccessBinding
metadata: {name: auditors, namespace: $TEAM_NS}
spec: {role: "custom:auditor", subjects: [{kind: Group, name: auditors}], scope: {tenant: true}}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready=false accessbinding/auditors --timeout=120s
binding() { kubectl -n "$TEAM_NS" get accessbinding auditors -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}'; }
assert_eq "$(binding)" "RoleNotFound" "a binding says that its role is not there"
if kubectl -n "$TEAM_NS" apply -f - 2>/dev/null <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: CustomRole
metadata: {name: auditor}
spec: {permissions: [administer]}
YAML
then fail "a role that gives administer was accepted"; fi
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: CustomRole
metadata: {name: auditor, namespace: $TEAM_NS}
spec: {displayName: Auditor, permissions: [audit.read, reports.download]}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready customrole/auditor --timeout=120s
assert_eq "$(kubectl -n "$TEAM_NS" get customrole auditor -o jsonpath='{.spec.extends}')" "viewer" "a role that names no base starts from viewer"
# The role holds at once; only the status of the binding waits for the next look (five minutes), or for a change like this one.
kubectl -n "$TEAM_NS" patch accessbinding auditors --type merge -p '{"spec":{"subjects":[{"kind":"Group","name":"auditors"},{"kind":"Group","name":"reviewers"}]}}'
kubectl -n "$TEAM_NS" wait --for=condition=Ready accessbinding/auditors --timeout=120s
assert_eq "$(binding)" "Reconciled" "the binding holds once the role is there"

log "A report on a schedule: one that comes every minute is refused (D241)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: ScheduledReport
metadata: {name: monthly, namespace: $TEAM_NS}
spec: {schedule: "0 7 1 * *", connectors: [ciso-mail]}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ScheduledReport
metadata: {name: too-often, namespace: $TEAM_NS}
spec: {schedule: "* 7 1 * *", connectors: [ciso-mail]}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready scheduledreport/monthly --timeout=120s
kubectl -n "$TEAM_NS" wait --for=condition=Ready=false scheduledreport/too-often --timeout=120s
assert_eq "$(kubectl -n "$TEAM_NS" get scheduledreport monthly -o jsonpath='{.spec.days}')" "30" "it looks back 30 days unless it says otherwise"
assert_contains "$(kubectl -n "$TEAM_NS" get scheduledreport too-often -o jsonpath='{.status.conditions[?(@.type=="Ready")].message}')" "more than once a day" "the refusal says why"
if kubectl -n "$TEAM_NS" apply -f - 2>/dev/null <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: ScheduledReport
metadata: {name: nobody}
spec: {schedule: "@weekly", connectors: []}
YAML
then fail "a report that nobody gets was accepted"; fi
for _ in $(seq 1 40); do [ "$(db "select count(*) from report_schedule where source = '$TEAM_NS/monthly'")" = 1 ] && break; sleep 3; done
assert_eq "$(db "select string_agg(source, ',') from report_schedule")" "$TEAM_NS/monthly" "the server counts from now on, and only for the one in force"

log "How long data is kept, and the units of the organisation (D244)"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: RetentionPolicy
metadata: {name: default, namespace: $TEAM_NS}
spec: {rawReportsDays: 30}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: RetentionPolicy
metadata: {name: second, namespace: $TEAM_NS}
spec: {rawReportsDays: 60}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterRetentionPolicy
metadata: {name: default}
spec: {auditDays: 400}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: HierarchyNode
metadata: {name: cards, namespace: $TEAM_NS}
spec: {parent: retail-banking}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready retentionpolicy/default --timeout=120s
kubectl wait --for=condition=Ready clusterretentionpolicy/default --timeout=120s
kubectl -n "$TEAM_NS" wait --for=condition=Ready=false retentionpolicy/second --timeout=120s
kubectl -n "$TEAM_NS" wait --for=condition=Ready=false hierarchynode/cards --timeout=120s
assert_eq "$(kubectl -n "$TEAM_NS" get hierarchynode cards -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}')" "ParentNotFound" "a node waits for its parent"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: HierarchyNode
metadata: {name: retail-banking, namespace: $TEAM_NS}
spec: {displayName: Retail banking}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready hierarchynode/retail-banking hierarchynode/cards --timeout=120s
assert_eq "$(kubectl -n "$TEAM_NS" get hierarchynode cards -o jsonpath='{.status.path}')" "retail_banking.cards" "its place in the tree"
refused() { # refused <what> <manifest>: the API server does not take it
  if kubectl apply -f - <<<"$2" 2>/dev/null; then fail "$1 was accepted"; fi
}
refused "a node that moves" "{apiVersion: rampart.aspm.dev/v1alpha1, kind: HierarchyNode, metadata: {name: cards, namespace: $TEAM_NS}, spec: {}}"
refused "an audit log of a month" "{apiVersion: rampart.aspm.dev/v1alpha1, kind: ClusterRetentionPolicy, metadata: {name: default}, spec: {auditDays: 30}}"
kubectl -n "$TEAM_NS" delete hierarchynode cards --timeout=60s
assert_eq "$(db "select managed_by from hierarchy_node where path = 'retail_banking.cards'")" "none" "a node outlives its resource"

fi # not cluster-reports

if [ "$PART" != core ]; then

log "Reports that a tool keeps in the cluster become findings, and end with their workload (D236)"
kubectl apply -f - <<YAML
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: vulnerabilityreports.aquasecurity.github.io}
spec:
  group: aquasecurity.github.io
  names: {kind: VulnerabilityReport, listKind: VulnerabilityReportList, plural: vulnerabilityreports, singular: vulnerabilityreport}
  scope: Namespaced
  versions: [{name: v1alpha1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}}]
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: scanned, namespace: $TEAM_NS, labels: {rampart.aspm.dev/application: checkout}}
spec:
  replicas: 1 # one pod, for what runs (D238)
  selector: {matchLabels: {app: scanned}}
  # Always: an image that came with the node, and was not pulled, has no digest of its registry.
  template: {metadata: {labels: {app: scanned}}, spec: {terminationGracePeriodSeconds: 1, containers: [{name: web, image: registry.k8s.io/pause:3.10, imagePullPolicy: Always}]}}
YAML
kubectl wait --for=condition=Established crd/vulnerabilityreports.aquasecurity.github.io --timeout=60s
wait_until 60 "the ReplicaSet of the workload" bash -c "[ -n \"\$(kubectl -n $TEAM_NS get rs -l app=scanned -o name)\" ]"
rs="$(kubectl -n "$TEAM_NS" get rs -l app=scanned -o jsonpath='{.items[0].metadata.name}')"
kubectl -n "$TEAM_NS" rollout status deployment/scanned --timeout=180s
kubectl apply -f - <<YAML
apiVersion: aquasecurity.github.io/v1alpha1
kind: VulnerabilityReport
metadata:
  name: replicaset-$rs-web
  namespace: $TEAM_NS
  labels: {trivy-operator.container.name: web, trivy-operator.resource.kind: ReplicaSet, trivy-operator.resource.name: $rs, trivy-operator.resource.namespace: $TEAM_NS}
  ownerReferences: [{apiVersion: apps/v1, kind: ReplicaSet, name: $rs, uid: $(kubectl -n "$TEAM_NS" get rs "$rs" -o jsonpath='{.metadata.uid}'), controller: true}]
report:
  artifact: {repository: library/nginx, tag: "1.16"}
  scanner: {name: Trivy, vendor: Aqua Security, version: 0.77.0}
  vulnerabilities:
    - {vulnerabilityID: CVE-2019-20367, resource: libbsd0, installedVersion: 0.9.1-2, fixedVersion: 0.9.1-2+deb10u1, severity: CRITICAL, target: "library/nginx:1.16"}
    - {vulnerabilityID: CVE-2018-25009, resource: libwebp6, installedVersion: 0.6.1-2, severity: CRITICAL, target: "library/nginx:1.16"}
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterScanSource
metadata: {name: e2e-reports}
spec:
  cluster: e2e
  interval: 1m
  runningImages: true
  reports: [{group: aquasecurity.github.io, version: v1alpha1, resources: [vulnerabilityreports, configauditreports], parser: trivyoperator}]
YAML
if kubectl apply -f - 2>/dev/null <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterScanSource
metadata: {name: everything}
spec: {cluster: e2e, reports: [{group: "*", version: v1, resources: [secrets], parser: trivyoperator}]}
YAML
then fail "a source that names every group was accepted"; fi
in_cluster() { db "select count(*) from finding f join asset a on a.id = f.asset_id where a.type = 'workload' and a.key = 'e2e/$TEAM_NS/Deployment/scanned' and $1"; }
for _ in $(seq 1 60); do [ "$(in_cluster "f.state = 'open'")" = 2 ] && break; sleep 3; done
if [ "$(in_cluster "f.state = 'open'")" != 2 ]; then
  kubectl get clusterscansource e2e-reports -o yaml || true
  db "select name, status from cluster_scan_source_status" || true
  db "select r.status, r.stats, r.error from ingest_run r where r.track = 'vulnerabilityreports.aquasecurity.github.io'" || true
  kubectl -n "$NS" logs "deploy/$REL" --tail=400 | grep -i 'cluster report\|collector\|ingest' | tail -40 || true
fi
assert_eq "$(in_cluster "f.state = 'open' and f.track = 'vulnerabilityreports.aquasecurity.github.io'")" "2" "the findings are about the Deployment, not its ReplicaSet"
assert_eq "$(db "select p.slug from asset a join application p on p.id = a.application_id where a.key = 'e2e/$TEAM_NS/Deployment/scanned'")" "checkout" "the label names the application"
running() { db "select $1 from running_image r left join application a on a.id = r.application_id where r.workload_key = 'e2e/$TEAM_NS/Deployment/scanned'"; }
for _ in $(seq 1 40); do [ "$(running "count(*)")" = 1 ] && break; sleep 3; done
if [ "$(running "count(*)")" != 1 ]; then
  kubectl -n "$TEAM_NS" get pods -l app=scanned -o wide || true
  db "select status from cluster_scan_source_status where name = 'e2e-reports'" || true
fi
assert_eq "$(running "r.container || ' ' || r.reference || ' ' || r.pods || ' ' || a.slug")" "web registry.k8s.io/pause:3.10 1 checkout" "what runs is known by its Deployment, and belongs to the application of the label (D238)"
case "$(running "r.digest")" in sha256:????????????????????????????????????????????????????????????????) echo "ok   the digest is the one that the node pulled" ;; *) fail "no digest of the image that runs: '$(running "r.digest")'" ;; esac
kubectl wait --for=condition=Ready clusterscansource/e2e-reports --timeout=180s
source_ready() { kubectl get clusterscansource e2e-reports -o jsonpath='{.status.conditions[?(@.type=="Ready")].reason}: {.status.conditions[?(@.type=="Ready")].message}'; }
assert_contains "$(source_ready)" "PartlyRead" "one of the two resources is not in the cluster"
assert_contains "$(source_ready)" "configauditreports.aquasecurity.github.io: NotInCluster" "the status says which"
assert_eq "$(kubectl auth can-i list vulnerabilityreports.aquasecurity.github.io --all-namespaces "$as")" "yes" "the collector lists reports"
assert_eq "$(kubectl auth can-i delete vulnerabilityreports.aquasecurity.github.io -n "$TEAM_NS" "$as")" "no" "the collector only reads"
# The report alone goes (a scanner deletes it when it expires): nothing is fixed. Then the workload goes.
kubectl -n "$TEAM_NS" get vulnerabilityreport "replicaset-$rs-web" -o json | python3 -c 'import json,sys; o=json.load(sys.stdin); [o["metadata"].pop(k,None) for k in ("resourceVersion","uid","creationTimestamp","generation","managedFields")]; print(json.dumps(o))' > /tmp/report.json
kubectl -n "$TEAM_NS" delete vulnerabilityreport "replicaset-$rs-web"
looked="$(db "select status->>'checkedAt' from cluster_scan_source_status where name = 'e2e-reports'")"
wait_until 180 "two more looks" bash -c "[ \"\$(kubectl -n $NS exec $REL-postgres-1 -c postgres -- psql -U postgres -d rampart -Atc \"select (status->>'checkedAt')::timestamptz > '$looked'::timestamptz + interval '70 seconds' from cluster_scan_source_status where name = 'e2e-reports'\")\" = t ]"
assert_eq "$(in_cluster "f.state = 'open'")" "2" "a report that is missing fixes nothing"
kubectl apply -f /tmp/report.json
kubectl -n "$TEAM_NS" delete deployment scanned --cascade=foreground --timeout=60s
for _ in $(seq 1 60); do [ "$(in_cluster "f.state = 'fixed' and f.resolution = 'deleted_asset'")" = 2 ] && break; sleep 3; done
assert_eq "$(in_cluster "f.state = 'fixed' and f.resolution = 'deleted_asset'")" "2" "the findings end with the workload, and not as fixed"
for _ in $(seq 1 40); do [ "$(running "count(*)")" = 0 ] && break; sleep 3; done
assert_eq "$(running "count(*)")" "0" "what does not run any more is forgotten"
kubectl delete clusterscansource e2e-reports --timeout=60s

fi # not core

if [ "$PART" = cluster-reports ]; then
  kill "$pf" 2>/dev/null || true
  trap - ERR
  log "OK"
  exit 0
fi

log "Database: roles, bindings and encrypted secret material"
pg() { kubectl -n "$NS" exec "$REL-postgres-1" -c postgres -- psql -U postgres -d rampart -Atc "$1"; }
assert_eq "$(pg "select count(*) from local_admin where username='admin' and password_hash like '\$argon2id\$%'")" "1" "the local administrator is stored as an argon2id hash"
assert_eq "$(pg "select string_agg(action, ',' order by at) from audit_event where action like 'local_login%'")" "local_login_failed,local_login_success" "the sign-ins were audited"
case "$(kubectl -n "$NS" logs "deploy/$REL" -c rampart --tail=1000)" in *"$admin_pw"*) fail "the administrator password is in the application log" ;; esac
assert_eq "$(pg "select rolcanlogin::text||rolbypassrls::text from pg_roles where rolname='rampart_app'")" "truefalse" "rampart_app: login, RLS enforced"
assert_eq "$(pg "select rolcanlogin::text||rolbypassrls::text from pg_roles where rolname='rampart_system'")" "truetrue" "rampart_system: login, bypass RLS"
assert_eq "$(pg "select tenant_id is not null from tenant_namespace where namespace='$TEAM_NS'")" "t" "namespace ownership recorded (D20)"
assert_eq "$(pg "select count(*) from application where slug='checkout'")" "1" "application stored"
assert_eq "$(pg "select count(*) from connector where name='e2e-webhook'")" "1" "connector stored"
assert_eq "$(pg "select count(*) from scan_source where name='checkout-sast' and application_id is not null and 'sast' = any(categories)")" "1" "checkout-sast stored with application_id and categories"
assert_eq "$(pg "select count(*) from source_trust where provider = 'github' and bound_claims->>'repository_id' = '123456789'")" "1" "source_trust recorded the provider and immutable ids (D151)"
assert_eq "$(pg "select count(*) from source_trust t join scan_source s on s.id = t.scan_source_id where s.name = 'unbound-federation'")" "0" "a refused federation stores no trust rule (D151)"
assert_eq "$(pg "select count(*) from secret_material")" "2" "two secrets synced (scansource and connector)"
assert_eq "$(pg "select count(*) from secret_material where position('$SECRET_VALUE'::bytea in encrypted_value) > 0")" "0" "no Secret is stored in plaintext"
assert_eq "$(pg "select count(*) from information_schema.tables where table_schema='river' and table_name='river_job'")" "1" "river schema"

before_session="$(kubectl -n "$NS" get secret "$REL-session" -o jsonpath='{.data.session\.key}')"
before_dbapp="$(kubectl -n "$NS" get secret "$REL-db-app" -o jsonpath='{.data.password}')"

log "helm upgrade (pre-upgrade migration hook, rolling update, optional cross-version)"
upgrade_args=("${helm_args[@]}" --set resources.requests.cpu=400m --set podDisruptionBudget.enabled=true --set podDisruptionBudget.minAvailable=1
  --set mcp.enabled=true --set server.publicUrl=http://localhost:18080)
if [ -n "${UPGRADE_TO_IMAGE_REPO:-}" ] && [ -n "${UPGRADE_TO_IMAGE_TAG:-}" ]; then
  upgrade_args+=(--set "image.repository=$UPGRADE_TO_IMAGE_REPO" --set "image.tag=$UPGRADE_TO_IMAGE_TAG")
fi
helm upgrade "$REL" "$CHART" "${upgrade_args[@]}" --wait --wait-for-jobs --timeout 10m
kubectl -n "$NS" get pdb "$REL" >/dev/null || fail "PodDisruptionBudget missing after HA upgrade"
assert_eq "$(helm -n "$NS" status "$REL" -o json | python3 -c 'import sys,json;print(json.load(sys.stdin)["info"]["status"])')" "deployed" "release status"
assert_eq "$(kubectl -n "$NS" get secret "$REL-session" -o jsonpath='{.data.session\.key}')" "$before_session" "the session key survives an upgrade (sessions stay valid)"
assert_eq "$(kubectl -n "$NS" get secret "$REL-db-app" -o jsonpath='{.data.password}')" "$before_dbapp" "the database password survives an upgrade"
kubectl wait --for=condition=Ready tenant/e2e --timeout=60s
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/checkout --timeout=60s

log "Three replicas (C4): every replica serves, one operator leads, and leadership moves when its pod goes"
helm upgrade "$REL" "$CHART" "${upgrade_args[@]}" --set replicaCount=3 --wait --wait-for-jobs --timeout 10m
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=300s
assert_eq "$(kubectl -n "$NS" get deploy "$REL" -o jsonpath='{.status.readyReplicas}')" "3" "ready replicas"
lease="$(kubectl -n "$NS" get lease -o name | grep 'rampart-operator' | head -1)"
[ -n "$lease" ] || fail "no operator Lease: leader election is off"
# Right after a rollout the Lease may still name a pod of the old ReplicaSet, until a new replica takes it.
live_holder() {
  holder="$(kubectl -n "$NS" get "$lease" -o jsonpath='{.spec.holderIdentity}')"
  [ -n "$holder" ] && kubectl -n "$NS" get pod "${holder%%_*}" -o jsonpath='{.status.phase}' 2>/dev/null | grep -qx Running
}
wait_until 120 "a running pod of this release holds the operator Lease" live_holder
leader_pod="${holder%%_*}"
kubectl -n "$NS" delete pod "$leader_pod" --wait=false
new_holder() { h="$(kubectl -n "$NS" get "$lease" -o jsonpath='{.spec.holderIdentity}')"; [ -n "$h" ] && [ "${h%%_*}" != "$leader_pod" ]; }
wait_until 120 "another replica takes the operator Lease" new_holder
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Application
metadata: {name: after-failover, namespace: $TEAM_NS}
spec: {displayName: "After failover"}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/after-failover --timeout=120s
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=300s
assert_eq "$(kubectl -n "$NS" get deploy "$REL" -o jsonpath='{.status.readyReplicas}')" "3" "ready replicas after the failover"
# A port-forward holds one pod, which may be the one deleted: start it again on the Service.
kill "$pf" "$pf_ops" 2>/dev/null || true
kubectl -n "$NS" port-forward "svc/$REL" 18080:8080 >/tmp/pf.log 2>&1 &
pf=$!
kubectl -n "$NS" port-forward "svc/$REL-ops" 19090:9090 >/tmp/pf-ops.log 2>&1 &
pf_ops=$!; trap 'kill $pf $pf_ops 2>/dev/null || true; dump' ERR
wait_until 30 "port-forward after the failover" curl -fsS http://127.0.0.1:19090/readyz

log "An AI assistant is connected by a person, reads, and is disconnected (D242)"
web=http://localhost:18080; back=http://127.0.0.1:43110/callback; verifier="$(printf 'v%.0s' $(seq 1 50))"; jar="$(mktemp)"
challenge="$(printf %s "$verifier" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')"
field() { python3 -c 'import sys,json;print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
assert_contains "$(curl -s -D - -o /dev/null -X POST "$web/mcp" | tr -d '\r')" "resource_metadata=\"$web/.well-known/oauth-protected-resource/mcp\"" "the refusal says where to ask"
assert_eq "$(curl -fsS "$web/.well-known/oauth-protected-resource/mcp" | field resource)" "$web/mcp" "the address that tokens are for"
client="$(curl -fsS -H 'Content-Type: application/json' -d "{\"client_name\":\"e2e\",\"redirect_uris\":[\"$back\"]}" "$web/oauth/register" | field client_id)"
curl -fsS -c "$jar" -H 'Content-Type: application/json' -d "{\"username\":\"admin\",\"password\":\"$admin_pw\"}" "$web/auth/local/login"
ask=(--data-urlencode response_type=code --data-urlencode "client_id=$client" --data-urlencode "redirect_uri=$back" --data-urlencode "code_challenge=$challenge" --data-urlencode code_challenge_method=S256 --data-urlencode "resource=$web/mcp")
csrf="$(curl -fsS -G -b "$jar" "${ask[@]}" "$web/oauth/authorize" | sed -n 's/.*name="csrf_token" value="\([0-9a-f]*\)".*/\1/p')"
[ -n "$csrf" ] || fail "the page that asks the person has no form"
sent="$(curl -s -o /dev/null -w '%{redirect_url}' -b "$jar" "${ask[@]}" --data-urlencode "csrf_token=$csrf" -d decision=allow "$web/oauth/authorize")"
code="$(python3 -c 'import sys,urllib.parse as u;print(u.parse_qs(u.urlsplit(sys.argv[1]).query)["code"][0])' "$sent")"
access="$(curl -fsS -d grant_type=authorization_code --data-urlencode "client_id=$client" --data-urlencode "redirect_uri=$back" -d "code_verifier=$verifier" --data-urlencode "code=$code" "$web/oauth/token" | field access_token)"
mcp() { curl -s -w '\n%{http_code}' -H "Authorization: Bearer $access" -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' -d "$1" "$web/mcp"; }
# The administrator belongs to the built-in tenant, and "checkout" to another one.
pg "insert into application (id, tenant_id, slug, name) values (gen_random_uuid(), '01931f6a-0000-7000-8000-000000000000', 'assistant-reads', 'Assistant reads')" >/dev/null
apps="$(mcp '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_applications","arguments":{}}}')"
assert_contains "$apps" "assistant-reads" "the assistant reads the applications"
case "$apps" in *checkout*) fail "the assistant reads the applications of another tenant: $apps" ;; esac
assert_contains "$(mcp '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"update_findings","arguments":{"ids":["01931f6a-0000-7000-8000-000000000001"],"note":"x"}}}')" "only read" "it was allowed to read, and not to change"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $access" "$web/api/v1/findings")" "401" "its token is for the assistant's endpoint only"
connected="$(curl -fsS -b "$jar" "$web/api/v1/assistants" | python3 -c 'import sys,json;print(json.load(sys.stdin)["items"][0]["id"])')"
csrf="$(curl -fsS -b "$jar" "$web/auth/session" | field csrfToken)"
assert_eq "$(curl -s -o /dev/null -w '%{http_code}' -X DELETE -b "$jar" -H "X-CSRF-Token: $csrf" "$web/api/v1/assistants/$connected")" "204" "disconnect"
assert_eq "$(mcp '{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}' | tail -1)" "401" "a disconnected assistant"
rm -f "$jar"

log "helm rollback (no database restore needed, doc 15)"
helm rollback "$REL" 1 --namespace "$NS" --wait --timeout 10m
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=120s
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/checkout --timeout=60s
assert_eq "$(pg "select count(*) from application where slug='checkout'")" "1" "application data intact after rollback"

log "No restarts, no crash loops"
restarts="$(kubectl -n "$NS" get pods -o jsonpath='{range .items[*]}{.status.containerStatuses[*].restartCount}{" "}{end}')"
for n in $restarts; do [ "$n" -le 1 ] || fail "a container restarted $n times: $restarts"; done

kill "$pf" 2>/dev/null || true
trap - ERR
log "OK"
