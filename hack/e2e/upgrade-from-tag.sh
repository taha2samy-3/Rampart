#!/usr/bin/env bash
# Upgrade and rollback across releases (docs/09 Phase 4, docs/56 C3, D179), on a throwaway kind cluster. It runs in CI.
#
# 1. Install the chart and image of the last release tag (OLD_CHART, OLD_IMAGE_*), and give it data.
# 2. Apply this commit's CRDs (Helm does not upgrade crds/), then helm upgrade to this commit's chart and image:
#    the migration hook runs, the data is still there, the resources are still Ready.
# 3. helm rollback to the release: the old binary runs on the newer schema (expand-only migrations, D124) and still
#    reconciles.
#
# It refuses to run unless the current kubectl context is a local kind cluster.
set -euo pipefail
# shellcheck source=hack/e2e/lib.sh
. "$(dirname "$0")/lib.sh"

: "${OLD_CHART:?path to the chart of the release}" "${OLD_IMAGE_REPO:?}" "${OLD_IMAGE_TAG:?}" "${IMAGE_REPO:?}" "${IMAGE_TAG:?}"
NS=rampart-system
REL=rampart
TEAM_NS=upgrade-team
CHART=deploy/helm/rampart

# --- safety guard -------------------------------------------------------------------------------
ctx="$(kubectl config current-context)"
server="$(kubectl config view --minify -o jsonpath='{.clusters[0].cluster.server}')"
case "$ctx" in kind-*) ;; *) echo "refusing to run on context '$ctx': this test only runs on a kind cluster" >&2; exit 2 ;; esac
case "$server" in https://127.0.0.1:*|https://localhost:*|https://\[::1\]:*) ;; *) echo "refusing to run against '$server': not a local API server" >&2; exit 2 ;; esac

log() { printf '\n=== %s\n' "$*"; }
fail() { echo "FAIL: $*" >&2; exit 1; }
assert_eq() { [ "$1" = "$2" ] || fail "$3: got '$1', want '$2'"; }

pg() { kubectl -n "$NS" exec "$REL-postgres-1" -c postgres -- psql -U postgres -d rampart -Atc "$1"; }

dump() {
  echo; echo "##### diagnostics #####"
  kubectl get all,jobs -A 2>&1 | tail -60 || true
  kubectl -n "$NS" describe pods 2>&1 | tail -120 || true
  kubectl -n "$NS" logs -l "app.kubernetes.io/instance=$REL" --all-containers --tail=120 2>&1 || true
  # A pod held in an init container: the selector above stops at the main container that has not started.
  for p in $(kubectl -n "$NS" get pods -l "app.kubernetes.io/instance=$REL" -o name 2>/dev/null); do
    for c in $(kubectl -n "$NS" get "$p" -o jsonpath='{.spec.initContainers[*].name}' 2>/dev/null); do
      echo "--- $p init container $c"
      kubectl -n "$NS" logs "$p" -c "$c" --tail=60 2>&1 || true
      kubectl -n "$NS" logs "$p" -c "$c" --previous --tail=60 2>&1 || true
    done
  done
  echo "--- migrate job"
  kubectl -n "$NS" logs "job/$REL-migrate-1" --tail=60 2>&1 || true
  echo "--- database roles and schema version"
  pg "select rolname, rolcanlogin, rolbypassrls from pg_roles where rolname like 'rampart%'" 2>&1 || true
  pg "select max(version_id) from goose_db_version where is_applied" 2>&1 || true
  pg "select grantee, privilege_type from information_schema.role_table_grants where table_name='goose_db_version'" 2>&1 || true
  kubectl -n "$NS" get events --sort-by=.lastTimestamp 2>&1 | tail -40 || true
}
trap 'dump' ERR


common=(--namespace "$NS" --set image.pullPolicy=Never
  --set database.cnpg.instances=1 --set database.cnpg.storage.size=1Gi --set seaweedfs.persistence.size=1Gi)

# The release runs on the CloudNativePG it was released with. v0.3.26 pinned none and so took the newest chart of
# 2026-11-23, 0.29.2 (operator 1.30.2). It cannot start on operator 1.31: that version creates the database without
# CONNECT for PUBLIC, and the grant to the runtime roles came after the release. So the order is the one an operator
# of a real cluster follows: the release on its own CloudNativePG, then CloudNativePG upgraded, then Rampart.
log "Install the CloudNativePG operator the release was released with"
retry helm repo add cnpg https://cloudnative-pg.github.io/charts >/dev/null
chart="$(fetch_chart cnpg/cloudnative-pg "${OLD_CNPG_CHART_VERSION:-0.29.2}")"
helm upgrade --install cnpg "$chart" --namespace cnpg-system --create-namespace --wait --timeout 5m

log "Install the release ($OLD_IMAGE_TAG) from its own chart"
retry helm dependency update "$OLD_CHART" >/dev/null
helm install "$REL" "$OLD_CHART" "${common[@]}" --set "image.repository=$OLD_IMAGE_REPO" --set "image.tag=$OLD_IMAGE_TAG" \
  --create-namespace --wait --wait-for-jobs --timeout 10m
old_version="$(pg "select max(version_id) from goose_db_version where is_applied")"
echo "schema version of the release: $old_version"

log "Data made by the release"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Tenant
metadata: {name: upgrade}
spec: {displayName: "Upgrade", namespaces: ["$TEAM_NS"]}
YAML
kubectl wait --for=condition=Ready tenant/upgrade --timeout=180s
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1alpha1
kind: Application
metadata: {name: payments, namespace: $TEAM_NS}
spec: {displayName: "Payments", businessCriticality: high}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/payments --timeout=180s
app_id="$(pg "select id from application where slug='payments'")"
[ -n "$app_id" ] || fail "the release did not store the application"
before_session="$(kubectl -n "$NS" get secret "$REL-session" -o jsonpath='{.data.session\.key}')"

log "Upgrade CloudNativePG to the version this commit pins; the release keeps running on it"
chart="$(fetch_chart cnpg/cloudnative-pg "${CNPG_CHART_VERSION:-0.30.0}")"
helm upgrade cnpg "$chart" --namespace cnpg-system --wait --timeout 5m  # pinned: operator 1.31.0 (D183)
# The new operator replaces the instance's Pod some time after it starts, and until then the cluster still says Ready from before.
# The Pod is the new one when its bootstrap container has the operator's image (CloudNativePG decides it so, cluster_upgrade.go).
operator_image="$(kubectl -n cnpg-system get deploy -l app.kubernetes.io/name=cloudnative-pg -o jsonpath='{.items[0].spec.template.spec.containers[0].image}')"
[ -n "$operator_image" ] || fail "the image of the CloudNativePG operator was not found"
replaced() {
  [ "$(kubectl -n "$NS" get pod "$REL-postgres-1" -o jsonpath='{.spec.initContainers[?(@.name=="bootstrap-controller")].image}' 2>/dev/null)" = "$operator_image" ] \
    && kubectl -n "$NS" wait --for=condition=Ready "pod/$REL-postgres-1" --timeout=2s >/dev/null 2>&1 \
    && [ "$(pg "select 1" 2>/dev/null)" = 1 ]
}
for _ in $(seq 1 150); do replaced && break; sleep 2; done
replaced || fail "the database did not move to $operator_image"
kubectl -n "$NS" wait --for=condition=Ready "clusters.postgresql.cnpg.io/$REL-postgres" --timeout=300s
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=300s
assert_eq "$(pg "select id from application where slug='payments'")" "$app_id" "the release still reads its data on the upgraded CloudNativePG"

log "Upgrade: this commit's CRDs, then its chart and image"
kubectl apply --server-side --force-conflicts -f deploy/rampart-crds.yaml
retry helm dependency update "$CHART" >/dev/null
helm upgrade "$REL" "$CHART" "${common[@]}" --set "image.repository=$IMAGE_REPO" --set "image.tag=$IMAGE_TAG" \
  --wait --wait-for-jobs --timeout 10m
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=300s
want_version="$(grep -oE 'CurrentExpectedSchemaVersion int64 = [0-9]+' internal/store/migrate.go | grep -oE '[0-9]+$')"
assert_eq "$(pg "select max(version_id) from goose_db_version where is_applied")" "$want_version" "schema version after the upgrade"
assert_eq "$(pg "select id from application where slug='payments'")" "$app_id" "the application keeps its id"
assert_eq "$(kubectl -n "$NS" get secret "$REL-session" -o jsonpath='{.data.session\.key}')" "$before_session" "sessions stay valid across the upgrade"
kubectl wait --for=condition=Ready tenant/upgrade --timeout=120s
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/payments --timeout=120s
# What the release stored is there as v1beta1, and an object written as v1beta1 outlives the rollback below (D245).
assert_eq "$(kubectl -n "$TEAM_NS" get applications.v1beta1.rampart.aspm.dev payments -o jsonpath='{.spec.displayName}')" "Payments" "an object of the release, as v1beta1"
kubectl apply -f - <<YAML
apiVersion: rampart.aspm.dev/v1beta1
kind: Application
metadata: {name: made-after-upgrade, namespace: $TEAM_NS}
spec: {displayName: "Made after the upgrade", team: "platform"}
YAML
kubectl -n "$TEAM_NS" wait --for=condition=Ready application/made-after-upgrade --timeout=120s

log "Rollback to the release: the old binary on the newer schema"
helm rollback "$REL" 1 --namespace "$NS" --wait --timeout 10m
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=300s
assert_eq "$(kubectl -n "$NS" get deploy "$REL" -o jsonpath='{.spec.template.spec.containers[0].image}')" "$OLD_IMAGE_REPO:$OLD_IMAGE_TAG" "image after the rollback"
assert_eq "$(pg "select max(version_id) from goose_db_version where is_applied")" "$want_version" "the schema is not rolled back (expand-only, D124)"
kubectl -n "$TEAM_NS" patch application payments --type merge -p '{"spec":{"businessCriticality":"critical"}}'
wait_crit() { [ "$(pg "select business_criticality from application where slug='payments'")" = "critical" ]; }
for _ in $(seq 1 120); do wait_crit && break; sleep 1; done
wait_crit || fail "the release's operator did not reconcile after the rollback"
assert_eq "$(pg "select count(*) from application where slug in ('payments','made-after-upgrade')")" "2" "data kept through the rollback"

# The database goes back to the image of the release too, and a server that starts while it restarts ends and is started again. That is no
# crash loop. So the database settles first, and from then on nothing may restart.
log "No crash loops once the database is back"
want_image="$(kubectl -n "$NS" get "clusters.postgresql.cnpg.io/$REL-postgres" -o jsonpath='{.spec.imageName}')"
settled() {
  [ "$(kubectl -n "$NS" get pod "$REL-postgres-1" -o jsonpath='{.spec.containers[?(@.name=="postgres")].image}' 2>/dev/null)" = "$want_image" ] \
    && [ "$(kubectl -n "$NS" get "clusters.postgresql.cnpg.io/$REL-postgres" -o jsonpath='{.status.phase}')" = "Cluster in healthy state" ] \
    && [ "$(pg "select 1" 2>/dev/null)" = 1 ]
}
for _ in $(seq 1 150); do settled && break; sleep 2; done
settled || fail "the database did not settle on $want_image"
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=300s
kubectl -n "$NS" rollout status "statefulset/$REL-objectstore" --timeout=120s
restarts() { kubectl -n "$NS" get pods -l "app.kubernetes.io/instance=$REL" -o jsonpath='{range .items[*]}{.metadata.name}={.status.containerStatuses[*].restartCount}{"\n"}{end}'; }
before="$(restarts)"
echo "$before"
sleep 60
after="$(restarts)"
if [ "$after" != "$before" ]; then
  kubectl -n "$NS" logs -l "app.kubernetes.io/name=rampart" --all-containers --previous --tail=60 2>&1 || true
  fail "restarted although the database is there:"$'\n'"$after"
fi
kubectl -n "$NS" rollout status "deploy/$REL" --timeout=10s

trap - ERR
log "OK: $OLD_IMAGE_TAG (schema $old_version) -> this commit (schema $want_version) -> rollback"
