#!/usr/bin/env bash
# Render tests of the database credentials (D4, D200): the application never gets the owner's, and the migration and
# maintenance jobs get only the owner's. helm template only: no cluster.
set -euo pipefail
CHART="${CHART:-deploy/helm/rampart}"
pass=0
fail() { echo "FAIL: $*" >&2; exit 1; }
ok() { pass=$((pass + 1)); echo "ok   $*"; }
render() { helm template t "$CHART" --namespace rampart "$@"; }

# creds KIND: every Secret/key read by the pods of that kind (env, envFrom and volumes), one per line, sorted.
creds() {
  yq -o=json -I=0 "select(.kind == \"$1\")" | python3 -c '
import json, sys
out = set()
def walk(o):
    if isinstance(o, dict):
        for k, v in o.items():
            if k == "secretKeyRef": out.add(v["name"] + "/" + v["key"])
            elif k == "secretRef": out.add(v["name"] + "/*")
            elif k == "secret" and isinstance(v, dict):
                name = v.get("secretName") or v.get("name")
                out.update(name + "/" + i["key"] for i in v.get("items") or [{"key": "*"}])
            else: walk(v)
    elif isinstance(o, list):
        for i in o: walk(i)
for line in sys.stdin:
    if line.strip(): walk(json.loads(line))
print("\n".join(sorted(out)))'
}
db() { grep -E "$1" || true; }

# 1. The bundled database: three roles, three Secrets.
all="$(render)"
want=$'t-rampart-db-app/password\nt-rampart-db-system/password'
got="$(creds Deployment <<<"$all" | db '(-db-|postgres|/\*$)')"
[[ "$got" == "$want" ]] || fail "the application reads these database credentials: $got"
ok "the application reads rampart_app and rampart_system only"
for kind in Job CronJob; do
  got="$(creds "$kind" <<<"$all")"
  [[ "$got" == "t-rampart-postgres-app/password" ]] || fail "the $kind reads: $got"
done
ok "the migration and maintenance jobs read rampart_owner only"

# 2. Each generated Secret holds one role, and the passwords differ.
secret() { yq "select(.kind == \"Secret\" and .metadata.name == \"t-rampart-db-$1\") | .data.$2" <<<"$all" | base64 -d; }
[[ "$(secret app username)" == rampart_app && "$(secret system username)" == rampart_system ]] || fail "a Secret names another role"
[[ "$(secret app password | wc -c)" -eq 32 && "$(secret system password | wc -c)" -eq 32 ]] || fail "a password is not 32 characters"
[[ "$(secret app password)" != "$(secret system password)" ]] || fail "rampart_app and rampart_system share a password"
ok "one role per Secret, with its own password"

# 3. Only rampart_system bypasses row-level security, and no role is a superuser.
roles="$(yq -o=json -I=0 'select(.kind == "Cluster" and .spec.managed) | .spec.managed.roles[]' <<<"$all")"
[[ "$(yq -p=json -o=json -I=0 'select(.bypassrls == true) | .name' <<<"$roles")" == '"rampart_system"' ]] || fail "bypassrls: $roles"
grep -q '"superuser":true' <<<"$roles" && fail "a superuser role: $roles"
ok "only rampart_system bypasses row-level security"

# 4. An external database: one Secret with four addresses, and the same split by key.
all="$(render --set database.cnpg.enabled=false --set database.existingSecret=mydb)"
got="$(creds Deployment <<<"$all" | db '^mydb/')"
[[ "$got" == $'mydb/directUrl\nmydb/systemUrl\nmydb/url' ]] || fail "the application reads: $got"
for kind in Job CronJob; do
  got="$(creds "$kind" <<<"$all")"
  [[ "$got" == mydb/migrateUrl ]] || fail "the $kind reads: $got"
done
grep -q 'name: t-rampart-db-' <<<"$all" && fail "role Secrets rendered for an external database"
ok "an external database keeps the split"

# 5. No database Secret named, no chart.
if out="$(render --set database.cnpg.enabled=false 2>&1)"; then fail "rendered without database.existingSecret"; fi
grep -q 'database.existingSecret is required' <<<"$out" || fail "refused for another reason: $out"
ok "an external database without its Secret fails"

echo "$pass checks passed"
