# 16 — Implementation decisions (normative)

This document closes the gaps found by the design review ([17-design-review.md](17-design-review.md)). It is **normative**: where an older sentence elsewhere disagrees, this document wins. Each section says which review item it closes.

## D1. Who talks to the Kubernetes API (closes B1, M8)

| Target | Kubernetes API access |
|---|---|
| `operator` | Reads and writes Rampart CRs and their status. Reads Secrets referenced by CRs. Creates tenant namespaces, per-tenant Roles, `Job`/`CronJob` for `ScheduledScan`. Watches reports in managed clusters |
| `ingest-gateway` | Only `tokenreviews.authentication.k8s.io: create`, and only when ServiceAccount authentication is enabled |
| every other target | None. `automountServiceAccountToken: false` |

Consequences:

- **The gateway never creates `ReportIngest` objects.** An API upload produces only `upload` and `ingest_run` rows. `ReportIngest` is a user-facing, GitOps resource for "ingest this object that is already in storage". This also removes the risk of thousands of CRs per day in etcd.
- Visibility of API uploads in `kubectl` comes from `ScanSource.status` counters and `rampart ingests list`.
- **Secrets**: the operator is the only reader of Kubernetes Secrets. It copies referenced secret material into the `secret_material` table, envelope-encrypted (AES-256-GCM, one data key per tenant, wrapped by a KMS key or a mounted master key), with a content hash and the Secret `resourceVersion`. `notify`, `sync` and `query-api` decrypt from that table. A Secret change triggers reconcile and a new row version; consumers pick it up through the config change notification. This replaces the earlier statements "never copied into Postgres" (02 §5, 07 §3) and "operator-issued short-lived handle".
- Operator RBAC (explicit): cluster-wide `get/list/watch` on Rampart CRDs and `namespaces`; `create/patch` on `namespaces` (tenant reconcile); `update/patch` on Rampart `*/status` and finalizers; `get/list/watch` on `secrets` through a per-tenant Role it creates in each tenant namespace; `create/delete` on `roles`/`rolebindings` limited by an aggregated ClusterRole it is allowed to grant; `create/delete` on `jobs`/`cronjobs` in tenant namespaces only when the `ScheduledScan` module is enabled; `create` on `events`; `leases` in its own namespace.

## D2. Ingest run ownership and job identity (closes B2, M5, M14, M15)

- `POST /ingest/v1/uploads` inserts `upload` (status `created`) with the full context and options.
- `POST /ingest/v1/uploads/{id}/complete` in one transaction: sets `upload.status = completed`, inserts `ingest_run` (status `queued`), inserts River job `ParseJob{ingest_run_id}` with `UniqueOpts{ByArgs}`. It returns `ingestRunId`.
- For a user-created `ReportIngest` CR the operator performs the same three inserts, with `ingest_run.crd_uid` set (unique). It never enqueues for a CR whose uid already has an `ingest_run`.
- The parser owns every later change to `ingest_run` (status, stats, error, timestamps).
- One status enum everywhere: `queued | parsing | merging | enriching | scoring | completed | completed_with_errors | failed | stale`. `completed` means merged, enriched **and scored**, so the CI gate never evaluates a risk band that is still being computed. `ReportIngest.status.phase` is the same value capitalised (`Queued`, `Parsing`, …). The CI gate waits for `completed`, `completed_with_errors`, `failed` or `stale`.
- One stats shape: `{parsed, created, updated, untouched, reactivated, closed, skipped_min_severity, record_errors}`.
- Batch size is **5 000 staged rows per transaction** (one number; supersedes "1000" in 02 §3).
- A failed run keeps the findings its committed batches created; it never closes anything.
- `Idempotency-Key`: unique per tenant for 7 days. Same key with an identical request body returns the original response; with a different body returns `409` with problem type `idempotency-key-reused`.
- `first_seen` and `last_seen` use `context.scanFinished` when supplied and not in the future, otherwise the ingest time.

## D3. Running without Kubernetes (closes B3)

- The reconcile logic is a library, `internal/config/apply`, that turns a Rampart resource (the CRD YAML shape) into config rows. The operator calls it from reconcilers. The CLI calls it from `rampart apply -f <file|dir>`.
- `-target=all` starts the operator only when in-cluster config or `--kubeconfig` is present (`--operator=auto|on|off`).
- Docker Compose mounts `/etc/rampart/resources/*.yaml`; the `all` target applies them at boot and re-applies on file change. The quick-start ships a default tenant, one `ScanSource` and default policies.
- Status in file mode is stored in Postgres and shown by `rampart get <kind>`.
- **First administrator and break-glass** (built, see D33 and doc 14 section 11): on first boot, if `auth.bootstrapAdmin.passwordFile` is set, a `local_admin` row is created (argon2id) from that password, or from a generated one written to the file. Local login is refused once an identity provider is configured, unless `auth.bootstrapAdmin.keepEnabled=true`. Every use is audited.

## D4. Database roles, RLS, migrations (closes B4, M7)

| Role | Used by | Rights |
|---|---|---|
| `rampart_owner` | `rampart migrate` only | owns all objects; DDL |
| `rampart_app` | gateway, parser, enrich, policy, notify, sync, query-api | DML on tenant tables through RLS; read on global tables; no ownership |
| `rampart_system` | operator, scheduler, feed sync, cross-tenant maintenance | `BYPASSRLS`; DML on config and global tables; used only by code paths that either write global data or fan out one job per tenant |
| `rampart_ro` | query-api against replicas | `SELECT` through RLS |

- RLS policy text on every tenant table: `using (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid) with check (same)`. An unset tenant yields zero rows instead of an error.
- Every tenant-scoped transaction starts with `select set_config('app.tenant_id', $1, true)`. A store-level test fails the build if a query runs on `rampart_app` without it.
- Tables without RLS: global intelligence tables, `tenant`, `river.*`, `ingest_staging`. River job arguments carry `tenant_id`; the worker sets the tenant before touching data.
- Cross-tenant work (for example "KEV added, re-score") is done as: `rampart_system` selects affected `(tenant_id, finding_id)` pairs from an index-only query and enqueues per-tenant jobs. It never mutates tenant rows itself.
- Credentials come from the CNPG-generated application Secret (or external DSNs): `database.url` (pooled, PgBouncer transaction mode) and `database.directUrl` (direct to the primary).
- **`LISTEN/NOTIFY` needs the direct URL.** River's notifier and the config-change listener use `database.directUrl`; request handlers use the pooled URL. With no direct URL, River runs in poll-only mode and config is re-read every 15 s.
- Migrations: `rampart migrate up` runs goose migrations and River's own migrations. In Helm it is a plain Job on install (not a hook, so it can wait for the bundled CNPG cluster) and a `pre-upgrade` hook on upgrade. Every target has an init container `rampart migrate wait` that blocks until the schema version is at least the one the binary expects. `-target=all` auto-migrates by default (`database.autoMigrate`).
- Partitions (`finding_event`, `audit_event`, `trend_daily`) are created three months ahead by the scheduler's `maintenance` job; the first set is created by the migration. Built as `rampart maintenance` and the retention loop of the all-in-one target (D53); `trend_daily` does not exist (D43).

## D5. Identifiers (closes B5)

UUIDv7 values are generated in Go (`github.com/google/uuid`, `NewV7`). No database default. PostgreSQL 16 remains the minimum.

## D6. Configuration reference (closes B6, M3)

Environment prefix `RAMPART_`, nested keys joined with `_`. File `/etc/rampart/config.yaml`. Flags override env, env overrides file.

| Key | Default | Meaning |
|---|---|---|
| `target` | `all` | comma list of `all`, `ingest-gateway`, `query-api`, `web-ui`, `operator`, `collector`, `worker`; another name is refused (D243) |
| `server.http.addr` | `:8080` | API, ingest, UI |
| `server.ops.addr` | `:9090` | `/metrics`, `/healthz`, `/readyz` (separate port, never exposed through the Gateway) |
| `server.publicUrl` | — | external base URL for links, redirects, cookies |
| `server.drainDelay` | `0` (the chart sets `5s`) | how long the server goes on answering after the stop signal (D217) |
| `jobs.stopTimeout` | `10s` (`300s` in a worker of the chart) | how long running jobs may finish after the stop signal (D243) |
| `jobs.parallelReports` | `20` (`5` in a worker of the chart) | how many reports one process reads at once (D243) |
| `database.url` / `database.directUrl` / `database.readUrl` | — | pooled, direct, replica (all as `rampart_app` / `rampart_ro`) |
| `database.migrateUrl` | — | `rampart_owner`; used only by migrations (D30) |
| `database.systemUrl` | — | `rampart_system`; tenant bootstrap, feed sync, maintenance (D30) |
| `database.autoMigrate` | `true` for `all` | |
| `objectStorage.endpoint`, `.externalEndpoint`, `.region`, `.bucketRaw`, `.bucketExports`, `.accessKeyFile`, `.secretKeyFile`, `.usePathStyle` | — | `externalEndpoint` is the address CI can reach for presigned URLs |
| `ingest.maxReportBytes` | `536870912` | default per-upload cap |
| `ingest.batchRows` | `5000` | |
| `auth.oidc.issuer`, `.clientId`, `.clientSecretFile`, `.scopes`, `.groupsClaim` | — | static IdP for Phase 1 and for file mode |
| `auth.session.keyFile` | — | 32-byte key for cookie and envelope encryption (or `kms.keyUri`) |
| `auth.bootstrapAdmin.passwordFile` | — | the first administrator's password (generated into it when missing). Setting it enables the account |
| `auth.bootstrapAdmin.username` / `.tenant` | `admin` / `default` | |
| `auth.bootstrapAdmin.keepEnabled` | `false` | keep password sign-in on next to single sign-on |
| `auth.bootstrapAdminTokenFile` | — | Phase 1: file the first admin API token is written to (0600). Never logged (D30) |
| `feeds.nvd.url`, `feeds.osv.url`, `feeds.epss.url`, `feeds.kev.url`, `feeds.cwe.url`, `feeds.<x>.schedule` | public endpoints | overridden by a `ClusterFeedMirror` when one exists |
| `feeds.egress` | `allow` | `deny` blocks every non-mirror call |
| `eventBus.type` | `river` | `river` or `nats` |
| `cache.valkeyUrl` | — | optional |
| `telemetry.otlpEndpoint`, `log.level`, `log.format` | —, `info`, `json` | |
| `operator.mode` | `auto` | `auto`, `on`, `off` |
| `retention.enabled`, `.interval` | `true`, `6h` | the retention sweep (D53) |
| `retention.occurrencesDays`, `.rawReportsDays`, `.secretReportsDays`, `.resolvedFindingsDays`, `.eventsDays`, `.auditDays`, `.runResultsDays` | 180, 90, 7, 730, 730, 2555, 30 | days; 0 keeps for ever; minimums in D53 |
| `retention.sboms.keepPerTrack`, `.maxAgeDays` | 50, 400 | SBOMs per asset and track, and their age; 0 switches a bound off; the newest of a track is never removed (D159) |
| `connectors.ssrfAllowlist.cidrs`, `.hosts`, `.allowInternalHttp` | — | private ranges and internal hosts connectors may reach (D69); never metadata, loopback or link-local |
| `connectors.ssrfAllowlist.tenants`, `.connectorTypes` | — | required when the allowlist grants anything: tenant ids or `*`, connector types or `*` (D77) |
| `server.trustedProxies` | — | CIDRs of the reverse proxies whose `X-Forwarded-For` is believed (D84) |
| `feeds.nvdUrl`, `feeds.nvdApiKeyFile`, `feeds.nvdDisabled` | NVD CVE API 2.0, —, `false` | the NVD sync (D86); a `ClusterFeedMirror` overrides the URL |

Helm values skeleton: `mode`, `image`, `config` (the tree above), `bundled.postgres.enabled`, `bundled.seaweedfs.enabled`, `bundled.valkey.enabled`, `bundled.nats.enabled`, `ingress|gateway`, `targets.<name>.{replicas,resources,autoscaling}`, `keda.enabled`, `networkPolicy.enabled`, `serviceMonitor.enabled`.

Feed sync ownership: the **scheduler enqueues** feed jobs; the **enrich** target executes them.

## D7. Decisions gating the Phase 0 scaffold (closes B7)

These are baked into module paths, CRD groups, labels and token prefixes, so they must be confirmed before scaffolding. Proposed values, used throughout these documents:

| Decision | Proposed |
|---|---|
| Product name | Rampart |
| API group | `rampart.aspm.dev` |
| Go module | `github.com/<org>/rampart` |
| License | Apache-2.0 |
| Minimum Kubernetes | 1.30 |
| Minimum PostgreSQL | 16 |

## D8. Identity model for tenants (closes part of B14)

- A person is one global `app_user` identified by `(issuer, subject)`. Membership in tenants is `tenant_member(tenant_id, user_id, status)`.
- A session has one active tenant. `POST /auth/tenant` switches it and rotates the session id. The UI tenant switcher lists `GET /api/v1/me/tenants`.
- Canonical login endpoint is `GET /auth/login?tenant=<slug>&return_to=<path>`. `/login` and `/t/<tenant>/login` are SPA routes that redirect to it.
- **Phase 1 scope**: one OIDC provider from static config (`auth.oidc.*`), built-in roles `viewer`, `triager`, `admin` bound at tenant scope in the `role_binding` table, API tokens with scopes. `IdentityProvider` and `AccessBinding` CRDs, scoped bindings and the remaining roles arrive in Phase 2.
- **CLI login**: Phase 1 is `rampart login --token`. From Phase 2, Rampart itself is the device-authorization server: `POST /auth/device/code`, the user approves in the browser with their SSO session, the CLI polls `POST /auth/device/token` and receives a user-bound API token stored in the OS keychain. This works with any IdP.

## D9. Presigned uploads (closes B15)

- `objectStorage.externalEndpoint` is the host placed in presigned URLs. With the bundled object store (SeaweedFS) the chart exposes it through its own route (`/s3` path or a dedicated hostname).
- The client declares `sizeBytes` at `POST /uploads`. The gateway rejects sizes above the tenant limit and signs `Content-Length` into the presigned PUT, so a different size fails at the storage layer.
- The parser verifies size and SHA-256 while streaming and fails the run on mismatch before any merge.
- Object key: `tenants/<tenant_id>/uploads/<yyyy>/<mm>/<dd>/<upload_id>`. Presigned URLs expire after 15 minutes.

## D10. Assets, versions and tracks (closes B11 image problem, B12)

**An asset is the long-lived thing; a version is one build of it.**

| Asset type | `key` | Version (`asset_version.version`) |
|---|---|---|
| `repository` | normalized clone URL | commit SHA |
| `image` | `registry/repository` (no tag, no digest) | `sha256:` digest (tags kept as attributes) |
| `workload` | `cluster/namespace/kind/name` | pod template hash |
| `url` | `scheme://host:port` + path prefix | — |
| `sbom_project` | `dtrack://<connector>/<project name>` | DT project version |
| `package`, `host`, `cloud_resource`, `pipeline` | as in 03 §1 | — |

`asset_version(tenant_id, asset_id, version, attributes, first_seen, last_seen)`.

**Track.** Findings on an asset are kept per *track*, a named line of versions: for repositories the branch (`main`, `release/1.x`), for images and workloads the environment (`prod`, `staging`) or, if none is given, `default`. The track comes from `ScanSource.mapping.trackFrom` (default: `context.environment`, else `context.branch` when it is a tracked ref, else `default`).

**Tracked and ephemeral runs.** A `ScanSource` lists `trackedRefs` (default: the repository default branch and `release/*`). A run whose branch is not tracked (pull requests, feature branches) is **ephemeral**: it is parsed, fingerprinted and compared with the baseline track (which one: D225) to produce the CI gate result (new, existing, fixed), and its results are stored for 30 days in `ingest_run_result`. It does not create, update or close findings in the inventory. This removes branch churn entirely.

**Resolution order for a run** (first match wins, per finding when a report spans several targets):

1. Primary asset type from the finding category and context:

| Category | Context has | Asset type |
|---|---|---|
| sast, secret, iac, license | `repository` | `repository` |
| sca | `imageDigest` or report target is an image | `image` |
| sca | otherwise `repository` | `repository` |
| container | image reference in report or context | `image` |
| dast | target URL | `url` |
| cspm | resource id | `cloud_resource` |
| compliance (Kubernetes) | resource key | `workload` |

2. Asset lookup by `(tenant, type, key)`; created if missing.
3. Application: (a) the asset's existing `application_id`; (b) `Application.selectors` matching the asset key; (c) `ScanSource.mapping.applicationFrom` (a CEL expression that must return an application slug); (d) `ScanSource.defaultApplication`; (e) the tenant's built-in **Unassigned** application. `finding.application_id` is therefore never null.
4. `service` and `environment` come from selectors, then from `context.service` / `context.environment`.

A report with several targets (for example Trivy scanning three images) yields one `ingest_run` and several rows in `ingest_run_scope`, one per `(asset, track)`.

**Shared assets.** `asset.application_id` is nullable. `package` assets and shared base images belong to no application; they are linked by `asset_edge`. A finding always attaches to the consuming primary asset (the image or repository that was scanned), never to the shared package asset.

**Canonical upload context** (one schema for 03, 04, 05, 11): `repository`, `branch`, `commit`, `imageRef`, `imageDigest`, `environment`, `service`, `version`, `buildId`, `pipelineUrl`, `scanStarted`, `scanFinished`, `tags[]`.

## D11. Fingerprint specification (closes B11)

- Computed in `internal/normalize`, inside the parser target, after normalization. Parsers only map; `normalize` derives `snippet_hash`, `secret_hash`, `image_repository`, `manifest_path`, `resource_address`, `normalized_url` from `RawFinding.Location` and `Evidence`.
- Serialization: `finding_key = SHA-256( "v1" US family US scope_key US f1 US f2 … )` where `US` is byte `0x1F`. Each field is UTF-8, NFC-normalized, trimmed; identifiers, hosts and paths are case-folded only where the table says so. A missing field is the empty string.
- `scope_key = tenant_id US asset_id US track` for `scope: asset` (default); `tenant_id US application_id` for `scope: application`; `tenant_id` for `scope: tenant`. The version (digest, commit) is never part of the key.
- Default fields (compiled-in `DedupPolicy`, overridable by CRD):

| Class | Fields, in order | Fallback when the discriminating field is empty |
|---|---|---|
| SAST | `rule_id`, `file_path`, first non-empty of (`logical_location`, `snippet_hash`, tool `primaryLocationLineHash`) | `start_line` (marks the finding `weak_fingerprint`) |
| SCA | `canonical_vuln_id`, `purl_base`, `manifest_path` (repository assets only) | `component_name` when no purl |
| Secret | `rule_id`, `file_path`, `secret_hash` | `start_line` |
| IaC | `rule_id`, `file_path`, `resource_address` | `start_line` |
| Config / compliance | `control_id` or `rule_id`, `resource_key` | — |
| DAST | `rule_id`, `normalized_url`, `method`, `param` | — |
| License | `purl_base`, `license_id` | — |

- If every field after `family` is empty, `finding_key` is the hash of the canonical JSON of the raw record and the finding is flagged `weak_fingerprint`. Weak fingerprints are counted in run stats and shown in the UI.
- `canonical_vuln_id` at parse time uses only the identifiers in the record and the alias table as it exists: prefer a CVE, else the smallest GHSA, else the first identifier. When enrichment later links an identifier to a CVE, a `RekeyJob` computes the new key; if a finding with the new key exists the two are merged (older `first_seen` wins, events kept), otherwise the key is updated. `finding_key_alias(old_key → finding_id)` keeps old keys resolvable for one retention period so triage memory and VEX still match.
- `scanner_family` for SARIF input comes from a table keyed by lower-cased `tool.driver.name`: `semgrep`, `codeql`, `trivy`, `grype`, `gitleaks`, `checkov`, `bandit`, `nuclei`, `snyk`, `zap`, `kics`, `dependency-check`, `osv-scanner`, `scorecard`, `hadolint`. Unknown drivers get `sarif:<driver-name>`. There is no bare `sarif` family.
- Field names are fixed as: `rule_id`, `file_path`, `logical_location`, `snippet_hash`, `canonical_vuln_id`, `purl_base`, `manifest_path`, `image_repository`, `secret_hash`, `resource_address`, `resource_key`, `control_id`, `normalized_url`, `method`, `param`, `license_id`. (`purl_no_version`, `uri`, `function` in older examples are aliases to be removed.)
- Go types to define in Phase 0: `Location` (struct with optional `Code`, `Package`, `Web`, `Resource`, `Image` parts), `ParseContext` (upload context + source options + limits), `Hint` (filename, content type, declared format), `VEXStatement`, `CVSSVector`.

## D12. Occurrences (closes M4 and inconsistency 23, 24)

An **occurrence is the current evidence of one finding from one source at one concrete location**, not a per-run log.

- Unique key: `(tenant_id, finding_id, scan_source_id, occurrence_key)` where `occurrence_key = SHA-256(tool_record_id)` when the tool gives a stable id, else the hash of the full location including line and version.
- Columns: `first_seen`, `last_seen`, `last_ingest_run_id`, `seen_count`, `present` (bool), `asset_version`, `tool_severity`, `cvss_vectors`, `location`, `normalized`, `raw`.
- Each run upserts: seen → `present = true`, `last_seen`, `seen_count + 1`, `raw` replaced. Not seen in a run of the same scope → `present = false`.
- Occurrences with `present = false` are deleted after `RetentionPolicy.occurrencesDays`. The table is not time-partitioned.
- `finding.occurrence_count` = number of occurrences with `present = true`. Counters are always recomputed from rows, never incremented, so a retried batch cannot double-count.
- History ("which run saw this") lives in `finding_event` and `ingest_run` stats, which are partitioned by time.
- `finding_source` is removed; `occurrence.present` replaces it.

## D13. Merge and reimport-close (closes B9, B10)

**Scope of a run.** `close_scope = (tenant_id, scan_source_id, scanner_family, asset_id, track)`. One `ingest_run_scope` row per scope touched by the run.

**Locking.** Before merging a scope, the parser takes `pg_advisory_xact_lock(hashtextextended(close_scope_text, 0))` in each batch transaction, and a session-level advisory lock for the whole run. Two runs on the same scope are therefore serialised; runs on different scopes proceed in parallel.

**Ordering.** Each scope stores `last_applied_scan_finished`. A run whose `scanFinished` is older is marked `stale`: stored, visible, not merged, nothing closed.

**Staging.** `ingest_staging` is an unlogged table without RLS, written only by `COPY` from the parser, keyed by `(ingest_run_id, seq)`. Rows are deleted when the run ends (never truncated). `COPY` is used only for this table, because PostgreSQL does not support `COPY FROM` on tables with row-level security; tenant tables are written with `INSERT … SELECT`.

**Per batch** (one transaction, ≤ 5 000 staged rows):

```sql
with batch as (                       -- one representative row per finding_key
  select distinct on (finding_key) *
  from ingest_staging
  where ingest_run_id = $run and seq between $lo and $hi
  order by finding_key, severity_rank desc, seq
),
existing as (
  select f.id, f.finding_key, f.state, f.content_hash, f.severity_override_reason
  from finding f join batch b on b.finding_key = f.finding_key
  where f.tenant_id = $tenant
  for update of f
),
ins as (
  insert into finding (id, tenant_id, finding_key, …, state, first_seen, last_seen, content_hash, version)
  select b.new_id, $tenant, b.finding_key, …, b.initial_state, b.seen_at, b.seen_at, b.content_hash, 1
  from batch b
  where not exists (select 1 from existing e where e.finding_key = b.finding_key)
  on conflict (tenant_id, finding_key) do nothing
  returning id, finding_key
),
upd as (
  update finding f set
    last_seen     = greatest(f.last_seen, b.seen_at),
    location      = b.location,
    tool_severity = b.tool_severity,
    title         = case when $merge = 'keep' then f.title       else b.title end,
    description   = case when $merge = 'keep' then f.description else b.description end,
    severity      = case when $merge = 'keep' or e.severity_override_reason is not null then f.severity else b.severity end,
    cvss_vector   = coalesce(b.cvss_vector, f.cvss_vector),
    content_hash  = b.content_hash,
    state         = case when e.state = 'fixed' and not $do_not_reactivate then 'open' else f.state end,
    resolution    = case when e.state = 'fixed' and not $do_not_reactivate then null   else f.resolution end,
    resolved_at   = case when e.state = 'fixed' and not $do_not_reactivate then null   else f.resolved_at end,
    reopened_count= f.reopened_count + (e.state = 'fixed' and not $do_not_reactivate)::int,
    version       = f.version + 1,
    updated_at    = now()
  from batch b join existing e on e.finding_key = b.finding_key
  where f.id = e.id
  returning f.id, f.finding_key, e.state as old_state, f.state as new_state,
            (e.content_hash is distinct from b.content_hash) as changed
)
select 'created' as outcome, id, finding_key from ins
union all
select case when old_state = 'fixed' and new_state = 'open' then 'reactivated'
            when changed then 'updated' else 'untouched' end, id, finding_key from upd;
```

Notes:
- `existing` captures the pre-update state, so reactivation is detected on PostgreSQL 16 without `RETURNING old`.
- `content_hash` is SHA-256 over the fields a rescan may legitimately change: title, description, tool severity, CVSS vectors, fixed version, location without line and column. It defines "updated".
- Two staged rows with the same `finding_key` in one batch are collapsed by `distinct on`; all of them still become occurrences.
- `fieldMerge` has two values: `scanner` (default; the scanner's text and severity replace stored ones unless an analyst overrode severity) and `keep` (stored text and severity win; only `last_seen`, location and occurrences change). The value `merge` is dropped.
- After the statement, in the same transaction: upsert occurrences (`INSERT … SELECT … ON CONFLICT … DO UPDATE`), insert `finding_event` rows for `created`, `reactivated`, `updated`, set `search` and promoted columns, restart SLA for reactivated rows when the policy says so, and enqueue enrich and policy jobs keyed by run.
- A lost insert race (`on conflict do nothing` returns no row) cannot happen inside one scope because of the lock; across scopes keys differ by construction.

**Close step** (once per scope, after the last batch, only if the run has status `completed`, i.e. zero record errors):

```sql
-- 1. occurrences of this scope not seen in this run
update occurrence o set present = false
where o.tenant_id = $tenant and o.scan_source_id = $source and o.scanner_family = $family
  and o.asset_id = $asset and o.track = $track
  and o.present and o.last_ingest_run_id <> $run;

-- 2. findings with no present occurrence left, in an active state
update finding f set state = 'fixed', resolution = 'fixed', resolved_at = now(), version = version + 1
where f.tenant_id = $tenant and f.asset_id = $asset and f.track = $track
  and f.state in ('open','under_investigation','affected')
  and not exists (select 1 from occurrence o where o.finding_id = f.id and o.present)
returning f.id;       -- → finding_event 'closed_by_rescan', stats.closed
```

Rules:
- A finding reported by two sources stays open until **both** stop reporting it.
- Findings in `not_affected`, `risk_accepted`, `out_of_scope`, `duplicate` keep their state; only their occurrences flip to `present = false`, which the UI shows as "no longer detected".
- `minimumSeverity`: a staged record below the threshold does not create a finding, but if the finding already exists its occurrence is refreshed, so it is not closed by absence.
- `closeOldFindings = false`: step 2 is skipped; step 1 still runs.
- `closeScope: application` widens step 1 and 2 from one asset to all assets of the application for that source and family. (Refused since D224.)
- A run with `record_errors > 0` ends as `completed_with_errors` and skips the close step.

## D14. Phase 1 read path and risk (closes M1, M2)

- The explorer reads the `finding` table directly; it **is** the denormalized read model (`finding_view` does not exist). `application_summary`, `hierarchy_rollup`, `trend_daily`, `control_status` are the aggregate read models, added in Phase 2.
- In Phase 1 the parser sets `severity` and a provisional `risk_score` from the built-in base table (critical 600 … info 10) plus KEV and EPSS points when the vulnerability row already has them. The `policy` target takes over scoring in Phase 2 with the same formula.
- `vulnerability` rows: the merge inserts a stub (`id`, `aliases` from the record) when a finding references an unknown identifier. Phase 1 alias and metadata sources are OSV (bulk dumps), KEV and EPSS; NVD is added in Phase 2. `vulnerability.id` never changes; if a stub `GHSA-…` later maps to a CVE, a new CVE row is created, `vulnerability_alias` points both to the CVE row, and findings are re-pointed by the `RekeyJob`.

## D15. Parsing libraries and streaming (closes M6)

- SARIF, Trivy, Grype, Semgrep and generic JSON use a hand-written `encoding/json` token walk over the results array, with our own struct types for single elements. (This said `go-sarif` supplies them; it was never used, D54.)
- CycloneDX and SPDX documents are decoded whole with our own structs over `encoding/json` and `encoding/xml` (not `cyclonedx-go` / `tools-golang`, D54), under a size cap and a parser memory limit. SBOMs are bounded by component count, so this is acceptable.
- Every parser has a decompression and nesting-depth limit and a fuzz test.

## D16. Query grammar, cursors, sorting (closes B13)

```
query   = term { SP term } ;
term    = [ "-" ] ( field ":" values | text ) ;
values  = value { "," value } ;                  (* OR within a field *)
value   = bare | quoted | range | wildcard ;
range   = ( ">" | ">=" | "<" | "<=" ) ( number | duration | date ) ;
wildcard= bare "*" ;                              (* prefix match only *)
quoted  = '"' { any char, \" escaped } '"' ;
text    = bare | quoted ;                         (* full-text search *)
duration= number ( "h" | "d" | "w" ) ;
```

Terms are ANDed. `-` negates a term. No parentheses and no cross-field OR in v1.

Phase 1 fields and their columns: `state`, `severity`, `risk` (band), `score` (range), `category`, `scanner`, `rule`, `cve` (vulnerability id or alias, prefix wildcard), `cwe`, `app` (slug), `asset` (key prefix), `assettype`, `env`, `track`, `path` (file path prefix), `purl` (purl_base prefix), `tag`, `owner`, `kev` (bool), `fix` (bool), `sla` (`breached`, `due:<duration>`), `age` (range on `first_seen`), `seen` (range on `last_seen`), `source`, `run`.

- The parser lives in Go (`internal/query/grammar`). The SPA has its own TypeScript implementation; both run the same shared test vectors (`grammar_cases.json`), which keeps their behaviour identical.
- SQL is built by a small internal builder with positional arguments (no string interpolation of values). `sqlc` is used for static queries only.
- Sort keys in Phase 1: `-score` (default), `score`, `-seen`, `-age`, `age`, `severity`. The orders by score and by age are read from an index; `-seen`, `seen` and `severity` are not (D219).
- Cursor: base64url of `{sort key values, id}` plus an HMAC; opaque to clients; invalid after a sort or filter change.

## D17. Small decisions (closes M9–M13, nits)

- A namespaced CR in a namespace that has no `Tenant` gets `Ready=False`, reason `TenantNotFound`.
- Hierarchy path labels are slugs: lower-case, `[a-z0-9_]`, other characters replaced by `_`, to satisfy `ltree`.
- `scheduler` belongs to the `write` composite. (`mcp` was to be its own Deployment; it is a route of `query-api`, D242.)
- River retry policy: 25 attempts with exponential backoff for transient errors (network, 5xx, lock timeout); permanent errors (unparseable report, hash mismatch, unknown format) fail immediately with a typed code on `ingest_run.error`.
- Problem type catalogue (prefix `https://rampart.aspm.dev/problems/`): `validation`, `unauthorized`, `forbidden`, `not-found`, `conflict-version`, `idempotency-key-reused`, `rate-limited`, `quota-exceeded`, `payload-too-large`, `unsupported-format`, `upstream-unavailable`, `internal`.
- Fixtures live in `internal/parsers/<name>/testdata/<tool-version>/`. `hack/fixtures` holds only large load-test inputs.
- Test requirements: a cross-tenant leak test runs every list and get endpoint as tenant A against tenant B data; a seed generator (`hack/seed`) builds the 5M-finding benchmark database; the ingestion benchmark and its 60 s target were withdrawn after measurement (D35).
- Report generation moves to `POST /api/v1/report-jobs` so it no longer collides with `POST /ingest/v1/reports`.
- Event names are `rampart.<entity>.<verb>` everywhere, for example `rampart.finding.sla_breaching`.
- Enum spelling: CRD fields use camelCase (`apiPull`, `azureBoards`); database and API values use snake_case (`api_pull`, `azure_boards`); the mapping is mechanical.
- Category enum: `sast`, `sca`, `secret`, `iac`, `container`, `dast`, `cspm`, `compliance`, `license`, `supply_chain`.
- SAML is implemented in-process with `crewjam/saml`. Dex or Keycloak are only for LDAP and non-OIDC social logins.
- The SLA matrix axis is **risk band × application business criticality**.
- `ClusterFeedMirror` is the only feed-mirror kind. GHSA data comes through OSV.
- API tokens have an optional `scan_source_id` column that restricts an ingest token to one source.
- Arabic ships in Phase 4; English only before that. RTL-safe CSS (logical properties) is required from Phase 1 so the later locale is not a rewrite.

## D18. Detection and disposition are separate (closes architecture finding 5)

A finding carries two independent facts:

| Field | Values | Set by |
|---|---|---|
| `detection` | `present`, `absent` | derived: `present` when any occurrence has `present = true` |
| `state` (disposition) | `open`, `under_investigation`, `affected`, `not_affected`, `risk_accepted`, `out_of_scope`, `duplicate`, `fixed` | people, policies, upstream triage, and the close step |

Rules that follow:
- The close step moves only active dispositions to `fixed`. For `risk_accepted`, `not_affected`, `out_of_scope` and `duplicate`, `detection` becomes `absent` and the UI shows "no longer detected".
- **Risk-acceptance expiry on an absent finding resolves it** (`fixed`, `resolution = fixed`) instead of reopening it. Expiry on a present finding returns it to the disposition it had before acceptance (stored in `previous_state`), not always to `open`.
- Reactivation (`fixed` → active because the scanner reports it again) also restores `previous_state`.
- A `not_affected` decision on a code finding stores the `content_hash` it was made against. If the code at that location changes (`content_hash` differs), the finding is flagged for re-review and listed under "decisions to re-check"; it is not silently trusted forever.
- `verified` is removed. "Confirmed" is the `affected` state.
- An upstream state of "resolved" (for example Dependency-Track `RESOLVED`) while the component is still listed maps to `not_affected` with a note, never to `fixed`, so it cannot oscillate with reactivation.

## D19. Global tables are written only by feed sync (closes finding 7)

- `vulnerability`, `vulnerability_alias`, `weakness`, `taxonomy`, `taxon`, `taxon_mapping` and `rule` are written only by `rampart_system` feed jobs from official sources.
- Rule metadata found in tenant reports goes to a tenant-scoped `rule_local(tenant_id, scanner_family, rule_id, …)`. The UI prefers the global rule when one exists and shows the local one otherwise.
- An identifier unknown to the feeds creates a row in tenant-scoped `vulnerability_local`. Aliases asserted by a tenant's report or by Dependency-Track are stored in `vulnerability_alias_local` and affect only that tenant.
- This replaces "the merge inserts a stub" in D14: the stub is tenant-local.
- A tenant can therefore never change another tenant's severity, taxonomy mapping, alias graph or SLA.

## D20. Tenant boundary in the control plane (closes findings 9, 23)

- A `Tenant` (cluster-scoped, platform-admin only) lists the namespaces it owns: `spec.namespaces: [payments, checkout]`. The binding comes only from that list. The namespace label is informational and never trusted.
- Config identity is `(tenant, kind, namespace, name)`. Teams inside one tenant can therefore have their own namespaces with ordinary Kubernetes RBAC between them, and still share hierarchy, dedup and roll-ups. A namespace may set a default hierarchy node.
- `ReportIngest.spec.object` must point inside the tenant's own prefix (`tenants/<tenant_id>/…`) in the configured raw bucket. The reconciler rejects anything else with `Ready=False`, reason `ObjectOutsideTenant`.
- Watching the **local** cluster or any cluster with operator credentials is only possible through the cluster-scoped `ClusterScanSource`, which a platform admin creates and which names the target tenant per namespace selector. A namespaced `ScanSource` of type `kubernetes` must supply its own kubeconfig Secret.
- Creating an `AccessBinding` in a tenant namespace is equivalent to tenant administration. This is documented, and the Helm chart ships a narrower ClusterRole for team members that excludes `accessbindings`, `identityproviders` and `connectors`.
- The CRD kind `Application` keeps its name; it is addressed as `applications.rampart.aspm.dev` with short name `rapp` to avoid confusion with Argo CD's `Application`.

## D21. Config rows, deletion, status volume (closes finding 14)

- Config rows are keyed by `(tenant_id, kind, namespace, name)`; the CR uid is an attribute. Re-applying CRs from Git after a restore re-attaches to the same rows and ids.
- A UI-created object and a CR with the same `(kind, name)` in a tenant conflict: the CR gets `Ready=False`, reason `NameTakenByUI`, until one is renamed or the UI object is "adopted" (an explicit action).
- Deleting a CR:

| Kind | On delete |
|---|---|
| `Application`, `HierarchyNode` | The row is kept and marked `managed_by = none` (orphaned, editable in the UI). Findings are untouched. `spec.deletionPolicy: Archive` instead archives the application and closes its findings with `resolution = deleted_asset` |
| `ScanSource`, `Connector`, `IdentityProvider` | Disabled, tokens and webhooks revoked (finalizer), history kept |
| Policies, `Exception` | Removed; findings they affected are re-evaluated |
| `Tenant` | Refused while data exists unless `spec.deletionPolicy: Purge` |

- Status is throttled to one write per object per 5 minutes (immediately only on condition changes). Rolling counters (`ingests24h`, `logins24h`, `evaluations24h`) are **not** written to status; they are Prometheus metrics. Status keeps conditions, ids, `lastIngest`, and open-finding counts by band.
- The operator needs egress to connector, Dependency-Track and IdP endpoints for validation probes; the NetworkPolicy table in 15 §5 gains that row. KEDA needs no database role: it asks the ops port (D243).
- Watching reports in managed clusters moves out of the operator into a separate `collector` target (it has an S3 path, content-hash dedup and a per-subject debounce, and it produces ordinary ingest runs). It is deferred to after v1.0. (Built in D236, which looks at intervals and does not watch.)

## D22. Ingest credentials and CI federation (closes finding 11)

- The tenant is part of the request: ingest endpoints are `/ingest/v1/t/{tenant}/…`, and the federated token audience is `rampart:<public-host>:<tenant>`. A token is only matched against that tenant's trust rules.
- Trust rules match immutable identifiers (`repository_id`, `repository_owner_id`, GitLab `project_id`, `namespace_id`), with names allowed only as an additional display check.
- The CI token is exchanged once (`POST /ingest/v1/t/{tenant}/token`) for a 15-minute Rampart ingest token bound to the source and the derived context. Replays of the original token after exchange are rejected by `jti`.
- **Clients may tighten, never loosen.** `minimumSeverity` can only be raised above the source's value for *creating* findings and never affects closing (D13). `closeOldFindings` and `doNotReactivate` are source settings; a request can only turn closing off.
- Closing happens only for tracked refs (D10).
- **Mass-close guard**: if a run would close more than `ingestionPolicy.maxClosePercent` (default 50%) of a scope's open findings and more than 20 findings, the close step is held, the run ends as `completed_with_errors` with reason `close_held`, and a maintainer confirms or discards it.
- ServiceAccount tokens are verified against the issuing cluster's OIDC discovery and JWKS (registered per `ClusterScanSource`), so the gateway needs no Kubernetes API access at all. This supersedes the TokenReview line in D1.

## D23. Dependency-Track: scope for v1 and corrections (closes findings 12, 13)

- **v1 ships flows B and C with triage mode `import` only.** SBOM forwarding (A) and write-back (D) follow after v1.0.
- The webhook secret is never written to status. `status.webhookURL` shows the URL without the secret; the secret lives in a Secret created by the operator (`<source>-webhook`). When the DT publisher supports custom headers the secret is sent as a header instead of in the path.
- Debounce is trailing-edge with a dirty flag: an event during a running sync schedules exactly one more sync afterwards.
- A project sync triggered by `BOM_PROCESSED` waits until DT reports analysis settled for that project (processing token finished and the project's metrics `lastOccurrence` is newer than the BOM import); otherwise it retries with backoff. A run that sees components changed but **zero** vulnerabilities where the previous run had some is subject to the mass-close guard (D22).
- An SBOM upload that is forwarded records a `linked_run` on the SBOM ingest run; the CI gate waits for both the SBOM run and the linked Dependency-Track sync run.
- An imported upstream decision that needs approval is stored as a pending upstream decision on the finding (one per finding, replaced not duplicated) and is not pushed back in any mode until it is approved or rejected.
- When write-back ships, change detection uses a per `(finding, matrix)` sync record with the last pushed and last pulled hash, compares human-actor events only, and round-trips `risk_accepted` through a marker in `analysisDetails`. One Rampart finding may map to several DT analyses; the push fans out to all of them and a disagreement on pull is shown as a conflict for a human to settle.
- The DefectDojo-compatible shim is mounted at `/compat/defectdojo/api/v2` (not `/api/v2`), does not auto-create applications unless the source opts in, scopes engagement aliases to the token, and stays in the post-v1.0 list.

## D24. Cross-tool correlation is non-destructive and deferred (closes finding 6)

- v1 keeps one finding per `(scanner_family, fingerprint)`. Findings are never merged into each other across tools.
- A `correlation_key` (for SCA: `canonical_vuln_id`, `purl_base`, asset, track) is stored and indexed. Findings that share it form a **correlation group** used for display ("also reported by Grype"), for one ticket per group, and for counting unique issues. Triage on one member can be applied to the group as an explicit bulk action.
- Statements elsewhere about "one Finding with two Occurrences from different tools" and `source_count` describe the later, optional merge and do not apply to v1.

## D25. Events and automation (closes finding 18)

- The pipeline emits **one event per run and per scope**, carrying the run id and the outcome sets (created, reactivated, updated, closed) as id ranges, not one job per finding. Consumers process sets.
- Aggregate read models are recomputed per application from source rows after a run; they are never incremented.
- Outbound per-finding webhooks and notifications are produced by the `notify` target from those sets, with digesting above a threshold (more than 20 findings in one run produce one summary message).
- Policy actions carry a causation id; a chain stops at depth 3 and at any repeated `(policy, finding)` pair.
- A side effect (ticket, notification) is reserved in `action_ledger(tenant, policy, finding, action)` in the same transaction that decides it, so a retried or repeated event cannot create a second ticket.
- CEL errors: a missing field evaluates the condition to `false` and is counted in the policy's status. For `failGate` policies an evaluation error fails the gate (fail closed) and says so in the reasons.
- Per-tenant fairness is implemented by us, not assumed from River: each tenant has a concurrency cap per queue, enforced by a semaphore table checked at job start (jobs over the cap snooze).

## D26. CI gate semantics (closes finding 24)

- The pipeline declares what it will upload: `rampart gate --expect semgrep,trivy,sbom` (or `POST …/builds` then `…/builds/{id}/seal`). The gate waits for those runs, plus linked Dependency-Track runs, to reach a final status.
- "New" means present in this run and absent from the baseline track (D10). "Fixed" is the reverse.
- The gate endpoint lives on `query-api` (`POST /api/v1/gate`), because it is a read over scored findings; `rampart gate` calls it.
- On timeout the gate returns `pass: false`, reason `timeout`, unless the source sets `gate.onTimeout: pass`.

## D27. Identity corrections (closes finding 20)

- `login.emailDomains` on a tenant `IdentityProvider` takes effect only after a platform admin approves the domain claim (`status.domains[].approved`).
- `AccessBinding` subjects are qualified by identity provider: `{kind: User, idp: okta, subject: 00u1…}` or `{kind: Group, idp: okta, name: payments-devs}`. Email-only subjects are accepted only when the tenant has exactly one IdP with verified email.
- A `ClusterIdentityProvider` lists the tenants allowed to use it; just-in-time provisioning into other tenants is refused.
- Platform roles are bound with the cluster-scoped `ClusterAccessBinding`.
- Refresh-token re-validation takes a per-session advisory lock so only one replica refreshes. SAML sessions are not re-validated; they rely on the absolute lifetime and SCIM.
- Revocation: sessions and tokens are checked against Postgres at most 30 seconds stale (cache TTL), and a revocation publishes a notification that evicts the cache entry on every replica at once. "Immediately" in 14 means "within 30 seconds, normally under one".
- An inbound ticket transition mapped to `risk_accepted` or `not_affected` creates a **request** that follows the approval workflow; it never sets the state directly.
- `query-api` is the API for the UI and automation and therefore serves both queries and commands. The rule in 02 and ADR 0004 is restated as: `query-api` never parses reports and `ingest-gateway` never serves UI data. Reads that follow a write in the same session go to the primary; other reads may use a replica.

## D28. Performance claims restated (closes findings 16, 17, 19)

- One query SLO: **p95 under 500 ms at the API for a supported filter and sort combination on 5 million findings**; p99 under 1 s.
- Supported combinations are a published matrix; each row has an index. Filters outside the matrix work but carry no latency promise.
- `kev`, `epss_bucket`, `fix_available`, `hierarchy_path`, `environment_kind` and `owner_team_id` are denormalized onto `finding` and indexed with `tenant_id` first (using `btree_gin` for array columns). A partial index set covers active states.
- Facet counts are exact up to 10 000 matches and shown as "10k+" above that; counts for the unfiltered view come from roll-ups.
- Time-dependent risk factors are not stored in the score. "Open longer than 90 days" is evaluated at query time as a filter and badge, so nothing needs a nightly mass re-score. EPSS changes re-score a finding only when the vulnerability crosses a band boundary defined in the policy.
- Ingestion target: **withdrawn** (D35). It was "100 000 new SARIF results in under 60 s, rescan in under 20 s"; it was measured and not reached (about 130 s for 100 000 on a laptop), and no throughput figure is promised.
- With D12, a rescan with no changes writes one `UPDATE` per occurrence (`last_seen`, run id) and no new rows, so storage grows with change, not with scan frequency. `raw` evidence larger than 8 KiB is stored in object storage and referenced.
- The `search` vector is maintained asynchronously by the policy target, not in the merge transaction.

## D29. Scope of the first release (closes finding 25)

Adopted cuts for the MVP and v1.0; the roadmap in [09-roadmap.md](09-roadmap.md) reflects them.

| Area | MVP / v1.0 | Later |
|---|---|---|
| Tenancy | Schema, RLS and API are multi-tenant from day one; the product runs with one tenant by default | Tenant self-service, quotas, MSSP |
| CRDs | `Tenant`, `Application`, `ScanSource`, `Connector`, `SLAPolicy`, `RiskPolicy`, `IdentityProvider`, `AccessBinding`, `ReportIngest` | `Policy` (CEL automation), `Exception`, `DedupPolicy`, `RetentionPolicy`, `HierarchyNode`, `ScheduledScan`, `ClusterScanSource`. `ClusterFeedMirror` and `IntegrationPackage` (mappings, declarative connectors, WebAssembly parsers) are inside v1.0; see [19](19-integration-sdk.md) |
| Deployment | monolithic and simple-scalable | distributed with KEDA, NATS, Valkey, MCP |
| Dedup | per-tool fingerprints, correlation groups for display | merge across tools, re-key tooling UI |
| Automation | built-in rules: auto-close by rescan, SLA, one gate rule, ticket on critical | generic CEL action engine with simulate |
| Dependency-Track | pull, webhook trigger, triage import, FPF file | SBOM forwarding, write-back, policy violations, shim |
| Kubernetes report watching | none | `collector` target |
| Identity | OIDC, API tokens, CI federation, built-in roles | SAML, SCIM, custom roles |
| Other | — | SSVC, posture-score formula tuning, scheduled PDF reports |

## D30. Corrections found while implementing Phases 0 and 1

These were found by running the code against PostgreSQL and the HTTP API. Each closes a gap between an earlier section and what can actually work.

- **Roles carry no secrets in SQL (D4).** The migration only creates the four roles as `NOLOGIN` when missing. Passwords and `LOGIN` come from the platform (CNPG managed roles, Helm, `deploy/compose/initdb`). `rampart_app` and `rampart_ro` cannot write `tenant`, `vulnerability`, `vulnerability_alias` or `rule` (D19); tenants are written by `rampart_system`.
- **Migrations use their own connection.** `database.migrateUrl` (`rampart_owner`) is used only for `AutoMigrate` and, since D53, for partition maintenance in the same process; `database.directUrl` remains the application's direct connection for `LISTEN/NOTIFY`. A configured database that cannot be reached is a startup error, never a silent fall back to the in-memory store.
- **The token names its tenant (D8, D4).** Wire format `rpt_<tenant-uuid-hex>_<secret>`. The lookup runs under that tenant's RLS context, so `api_token` keeps the strict policy (an unset tenant sees zero rows). The record must carry the same tenant. The hash is SHA-256; the secret is never stored.
- **No secret in logs.** With a database, the bootstrap admin token goes to `auth.bootstrapAdminTokenFile` once. It is logged only on the in-memory store.
- **One transaction per merge batch (D13).** `Store.InTenantTx` runs the batch under `pg_advisory_xact_lock(hashtextextended(scope))`; the finding upsert, occurrence upsert, counter recompute and `finding_event` rows commit or roll back together. The close step is decided before any write; a held close (D22) changes nothing.
- **Close scope is per scanner (D13).** Records are grouped by `scanner_family` (the tool, not the parser). A report with no findings has no tool to read, so the `scanner` request parameter names it; without it the scope is the parser id and a clean rescan closes nothing. Parsers should later emit run metadata so this parameter is not needed.
- **D22 thresholds.** The guard holds a close that would close more than 50% of the scope's open findings **and** more than 20.
- **Upload context decides the asset (D10).** `repository`, `branch`, `commit`, `imageRef`, `imageDigest`, `environment`, `service`, `version`, `scanFinished` come from the request. A file name is never an asset key. `first_seen`/`last_seen` use `scanFinished` when valid and not in the future (D2). Ephemeral is decided by the branch (PR refs and untracked branches), not by the track name, so `staging` is a normal track.
- **Scan sources are configuration (D3, D10).** An upload names a source by id or name; empty means the tenant's built-in `default` source, created on first use. Any other unknown source is `404 not-found`.
- **Event partitions.** `finding_event` and `audit_event` get a default partition so a row outside the pre-created ranges cannot fail the pipeline; the scheduler's maintenance job still creates monthly partitions ahead of time.
- **PgBouncer.** The pgx pool uses `QueryExecModeCacheDescribe`: no server-side prepared statements, as required by transaction pooling.

## D31. Bundled object storage is SeaweedFS, not MinIO

- MinIO's community edition is in maintenance mode and no longer ships maintained images, so it is not a base to build on. The application only needs the S3 API (D9, doc 15), so the bundled default is **SeaweedFS** (Apache-2.0; one `weed` binary with an S3 gateway), pinned to a version tag. Any other S3 API (AWS S3, GCS interop, Ceph RGW, Garage) is configured through `objectStorage.endpoint` with the bundled store switched off.
- Checked against SeaweedFS 4.53 with the exact calls the gateway needs: bucket creation; a SigV4 presigned `PUT` with `Content-Length` signed in (a body of a different size is rejected with 403, D9); a tampered presigned URL is rejected; object round trip with matching SHA-256; bucket lifecycle rules (retention, doc 15).
- Credentials: the object store itself reads `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` from its environment. The application reads the same two keys from files (D34), never from its environment.
- Helm: `seaweedfs.enabled` (default true) deploys a standalone StatefulSet running as a non-root user; its keys are generated once and kept across upgrades. Compose: the `objectstore` service.

## D32. Browser sign-in, the operator, telemetry and the UI server (Phase 0 and 1)

**Sign-in (doc 14 section 2, D8).**
- `query-api` is the OIDC relying party: Authorization Code with PKCE S256, `state` and `nonce`, ID token checked for signature (cached JWKS), `iss`, `aud`, `exp` and `nonce`. Discovery is lazy and retried, so the platform can start before its IdP.
- The login state (state, nonce, verifier, tenant, `return_to`) sits in a short-lived, single-use cookie sealed with AES-256-GCM under a key derived from `auth.session.keyFile`. `return_to` accepts same-origin paths only.
- A session is an opaque 256-bit secret; only its SHA-256 is stored. The cookie is `<tenant-uuid-hex>.<secret>` so the lookup runs under that tenant's row-level security. Over https it is `__Host-rampart_session` (Secure, Path=/); over http, `rampart_session`. HttpOnly and SameSite=Lax always. Idle 8 h, absolute 24 h, both configurable.
- Revocation is immediate: the lookup joins `app_user` (status) and `tenant_member`, so removing a membership or disabling a person ends the session on the next request. Refresh-token re-validation (D27) is not built yet.
- CSRF: `X-CSRF-Token` equals HMAC(key, session id) and is required on every state-changing request authenticated by a cookie. API tokens are not cookie-based and are exempt.
- Roles never come straight from the IdP. `auth.oidc.bindings` (kind `user` by email or subject, kind `group`) is the Phase 1 form of an `AccessBinding`; the strongest match wins, then the role the person already holds, then `auth.oidc.defaultRole`. An empty result means no access (`no_access`). `email_verified` is required unless disabled.
- A person may read their own memberships across tenants through the `member_reads_own` policy on `tenant_member` (SELECT only, keyed on `app.user_id`); writes still need the tenant context. That is how the tenant switcher lists tenants without a bypass role.
- Failure goes back to the SPA as `/login?error=<code>` with codes `invalid_state`, `idp_error`, `email_unverified`, `tenant_not_found`, `no_access`, `internal`.
- Endpoints: `GET /api/v1/ui-config` (public), `GET /auth/login`, `GET /auth/oidc/{idp}/callback`, `GET /auth/session`, `POST /auth/logout`, `POST /auth/tenant`, `GET /api/v1/me`, `/me/tenants`, `/me/permissions`. Every problem response carries `request_id`.
- Local sign-in: only the single first administrator of D3 (see D33). Regular local users with passwords are not supported: password policy and MFA belong to the IdP.

**Operator (D1, D3, D20, D21).**
- The reconcilers run on controller-runtime against the real API server (tested with envtest and in CI on kind). A status write happens only when the status changed. A resource waiting for a Tenant or a Secret is retried, and a Tenant appearing or changing its namespaces requeues the resources in them.
- It starts only in a cluster or with an explicit `--kubeconfig`. It never reads `~/.kube/config` or `$KUBECONFIG`, so running the binary on a laptop cannot start reconciling whatever cluster the developer happens to be pointed at.
- It creates the namespaces a Tenant lists and one `RoleBinding` per tenant namespace to a ClusterRole that can only read Secrets, so it reads Secrets there and nowhere else. It can only bind that one ClusterRole. Secrets are read with an uncached client, so it needs no list or watch on Secrets cluster-wide.
- Referenced Secrets are encrypted (D1) before they reach PostgreSQL. Deleting a CR does what D49 says: rows are kept, sources are disabled and a tenant with data is refused.

**Telemetry (D6).** `/metrics` is real (Prometheus text) on the ops port: Go runtime and process metrics, HTTP request metrics labelled by the matched route pattern (never the raw path), and `rampart_ingest_runs_total` and `rampart_ingest_findings_total`. With `telemetry.otlpEndpoint` set, traces and metrics are also exported over OTLP/HTTP. Every request has an `X-Request-ID`; logs written with a context carry `trace_id`, `span_id` and `request_id`.

**UI server (doc 13 section 2).** `web/dist` is embedded in the binary and served at `/` with `Content-Security-Policy: default-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'`, `X-Content-Type-Options`, `Referrer-Policy: same-origin`, and HSTS when the public URL is https. Hashed assets are immutable, `index.html` is `no-cache`, client routes fall back to `index.html`, and paths under `/api`, `/auth`, `/ingest`, `/hooks`, `/scim` and `/compat` are 404 rather than the shell.

**Configuration file (D6).** The YAML keys are the documented ones (`server.http.addr`, `database.directUrl`, `auth.oidc.*`); the environment form is `RAMPART_` plus the key path joined with `_`.

**CI.** The Go suites run as separate parallel jobs by dependency (no services, PostgreSQL, a real API server), then Helm, the web build, and a kind job that installs the chart, applies a Tenant, an Application and a ScanSource, checks `Ready=True`, the RBAC limits, encrypted secret material, upgrade and rollback. `hack/e2e/kind.sh` refuses to run on anything but a local kind cluster.

## D33. The first administrator, Dex in the quick start, and the web and CI tooling

**First administrator (D3, doc 14 section 11).** Built as specified there. Decisions worth recording:
- Schema: migration `00002_local_admin.sql` adds `user_id`, `failed_attempts`, `locked_until`, `last_login` and `password_changed_at` to `local_admin`. The account signs in as an `app_user` row with issuer `rampart:local`, so sessions, membership and audit work exactly as for single sign-on. `CurrentExpectedSchemaVersion` is 2 and the chart's `database.minSchemaVersion` is 2.
- The failure counter and the lock are one `UPDATE ... RETURNING` (no read-modify-write), tested with simultaneous guesses on PostgreSQL.
- `audit_event` is now written (it was only a table): `Store.RecordAudit` (partitioned table, `inet` address stored as NULL when unparseable so auditing never fails a request).
- A password change ends the account's sessions in the same transaction.
- The route and the form are JSON only. The cookie, CSRF and revocation rules are those of D32.
- Helm: the Secret `<release>-admin` holds `username` and a generated `password` (kept across upgrades through `lookup`), mounted as a file; `NOTES.txt` prints how to read it. `auth.bootstrapAdmin.enabled` (default true), `.username`, `.keepEnabled`.
- Compose: `deploy/compose/init.sh` writes `.env` with random values for every secret (mode 0600), and renders `dex/config.yaml` from `dex/config.yaml.tpl` with bcrypt hashes of two random demo passwords. Nothing is a default credential.

**Dex in the quick start.** The `mockCallback` connector (which signs anyone in without credentials) is gone. Dex runs with `enablePasswordDB` and two `staticPasswords` users created by hand: `ada@example.com` (bound to `admin`) and `grace@example.com` (a viewer). Dex's password database returns no groups, so roles are bound by e-mail. Dex storage is `memory` in the quick start and must be `kubernetes` or `postgres` in production. The Rampart container shares Dex's network namespace so that `http://localhost:5556/dex` is the same issuer URL for the browser and for the server, with no `/etc/hosts` entry. Dex's config file is mode 0644 because Dex runs as another user in its container; it holds hashes only.

**Web tooling.** The web UI is built and tested with **Bun** (`bun install --frozen-lockfile`, `bun --bun run build|test|lint|typecheck`; lockfile `web/bun.lock`; version pinned in `packageManager` and in CI). `mise.toml` pins the same version (`bun = "1.4.4"`, added 2026-11-12) so a developer machine gets it with `mise install`, like Go and golangci-lint. The Dockerfiles build the UI in a Bun stage and copy `web/dist` into the Go build, so every image embeds the UI.

**CI.** Parallel jobs after lint: three Go suites by dependency (no services, PostgreSQL, a real kube-apiserver), Helm, the web build, and the Compose quick start (builds the image, starts Dex, PostgreSQL and the object store, signs in both ways); then the kind end-to-end test; then publish and sign. Lessons fixed on the way, kept here so they are not repeated: the linter is built with the job's Go (`go install golangci-lint/v2`), because a linter built with an older Go refuses a module that targets a newer one; `go mod tidy` must leave no diff (CI checks it); a bare `! grep` in a shell step does not fail the step, so negative checks use `if grep ...; then exit 1; fi`; every workflow is checked with `actionlint` and every script with `shellcheck`.

## D34. Presigned upload and the parse worker (Phase 1, first slice)

Built as D2 and D9 specify. What was decided while building it:

- **Create** (`POST /ingest/v1/uploads`): `sizeBytes` is required and must be at most `ingest.maxReportBytes` (else 413), because the size is signed into the URL: the object store itself refuses a body of another size (D9, checked against SeaweedFS). The key is `tenants/<tenant_id>/uploads/<yyyy>/<mm>/<dd>/<upload_id>`; the URL lives 15 minutes. `Idempotency-Key` is kept per tenant for 7 days: the same key with the same body returns the original upload (200), with another body 409. The comparison is a SHA-256 of the request body stored in `upload.request_hash` (migration `00003_upload_idempotency.sql`; schema version 3). Without an object store the route answers 501 and says to use `POST /reports`.
- **Complete** (`POST /uploads/{id}/complete`): checks the object exists with the declared size (else 422), then in **one transaction** marks the upload completed, resolves the asset and application, creates the ingest run (`queued`) and inserts the River job through `InsertTx`. There is never a queued run without a job or a job without a run. A repeated call returns the same run.
- **Worker** (`Processor.HandleParse`, wired in `internal/targets/runner.go`): before any merge it re-reads the object and verifies size and SHA-256 (`size_mismatch`, `sha256_mismatch`); then it streams the report through the parser in batches of `ingest.batchRows` (5 000) per family, each batch merged in its own transaction. It is idempotent: a run already in a terminal state is acknowledged and left alone. Permanent errors (bad hash, unparseable report, unsupported format, report over the limit) fail the run with a stable code and cancel the job; any other error is retried by River, and after 25 attempts the run fails with `retries_exhausted`. The direct `POST /reports` route uses the same `Processor`, so there is one code path.
- **Object store client** (`internal/objectstore`): S3 API over aws-sdk-go-v2 with two clients, one for the server (`endpoint`) and one used only to sign URLs (`externalEndpoint`), because the signature covers the host. The checksum calculation is "when required" so that S3-compatible stores that lack the newer checksum headers still accept the upload. `Memory` is the in-process implementation for unit tests.
- **Configuration**: `RAMPART_OBJECT_STORAGE_{ENDPOINT,EXTERNAL_ENDPOINT,REGION,BUCKET_RAW,ACCESS_KEY_FILE,SECRET_KEY_FILE,USE_PATH_STYLE}`. Keys are files. Helm mounts them from the bundled store's Secret, or from `objectStorage.existingSecret` (keys `accessKey`, `secretKey`) when `seaweedfs.enabled=false`; `objectStorage.externalEndpoint` is the address clients use. Compose passes them as Docker secrets and signs for `http://localhost:8333`.
- **Tests**: `internal/store/presigned_upload_test.go` runs the whole path against real PostgreSQL (as `rampart_app`, RLS on), River and, when `RAMPART_TEST_S3_ENDPOINT` is set (always in CI), SeaweedFS: create, PUT to the presigned URL, complete, the worker finishes, findings exist; repeated complete returns one run; a wrong SHA-256 fails the run and merges nothing; idempotency (same body 200, other body 409); oversize declaration 413; a body of the wrong size is refused by the object store; completing before the upload is 422. CI starts SeaweedFS with `-volume.max=100` because every bucket costs the store volumes, so the tests share one bucket.
- **Not done in this slice**: ephemeral run results for the CI gate, tracked refs from the scan source, the abandoned-upload sweeper. (This said a bucket lifecycle rule would remove them; no such rule was ever configured. D53 removes them.)

## D35. Query over SQL, threat-intelligence sync, aliases, and the first ingest measurements (Phase 1)

- **Query API on SQL (D16).** `GET /api/v1/findings` runs the filter grammar as parameterized SQL with keyset pagination when the store is PostgreSQL (`Store.QueryFindings`, `CountFindings`, built by `internal/query/sqlbuilder`); the in-memory store keeps the in-memory path for tests. The cursor is HMAC-signed and bound to the sort and the filter; a tampered cursor, or one used with another sort or filter, is **400**, never ignored. The signing key is derived from the session key (shared by replicas); the constant key that was in the code is gone. Tested on PostgreSQL: 7 sorts walked page by page with ties on the score (every finding exactly once), filters, a hostile value, a replayed cursor of another tenant.
- **Feed sync (D19).** `internal/enrich` downloads KEV (JSON), EPSS (gzip CSV) and, per ecosystem and opt-in, OSV (`<base>/<ecosystem>/all.zip`) and writes the global tables as `rampart_system`. Every URL can point at a mirror (`feeds.kevUrl`, `epssUrl`, `osvBaseUrl`); downloads are size-capped and refused, not truncated; one feed failing does not stop the others and shows in `feed_state` (migration `00004_feed_state.sql`, schema version 4). One replica syncs at a time (advisory lock). `feeds.enabled` is true in Helm and false in Compose (works offline).
- **Intelligence at read time.** KEV and EPSS are read from the global `vulnerability` table for the ids on the page, not held in memory (`IntelSource`). The `kev:` filter reads the same table.
- **Aliases.** OSV `aliases` only; `upstream` and `related` are directional or loose and are never aliases (OSV schema). The canonical id is the CVE when the record has one, else the OSV id, and every other identifier is an alias of it (docs/03, D11). The `cve:` filter matches the id or any alias, in both directions (D19); KEV and EPSS reach a finding identified by a GHSA id through its CVE alias. The `RekeyJob` is built (D50). Cross-tool merging stays after v1.0 (D24).
- **Ingest throughput: the D28 goal was not reached, and is withdrawn.** D28 asked for 100 000 new results in under 60 s and a rescan in under 20 s. We built the benchmark, measured it on a laptop (i7-7820HQ, PostgreSQL 16 in Docker with default settings), and could not reach it: 10 000 new results took 114 s at first, 62 s after sending each call as one batch, and 13 s after D36; a rescan of 10 000 unchanged results took 55 s, then 12 s. Time is linear (about 1.3 ms per result), so 100 000 results take about 130 s. The rest of the cost is in `UpsertFindings`, which binds 35 parameters per row; the `COPY` into a staging table that doc 12 describes was not built. **Decision (Phase −1 exit: measured numbers replace goals): the 60 s and 20 s goals are removed from D28 and from the Phase 1 exit; the benchmark test was deleted; no throughput figure is promised.** What is kept: ingest streams (heap stayed near 120 MiB for a 25 MiB report), commits per batch of 5 000 and is safe to retry. River's default one-minute job timeout was cutting parse jobs off and is now 30 minutes.

## D36. The hot path drops two foreign keys

- `finding.asset_id` and `finding.application_id` no longer have foreign keys (migration `00005_finding_hot_path_fks.sql`, schema version 5). Measured in PostgreSQL 16, the three keys of `finding` cost about three quarters of its insert time (about 0.14 ms per row and key), and the two on asset and application, which are tables with forced row-level security, are the expensive ones; dropping them took 10 000 results from 62 s to 15 s. The key to `tenant` stays, because it carries the cascade that removes a tenant's data. The keys of `occurrence` and `finding_event` were measured too and cost little (13 s against 15 s), so they stay.
- **The application upholds the invariant.** An asset and an application are resolved or created in the same transaction that writes the finding, so a finding always points at rows that exist. Nothing deletes assets or applications today. **Any future delete of an asset or application (retention, the operator, an API) must delete or re-point its findings in the same transaction.** `TestPresignedUpload_EndToEnd` checks after a real ingest that no finding points at a missing asset or application.
- This is a deliberate departure from doc 12, which lists these keys; doc 12 should be read with this decision.

## D37. Correlation key, ephemeral runs, the CI gate, and a SARIF severity fix (Phase 1 and the gate of Phase 2)

- **`correlation_key` (D24).** Written at ingest and indexed; findings that share it form a correlation group shown as `also_reported_by` on `GET /findings/{id}` (`[{id, scanner, rule_id, state}]`, at most 50). It never merges findings. SCA: canonical vulnerability id + `purl_base` + asset + track, where an identifier that is an alias of a CVE (D11, D19) correlates under the CVE; SAST: first CWE + file path + function (the logical location) + asset + track; other categories have no key. Tested on PostgreSQL: Trivy under a CVE and Grype under a GHSA id of that CVE stay two findings and list each other; an unrelated finding does not join. Parse time still does not resolve aliases: a finding stored under a GHSA key is moved to the CVE's key by the `RekeyJob` (D50), and `finding_key_alias` keeps the old key finding it.
- **Ephemeral runs (D10).** A run from an untracked ref (`refs/pull/*`, `pr/*`, `merge-requests/*`, a feature branch) parses and fingerprints the report **against the baseline track** (which one: D225) and writes one `ingest_run_result` row per finding (`is_new` = absent or no longer present on the baseline, existing, and `is_fixed` for baseline findings of the same tools that the run lacks). It creates, updates and closes nothing in the inventory, and a retried job replaces its rows. Stats: `created` is new, `untouched` is existing, `closed` is fixed. The baseline track name is not yet configurable per source (`mapping.baselineTrack` is `main`).
- **Tracked runs** store the findings they created or reactivated as `ingest_run_result` rows too (`is_new`), written by the merge, so "new in this run" never depends on a clock (a client's scan time can be minutes older than the upload).
- **CI gate (D26).** `POST /api/v1/gate` on the query API with `{source, context{commit|imageDigest}, expect[], wait, timeoutSeconds, failOn}`. It finds the runs of the build by commit or image digest, matches each `expect` entry to a run by the scanner in its report, its declared family or format (`sbom` matches an SBOM format), waits for them to finish (`wait`, polling every 2 s, at most 30 minutes), and answers `{pass, reasons[], summary{new, fixed, existing}, blocking[], runs[]}`. It fails closed: a declared run that is missing, failed or stale, a build with no runs, an unreadable result, and a timeout all give `pass: false`. The built-in rule is "a new or reactivated finding at `failOn` or above blocks" (default `critical`); `failOn` is ours, and the generic `Policy` rules of doc 05 are Phase 5. Not built: `byBand`, the `url`, the SARIF subset for annotations, waiting for linked Dependency-Track runs (Phase 3).
- **CLI.** `rampart upload` sends `--branch --commit --repository --image-ref --image-digest --environment --scanner --format --build-id --pipeline-url`, defaulting from GitHub Actions and GitLab CI variables (a pull request ref makes the run ephemeral). `rampart gate --commit|--image-digest --expect a,b [--wait] [--timeout] [--fail-on]` calls the endpoint and exits non-zero when it fails. The old `gate` that read the whole inventory is gone.
- **SARIF severity.** `security-severity` was read from the result only; CodeQL, Semgrep and Trivy put it on the **rule**. A result now falls back to its rule's value (a string or a number), so a rule-level 9.5 is `critical`. Found while testing the gate.
- **Parser fuzzing.** Every parser (SARIF, CycloneDX, SPDX, Syft, OpenVEX) has a fuzz test (no panic, no hang, every error an error value); 340 000 to 440 000 executions each found nothing, and CI runs each for 30 seconds.
- **`GetIngestRun`** now reads `context`, which a worker needs (the run's repository, branch and commit).
- **Ingest run page.** `GET /api/v1/runs` and `GET /api/v1/runs/{id}` on the query API (the UI talks only to it). The page lists runs newest first with the selected run docked beside it: how far it got (queued, parsing, merging, enriching, scoring, completed), what it did (records, new, updated, unchanged, reopened, closed, failed records), where it came from (repository, branch, commit, image, build) and, for a failure, the stable error code with a plain sentence. It refreshes every 3 s while a visible run is still going, and a deep link to a run outside the loaded pages fetches it directly. Not built: the link to the raw report and line references for record errors (docs/13), which need the report to be kept and parsed errors to be stored.

## D38. Triage: one decision at a time, with rules in one place (Phase 2, first slice)

- **Rules in the domain, not the handler.** `domain.ApplyTriage` is a pure function that checks a request and applies it to a finding, returning the timeline events. It validates everything before changing anything, so a refused request leaves the finding untouched. It enforces D18: the transition table; `not_affected` needs one of the five OpenVEX justifications (and keeps an optional impact statement); `duplicate` needs the id of another finding and cannot be itself; a justification or `duplicateOf` anywhere else is refused; a severity override needs a reason; tags are trimmed, deduplicated, sorted and bounded (50 tags of 64 characters); a note is at most 4 000 characters. Moving from an active state to a non-active one (`risk_accepted`, `not_affected`, `fixed`, `out_of_scope`, `duplicate`) stores where it came from in `previous_state`; moving back to an active state clears it, the resolution, the justification and `duplicate_of`; reopening a fixed finding counts in `reopened_count`. A request that changes nothing is `nothing to change` (400; `unchanged` in a bulk result).
- **`PATCH /api/v1/findings/{id}`** needs the `triager` role (a `viewer` gets 403; `docs/07`). The actor on the timeline is the caller's email or token subject (it was the literal `user`). `If-Match: "<version>"` (or `version` in the body) is optimistic locking: a stale version is **409** `conflict-version`; without either, the decision applies to the version read at the start of the request. The response carries an `ETag`. The decision and its events are written in **one transaction** (`Store.UpdateFindingTriage`), and only the triage columns are touched, so an ingest cannot be undone by it, and a decision cannot be undone by an ingest.
- **Fixes found on the way.** The old PATCH wrote through the merge upsert, ignored every error (it could answer 200 and save nothing), never persisted a severity override on PostgreSQL, and stored the VEX justification in `state_reason`. `finding` gains `justification`, `impact_statement` and `duplicate_of_id` (migration `00006_triage_columns.sql`, schema version 6; no foreign key on `duplicate_of_id`, D36). The merge upsert no longer adds 1 to `version` on every rescan, which made any scan invalidate the version an analyst held: it takes the larger of the stored version and the one the engine computed, and the engine bumps it where something real changed. The merge now locks the rows it is about to change (`FOR UPDATE`), so a decision made during an ingest waits for it and is not overwritten.
- **`POST /api/v1/findings/bulk`** takes `ids[]` or `q` (exactly one) and a `patch`; each finding is decided on its own, and the answer is `{matched, updated, unchanged, failed[{id, error}]}`: one refusal does not stop the rest. At most 1 000 findings; more is 422 (docs/11 says larger operations become jobs: there is no job runner for that yet, so there is no `bulkOperationId`).
- **`GET /api/v1/findings/{id}/events`** returns the timeline oldest first (`state_changed`, `severity_changed`, `tags_changed`, `note_added`, plus the ingest events), readable by a `viewer`.
- **VEX export** now follows the table of docs/03: `open` and `under_investigation` export as `under_investigation`, `risk_accepted` as `affected` with an action statement, `not_affected` with its justification and impact statement, `out_of_scope` and `duplicate` are not exported. Only findings with a vulnerability id are exported.
- **Tested on PostgreSQL** (`internal/store/triage_test.go`): roles, each refusal, a full decision that is stored and survives a rescan, the timeline's actors, stale and current `If-Match`, two simultaneous decisions on one version (exactly one wins; stable over repeated runs), bulk by ids and by filter with refusals reported, and another tenant getting 404 and changing nothing. **Not built in this slice:** risk acceptance with an owner, expiry and approval (next), notes as their own object, owner assignment, severity-override and tag editing in the UI, and VEX import.
- **A risk cannot be accepted by a plain decision.** `risk_accepted` through `PATCH` or bulk is refused (400): docs/01 C5 and docs/13 want an owner and an expiry, and a plain state change would be an acceptance that never ends. The domain function has an internal `ViaRiskAcceptance` flag for the risk-acceptance flow; it is not part of any API body.
- **UI.** In the findings workbench the inspector has **Change state** (also the `s` key, unless the keystroke is for a field), shown only to a `triager` or `admin`. The dialog offers only the moves the server allows (the same table), asks for the OpenVEX justification on `not_affected` and the finding id on `duplicate`, sends the version it saw as `If-Match`, shows the server's reason when a decision is refused (keeping what was typed), and, on a conflict, says someone else changed the finding and offers to reload. The inspector shows the justification, impact and reason of a decision, and the **timeline** of the finding in words, oldest first. Vitest covers each of these with axe on the dialog; checked in a browser against the dev mock, which now applies the same rules.

## D39. Risk acceptance, tenant settings, and what a decided finding does when it disappears (Phase 2)

- **Model (docs/03, docs/06 section 6).** A `risk_acceptance` covers one or more findings (at most 100) with a justification, an optional impact statement, an **owner** (default: the requester), the requester, the approver, an **expiry** (required, at least an hour away and at most `riskAcceptanceMaxDays`, default 180, settable 1 to 730), `onExpiry` (`reactivate`, the default, or `notify_only`) and `restartSlaOnExpiry`. Statuses: `pending`, `approved`, `rejected`, `expired`, `revoked`. Only the decision `accept` exists (docs/03 also lists mitigate, transfer, avoid). Tables `risk_acceptance` and `risk_acceptance_finding`, both with row-level security, plus `finding.risk_acceptance_id` (migration `00007_risk_acceptance.sql`, schema version 7). A finding can be under only one pending or approved acceptance, and only an open, under-investigation or affected finding can be accepted. A plain `PATCH` still cannot accept a risk (D38).
- **Approval.** The tenant setting `riskAcceptanceApproval` (default off) decides: off, a request is approved at once (approver `system:auto`) and applied; on, it waits, and an approver who is **not the requester** approves or rejects (a rejection needs a reason the requester can read). Approval needs the **`admin`** role: docs/06 says `maintainer`, a role that arrives with scoped access bindings. A triager may revoke what they asked for or own; an admin, anything. Two approvers at once: exactly one wins (a conditional status update).
- **Effects.** Approval puts each finding in `risk_accepted`, remembers where it came from in `previous_state`, links it to the acceptance, and writes `risk_acceptance_approved` and a `state_changed` event on its timeline. A finding that stopped being active between the request and the approval is skipped and reported, and the others still go through. Revoking returns the findings the acceptance still holds to where they came from; a finding someone already moved is left alone. All of it, for one acceptance, is one tenant transaction.
- **Expiry** (a sweeper in the server, every 15 minutes, one replica at a time by an advisory lock; each acceptance in its own tenant transaction): `reactivate` returns each finding to the disposition it had before (docs/16 D18), or **resolves it (`fixed`) when no scanner reports it any more**; `notify_only` leaves the findings accepted and says so on their timeline. Either way the acceptance becomes `expired`. `risk_accepted` may now move back to `affected` (it could not, which would have lost a previous `affected`). **Not built:** the notifications 14 days and 1 day before expiry (they need the connectors and in-app notifications), the SLA pause while accepted and the restart on expiry (they need `SLAPolicy`), exceptions matched by selector at ingest, proof files, and `mitigate`, `transfer`, `avoid`.
- **Tenant settings.** `GET /api/v1/settings` (any role) and `PATCH /api/v1/settings` (`admin`), for `riskAcceptanceApproval` and `riskAcceptanceMaxDays`. The application role may not write `tenant` (D4), so the write goes through a `SECURITY DEFINER` function, `set_tenant_settings(jsonb)`, that updates only the `settings` column of the caller's own tenant.
- **API.** `POST /api/v1/risk-acceptances` (triager), `GET /api/v1/risk-acceptances[?status=]` and `GET .../{id}` (any role), `POST .../{id}/approve|reject|revoke`. Answers carry the acceptance and, for approval and revocation, how many findings were applied and which were skipped and why.
- **Fix found on the way (D18).** When a scanner stopped reporting a finding a person had decided on (`risk_accepted`, `not_affected`, `out_of_scope`, `duplicate`), its `detection` stayed `present` for ever, because the close step only looked at active findings. It now becomes `absent` and the disposition stays, with a `no_longer_detected` event; a scanner that reports it again makes it present again. The finding queries of the close step also lock their rows, so a decision made during an ingest is not overwritten by it.
- **Tested on PostgreSQL** (`internal/store/acceptance_test.go`): roles, each refusal with its reason, the auto-approved and the approval-required paths, rejection, the requester unable to approve their own request, two simultaneous approvals, revocation, expiry of all three kinds (back to `open`, back to `affected`, resolved when absent, `notify_only`), the list by status, the settings (stored, bounded, admin only), and another tenant unable to read, revoke, accept or see settings. **UI.** The inspector has **Request risk acceptance** (also the `e` key, for a triager or admin, on a finding that is open, under investigation or affected): a reason, an optional impact statement, an end date (required, capped by the tenant maximum), an owner (default: you) and what happens at the end. While a finding is accepted the inspector says until when and who owns it. The **Workflow** page lists acceptances (filter by status) with the selected one docked beside it: who asked, who owns it, why, when it ends, who decided; an admin who is not the requester approves, an admin rejects (a reason is required), and the owner, the requester or an admin revokes or withdraws. The timeline of a finding names each step. Vitest covers the dialog, the roles and each refusal, with axe on the dialog and the page.
- **Vulnerability analysis stays in Dependency-Track (D23, docs/10).** Matching components against NVD, GHSA, OSV, OSS Index, Snyk, Trivy and VulnDB is done by Dependency-Track, which is the SCA source of truth for its projects; Rampart does not write its own matcher. Teams without Dependency-Track send reports from scanners (Trivy, Grype, osv-scanner) or a CycloneDX VDR. In v1.0 the pipeline sends the SBOM to Dependency-Track directly; forwarding it through Rampart (flow A) is after v1.0.

## D40. The risk score, band and SLA are stored, and the SLA clock runs (Phase 2)

- **A gap that was there since Phase 1.** The score of a finding was computed only when it was read. In the database `risk_score` stayed 0, `risk_band` stayed `low` and `sla_due_date` stayed NULL for every finding, so the explorer's sort by `-score` and its filters `risk:`, `score:` and `sla:` (all SQL since D35) worked on constants. The earlier test of the SQL path passed because it wrote `risk_score` by hand. The SLA shown was also computed as if every application were `critical`. All of that is fixed.
- **Stored at ingest (`internal/scoring`).** The merge scores every finding it creates, reactivates or updates, before it writes it: score, band, `kev`, `epss_bucket` (high from 50 %, moderate from 10 %, else low), `sla_start` and `sla_due_date`. The inputs are the severity, the KEV and EPSS data of the global `vulnerability` table (aliases included), and the application's criticality, internet exposure and data classification. **The stored score has no age factor** (D28: time-dependent factors are evaluated when read, as the `age:` filter); docs/06 lists age (+30) as a factor, and D28, which wins, says it is not stored. The API explains a score with the same function that stored it, so the number a user sees is the number that sorts. A severity override re-scores the finding and moves its due date.
- **Re-score when the feeds change (D28).** After each feed sync, every tenant's active and accepted findings that have a vulnerability id are re-scored in pages of 500, and only those whose score, band, KEV, EPSS bucket or due date changed are written. A re-score is not a decision: it does not bump `version`, so it never invalidates what an analyst holds.
- **SLA (docs/06 section 4, docs/04 `SLAPolicy`).** `domain.SLAPolicy` with the built-in matrix (band by criticality: 3/7/14/30, 7/14/30/60, 30/45/90/120, 90/120/180/365 days), `maxDays`, and the CISA KEV due date winning when it is earlier. The due date counts from `sla_start` (first seen), is recomputed when the band changes, and **never moves later than a due date that has already been breached**. **Not built:** the `SLAPolicy` and `ClusterSLAPolicy` objects that replace the built-in policy (the engine takes a policy source; only the built-in one exists), `businessDays`, `startFrom: verified`, and the notifications `beforeBreach` and `onBreach` (they need the connectors and in-app notifications).
- **Breach sweep.** Every 15 minutes, one replica at a time, each tenant: an active, unpaused finding past its due date gets `sla_breached_at` once and `sla_breached` on its timeline.
- **Pause and resume.** Approving a risk acceptance pauses the clock (`sla_paused_at`; `pauseDuringRiskAcceptance`, on in the built-in policy). When the acceptance ends and the finding returns to an active state, the time spent accepted is not counted: both `sla_start` and `sla_due_date` move by it (so a later re-score agrees), or, with `restartSlaOnExpiry`, the clock starts again from that moment. `notify_only` leaves it paused.
- **Reactivation restarts the clock** (`restartOnReactivation`, on in the built-in policy): a finding that a scan reports again after it was fixed gets a new start, no breach mark and a new due date.
- **The merge owns the clock columns while it writes.** Its upsert writes `sla_start` and `sla_breached_at` as it read them (or as the reactivation reset them) because it reads those rows under `FOR UPDATE`; the sweeper and the acceptance steps wait for it.
- **Tested on PostgreSQL** (`internal/store/scoring_test.go`): score, band and SLA stored at ingest, ordering and the `risk:`, `score:` filters on real ingested data, the API explaining the stored number, a rescan moving nothing, a severity override, KEV and EPSS changing a stored score and an earlier CISA date winning, a second re-score changing nothing and not bumping the version, the breach sweep (once, not while paused, `sla:breached` finds it), pause and resume shifting the due date by the time spent accepted, `restartSlaOnExpiry`, and reactivation restarting the clock.

## D41. SLAPolicy as a custom resource

- **The object (docs/04).** `SLAPolicy` (namespaced, `rampart.aspm.dev/v1alpha1`, CRD in `deploy/crds/slapolicy.yaml`, kept identical to the chart's by CI): `matrix` (days, by risk band and application criticality), `caps.kevDueDate`, `caps.maxDays`, `startFrom`, `restartOnReactivation`, `pauseDuringRiskAcceptance`, `businessDays`, `notify`. What is left out takes the built-in value, so `spec: {}` is the built-in policy. The CRD schema bounds the days (1 to 3650) and `startFrom`; the operator checks the rest, with one set of rules shared with `rampart apply` (`domain.ParseSLAPolicySpec`).
- **What this version refuses, instead of ignoring.** `businessDays: true` and `startFrom: verified` are not built; a policy that asked for them and silently did something else would be worse than one that says it is not applied. Such a spec is stored with its reason, the object's `Ready` is `False` with reason `InvalidSpec` and the message, and `rampart apply` exits with the error. `notify` is accepted and not acted on (notifications need the connectors).
- **An invalid edit does not undo a valid policy.** `policy_object` keeps `spec` (what was asked) and `applied_spec` (the last spec that passed validation, which is the one in force) apart. A typo changes the first and `compile_error`, never the second, so it cannot quietly put a tenant back on the built-in policy and loosen its deadlines.
- **Which policy applies.** Per tenant: the object named `default`, else the one whose name sorts first; with none, the built-in policy (docs/06 section 4). **Not built:** `ClusterSLAPolicy` (a cluster-wide default between the namespace policy and the built-in one), and selecting a policy per application (docs/04 shows no selector, and the resolution order in docs/06 mentions one).
- **Recompute (docs/04: "enqueue recompute job when changed").** Saving a valid spec that differs from the one in force sets `policy_object.recompute_needed`. The 15-minute SLA sweep recomputes every active finding of a flagged tenant first (the due date follows the new policy; a due date already breached is never moved later), clears the flag, and then marks breaches. Saving an identical spec, or an invalid one, flags nothing. The policy the engine reads is cached for 30 seconds per tenant.
- **Storage.** `policy_object` (migration `00009_policy_object.sql`, schema version 9), keyed `(tenant, kind, namespace, name)` as D21 says, with row-level security; the operator writes it as `rampart_system`, the application reads it and clears the flag. Deleting the object keeps the row (D21).
- **Tested.** The CRD against a real kube-apiserver and etcd (envtest): a valid policy becomes `Ready`, the schema refuses 0 days, the operator refuses business days with a reason. The reconciler (valid, invalid and its stored reason, no tenant). `rampart apply`. On PostgreSQL: a stored policy replaces the built-in one for new findings and, once recomputed, for existing ones; another tenant's due dates do not move; an identical spec flags nothing; a changed one does; an invalid one flags nothing, keeps the policy in force and keeps its reason; `default` wins over another name.
- **Also not built, in the same area:** `RiskPolicy` and `ClusterRiskPolicy` (the factors are CEL expressions, which need the CEL engine), so the scoring factors are still the built-in ones (D40).

## D42. Native parsers for Trivy, Grype, Semgrep, Gitleaks and TruffleHog (Phase 2)

- **What they read.** The report each tool writes by default, not its SARIF: Trivy JSON (schema 2: package vulnerabilities of OS and language packages, secrets, misconfigurations that failed, licenses), Grype JSON (matches), Semgrep JSON, Gitleaks JSON (an array) and TruffleHog JSON lines. Their SARIF output still goes through the SARIF parser. Each parser is a token walk, so memory does not grow with the report (D15): Trivy walks into the `Vulnerabilities` of each result, the others one record at a time. A line of 4 MiB or more, or a document nested more than 200 deep, is refused. Each has fixtures under `testdata/`, tests for mapping, detection, key stability and malformed input, and a fuzz test (`parseutil` too); CI fuzzes each for 30 seconds.
- **Detection without a hint.** Each parser scores a head of 64 KiB on its own structure and scores 0 on a SARIF document; `internal/integrations/detect_test.go` checks that every fixture of every parser, the SBOM and VEX ones included, goes to its own parser and to no other. The processor falls back to this when the client does not name a format.
- **Mapping.** Package vulnerabilities are `sca`, with the canonical package URL (derived from the package manager when the tool gave none) and the manifest or image path, so the fingerprint (D11) rests on vulnerability, package and manifest. Severity is the tool's, and when it says unknown or nothing, the CVSS score decides (docs/05 section 3); Grype's "negligible" is the lowest. Semgrep: ERROR high, WARNING medium, INFO low; CWEs from `metadata.cwe` (a string or a list); the code snippet hash from `lines`, which Semgrep's open-source build hides (then the line number is the fallback, a weak fingerprint). Trivy `not_affected` vulnerabilities and `PASS` misconfigurations are not findings.
- **Secrets are never stored.** Gitleaks, TruffleHog and Semgrep secret rules give the secret to the pipeline, which hashes it for the fingerprint (D11); the raw record that is stored has it replaced by `[redacted]`, and the snippet is dropped. TruffleHog's own "redacted" form is shortened to its first four characters, because the test that scans the database found it keeps 20 characters of a GitHub token. A test uploads all of these reports through the whole pipeline and searches every raw, location and description column for each secret.
- **TruffleHog verification (docs/06 SECRET_VERIFIED).** TruffleHog tries a credential against its provider. A verified one is critical, an unverified one high, and `finding.secret_verified` (migration `00010_secret_verified.sql`, schema version 10) feeds the +250 factor of the risk score. Verification changes the severity and the score, not the identity: a credential that is later revoked is the same finding, updated, with a lower score (tested).
- **Fixes found on the way.** (1) The canonical vulnerability id was the first one the parser gave; D11 says a CVE, else the lowest GHSA, else the first: Grype reports the GHSA it matched on and the CVE related to it, so findings were keyed and shown by the GHSA. `normalize.CanonicalVulnID` now does what D11 says, in the fingerprint and in the pipeline. (2) A presigned upload chose its asset before reading the report, from the format the client declared, so an image scan without a declared format became a repository asset. It now detects the parser from the first 64 KiB, as the worker does: SCA reports of an image go to an image asset (D10).
- **Not built.** Reading the image name from the report when the client gave no `imageRef` (D10 says the report target is an image); Trivy's `Packages` (an SBOM inside a vulnerability report) and its Kubernetes and cloud scans; Grype's ignored matches; detect-secrets (listed in docs/05).


## D43. Overview and Applications (Phase 2)

- **Live aggregate queries, not read models.** docs/09 names `application_summary` and `trend_daily` tables. At the size this version targets, one grouped query over the active findings (indexed by tenant and application) answers in milliseconds and cannot be stale, so no table, refresher or migration was added (schema version stays 10). If a tenant outgrows it, the same `Aggregator` interface can be backed by a table.
- **Endpoints** (all tenant-scoped through RLS): `GET /applications` (summary rows), `GET /applications/{id}/summary` (adds SLA standing, MTTR, coverage and `top_findings`), `GET /overview?sinceHours=` and `GET /trends?metric=open|new|closed&days=` (at most 180).
- **SLA adherence** is `within / (within + late + breached)` over the last 90 days of resolved findings, where still-open findings past their deadline count as breached. MTTR is the mean of `resolved_at - first_seen` per band over the same window.
- **Coverage** is the last completed run of each asset and scanner, from `ingest_run_scope`. "Not scanned lately" lists applications with no completed scan in 14 days, or never.
- **Trend limits.** History is rebuilt from `first_seen` and `resolved_at`, so a finding that was reopened shows as open for its whole life, and accepted findings count as closed. A daily snapshot table would remove both; not built.
- **Not built.** "Newly exploited" in the Overview (needs KEV/EPSS change history); see D44 for which tools reported a finding.
- **UI** follows docs/13 §6: sentences and ruled lists, no tiles or pills, colour only for risk; the trend is a plain line with a text alternative and a table behind "Show the numbers".

## D44. "Reported by" on a finding (Phase 2)

- **The question.** "Which tool, or which two or three, reported this, and since when?" ArmorCode, DefectDojo and similar platforms answer it by listing the source tools on the finding. Their model merges the same issue from several tools into one record with several sources. Ours does not merge (D24): each tool keeps its own finding, and findings that share a `correlation_key` form a group. So the answer has two parts.
- **This finding's own tools.** `GET /findings/{id}` returns `reported_by`: its `occurrence` rows folded by tool family (`Reporter`): name, version of the latest scan, first and last time it reported, number of scans, whether the latest scan of that tool still reports it (`present`), what the tool itself rated it, and the latest run. One tool with many scan sources is one line. The oldest report comes first.
- **The same issue in other tools.** `also_reported_by` (D37), shown in the same section with the tool, the state of that finding, and a link to it. Together they read "Trivy 0.58 still reports it; Grype also found this, as another finding (open)".
- **A tool that stopped.** `present = false` is shown as "no longer reports it". It is the signal that a tool was removed from the pipeline or that the issue was fixed in the code that tool scans.
- **Filter.** `scanner:grype` now matches a finding the tool reported through any occurrence, not only the family of the finding's rule.
- **Not built.** A column in the findings table; counting unique issues across a group; merging (still after v1.0, D24).

## D45. In-app notifications (Phase 2)

- **What and why.** The MVP exit says "deadlines breach and notify in-app". The sweeps already knew; now they tell. Slack, email and webhooks are Phase 3 and will read the same rows.
- **Schema** (migration `00011_notifications.sql`, schema version 11): `notification` (tenant-wide, RLS) and `notification_marker` (one `read_at` per user and tenant). What a user has read is one timestamp, so "mark all read" is one write and an unread count is one query. `finding.sla_warned_at` and `risk_acceptance.expiry_warned_days` make each warning go out once.
- **Events.** (1) Findings that passed their deadline, from the breach sweep: one message per sweep, with the count, so a sweep after an outage is not a flood. (2) Findings due within 24 hours (docs/06 `beforeBreach`), once each; a changed due date clears the mark. (3) A risk acceptance ending in 14 days, then in 1 day (docs/06). (4) An acceptance that ended, with what happened to its findings. Each message links to a filtered list (`sla:breached`, `sla:due:1d`) or to the Workflow page; a test follows the link and checks it finds the finding.
- **API.** `GET /api/v1/notifications?limit=` (newest first, `unread` per item and in total) and `POST /api/v1/notifications/read`. Any role may read its own. The in-memory store answers 501.
- **UI.** A bell in the top bar. The unread count is in the accessible name and shown as a bare number, not a badge; the list opens as a menu, unread items in bold, and closing it marks everything read.
- **Not built.** Per-user or per-event routing, digests by email, Slack, Teams and webhooks (Phase 3), notification retention, a page of all notifications, SLA warnings configurable per policy (`beforeBreach` is a fixed 24 hours).

## D46. The audit log (Phase 2)

- **What was there.** `audit_event` existed and recorded sign-in events only. docs/07 says every mutating API call, and "append-only, no UPDATE/DELETE grants"; the application and system roles had both grants. Both are fixed.
- **Recording.** `API.Audited` wraps the HTTP handler: every POST, PUT, PATCH and DELETE on `/api/v1` and `/ingest/v1` by an authenticated caller is recorded with the actor, the route pattern (`PATCH /api/v1/findings/{id}`), the resource type and id, the status the server answered, the address, the user agent and the request id. A refused call (403) is recorded; an unauthenticated one has no tenant and is not. Reads are not. Query strings and bodies are never stored. A failed audit write is logged and does not fail the request.
- **Append-only** (migration `00012_audit_append_only.sql`, schema version 12): `UPDATE`, `DELETE` and `TRUNCATE` are revoked from the application, system and read-only roles, on the parent and on every existing partition. A test runs each statement as both roles and expects "permission denied". Old months leave by dropping a whole partition as the owner (the retention job, built in D53).
- **API.** `GET /api/v1/audit` for administrators: `actor`, `action` (a route or a method prefix), `resourceType`, `from`, `to`, an opaque cursor (a position only; the tenant comes from the session), and `format=csv|ndjson` for export (up to 50,000 rows, the next cursor in `X-Next-Cursor`). Cells that start with `=`, `+`, `-` or `@` are defused for spreadsheets.
- **UI.** Administration shows the audit log with two filters, paging and the two downloads; other roles are told it is for administrators and no request is sent.
- **Not built.** Before and after values of a change (the table has the columns; handlers do not fill them), policy actions and connector pushes as audit events (no such actions yet), audit retention, streaming to an external log store, users, teams and access bindings on the Administration page.

## D47. VEX import and export (Phase 2)

- **What was wrong.** The OpenVEX export ignored `format`, wrote no products, and `/applications/{id}/vex` treated the id as an asset id. The OpenVEX parser was registered as a scan-report parser, so uploading a VEX document created "VEX Statement for CVE-x" findings of severity info, instead of deciding the existing ones (docs/05 section 7); it also could not read OpenVEX 0.2 products, which are objects. All three are fixed.
- **Package `internal/vex`.** `Parse` reads OpenVEX (0.1 string products and 0.2 object products, identifiers, aliases, subcomponents that narrow a statement to packages) and CycloneDX VEX (analysis state, justification, `affects` through `bom-ref` to a component purl; a vulnerability with no analysis is a VDR entry and is skipped). `OpenVEX` and `CycloneDX` write them. A statement that cannot be used (unknown status, `not_affected` with no justification) carries a reason; the rest of the document still goes through.
- **Export.** `GET /api/v1/applications/{id}/vex` and `/assets/{id}/vex`, `format=openvex|cyclonedx` (csaf answers 400, not built). One statement per vulnerability and package. Where several findings speak for the same pair, the most worrying state wins (affected, then under investigation, then fixed, then not affected), so a document never claims "not affected" while an instance is open. `risk_accepted` is exported as `affected` with the reason: a business decision is not an exploitability claim. `duplicate` and `out_of_scope` say nothing and are left out. CycloneDX has nine justifications, OpenVEX five; the original is written as the property `rampart:justification` and read back first, so the round trip is lossless (tested in both formats).
- **Import.** `POST /api/v1/vex?application=&dryRun=` (triager). A statement matches findings by vulnerability id or any alias, in both directions (D19), and package: the same package, and the same version when the statement names one (a statement about lodash 4.17.20 does not decide 4.17.21). A statement with no package is rejected, not applied to a whole product. The decision goes through the same rules as a person's (D38), so an illegal transition or a missing justification is refused per finding, and the state, justification, impact and an action note land on the timeline with the actor `vex:<author>` and the importer's name in the note. The report says: statements, matched, applied, unchanged, newer decision kept, rejected, unmatched, failed. Nothing is created by an import.
- **Precedence** (docs/05: later overrides earlier). Inside a document the statements are applied oldest first. A statement older than a person's decision on the same finding does not override it (`stale`); a newer one does. `dryRun` runs the same rules on a copy and changes nothing.
- **A VEX document is not a scan report.** The ingest worker refuses an OpenVEX upload with `vex_document` and the way to send it, instead of creating findings.
- **CLI and UI.** `rampart vex export --app|--asset --format` and `rampart vex import <file> [--app] [--dry-run]`; the application page links both downloads.
- **Not built.** CSAF (import and export), a UI for import (the CLI and API do it), importing a document that names only a product (an image) without packages, VEX signing, publishing VEX per product release.

## D48. Roles on single applications (Phase 2)

- **Roles.** viewer < triager < maintainer < owner < admin (docs/07). maintainer approves and rejects risk acceptances (before: admin only, noted in D39 as waiting for this); owner also manages access bindings of the applications it owns; admin is the whole tenant and is not scoped. `auth.oidc.defaultRole` and the OIDC bindings accept the two new roles.
- **Model.** The tenant role (`tenant_member`, the OIDC bindings of the configuration, a token's role) stays the floor. An `access_binding` (migration `00013_access_binding.sql`, schema version 13) gives one person or token a role on one application and **raises** the role there, never lowers it. One row per subject and application (a second grant replaces the role). Subjects are matched by e-mail or token subject without regard to case.
- **Enforcement.** An endpoint's door is the highest role the caller holds anywhere; the decision is then checked against the application of the finding it touches. This covers PATCH of a finding, bulk decisions (a finding the caller cannot decide is a named failure, the rest still go through), VEX import (per finding), requesting a risk acceptance (every finding), approving and rejecting (maintainer on every application the acceptance covers) and revoking (the requester or owner, or a maintainer of its applications). A failed lookup of bindings falls back to the tenant role. Removing a binding takes effect on the next request.
- **API.** `GET/POST /api/v1/access-bindings`, `DELETE /api/v1/access-bindings/{id}` (owner of the application, or admin): an owner sees and changes the bindings of the applications it owns and no others, can give any role up to owner, and cannot give admin; a binding it cannot manage answers 404. `managed_by` is reserved for bindings that come from custom resources (those cannot be removed through the API). `GET /api/v1/me/access` returns the tenant role and the roles on applications, so the UI offers a decision only where it will be accepted.
- **UI.** Administration has an Access section for owners and admins (list, give, remove; an owner is offered only the applications it owns). The findings page offers Change state and Request risk acceptance by the role on the finding's application.
- **What this does not do (read it before relying on it).** Reading stays tenant-wide: a binding adds rights, it does not hide applications from a viewer. Restricting reads needs a scope in every query and in row-level security, and is not built. Not built either: the `AccessBinding` custom resource (so bindings are made in the UI and API), group subjects, hierarchy-node scopes (the hierarchy itself is not built), `ClusterAccessBinding`, SCIM, and the casbin engine docs/07 mentions (the rules are a few comparisons, tested).

## D49. Deleting resources, network policies and the ServiceMonitor (Phase 0)

- **Finalizers (D21).** `Tenant`, `Application`, `ScanSource` and `SLAPolicy` carry the finalizer `rampart.aspm.dev/finalizer`. The work is repeatable: if the operator stops halfway, the next pass does it again, and a deletion waits for an operator that is down.
  - **Application:** the row and its findings stay and `managed_by` becomes `none`, so the UI can edit it (migration `00014_crd_deletion.sql`, schema version 14). Applying the resource again takes it back. One made in the UI (`ui`) is never taken over by a resource of the same name, and deleting that resource leaves it alone. `deletionPolicy: Archive` is not built.
  - **ScanSource:** disabled, not deleted (`disabled_at`): its tokens are revoked, the secret material the operator copied for it (`scansource:<name>:*`) is removed, its history stays. An upload to a disabled source is refused with 403 and says to apply the resource again; applying it enables the source again. This is the per-source revocation docs/09 listed.
  - **SLAPolicy:** removed; the tenant's due dates are recomputed against what is left (the built-in policy if nothing is).
  - **Tenant:** `spec.deletionPolicy` is `Retain` (default) or `Purge`. A tenant with applications, assets, findings or ingest runs is **not** deleted under `Retain`: the resource stays, `Ready=False` with reason `DeletionBlocked` and the way out in the message; setting `Purge` on the resource deletes the tenant and everything that belongs to it (every tenant table references it with `ON DELETE CASCADE`; tested, including its audit rows). An empty tenant is deleted without `Purge`. Waiting costs nothing, and the decision is the owner's, on the resource.
  - The operator's ClusterRole gains `update` and `patch` on the four kinds (a finalizer is a change to the object) and `finalizers` on all four.
  - Tested with envtest (the real API server) and on PostgreSQL.
- **NetworkPolicy** (`networkPolicy.enabled`, off by default because the allow-lists depend on the cluster: the ingress controller's namespace and the Kubernetes API address): default-deny in both directions for the pods of the release, then HTTP in from `ingressFrom`, the ops port from `metricsFrom`, DNS, PostgreSQL (the bundled cluster's pods, or the peers in `networkPolicy.database.to`), the object store, the Kubernetes API for the operator (443 and 6443, narrowed by `kubeApiCidrs`), HTTPS out for feeds, the identity provider and connectors (`allowHttpsEgress`; off for an air-gapped install, with `egressExtra` for the mirrors). An external database or object store with no address to allow is refused at render time rather than opened to everyone. The data services themselves (CloudNativePG, SeaweedFS) are not denied by this chart: their own charts and operators own their policies. Needs a CNI that enforces NetworkPolicy. CI renders it on and off.
- **ServiceMonitor** (`metrics.serviceMonitor.enabled`, off by default: it needs the prometheus-operator CRDs): scrapes `/metrics` on the ops port, with `interval`, `labels` (for the Prometheus selector) and an optional `namespace`.
- **Not built.** `ClusterAccessBinding`-style cluster scoped kinds, the `NameTakenByUI` conflict between a resource and a UI object of the same name (a resource does not take over a UI one, but does not say so in `Ready`), a NetworkPolicy for the CloudNativePG and SeaweedFS pods, a PodMonitor.

## D50. The RekeyJob (Phase 1)

- **The problem (D11).** A software-composition finding is keyed by its vulnerability identifier. A scanner that reports `GHSA-…` makes a finding under the GHSA key. Later the feed sync learns that the id is an alias of a CVE; from then on a report that gives the CVE makes a different key, and the flaw would exist twice, with any decision on only one.
- **The job.** `ingest.RekeyTenant` runs after every feed sync, before findings are re-scored. For each software-composition finding whose identifier is not a CVE it asks the alias table for the canonical id. If it differs, it recomputes the key with the canonical id, **first checking that it can reproduce the stored key from what the finding keeps** (a finding whose key it cannot reproduce is counted as `unverified` and left alone, not guessed at). Then `RekeyFinding` runs in one transaction, with the rows locked.
  - **No finding has the new key:** the finding takes the new key and identifier. Timeline event `rekeyed`.
  - **One does:** the two become one. A finding a person decided about outranks one a scan only guessed at; otherwise the older `first_seen` wins (D11). Occurrences, timeline events, risk-acceptance links, older aliases and duplicate-of links move to the winner (an occurrence it already has is not duplicated), tags are united, `first_seen` is the earlier and `last_seen` the later, and the timeline says `merged_duplicate`.
  - **`finding_key_alias(old key → finding)`** records the old key.
- **The old key still finds the finding.** `GetFindingsByKeys` falls back to the alias table, so a tool that goes on reporting the GHSA id updates the same finding instead of creating a second one, and its decisions stand (triage memory, VEX). The pull-request comparison of the CI gate does the same, so a re-keyed baseline finding is not "fixed" in a PR that reports the old id.
- **Tested on PostgreSQL:** rename keeps the finding's identity and decision; the merge keeps the decided one; the aliases exist; a second pass changes nothing; a rescan under the old and under the new id leaves two findings, not four.
- **Not built.** Re-keying other categories (only identifiers have aliases); re-keying on demand through the API.

## D51. Unreadable records and the raw report (Phase 1)

- **Record errors (D13).** A parser can report a record it cannot read (`ParseContext.RecordError`) and go on, instead of stopping the report. The native parsers do for a record of the wrong shape (Trivy, Grype, Semgrep, Gitleaks: an element of the results array, "results 12"; TruffleHog: "record 12"). The message names the field and the type, never the value: a report can hold secrets (tested with a secret in the bad record). The run keeps the count and the first hundred (`ingest_run_error`, migration `00015_run_errors.sql`, schema version 15).
- **Consequence.** A run with unreadable records ends `completed_with_errors`, reason `record_errors`, and **skips the close step**: a report that may be missing findings must not close the ones it does not mention. A pull-request run counts them and ends the same way.
- **Raw report.** `GET /api/v1/runs/{id}/report` streams the report as the scanner wrote it (`attachment`, `no-store`). It needs the **maintainer** role on the run's application, because a secret scanner's report names the secrets; the bytes pass through the API and are never behind a public link; and every download is written to the audit log with who and how many bytes. A report removed by retention answers 404.
- **UI.** The run page lists the unreadable records with where they are, and links the raw report to those who may download it. `GET /api/v1/runs/{id}` carries the list; the list endpoint does not.
- **Not built.** Line numbers: a JSON array has positions, not lines (the position is what is given); recoverable records in the SARIF, CycloneDX, SPDX and Syft parsers. (Retention of raw reports: built, D53.)

## D52. Frameworks and the Compliance screen (Phase 2)

- **Frameworks are data.** `internal/compliance/data/*.json`, embedded in the binary and validated when loaded (a control that matches nothing, a repeated id or an unknown category fails the load; a test covers it). Five ship: **OWASP Top 10 2021** (10 controls, each with the CWE list OWASP publishes under "List of Mapped CWEs", read from the OWASP pages, 196 distinct weaknesses; the lists are kept as OWASP prints them, including a deprecated CWE-100 under A03 and only category-level entries under A06) and the **CWE Top 25** (2025 edition, from cwe.mitre.org), both matched to findings **by weakness**; and **PCI DSS 4.0.1 (requirement 6 and 8.6.2)**, **ISO/IEC 27001:2022 (Annex A technology controls)** and **NIST SSDF 1.1**, matched **by the kind of scan**, because those standards do not list weaknesses: a requirement such as 6.3.3 (patching known vulnerabilities) is evidenced by software-composition and container scans, 6.4.1 by dynamic scans, 8.6.2 by secret scans. Those mappings are Rampart's reading, written in the file with the framework's own wording, not a mapping the standard publishes; each file says so in its `note`, and the screen shows it.
- **What a control's status means.** `open`: findings that bear on it are open (open, under investigation, affected). `clear`: none are open **and** a scan that could evidence it completed in the last 30 days (by the scanner families in `compliance.FamilyCategories`: Semgrep is SAST and secrets, Trivy is components, containers, IaC and secrets, and so on). `not_assessed`: no such scan ran, so an empty list proves nothing. A control matched by weakness needs any code or component scan. The screen says it is evidence, not a certification. This is the honest reading of "no findings": a framework page that shows green for a scanner that never ran would mislead an auditor.
- **API.** `GET /api/v1/taxonomies`; `GET /api/v1/taxonomies/{id}/status?application=&format=csv`: per control the open findings by risk band, the status, the scanners that are its evidence, and `query`, the findings filter that lists exactly what was counted (a test runs the filter and compares the count). One SQL statement per framework. `format=csv` is the evidence export (framework, version, application, control, status, counts, evidence, time).
- **UI.** The Compliance page: choose a framework and an application, a table of controls with the status in words, the open findings by band with the worst band's shape, the evidence and a link to the findings, and the CSV download.
- **Not built.** The per-application Compliance tab, ASVS, CIS, SLSA and the OWASP API Top 10, `control_status` as a stored table with history (the screen evaluates live), mapping by scanner rule id (the key exists in docs/03), `passed_checks` from policy-report style scanners, editing or adding frameworks without a release (a tenant-owned framework would be the next step), and the OWASP Top 10 2025. (This said 2025 has no published CWE mapping; it has one, see D54.)

## D53. Retention (Phase 2)

docs/01 H7 makes a retention job for occurrences and events part of the MVP; docs/04 gives `RetentionPolicy` its fields and example values. Two gaps came up while building it: no bucket lifecycle rule existed, so **every raw report was kept for ever**, including secret-scanner reports that name the secrets (D42 keeps secrets out of the database, not out of the stored report). And the monthly partitions of D4 were created only by `migrate up`, so a server running more than three months without an upgrade would write every event into the default partition.

**What the defaults rest on.** Retention periods are each organisation's to define (NIST SP 800-53 AU-11 and SI-12), so every value is configurable. Some values have a floor because a standard or a promise made elsewhere depends on them:

| Kind | Default | Minimum | Why |
|---|---|---|---|
| `auditDays` | 2555 (7 years) | 365 | PCI DSS 4.0.1 requirement 10.5.1: audit history for at least twelve months, three immediately available. The default is docs/04's |
| `eventsDays` (finding timelines) | 730 | 365 | the timeline is the record of who decided what about a finding (accepted, not affected); it is the same kind of trail |
| `resolvedFindingsDays` | 730 | 180 | SLA adherence and MTTR look back 90 days, trends 180 (D43). Deleting resolved findings sooner would change those numbers. ServiceNow's default for closed findings is 365 days; ours is docs/04's |
| `occurrencesDays` (evidence no scanner reports any more) | 180 | 1 | docs/04, docs/12 |
| `rawReportsDays` | 90 | 1 | docs/04 |
| `secretReportsDays` | 7 | 1 | docs/07: raw reports of secret scanners default to 7 days. GDPR Art. 5(1)(e) (storage limitation) and ISO/IEC 27001:2022 A.8.10 (delete what is no longer required) point the same way |
| `runResultsDays` | 30 | 1 | D10 |

Zero keeps that kind of data for ever and is always allowed. A value under its minimum is refused at startup, by `rampart maintenance` and by the CronJob with the same message, instead of being quietly raised: a policy that silently does something other than what it says is worse than one that refuses.

**Decisions.**
- **One policy for every tenant, from configuration** (`retention.*`, env `RAMPART_RETENTION_*`, Helm `retention`). The `RetentionPolicy` resource is P2 (docs/01 H7, D29). On by default, with docs/04's values, because H7 is a P0 and an install that keeps everything for ever only fails later, at the worst time. With `retention.enabled=false` nothing is deleted and partitions are still created.
- **What is removed, per tenant, as `rampart_app` under row-level security** (D4: the system role never mutates tenant rows), in transactions of 5 000 rows so a backlog never holds long locks:
  - occurrences with `present = false` last seen before the cutoff. A finding's count and detection depend only on present ones (D12), so neither changes;
  - findings `fixed` before the cutoff that no scanner reports, with their occurrences and timeline (the foreign keys cascade). **A finding another finding names in `duplicate_of_id` is kept**, so that link never points nowhere. The rows are locked with `SKIP LOCKED`: a merge reporting one again either waits or is skipped, and if the finding was deleted the next scan creates it anew;
  - `ingest_run_result` rows (D10, D37: what was new for the CI gate);
  - `finding_key_alias` rows older than the occurrence period. D11 keeps an old key "for one retention period" so a tool still reporting a GHSA id updates the same finding; after it, none is expected to. This closes D50's "not built";
  - raw reports: a run that **found a secret** (`ingest_run.holds_secrets`, set when any record of the report is in the `secret` category, not by the scanner's name, because Trivy and Semgrep also find secrets and a Trivy report without one should keep the longer period) or that **failed** (what it held is unknown) after `secretReportsDays`; any other finished run after `rawReportsDays`; an upload created and **never completed** after one day (its presigned URL lives 15 minutes, D9). A run still in progress keeps its report.
- **Raw reports are deleted by the application, not by a bucket lifecycle rule.** A lifecycle rule cannot tell a secret report from another, differs between S3 implementations, and would leave the run page offering a download that 404s. The object is deleted first and the row marked after (`upload.status = purged`, `ingest_run.report_purged_at`), so a failure in between is repaired by the next sweep and a report is never marked gone while still stored. The run page says when the report was removed; `GET /runs/{id}/report` answers 404 with that date; completing a purged upload answers 410.
- **Evidence of deletion.** Each tenant that lost anything gets one audit entry (`retention.purge`, actor `system:retention`) with the counts by kind and the policy in force. ISO/IEC 27001:2022 A.8.10 asks for a record of what was deleted and when. The entries go to the audit log, which is itself kept 365 days or more.
- **The logs leave a month at a time, as the owner.** `finding_event` and `audit_event` partitions are dropped when the whole month is older than the cutoff (a month still partly inside the period stays), and old rows that fell into the default partition are deleted. Only the owner may drop a table, and the audit log is append-only for every other role (D46), so this never runs as the application. Partition drops are cluster-wide, which is one more reason the policy is not per tenant yet.
- **Who holds the owner's credentials.** In Helm the server never does (least privilege, D4): a CronJob, `rampart maintenance` (`retention.maintenance.schedule`, default daily at 03:17), runs with the migration Job's credentials and the server's retention settings. The all-in-one target, which already has `database.migrateUrl` for auto-migration, also does it in-process. Either one creating the coming months closes the D4 gap above.
- **One replica sweeps at a time** (a session advisory lock), every `retention.interval` (default 6 h). Each step only removes what is already expired, so a sweep stopped halfway is finished by the next one.
- **Not built.** The `RetentionPolicy` and `ClusterRetentionPolicy` resources and per-tenant periods; retention of notifications (D45) and of SBOM documents; a "purge this asset" endpoint for GDPR requests (docs/07); the 90-day "immediately available" tier of PCI 10.5.1 is met by keeping everything online, there is no archive tier.
- **Tested on PostgreSQL** (`internal/store/retention_test.go`): each kind removed at its own cutoff and nothing inside it; the duplicate target kept; the secret report gone after 7 days while a normal one of the same age stays; the abandoned upload gone and refused at completion; the run page and the download say so; no other tenant touched; a second pass removes nothing; the audit entry; the minimums refused; partitions dropped only when wholly past the cutoff and the coming months created. Migration `00016_retention.sql`, schema version 16.

Sources: PCI DSS v4.0.1 requirement 10.5.1; ISO/IEC 27001:2022 Annex A 8.10; NIST SP 800-53 Rev. 5 AU-11, SI-12; GDPR Article 5(1)(e); ServiceNow Vulnerability Response auto-delete rules (closed findings, 365 days by default).

## D54. Documents checked against the code, and four priority decisions (2026-11-12)

Every document (00–19, research, ADRs) was read against the code after D53. What follows corrects statements the code contradicts and settles four priority conflicts between [01](01-features.md) and [09](09-roadmap.md). Work that belongs to a later phase is not a defect and is not listed here; the MVP list in 09 holds what is due.

**Corrections (the code is right, the document was not).**
- **Libraries.** D15 and doc 08 named `go-sarif`, `cyclonedx-go`, `tools-golang`, `go-vex`, chi, huma, sqlc, cobra, koanf, casbin, testify and testcontainers. None is in `go.mod`. The parsers are our own token walks and structs over `encoding/json` and `encoding/xml` (fuzzed, D37, D42), routing is the standard `ServeMux`, SQL is hand-written with the D16 builder, configuration and flags are the standard library, and authorization is role comparisons in code (D48). D15 and doc 08 now say so; doc 08 marks each row built or planned with its phase.
- **OWASP Top 10 2025 has a CWE mapping.** D52 said only the 2021 list had one. MITRE publishes one CWE grouping per 2025 category (for example CWE-1438 for A03:2025, in view 1450) and the OWASP pages list the mapped CWEs. The reason D52 gave for leaving 2025 out does not hold; it is on the MVP list.
- **Doc 04:** the finalizer column now matches D49; the `ScanSource` example had `maxReportBytes` and `acceptedFormats` indented under `trackedRefs`; the `ReportIngest` object key now lies under `tenants/<tenant id>/` (D20); `RetentionPolicy` has the D53 fields. Doc 03 likewise.
- **Doc 07:** compliance data is in `internal/compliance/data/` and lists what ships (D52); authorization is not casbin (D48).
- **Doc 13 section 10** described Phase 0 only; it now names what Phases 1 and 2 built and what the UI still lacks.
- **Doc 17 "Still open"** listed the withdrawn ingest goal and libraries that were never used.
- **Phase 0 promised canonical JSON Schemas** for the integration contracts (09, 19). They were not delivered; they are on the MVP list.

**Priority decisions.**

| Item | Conflict | Decision | Source |
|---|---|---|---|
| Hierarchy (B1, H3, D8) | 01 makes it P0; 09 had only the `HierarchyNode` resource, in Phase 5 | A tree of nodes, the link from an application, a filter on every list and roll-ups are in the MVP. The resource that declares nodes in Git stays P2 | ArmorCode's hierarchies filter every view and report SLA adherence by organisational unit, and the market research lists business-unit hierarchy as a common enterprise requirement (research/02 sections 2 and 4). An ASPM that cannot answer "how is this business unit doing" misses a core use |
| CVSS parsing (D4) | P0 in 01, in no phase of 09 | P1. Vectors are stored as given; the MVP scores from severity, KEV and EPSS (D40) | Nothing in the MVP exit depends on computing a vector. Scanners already send a severity and usually a score |
| CSAF VEX (A8) | P0 in 01; Phase 2 of 09 names OpenVEX and CycloneDX only | P1 | CISA's *Minimum Requirements for VEX* (April 2023) is format-neutral and names CSAF, CycloneDX and OpenVEX; OpenVEX is the one designed to meet them directly. Two of the three cover the MVP |
| CLI device login | P1 in 14; Phase 2 in 09 and D8 | MVP (Phase 2); 14 corrected | D8 is normative |

**C6: a decision follows the finding across tracks, for new findings only** (built as D57). The fingerprint includes the track (D11), so a `not_affected` decided on `main` did not reach the same issue on `release/1.x`, although 01 C6 promises "across branches". The decision: when a scan creates a finding on one track of an asset, and the same issue (the same key with the track left out) has a decision on another track of that asset, the new finding starts with that decision, with a timeline entry naming where it came from. Only `not_affected` and `out_of_scope` carry over (decisions about the code); `risk_accepted` does not, because an acceptance has its own owner, expiry and scope (D39). Existing findings are never changed retroactively. D18's re-check on changed code still applies. Source: DefectDojo's *False Positive History* marks new findings that match an earlier false positive within the product; its retroactive option changes every match with no preview and its documentation recommends care, so ours is not retroactive.

Sources: CWE-1438 (https://cwe.mitre.org/data/definitions/1438.html); OWASP A03:2025 (https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/); CISA, Minimum Requirements for VEX (https://www.cisa.gov/sites/default/files/2023-04/minimum-requirements-for-vex-508c.pdf); DefectDojo, False Positive History (https://docs.defectdojo.com/triage_findings/finding_deduplication/false_positive_history/); ArmorCode, Hierarchies (https://www.armorcode.com/blog/armorcode-hierarchies).

## D55. The Application resource reaches the score (Phase 2)

Found while closing item 1 of the MVP list (B5, compensating controls). The score explained its context factors, but on PostgreSQL most of them could not apply:

- **Data classification was never stored.** `CreateApplication` did not write `data_classification`, and no read selected it, so the +80 "sensitive data" factor (docs/06) never applied to a stored score.
- **A change to an application was lost.** On a second apply the upsert updated only the name and description, so raising `businessCriticality` or setting `internetFacing` after the first apply changed neither the score nor the due date.
- **`rampart apply` and the operator mapped the resource differently.** The CLI ignored `dataClassification` entirely. D3 says the reconcile logic is one library.
- **Compensating controls had no field.** The −80 factor existed in `internal/risk` and nothing set it.
- **Ingest could rename an application** (on a slug collision its upsert set the name to the slug), and **every application ingest created was marked `ui`**, the column default, so a resource of the same name could never adopt it (D49). Nothing in the UI or the API creates applications yet, so every `ui` row was ingest's.
- **`rampart apply` wrote as `rampart_app`**, which may not write policy rows (D41); config is written as `rampart_system` (D4), as the operator and the server's file mode already did.

Decisions:
- **One mapping.** `domain.ApplicationSpec.ToApplication` validates the spec and builds the row; the operator and `rampart apply` both call it. Unknown values (criticality, classification, control) are refused with the reason (`Ready=False`, reason `InvalidSpec`; `rampart apply` exits with the error) instead of dropped, because a dropped value is a silently lower score. The CRD schema carries the same enums.
- **Compensating controls** are `waf`, `apiGateway`, `mtls`, `privateNetwork` in the resource and snake_case in the row (D17), stored in `application.compensating_controls` (migration `00017_application_context.sql`, schema version 17). **Which findings a control lowers**: docs/06 says "relevant to category" and docs/04's example is a WAF on a DAST finding. A WAF or an API gateway inspects HTTP requests, so it counts (−80) against findings a dynamic scan made over HTTP and nothing else; PCI DSS 4.0.1 requirement 6.4.2 describes a WAF as a solution that detects and prevents web-based attacks in front of public-facing web applications. It does not lower a SAST, SCA or secret finding: the flaw is still in the code or the package whatever sits in front. `mtls` and `privateNetwork` change who can reach the application, which the internet-exposure factor already carries; they are recorded and not counted twice. A `RiskPolicy` (MVP list) can weigh them differently.
- **Who may change the row.** Ingest only creates (`ON CONFLICT DO NOTHING`, then reads the existing row) and marks its rows `none`; the migration moves existing `ui` rows to `none` and makes `none` the default. A resource creates, adopts `none` rows and updates `crd` rows; it never touches a `ui` row (D49).
- **A changed context re-scores.** When criticality, exposure, data classification or compensating controls change, the save flags the application (`application.rescore_needed`, since D56; at first a marker policy row), and the 15-minute SLA sweep re-scores and re-dates every active finding of the tenant. Saving the same values flags nothing.
- **Tested.** Unit: the spec's validation and spelling, which control counts on which category, sensitive data +80 and a WAF −80 on DAST only. On PostgreSQL: an ingest-made application is unmanaged and adopted by a resource; the stored score of an existing finding rises by exactly 180 after criticality goes medium → critical and personal data is declared (the WAF does not count on a SAST finding); a rescan does not undo it; the same values again flag nothing; a UI row is not touched.

Source: PCI DSS v4.0.1 requirement 6.4.2 (automated technical solution for public-facing web applications that detects and prevents web-based attacks).

## D56. Application selectors, and the asset link that was never stored (Phase 2)

Item 2 of the MVP list (B3; D10 resolution step (b)). How the reference products do it: ArmorCode's *Tool Mapping* binds each connected scanner or repository to a product (research/02 section 2); docs/04 gives `Application.selectors` the same job, declared in Git.

**A defect found first.** Resolution created an asset, then attached it to an application by calling `CreateAsset` again. Its `ON CONFLICT` updated only `last_seen`, so `asset.application_id` stayed NULL for every asset, and D10's first rule ("the asset's existing application") never applied: every run resolved the application from scratch. The link is now written by `MoveAssetToApplication`.

**Decisions.**
- **Patterns.** `selectors.repositories[].url` and `selectors.images[].repository`, each an exact key or a prefix ending in `*`, normalized exactly as asset keys are (D10): `git@github.com:Acme/Shop.git` matches `https://github.com/acme/shop`, a tag in an image pattern is ignored, and `github.com/acme/*` claims the repositories under `acme/`, not `acme-labs`. `*` elsewhere, an empty pattern and a bare `*` are refused. Glob syntax was not adopted: the filter grammar already uses "prefix with a trailing `*`" (D16), so users meet one rule.
- **The most specific wins.** An exact key beats any prefix, a longer prefix beats a shorter one, and between equally specific patterns of two applications the smaller slug wins, so the result never depends on row order. doc 10 handles the same conflict for Dependency-Track by "first rule wins" plus a condition; the condition (`AmbiguousMapping`) is not built here yet.
- **Order** (D10, with one refinement): the asset's application, unless it is the tenant's Unassigned application; then selectors; then the application the upload names; then Unassigned. **An asset in Unassigned is resolved again on every run**, because otherwise a selector declared after the first scan could never apply, which is the usual order of adoption (scan first, organise later). An asset already in a real application stays there, even when a broader selector appears later: moving it would undo what a person, an upload or a narrower selector decided.
- **Applying a resource moves what it claims now**, not on the next scan: after the save, repository and image assets with no application or in Unassigned that the selectors claim move. Waiting for the next scan would leave the Applications page wrong for days.
- **Findings move with their asset**, in the same transaction (the invariant of D36), and the receiving application is flagged so the SLA sweep re-scores them in its context (criticality, exposure, data, controls; D55). Past `ingest_run` rows keep the application they ran under: they are history.
- **The flag moved to the application.** D55 flagged a context change with a marker policy row, which only the system role may write (D41); ingest, which moves assets, runs as the application role. `application.rescore_needed` (migration `00018_application_selectors.sql`, schema version 18) carries both cases; the migration carries over any pending marker.
- **Workload selectors are refused**, not ignored: they need a connected cluster, which arrives with the collector after v1.0 (D21). A resource that sets them is `Ready=False` with the reason.
- **Tested.** Unit: normalization of patterns, exact over prefix, longer prefix, the `/` boundary, images, the tie rule in both orders, refused patterns. On PostgreSQL: a selector declared before the first scan places the asset and stores the link; an asset scanned first waits in Unassigned and moves with its finding when a resource claims it, and the finding's score rises by exactly the critical application's 100 after the re-score; a broader selector added later does not take an asset from its application; no finding disagrees with its asset's application.
- **Not built.** Workload selectors; the `AmbiguousMapping` condition for overlapping patterns; a flag set while the sweep is re-scoring the same tenant can be cleared with it (the same window D41 has), so such a change waits for the next change or feed sync.

## D57. Decisions follow the issue across tracks (Phase 2)

Item 3 of the MVP list, built as D54 decided. The finding key includes the track (D11), so the same issue on `main` and on `release/1.x` is two findings, and a `not_affected` decided on one never reached the other, although 01 C6 promises triage memory "across branches".

- **`lineage_key`**: D11's key computed with the track left out of the scope (`"v1-lineage" US family US tenant US asset US fields…`), stored on `finding` and indexed with the tenant and asset (migration `00019_finding_lineage.sql`, schema version 19). A weak fingerprint gets none: its identity is too loose to carry a decision. Findings that existed before learn their lineage key on their next scan; nothing is back-filled by guessing.
- **When it carries**: a finding the merge **creates** on one track starts in the state a person gave the same issue (same lineage key) on another track of the same asset, with its justification and impact statement, `previous_state = open`, and a `decision_carried` timeline entry naming the source finding and its track. When several tracks have one, the most recently changed wins.
- **What carries: `not_affected` and `out_of_scope` only.** They are statements about the code or the component, which the other branch of the same asset shares. `risk_accepted` does not: an acceptance has its own owner, expiry and scope (D39) and was given for one place. `duplicate` names another finding of its own track.
- **Only with the same evidence**: the content hash must match (D13: the fields a rescan may change). Different evidence is looked at again, which is the rule D18 already applies to a decided finding whose code changed.
- **Nothing retroactive.** Existing findings on other tracks are never changed. DefectDojo's *False Positive History* offers a retroactive mode that changes every match in the product without a preview; its documentation advises care, and a silent mass change of decisions would be hard to audit.
- **The CI gate.** A finding that arrives already decided is not counted as new: the decision stands, as it does for a decided finding that was already on the track. Without this, every release branch would fail the gate on issues people had already judged.
- **Tested on PostgreSQL**: a decision with justification and impact carries to a new finding on `release/1.x` with its timeline entry; different evidence does not carry; a risk acceptance does not carry; a finding that already existed on the other track is not changed; the gate on the release commit blocks only the two undecided new findings. Unit: the lineage key is shared across tracks of one asset, differs across assets, and is empty for a weak fingerprint.

Source: DefectDojo, False Positive History (https://docs.defectdojo.com/triage_findings/finding_deduplication/false_positive_history/).

## D58. OWASP Top 10 2025, and working Phase 2 in its order (Phase 2)

**OWASP Top 10 2025** (Phase 2 bullet 6; D54 found that D52's reason for leaving it out was wrong).
- **Source.** Each category page on top10.owasp.org/2025 lists its weaknesses under "List of Mapped CWEs" and states the count in its score table: A01 40, A02 16, A03 6, A04 32, A05 37, A06 39, A07 36, A08 14, A09 5, A10 24 (249 in all, none repeated). The data file `internal/compliance/data/owasp-top10-2025.json` holds exactly those lists, and a test checks every count against the page. MITRE's view 1450 was not used as the source: it is titled "Weaknesses in OWASP Top Ten **RC1** (2025)", the release candidate, and differs from the final pages (A03 in the view has CWE-447 and CWE-477 and lacks CWE-1357).
- **One correction.** A03's page lists "CWE-447 Use of Obsolete Function". CWE-447 is "Unimplemented or Unsupported Feature in UI"; "Use of Obsolete Function" is CWE-477, which the same page's background text names and MITRE's grouping CWE-1438 contains. CWE-477 is used, and the framework's note says so. (A07's page repeats the title of CWE-297 for CWE-298 and CWE-299; only numbers are stored, so nothing changes.) The 2021 lists were kept exactly as printed (D52); this is the only departure, because here the page contradicts itself.
- **Order.** Frameworks were sorted by name only; two versions of "OWASP Top 10" would come back in random order and the UI's default could change between requests. They are sorted by name, then the newest version first.
- **Tested.** The counts, weaknesses where 2025 moved them (SSRF into A01, XXE into A02, injection in A05, CWE-703 in the new A10), the A03 correction, and the order; on PostgreSQL the taxonomy endpoint lists six frameworks and the existing per-control status test runs unchanged.

**Working Phase 2 in its order.** Items 1 to 3 of the MVP list (D55 to D57) and this one were picked by size. The roadmap gives Phase 2 as eight bullets in an order, and that order is the plan we keep: the MVP list in 09 is now grouped by bullet, and the remaining work goes bullet 1, 2, 3, 4, 5, 8, then the P0 rows outside the bullets, each bullet finished before the next.

Sources: OWASP Top 10:2025 category pages (https://top10.owasp.org/2025/); CWE-1438 (https://cwe.mitre.org/data/definitions/1438.html); CWE view 1450 (https://cwe.mitre.org/data/definitions/1450.html).

## D59. Bullet 1 finished: owners, bulk in the UI, and a filter that never widens (Phase 2)

What was left of Phase 2 bullet 1 (01 C9 "update status/severity/tags/owner for N findings"; the MVP exit "an analyst triages end to end in the UI").

- **Owner.** `finding.owner` (migration `00020_finding_owner.sql`, schema version 20): the e-mail of a **member of the tenant**, lower-cased, or nothing. A non-member is refused with the reason, so a typo cannot assign work to nobody. The market does the same: Snyk and Datadog assign findings to a user of the team. docs/03 also names an owner *team*; teams arrive with SCIM groups (P2), so a team is not an owner yet, and a person who has never signed in is not a member yet (membership is created at sign-in, D8). Changing the owner is a triage decision (`triager`, and the per-application roles of D48) and writes `owner_changed` on the timeline.
- **Filters.** `owner:<e-mail>`, `owner:none` (unassigned) and `owner:me` ("My work", docs/13), where "me" is the caller's e-mail, or a token's subject when that is an e-mail (D48 matches subjects the same way). `assettype:` is also wired; it was in the D16 list and in no code.
- **A filter never widens.** Two defects found while wiring `owner:`: a field the SQL builder did not know was silently dropped, and so was a term none of whose values could be read (`cwe:abc`). Both widened the match; on `POST /findings/bulk` with `q` that meant a change meant for a few findings reached every finding of the tenant. Now an unknown field is a 400 that lists the known ones (the same list as the SPA's `KNOWN_FIELDS`), and an unreadable term matches nothing (its negation, everything). Free text that contains a colon is written in quotes.
- **Tags in bulk are added and removed.** `tags` replaces the list; in a bulk change that would wipe each finding's own tags. `addTags` and `removeTags` change only what they name; `tags` together with either is refused.
- **UI** (docs/13 section 5). A selection box on each row and `x` on the focused row (both: the key for the keyboard, the box for a pointer and for assistive technology); a bar under the list while findings are selected, with "Select all N matching", which switches the change from ids to the current filter; one dialog for the change (state with its justification, owner, tags to add and to remove, a note) that reports how many changed, how many were already that way, and each one refused with the server's reason. Edit (`a`, the key docs/13 gives "assign") changes owner, severity and tags of one finding; a new severity cannot be saved without its reason, and only what changed is sent, with the version the analyst saw. The inspector shows owner, tags and a severity set by a person. Selection is offered to anyone who may decide somewhere; the server decides each finding by its application (D48) and the dialog lists what it refused.
- **Tested.** On PostgreSQL: a non-member refused; assignment lower-cased and on the timeline; bulk by `owner:none`; `owner:me` for two callers; clearing; tags added in bulk without losing a finding's own, removed, and `tags` with `addTags` refused; a bulk change with a misspelled field refused and nothing changed; `cwe:abc` matches nothing. Vitest with axe: `x` and the box select, the dialog sends ids and the patch and lists the refused finding, "select all matching" sends the filter, "nobody" unassigns, a viewer gets no selection, Edit sends only what changed with `If-Match`. Checked in Chromium against the dev mock (which now applies owner, severity, tags and bulk), light and dark.

Sources: Snyk, assign vulnerabilities to a team member (https://docs.snyk.io/scan-fix-and-prevent/scan-with-snyk/snyk-api-web/review-and-fix/assign-vulnerabilities-to-team-member); Datadog, assignee management (https://docs.datadoghq.com/security/assignee_management/).

## D60. Proof files on a risk acceptance (Phase 2, bullet 2)

01 C5 lists "proof" among what a risk acceptance carries; D39 left it out. DefectDojo attaches proof files to a full risk acceptance, and its documentation gives the kind of file: "emails from colleagues acknowledging the Risk Acceptance, meeting notes, or simply a written justification".

**Accepting a file on a security platform**, following the OWASP File Upload Cheat Sheet:
- **An allow-list, by content as well as by name**: `.pdf` (must start with `%PDF-`), `.png` (the PNG signature), `.jpg`/`.jpeg` (`FF D8 FF`), and `.txt`, `.md`, `.eml` (UTF-8 with no NUL byte). The `Content-Type` the browser sends is ignored ("cannot be trusted"). Office documents are refused: a `.docx` is a ZIP archive, which the cheat sheet advises against accepting; a PDF export is the answer, and the error says so.
- **Limits**: 10 MiB per file, ten per acceptance (checked under a lock on the acceptance, so two uploads at once cannot pass it).
- **Names**: the file is stored under a name the server chose, `tenants/<tenant>/acceptances/<acceptance>/<proof id>`, in object storage, never on the web server. The person's file name is kept only to show it, cut to its base name, with control characters, colons, leading and repeated dots removed, and at most 200 characters.
- **Download**: always as an attachment, with the type the server determined, `X-Content-Type-Options: nosniff`, a `sandbox` Content-Security-Policy and `no-store`, so a file is never rendered in the application's origin. Every download is written to the audit log, as raw reports are (D51).
- **Not built**: antivirus or content disarm (the cheat sheet says "if available"; there is no scanner to call in an air-gapped install, and a pluggable scanner hook is for later); image re-encoding.

**Who and when.** The person who asked for the acceptance, its owner, or a maintainer of its applications adds proof, while it is pending or approved; once it is rejected, revoked or expired it is a closed record and accepts nothing more. Anyone who may read the acceptance may list and download its proof.

**Proofs are evidence and are never changed or removed.** `risk_acceptance_proof` (migration `00021_risk_acceptance_proof.sql`, schema version 21) grants the application role `SELECT` and `INSERT` only; the system role may delete for a tenant purge (D49). A mistaken file stays, and the next one corrects it, as in the audit log (D46). The UI says this next to the upload.

**Storage.** The object store gained `Write` for small objects the server itself received. Reports still never pass through the server: they go to storage on a presigned URL (D9).

**UI.** The Workflow page lists the proof under the acceptance as download links with size, who attached it and when, and offers "Attach a file" to the people who may. The API client sends a `FormData` body as multipart (without the JSON content type), with the CSRF header like any other change. The dev mock (`web/dev/mock-server.mjs`) now serves one risk acceptance with two proof files and accepts uploads, so the Workflow page can be checked without a backend; it does not check file content, the real server does.

**Tested.** Unit: every allowed kind, a text file named `.pdf`, a `.docx`, an executable, a NUL in text, too large, empty, no extension, a hidden file, double dots, a colon, and a long name shortened with its extension. On PostgreSQL: a PDF and an `.eml` attached; a fake PDF and a `.docx` refused; an unrelated triager and a viewer refused; the list; the download with its headers and its audit entry; the eleventh file refused; nothing after revocation. Vitest with axe: the list, an upload, a refused file with the server's reason, no upload offered to an unrelated triager. Checked in Chromium against the dev mock.

Sources: DefectDojo, risk acceptances (https://docs.defectdojo.com/triage_findings/findings_workflows/risk_acceptances); OWASP File Upload Cheat Sheet (https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html).

## D61. Every check runs in CI

The rule from here on: a check used to accept a change is a test in CI, not something run by hand. Where D53 to D60 relied on a manual step, it is now automated.

- **Browser tests.** D59 and D60 were checked by driving Chromium by hand against the dev mock. That is now `web/e2e/*.spec.ts` with `@playwright/test` 1.62.1 (`bun --bun run e2e`; config `web/playwright.config.ts`, which starts the dev mock and Vite): bulk change of two findings with the result line, Edit with the severity reason, `x` from the keyboard, and the proof list and upload. Every test fails on a console error or an uncaught exception. The tests run one at a time because the mock keeps state in memory. CI job `web-browser` installs Chromium with `bunx playwright install --with-deps chromium`, uploads the report and traces when it fails, and the kind job waits for it. Vitest keeps the component tests with axe; Playwright covers what jsdom cannot (real layout, focus, file inputs, the dev proxy).
- **Helm.** The Helm job asserts that the maintenance CronJob (D53) renders, runs `rampart maintenance` with the owner's URL and the retention settings, and that the server Deployment never receives the owner's URL.
- **Fuzzing.** Two more untrusted inputs are fuzzed for 30 seconds in the unit job, as D17 asks of every parser of untrusted input: proof file names and contents (`FuzzCheckProof`) and the filter grammar (`FuzzParse`, which also checks that nothing but a known field is ever parsed, D59). **`FuzzCheckProof` found a defect in D60 at once:** a name whose "extension" was longer than 200 characters made the name shortening slice out of range and panic, and the shortening could cut a multi-byte character in half. Such a name is now refused, and the cut keeps whole characters. The failing input is kept under `internal/domain/testdata/fuzz` and replays in every `go test`.
- **A defect found by looking.** The screenshots taken for a review showed the risk bar on the Applications page empty for every application: `ScoreBar` draws one segment per group of factors, and an application's score (the highest of its findings, D43) has no factors. Without a breakdown it now draws one segment as long as the score on the 1000 scale (doc 13 section 6: "length is points over the 1000 scale"), and nothing for zero; a Vitest case covers both.
- **Unchanged and already in CI**: every Go package (unit job; PostgreSQL and SeaweedFS for the store; envtest for the operator), Vitest, typecheck, lint, Helm lint and templates, the kind end-to-end job, the Compose quick start. The workflow passes actionlint.

## D62. Hierarchy, roll-ups and the posture score they feed (Phase 2, bullet 3)

`hierarchy_node` (migration `00023_hierarchy.sql`) holds a tenant's tree with a dot-joined `path` (e.g. `fintech.payments`), built by `EnsureHierarchyPath`: each segment is slugified to `[a-z0-9_]` (hyphens, spaces and dots fold to `_`, so a path segment can never itself contain a `.` or a SQL wildcard), walked or created one level at a time, `ON CONFLICT (tenant_id, path)` so re-applying an `Application`'s `hierarchy` list is idempotent. `application.hierarchy_node_id` and the denormalized `application.hierarchy_path` (propagated onto `finding.hierarchy_path`, the D28 pattern) let both the query grammar's new `hierarchy:` field and RBAC's `roleScope.allowsHierarchy` (D57) match a node and everything under it with `path = prefix OR path LIKE prefix || '.%'` — equality or a dot-bounded prefix, never a bare `LIKE prefix%`, so `fintech` cannot match `fintech-labs`.

**Found during this review and fixed:**
- **The posture score (docs/06 section 2: weighted open risk normalized by asset count) was never normalized by a real asset count.** `AppSummary` had no asset count at all; `Overview()` passed the tenant's *application* count and `HierarchyRollups()` passed the subtree's *application* count, both as a stand-in for "assets", so two applications or subtrees with the same open risk but very different numbers of assets always scored identically, and the normalization term in the formula was dead in practice. Fixed by adding `AppSummary.AssetCount`, populated by a scalar subquery (`(SELECT count(*) FROM asset WHERE asset.tenant_id = a.tenant_id AND asset.application_id = a.id)`) rather than a second `JOIN asset` next to the existing `JOIN finding` in `summaryCols`, which would otherwise fan out the finding-count aggregates (the same Cartesian-product trap the existing `last_scan` column already works around with a subquery). `HierarchyRollups` gained the equivalent subquery scoped to the subtree. Regression test: `internal/store/posture_score_test.go`, two applications with one asset and ten assets respectively, same single critical finding each, asserting `AssetCount` is correct and the ten-asset application's posture score is strictly higher (less risk per asset) than the one-asset application's.
- **`SaveApplication`'s call into `EnsureHierarchyPath` ran in a second, independent transaction.** `SaveApplication` already holds its own `withTenantTx`-scoped `pgx.Tx`, but called the exported `(*PostgresStore).EnsureHierarchyPath`, which opens *its own* `withTenantTx` — a new connection from the pool, not the one already open — because the outer callback only has a raw `pgx.Tx`, not a tx-bound store. A hierarchy node could therefore commit even if the application write that asked for it later rolled back (worst case: an orphaned-but-harmless `hierarchy_node` row; `ON CONFLICT (tenant_id, path) DO UPDATE` makes a repeat attempt self-heal). Fixed by splitting the walk-or-create loop into `ensureHierarchyPathTx(ctx, tx, …)`, called with the caller's own transaction by both the exported `EnsureHierarchyPath` and `SaveApplication`, so the two writes now commit or roll back together.

Sources: docs/06 section 2 (posture score formula); D28 (scalar-subquery-over-JOIN pattern for adding an aggregate without disturbing existing ones); D56/D57 (the equal-or-dot-prefix boundary rule, applied here to hierarchy paths the same way it was to selectors and RBAC scopes).

## D63. `RiskPolicy`/`ClusterRiskPolicy`/`ClusterSLAPolicy` CEL engine and compliance presets (Phase 2, bullet 3)

The risk-policy CEL engine (`internal/risk/policy.go`) compiles `RiskPolicySpec` (base points per severity, a list of `{name, when, points, reason, group}` factors, band thresholds) with `cel-go`, probing each factor's expression against a `fullInput()` value before accepting the policy so a misspelled field (`vuln.epps` for `vuln.epss`) is rejected at apply time instead of silently evaluating to `false` at scoring time forever after. `BuiltinSpec()` is exactly the docs/06 section 2 formula (KEV +300, EPSS tiers, internet-facing, sensitive data, criticality, production track, a WAF/API-gateway compensating-control reduction) expressed as data rather than code, so a tenant can override it with their own `ClusterRiskPolicy`/`RiskPolicy` without a code change.

**Five compliance `ClusterSLAPolicy` presets ship under `deploy/presets/` (and an embedded copy under `internal/config/presets/`), as docs/06 section 4 asks for.** Reviewed against their cited standards and corrected where the comment overclaimed or conflated sources (no day-count numbers were changed, only the citations):
- `pci-dss`: 30-day critical/high is PCI DSS v4.0.1 requirement 6.3.3 (patch critical/high-risk vulnerabilities within 30 days of the patch's release); 11.3.1 adds the post-remediation rescan. The medium/low tiers are not separately mandated by 6.3.3 and are now labelled as Rampart's own extension.
- `fedramp-rev5`: the 30/30/90/180-day tiers are FedRAMP's commonly published continuous-monitoring remediation timelines, applied against the NIST SP 800-53 Rev 5 baseline FedRAMP currently uses (the preset's name refers to that baseline, not to Rev 5 itself setting the day counts).
- `cisa-bod`: the day-count matrix (critical 15d, high 30d) is CISA BOD 19-02 ("Vulnerability Remediation Requirements for Internet-Accessible Systems"); the original comment also cited BOD 22-01 for the same 15d/30d figures, which is wrong — 22-01 does not set a flat day count, it requires remediation by the specific due date CISA publishes per KEV entry. That mechanism is what `caps.kevDueDate: true` already enforces (`domain.SLAPolicy.Due`: never later than the KEV catalog's own due date), so the preset was functionally correct; only the comment was corrected to attribute each directive to the mechanism it actually governs.
- `fedramp-vdr`: **initially flagged as unverified in this section; now confirmed against the primary source and corrected.** A first review pass could not find a public document for FedRAMP's incoming Vulnerability Detection and Response (VDR) / Vulnerability Evaluation and Reporting (VER) rules and marked the preset "UNVERIFIED". Pulling FedRAMP's own machine-readable dataset directly (`github.com/FedRAMP/rules`, `fedramp-consolidated-rules.json` — the canonical source behind FedRAMP Notice NTC-0014, FedRAMP's response to CISA BOD 26-04, mandatory from 2026-12-07 with a grace period to 2027-03-07) confirms the standard is real and gives its exact structure: rule `VDR-TFR-PVR` sets remediation timeframes as a matrix of **certification class (A/B/C/D) × Potential Agency Impact N-rating (`VER-EVA-EPA`, N0–N5) × exploitability/reachability**, not a flat per-severity table — e.g. Class A/B at PAIN N5, internet-reachable and likely-exploitable, is 4 days; Class D at the same rating is 12 hours. Both `VDR-TFR-PVR` and the related `VER-TFR-EVU` ("evaluate within") are `SHOULD` (recommended) rules, not `MUST`; the one `MUST` number is `VER-TFR-MAV`: a vulnerability not fully mitigated or remediated within 192 days of evaluation must be categorized as an accepted vulnerability. The preset's `critical: 4d` is exactly the Class A/B PAIN-N5 cell; `high: 14d` is `VER-TFR-EVU`'s Class A evaluation window (a different rule, not a remediation cell); `medium: 30d`/`low: 90d` have no single matching cell and are now labelled as Rampart's own accelerated approximation of the matrix's lower-PAIN cells (which range 8–192 days by class). The YAML comment was rewritten to cite the exact rule IDs and this simplification rather than imply a literal one-to-one match, and `caps.maxDays: 90` is noted as intentionally tighter than `VER-TFR-MAV`'s 192-day mandatory ceiling.

Sources: PCI Security Standards Council, PCI DSS v4.0.1 (requirements 6.3.3, 11.3.1); CISA BOD 19-02 (https://www.cisa.gov/news-events/directives/bod-19-02-vulnerability-remediation-requirements-internet-accessible-systems) and BOD 22-01 (https://www.cisa.gov/known-exploited-vulnerabilities-catalog); FedRAMP continuous monitoring guidance (commonly cited 30/30/90/180-day legacy tiers); FedRAMP Consolidated Rules for 2026, rules `VDR-TFR-PVR`, `VER-TFR-EVU`, `VER-EVA-EPA`, `VER-TFR-MAV` (https://github.com/FedRAMP/rules, `fedramp-consolidated-rules.json`); FedRAMP Notice NTC-0014 (https://www.fedramp.gov/notices/0014).

## D64. `IdentityProvider`/`ClusterIdentityProvider`: built, with dynamic multi-IdP OIDC login (Phase 2, bullet 5)

D8 and D27 commit a real feature set for Phase 2: `IdentityProvider`/`ClusterIdentityProvider` CRDs, a domain-claim approval workflow (`status.domains[].approved`), a `ClusterIdentityProvider` tenant allowlist, and `AccessBinding` subjects qualified by `idp`. An earlier pass of this review found the two CRDs existed but `rampart apply` treated both kinds as a no-op that still reported success — recorded as an open gap, not a placeholder. **That gap is now closed**: `internal/domain/identity_provider.go` (the domain type and `Validate`/`IsTenantAllowed`/`IsDomainApproved`), `internal/store/identity_provider.go` (`SaveIdentityProvider`/`GetIdentityProvider`/`ListIdentityProviders`/`DeleteIdentityProvider`/`ApproveDomainClaim`, migration `00025_identity_provider.sql`, schema version 25), `internal/operator/reconciler.go`'s `IdentityProviderReconciler`/`ClusterIdentityProviderReconciler`, and `internal/auth/handlers.go`'s dynamic per-IdP OIDC login path (`login()`/`callback()` now resolve `idp=<name>` against a stored `IdentityProvider` instead of only ever accepting `idp=default`) are all built and tested (`internal/auth/oidc_flow_test.go`, `internal/domain/identity_provider_test.go`, `internal/operator/operator_test.go`, `internal/config/apply/apply_test.go`).

**Three real bugs were found and fixed during this review, before the feature was usable:**
- **Reconciling or re-applying an `IdentityProvider` silently reset every domain-claim approval to unapproved.** Both `apply.go`'s `identityprovider` case and `IdentityProviderReconciler.Reconcile` built a brand-new `Status.Domains` from the spec on every call — `SaveIdentityProvider`'s `ON CONFLICT ... DO UPDATE SET status = EXCLUDED.status` is a full column overwrite, not a merge, so a platform admin's earlier `ApproveDomainClaim` was silently undone by the next apply or periodic reconcile, re-locking out an already-approved domain. Fixed by loading the existing stored provider first and carrying forward any domain's approval that is still declared in the new spec, only appending a fresh unapproved entry for a domain that is genuinely new.
- **The domain-approval check was called with the full e-mail address, not the domain.** `IsDomainApproved(claims.Email)` compared `"alice@acme.com"` against declared domains like `"acme.com"` with `strings.EqualFold` — which can never match, so once `login.emailDomains` was set, *every* login failed with `domain_unverified`, including already-approved domains. Fixed by extracting the part after the last `@` (and trimming a stray leading `@` from either side of the comparison) before comparing, case-insensitively, against both the declared domains and the stored approvals.
- **A dynamic IdentityProvider's OIDC client was rebuilt from scratch on every single login and every callback**, each doing its own live `.well-known/openid-configuration` discovery round-trip to the external issuer — twice per login flow, for every request, for every dynamic IdP. Fixed with a cache on `Handlers` (`oidcPool map[string]*OIDCClient` behind a `sync.RWMutex`, plus a `singleflight.Group` so concurrent logins for the same not-yet-cached IdP coalesce into one discovery call instead of racing). The cache key is `idp.Name + Issuer + ClientID + redirectURL + sha256(ClientSecret)[:8] + IdentityProvider.UpdatedAt` — rotating the client secret, or any other spec edit that bumps `UpdatedAt`, produces a new key automatically rather than needing an explicit invalidation path, and inserting a new entry for an IdP evicts that IdP's older cached entries (keyed by the same `idp.Name + "|"` prefix) so a long-running process doesn't accumulate one stale `*OIDCClient` per rotation forever.

**One structural gap found and fixed**: migration `00025_identity_provider.sql` originally granted `rampart_app`/`rampart_ro` plain `SELECT` on `identity_provider` with no Row-Level Security at all — every other tenant-scoped table in this schema since migration `00013` (`access_binding`, `hierarchy_node`, …) enables and forces RLS with a `tenant_isolation` policy. The Go code only ever reads/writes this table as `rampart_system` (which bypasses RLS) and filters by `tenant_id` itself, so this was not a reachable cross-tenant leak through any code path reviewed, but it was a quiet regression of the project's belt-and-suspenders RLS discipline (ADR 0005). Fixed: `ENABLE`/`FORCE ROW LEVEL SECURITY` plus a `tenant_isolation` policy, with `OR tenant_id IS NULL` added to the predicate (unlike `hierarchy_node`'s) so a tenant session can still see cluster-wide `ClusterIdentityProvider` rows, which must be visible to every tenant by design.

**Still open, deliberately out of scope here**: SAML (`idpObj.Type != "oidc"` is refused with `501 Not Implemented` rather than silently mishandled — correct and intentional, not a bug); who may call `ApproveDomainClaim` over HTTP (no route was reviewed yet — confirm it is gated to a platform-admin role before exposing it); re-checking `IsTenantAllowed` inside `callback()` itself (currently relies on the tenant coming from the sealed `loginState` cookie set after `login()`'s own check already passed — not exploitable today, but not defense-in-depth either).

Sources: this engagement's own earlier research into multi-tenant OIDC caching patterns (a `sync.RWMutex`-guarded, config-version-keyed client cache, analogous to Pinniped's Supervisor and to `DBPolicy`'s existing TTL-cached risk/SLA policies in `internal/scoring/scoring.go`); the established RLS convention from ADR 0005 and migration `00013_access_binding.sql`/`00023_hierarchy.sql`.

## D65. CLI device login (RFC 8628), and two bugs this review found in it (Phase 2, bullet 5)

The CLI device flow (`internal/auth/device.go`, `internal/auth/handlers.go`) follows RFC 8628: `POST /auth/device/code` returns a `device_code`/`user_code` pair and a `verification_uri_complete` with the code pre-filled; the signed-in user visits `/auth/device`, confirms, and the CLI's poll of `POST /auth/device/token` returns `authorization_pending` until then, or `expired_token`/`access_denied`/`invalid_grant`. State is in-memory per replica (an approval on one replica is invisible to another), which is acceptable for a single-replica MVP deployment and is recorded here as a known limitation rather than a bug, pending a shared store (Postgres or Valkey) if Rampart ever runs multi-replica.

**Two real bugs found during this review, both fixed:**
- **Reflected XSS.** `GET /auth/device?user_code=…` reflected the query parameter into the page with `fmt.Fprintf(w, "…%s…", userCode)` — raw string interpolation into an HTML attribute (`value="…"`). A `user_code` of `"><script>…</script>` broke out of the attribute and ran as a signed-in victim, who reached the page by following a link or scanning a QR code the attacker supplied (the real CLI prints such a link with the user code pre-filled by design). Fixed by rendering through `html/template` (context-aware auto-escaping), plus a defense-in-depth filter (`sanitizeUserCodeForDisplay`) that keeps only the device user-code alphabet (`BCDFGHJKLMNPQRSTVWXZ23456789` and `-`, capped at 9 characters) before the value ever reaches the template, and `X-Content-Type-Options: nosniff` / a restrictive `Content-Security-Policy` on the response. Regression test: `TestDevicePageEscapesUntrustedInput`.
- **The issued token always carried every scope, regardless of what the CLI asked for.** `VerifyUserCode` hardcoded `scopes := []string{"ingest", "read", "triage", "admin"}` instead of consulting the device-code request's `Scope` field — a `scope=read` request from the CLI silently received an `admin`-scoped token. Scopes are not yet enforced anywhere in the API (only the role is), so this had no live-request consequence today, but it is the same shape of bug as a privilege-widening grant and would matter the moment scope enforcement is added. Fixed with `requestedScopes()`, which intersects the requested scope string (RFC 6749 section 3.3, space-separated) against the known scope list and falls back to every scope only when the request is empty or entirely unrecognized (so an older CLI that never sends `scope` keeps working). Regression test: `TestDeviceFlowHonoursRequestedScope`, table-driven over no scope, an unrecognized scope, one recognized scope and two.

Sources: RFC 8628 (OAuth 2.0 Device Authorization Grant); RFC 6749 section 3.3 (scope parameter syntax); OWASP Cross Site Scripting Prevention Cheat Sheet (context-aware output encoding; `html/template` is Go's implementation of that for HTML).

## D66. Ticket-on-critical automation placeholder (Phase 2, bullet 4)

The only built-in automation this phase ships is a placeholder: when a critical finding is upserted during a merge, `internal/ingest/merge.go` calls `ReserveAction(tenantID, PolicyTicketOnCriticalID, findingID, "create_ticket")` against `action_ledger`, whose unique constraint on `(tenant_id, policy_id, finding_id, action)` with `ON CONFLICT DO NOTHING` makes the reservation idempotent and permanent — a repeated or retried ingest of the same finding never re-fires it. `ReserveAction` runs inside the same per-batch transaction as the rest of the merge (confirmed via `InTenantTx`'s tx-bound store wrapper: `ReserveAction`'s own `withTenantTx` detects it is already inside a transaction and reuses it, rather than opening a second one the way D62's hierarchy bug did before the fix above). On first reservation, a `"ticket_created"` `FindingEvent` records "Ticket creation requested for critical finding (connector placeholder)" — no connector exists yet (that is Phase 3's Jira/GitHub Issues/Slack work, docs/09), so today this is only a durable, once-per-finding marker that a future connector can act on.

Sources: docs/09-roadmap.md Phase 2 bullet 4 and Phase 3 (connectors); D25 (the `action_ledger` idempotency pattern this reuses unchanged).

## D67. `rampart findings`, the OpenAPI document and the canonical JSON Schemas (P0, outside the Phase 2 bullets)

Three Phase 0/G6/G7 items landed with this batch, reviewed and found to match their commitments:
- **`rampart findings list` / `rampart findings set-state`** (`cmd/rampart/cli.go`) are thin HTTP client wrappers over the existing query API: filtering is the server-side `?q=` grammar (already reviewed and fixed for silent-field-drop and prefix-boundary bugs earlier in this engagement), not reimplemented client-side, so there is nothing for the CLI to get wrong independently of the API it calls.
- **The OpenAPI document** (`internal/query/openapi.go`) is a `//go:embed` of a static spec served as-is; nothing to review beyond "does it serve."
- **The canonical JSON Schemas** (`schemas/*.v1.json`, promised in Phase 0 / doc 19) gained `issuedraft`, `message`, `rawfinding`, `upstreamproject`; `schemas/schemas_test.go` validates each schema file is well-formed JSON Schema and (where a corresponding Go type exists) round-trips a sample value.

Sources: docs/09-roadmap.md P0 rows (G6 OpenAPI, G7 CLI); docs/19-integration-sdk.md (canonical schemas, Phase 0 commitment).

## D68. The manual upload screen, and an inconsistent fallback path found behind it (Phase 2, bullet 8)

The Workbench gained an upload dialog (`web/src/routes/ingestion/UploadDialog.tsx`, wired into `IngestionRoute.tsx`): drag-and-drop or browse for a report file, pick an application and track, submit. It is plain JSX throughout — no `dangerouslySetInnerHTML`, no raw HTML interpolation of the filename or any other field the server or the user supplies — so untrusted strings (a report's filename, an application slug) render as text and React escapes them the same as everywhere else in the app; no XSS was found here.

**Flagged, not fixed: `internal/query/uploads.go`'s handlers only run their own, independent logic when `a.gw` (the `ingest.Gateway`) is `nil`** — every production wiring (`internal/targets/runner.go`) calls `SetGateway` unconditionally, so in practice only `TestQueryAPI_UploadEndpoints` exercises this path, deliberately, by never calling `SetGateway`. Within that fallback, `handleDirectUpload` never parses the uploaded report at all: it fabricates `Status: RunCompleted` and `Stats.Parsed: 1` without running any parser, so a caller on this path is told a scan completed and found results when nothing was read. `handleCreateUpload`'s fallback also generates a brand-new, unrelated `ScanSourceID` when the caller's `source` isn't already a valid UUID, instead of resolving or creating a named scan source the way the gateway's real path does. Whether this fallback is meant to be a genuine second upload path (e.g. for a deployment mode without a wired ingest gateway) or should simply fail loudly when `a.gw` is `nil` is a scope decision, not a one-line fix, so it is recorded here for the user to decide rather than silently picked.

Sources: none beyond the code itself; this is a correctness/design finding, not a standards question.

## D69. Connector model for Phase 3

- **In-process, configured by a resource.** Jira, GitHub Issues, Slack, Teams, email, signed webhooks and Dependency-Track are Go code in the one binary, run by the `notify` and `sync` targets (docs/02, docs/15). A `Connector` resource is configuration only (type, address, a reference to a Secret); no workload is deployed per connector. The gRPC plugin service of docs/19 is for third-party plugins and is Phase 5.
- **One outbound client.** Every connector call goes through a single HTTP client that resolves the host, refuses private, loopback and link-local addresses (SSRF), limits redirects, response size and time, and retries only idempotent calls with exponential backoff and jitter, honouring `Retry-After` (Jira documents 429 with `Retry-After`). Creating a ticket is made idempotent by the `action_ledger` reservation (D25, D66) plus a label that carries the finding id.
- **Secrets.** Read from `secret_material` at the moment of the call, never logged, never in status. A connector reads only the Secret its resource names.
- **Inbound webhooks are public endpoints.** Signature first (Jira `X-Hub-Signature`, GitHub `X-Hub-Signature-256`, Slack `v0` signature with a five-minute timestamp window), then size limit, then parsing. An unsigned delivery is refused. A delivery id (`X-Atlassian-Webhook-Identifier`, `X-GitHub-Delivery`) deduplicates retries.
- **No loops.** Jira documents no flag for a change made by the caller. A change is ours when its actor is our own account and the state it leaves equals the hash of what we last pushed for that `(finding, ticket)` (D23). GitHub: compare `sender.login` with the app's own login.
- **A ticket never decides (D27).** A resolution mapped to `risk_accepted` or `not_affected` creates a request in the approval workflow.
- **Targets.** Slack uses `chat.postMessage` (a channel per call, returns `ts`) rather than incoming webhooks, which are bound to one channel and return no `ts`. Teams uses the Workflows webhook (Microsoft 365 connectors are being retired); digests are truncated with a link at about 28 KB. Jira's REST-registered webhooks expire after 30 days, so the connector's periodic `Check()` refreshes them and says so in status when it cannot.
- **Direction and connector types.** Every connector declares its direction (`direction: outbound | inbound | bidirectional`). Notifiers (Slack, Teams, Email, Webhook) and Trackers (Jira, GitHub Issues) are outbound, with inbound webhook endpoints for resolution updates and callbacks. Source connectors (`dependencytrack`, `sonarqube`) represent inbound ingestion integrations where Rampart pulls or receives external scans.
- **Platform SSRF allowlist for in-cluster and on-premise integrations.** Strictly requiring public HTTPS would prevent running Dependency-Track inside the same Kubernetes cluster (`http://dtrack.dtrack.svc:8080`) or integrating with internal Jira Data Center / GitLab instances. A platform administrator (operator/server level, not per-tenant) can configure an allowlist of permitted CIDRs (e.g. cluster pod/service networks) and internal host patterns (`*.svc`, `*.internal`). For allowed hosts, internal HTTP is permitted if explicitly enabled. Tenant-configured public connectors remain strictly bounded by public HTTPS and anti-SSRF protections.
- **Reconcile-time DNS resolution policy.** If DNS resolution fails during resource reconciliation (e.g. split-horizon DNS or transient network partition), the connector is not immediately failed with `UnsafeAddress` because strict dial-time SSRF guards in `SafeClient` inspect resolved socket addresses before any TCP handshake.
- **Notification routing filters & deep links.** To prevent notification fatigue (>20 findings), connectors can define routing rules (`minSeverity`, `applications`, `events`). All notification deep links are constructed as absolute HTTPS URLs (`https://<publicUrl>/t/<tenant>/findings/<id>` and `/t/<tenant>/applications/<appName>`) matching the UI routing, preventing Slack and Teams from rejecting invalid relative button URLs.
- **SMTP encryption modes & deadline.** Email SMTP enforces `tlsMode`: `starttls` (mandatory default on port 587/25; fails if server lacks STARTTLS extension), `implicit` (SMTPS direct TLS on port 465), or explicit `insecure` (internal/testing only). The entire SMTP conversation runs under a 30-second context deadline to prevent hanging goroutines on slow servers. Finding summaries in emails are bounded to 16 KiB.
- **Verified and recorded for implementation (with vendor sources, read 2026-11-13):**
  - **Jira Cloud** (Atlassian Developer Docs, `POST /rest/api/3/issue`, read 2026-11-13): `description` formatted strictly in Atlassian Document Format (ADF) JSON (`type: doc, version: 1, content: [...]`), `priority` as an object (`{"name": "High"}`), and `labels` as an array of strings. This will be verified against the first live API call or fixture.
  - **Microsoft Teams** (Microsoft Learn, `m365-custom-connectors`, rollout 18–22 May 2026, read 2026-11-13): Office 365 connectors retired; Teams notifier targets Power Automate Workflows webhooks with Adaptive Cards payload.
  - **GitHub Actions OIDC** (GitHub Docs, `reference/security/oidc`, read 2026-11-13): Token lifetime is not documented as a fixed constant on GitHub's reference page; relying code must read `exp` directly from the token claims and exchange it for a Rampart token (15 minutes).
  - **Dependency-Track** (Dependency-Track 4.x / docs, read 2026-11-13): Pagination offset/1-based indexing is not firmly guaranteed across all versions; the client loops until returning fewer items than `pageSize` and validates against `X-Total-Count`. Webhook publisher supports Basic, Bearer, or custom header authentication configured by administrator. Settle detection remains to be confirmed against a running instance in 3.4.

Sources: docs/20-phase-3-plan.md names each vendor page read on 2026-11-13.

### Spike 6 measurement results and limitations (Phase −1 spike 6 / Milestone 3.0)

Executed on 2026-11-13 (`internal/integrations/spike_test.go`): streaming path selection with CEL expression evaluation across 100,000 synthetic records:
- **Observed throughput**: 100,000 records processed in ~1.15–1.3 seconds (~75,000–86,000 records/sec).
- **Observed memory footprint**: HeapAlloc delta of ~0.2–1.8 MiB, total system memory ~18 MiB.
- **Key architectural takeaway**: Computational cost of CEL evaluation and JSON streaming token walking is minimal and will not be the ingestion bottleneck (PostgreSQL writes, indexing, and deduplication are the primary throughput determinants).
- **Explicit limitations of this spike (not a full benchmark)**:
  1. **Expression simplicity**: Evaluated a single title derivation expression (`rec.id + " in " + dep.name`) rather than a full multi-field mapping AST with regexes and severity transforms.
  2. **Record size**: Tested on small synthetic JSON payloads rather than a real-world 500 MiB report with deeply nested arrays.
  3. **No WebAssembly runtime**: Tier 2 `wazero` sandbox execution was not evaluated here (deferred to Phase 4).
  4. Real-world validation of streaming token walk on giant files remains an ongoing exit check during milestone 3.5.



## D70. Trackers, inbound webhooks and the ticket outbox (Phase 3, milestone 3.2), and what in it is known to need redesign

Written after a review of the first 3.2 code (the Jira and GitHub trackers, the inbound webhook handler, the ticket-on-critical automation) and the fixes that followed. Part A is what was decided and built. Part B is the list of decisions that are **known to be wrong or too small** and that will need a redesign; they are recorded here so they are not mistaken for finished work. Sources: D22, D23, D25, D27, D66, D69; Jira, GitHub and Slack documentation as read in docs/20 section 4.

### A. Decided and built

1. **An inbound webhook is acted on only when the sender is proven, and in this order: size, signature, duplicates, payload.** The first version accepted a delivery with no signature whenever the connector had no secret, or the secret could not be read, and remembered delivery ids before checking the signature. That let anyone who knew a tenant id, a connector name and a finding id ask for a risk acceptance, and, on a tenant with approval switched off (D39), have it granted. Now: a connector with no webhook secret answers 503 and acts on nothing; a body over 1 MiB is refused (413), not cut; the signature is checked (Jira `X-Hub-Signature` with the declared method, GitHub `X-Hub-Signature-256`); only then is the delivery id looked up, in a cache that is bounded and expires, keyed by tenant and connector.
2. **The webhook secret is its own secret.** `webhookSecretRef` on Jira and GitHub connectors (stored as `connector:<name>:webhook:<key>`), separate from the API credential. A token that can call Jira must not also be written into Jira's webhook settings. `twoWaySync` without a `webhookSecretRef` is refused at validation. The operator syncs it and reports `WebhookSecretNotFound` when it is missing.
3. **A ticket is tied to its finding by a record Rampart wrote when it opened the ticket, not by a label.** Anyone who can edit a Jira ticket can add `rampart-finding-<uuid>`; trusting it let a user ask for an acceptance on any finding. The ticket reference is now stored in the ledger row (`result.ticket_id`) and the webhook is acted on only if the ticket in the payload is the one recorded for that finding. The label stays, as a hint for people, shortened to `rampart-f-<32 hex>` (42 characters; the old form was 52 and GitHub's limit for a label is 50). Without a verifier the handler acts on nothing.
4. **Only a change of resolution or status decides, and not Rampart's own.** `jira:issue_updated` with a `resolution` or `status` item in its changelog; a comment, a label edit or a change by the account Rampart uses (`accountId`) decides nothing. GitHub: `closed` with `state_reason: not_planned`, on the configured repository.
5. **A ticket never decides (D27), and a false positive asks a person to look.** "Won't Do" asks for a risk acceptance that follows the tenant's workflow, ending in 90 days or sooner if the tenant allows less (the first version ignored `riskAcceptanceMaxDays`). "False Positive" used to ask for a 90-day acceptance, which would reopen the finding after three months; it now creates an in-app notification and changes nothing.
6. **The ticket is opened outside the merge transaction (the outbox).** The first version called the tracker inside the transaction that holds the finding rows (up to 40 s per ticket), marked the ticket as reserved before knowing it succeeded, and never tried again after a failure. Now the merge only reserves the ticket in `action_ledger` (status `reserved`, migration `00027_ticket_outbox.sql`) and records `ticket_requested`. A sweeper (`connectors.RunTicketSweeper`, every minute, one replica at a time by an advisory lock, started only with the system database role because row-level security hides other tenants from the application role) opens the tickets that are due: one call per attempt; on failure it waits 1, 2, 4 ... minutes up to six hours; after 8 attempts it gives up, records `ticket_failed` and notifies the tenant. A reservation with no tracker waits 10 minutes at a time and is closed after 24 hours, so adding a tracker later does not open a ticket for every critical finding ever seen. A finding that is no longer open gets no ticket.
7. **Tracker requests are bounded and honest.** Creating an issue is not retried inside one call. Summaries are cut to 255 characters and titles to 256 on a character boundary (the findings of an Arabic-speaking team are not ASCII); descriptions are cut. Custom fields cannot replace `project`, `issuetype`, `summary`, `description`, `labels` or `reporter`, and the placeholders docs/04 documents (`{{ finding.risk_score }}` and a few more) are filled, a lone placeholder keeping its type. There is no default project: a Jira connector without `defaultProject` is refused. An error from the tracker reports its status, never its body (a body can echo a finding's text). Text from a scanner goes into a GitHub issue only inside a code fence longer than any backtick run in it, or a code span, so it cannot mention a person, load an image or close an issue. A tracker whose credentials cannot be read is an error, not a reason to send the ticket to another connector. Links use the tenant's slug.
8. **Verified by tests:** unsigned, wrongly signed, API-token-signed and no-secret deliveries are refused and remember nothing; a forged label and a ticket for another finding decide nothing; a comment and an edit of a closed ticket decide nothing; an acceptance never runs past the tenant's limit; an oversize body is refused; PostgreSQL tests cover the outbox (one reservation, the system role sees it and the application role does not, deferral, grace period, backoff and giving up with one notification, a ticket belongs only to its finding, no second ticket, a fixed finding gets none).

### B. Known to be wrong or too small: needs redesign

| # | What | Why it is not enough | Redesign |
|---|---|---|---|
| 1 | **One ticket per finding, kept in the ledger.** The outbox row *is* the ticket record (`action_ledger` has one row per tenant, policy, finding and action). | It cannot hold two trackers for one finding, a ticket for a group of findings (3.6 "one ticket per correlation group"), a new ticket when a fixed finding comes back, or the ticket's state. The ledger is an idempotency device, not a data model. | A `ticket` table: `(tenant, id, connector, external_ref, url, state, created_at)` and a link table to findings (many to many). The ledger keeps only "was it requested". Do this before 3.6. |
| 2 | **A lost answer can still open two tickets.** Not retrying inside one call does not help: when a call times out the sweeper tries again, and Jira may already have created the ticket. | Whether a timed-out or 5xx call created the ticket is unknown, and the retry cannot tell. | Look the ticket up by its label before any attempt after the first. GitHub: list issues filtered by label (documented). Jira: a search by label; the search endpoint changed in 2025 and its current form was **not verified**, so this is not built. Until then a duplicate is possible after an ambiguous failure, and the "no retry within a call" rule is only a partial measure. |
| 3 | **Every critical finding opens a ticket on the first Jira or GitHub connector that is not failing.** No opt-in, no choice of which connector, no limit. | Connecting Jira for two-way sync or for a manual workflow makes it the target of automatic tickets; the first import of a project with 300 critical findings opens 300 tickets in minutes; one tenant can starve the sweeper (50 tickets a pass, oldest first, no fairness). Two trackers are not distinguished. | An explicit `ticketing` policy on the connector (`onCritical: true`, minimum band, project per application), a rate cap per connector and per hour with the rest folded into one summary ticket, and a fair order across tenants. |
| 4 | **4xx answers are retried eight times.** | A wrong project, a missing field or a bad token will not heal; eight attempts over hours only delay the message to a person and waste the tracker's quota. | Classify: 400, 401, 403, 404, 422 give up at once and set the connector's `Connected` to false with the reason; 408, 429 and 5xx retry. |
| 5 | **A false positive only notifies.** D27 says an inbound transition to `risk_accepted` or `not_affected` creates a request. | The workflow has a request only for risk acceptance. A "not affected" request needs a VEX justification, an impact statement and an approver, none of which a Jira resolution carries. | Add a `not_affected` request type to the workflow (with justification chosen by the approver), then let the webhook create it. |
| 6 | **`accountId` is typed by the administrator.** | It is easy to get wrong, and a wrong value means Rampart's own changes are read as decisions. | `Check()` calls `GET /rest/api/3/myself`, stores the account id in the connector status, and the handler reads it from there. |
| 7 | **The inbound endpoint is public and has no rate limit.** The path carries the tenant id, and an unsigned request still costs a connector lookup, a secret read and a signature computation. | A flood of unsigned requests is cheap to send and not free to answer. | Per-address and per-connector limits (the quotas of 3.3), and a cheap check before the secret read. |
| 8 | **The delivery cache is in memory, per process.** | With more than one replica a repeated delivery can reach another replica. The workflow refuses a second acceptance for a finding already covered, which limits the harm. | A table of delivery ids with an expiry, shared by the replicas. |
| 9 | **Jira Data Center and Server are not supported.** The tracker speaks REST v3 and `Check()` calls `/rest/api/3/myself`; Data Center offers v2. | The docs and the tracker's first comment said Data Center. | Either an `apiVersion` setting with a v2 body (plain-text description) or an explicit statement that only Jira Cloud is supported. |
| 10 | **`priority` and `labels` are sent without asking the project.** | A project whose screen has no priority field answers 400 for the whole issue. | At `Check()`, read the project's create metadata and send only what it accepts. |
| 11 | **The ticket sweeper exists only where the process has the system database role.** Without `database.systemUrl` it is not started (and says so). | A deployment with only the application role gets reservations and no tickets. | Either require the system role for the `notify` target, or give the application role a narrow security-definer function that lists the due reservations. |
| 12 | **The migration marks every earlier ledger row `skipped`.** | Correct for the placeholder rows that existed (nothing was ever opened), but it would be wrong for any other kind of action recorded later. | Record the action kind in the status, or never reuse `action_ledger` for anything but tickets. |

### C. Not built
Jira's webhook registration and its 30-day refresh (milestone 3.2 continues), GitHub's secondary rate limits (a 403 with `Retry-After`), updating or closing a ticket when its finding is fixed, and the unmapped-state handling for a ticket reopened in Jira.


## D71. Mass-close guard settings, held-close management and confirmation (Phase 3, milestone 3.3)

Decision D22 introduced the mass-close safety guard (`CloseScopeStepWithGuard`) with built-in default constants (holding close when absent findings exceed 50% and 20 findings). D71 formalizes user configuration, persistence of held closes, review and confirmation API/UI, and safe execution semantics.

### 1. Context and Problems
When a scanner misbehaves (e.g., scanner configuration error, misconfigured branch, scanner crash mid-run, or broken rule set), an empty or truncated scan output would otherwise cause Rampart to mark previously open findings as `fixed` (rescan close). D22 prevented mass unintended closure by holding the close step. However:
1. Fixed constants (50% and 20) were hardcoded and could not be tuned per scanner or application.
2. The findings that were held were not stored anywhere, so the user had no way to inspect or confirm the close without re-running the pipeline.
3. No API or UI existed to view, confirm, or discard held mass-closes.

### 2. Decision and Implementation
1. **Configurable Ingestion Policy on ScanSource:**
   `ScanSourceSpec.IngestionPolicy` (`ingestionPolicy`) allows setting:
   - `maxClosePercent`: percentage threshold (1–100, default 50).
   - `minHeldClose`: minimum absolute count of absent findings before the threshold triggers (min 1, default 20).
   Validated on CRD admission, store persistence, and operator reconciliation.
2. **Table `held_close` and Migration 00029:**
   `held_close (id UUID PRIMARY KEY, tenant_id UUID NOT NULL, ingest_run_id UUID NOT NULL, scope JSONB NOT NULL, finding_ids UUID[] NOT NULL, created_at TIMESTAMPTZ, decided_at TIMESTAMPTZ, decided_by VARCHAR, decision VARCHAR)` with row-level security, tenant isolation, and indexes on `(tenant_id, created_at DESC)` and `(tenant_id, ingest_run_id)`.
3. **Ingest Processor Holding Logic & Notification:**
   When `closeScope` detects that absent findings exceed the policy thresholds, it returns `HeldForConfirmation: true` and the list of `HeldFindingIDs`. The ingest processor persists the `held_close` record, generates an in-app notification `close_held` (`NotifyCloseHeld`), and marks the run status as `completed_with_errors` with reason `close_held`. Errors in notification creation are logged (`slog.Warn`) rather than failing the run.
4. **Safe Confirmation with Scope Lock & Staleness Check:**
   When a maintainer confirms a held close (`POST /api/v1/held-closes/{id}/confirm`):
   - An advisory lock is acquired on the scope hash (`pg_advisory_xact_lock`) to serialize concurrent rescans.
   - For each held finding ID, Rampart queries if newer runs for the same scope have re-detected the finding. If a finding came back between the held run and the confirmation, it is **not** closed.
   - Remaining open absent findings are transitioned to `StateFixed`, `ResolutionFixed`, `DetectionAbsent`, and a `closed_by_rescan` event is appended.
   - The held close is marked `decision = 'confirmed'`, `decided_by = caller`, `decided_at = now()`.
5. **Discard API:**
   `POST /api/v1/held-closes/{id}/discard` marks `decision = 'discarded'` without modifying finding states.
6. **Authorization and Audit:**
   Listing held closes requires `viewer` role; confirming or discarding requires `maintainer` role on the application (`scope.allows`). All confirmation and discard operations record structured audit log entries (`action = "held_close.confirm"` / `"held_close.discard"`).
7. **UI:**
   The Workflow page provides a dedicated "Held Closes" tab with a table of held close scopes, finding counts, and timestamps. Selecting a row opens a detail drawer with the list of affected findings and "Confirm Close" / "Discard" actions for maintainers. The Ingest Run Inspector provides a deep link directly to the held close in Workflow.


## D72. CI OIDC federation and RFC 8693 token exchange (Phase 3, milestone 3.3)

Decision D22 defined the architectural principles for keyless CI pipeline authentication via OIDC federation. D72 specifies the protocol implementation, security controls, schema, and validation semantics.

### 1. Protocol and Endpoint
- Standard OAuth 2.0 Token Exchange (RFC 8693) implemented at `POST /ingest/v1/t/{tenant}/token`.
- Accepts form-encoded requests:
  - `grant_type = urn:ietf:params:oauth:grant-type:token-exchange`
  - `subject_token = <JWT>`
  - `subject_token_type = urn:ietf:params:oauth:token-type:jwt`
  - optional `audience`, `scope`
- Responds with JSON:
  - `access_token = rpt_<random_hex>`
  - `issued_token_type = urn:ietf:params:oauth:token-type:access_token`
  - `token_type = Bearer`
  - `expires_in = 900` (15 minutes)

### 2. Trust Rules and Verification Pipeline
1. **Trust Rules on ScanSource (`source_trust` table, migration 00030):**
   - Each `ScanSource` CRD can declare `trustRules[]` containing: `issuer`, `provider` (`github` or `gitlab`), immutable IDs (`repository_id` and `repository_owner_id` for GitHub; `project_id` and `namespace_id` for GitLab), and optional display name `repository`.
   - Stored in table `source_trust (id UUID PRIMARY KEY, tenant_id UUID, scan_source_id UUID, issuer VARCHAR, provider VARCHAR, repository_id VARCHAR, repository_owner_id VARCHAR, project_id VARCHAR, namespace_id VARCHAR, repository VARCHAR, created_at TIMESTAMPTZ)` with tenant RLS.
2. **Step-by-Step JWT Verification:**
   - **Size Limit:** Max request size capped at 64 KiB.
   - **Algorithm Whitelist:** Only asymmetric signatures (`RS256`, `ES256`) allowed. Insecure algorithms (`none`) and symmetric algorithms (`HS256`, etc.) are rejected immediately.
   - **Issuer Allowlist:** The token's unverified `iss` is extracted and matched against configured trust rules for the specified tenant. If no trust rule exists for the issuer, the request is rejected without contacting external networks.
   - **SSRF-Guarded OIDC Discovery & JWKS Fetching:**
     - Key sets are retrieved via `connectors.SafeClient` using the issuer's `/.well-known/openid-configuration` and `jwks_uri`.
     - Private IP ranges, loopback, metadata addresses (e.g. AWS/GCP `169.254.169.254`), and multicast are blocked at dial time.
     - JWKS responses are cached in memory (1 hour TTL) and automatically refreshed on unknown `kid`.
   - **Signature Verification:** The JWT signature is verified against the fetched key set.
   - **Standard Claims Check:** `exp` (with 1-minute clock skew allowance), `nbf` (with 1-minute skew allowance), and required `jti`.
   - **Audience Enforcement:** The token's audience must match `rampart:<public-host>:<tenant.Slug>` (or explicit tenant UUID).
   - **Immutable ID Matching:**
     - For GitHub: token `repository_id` must match `rule.RepositoryID`, and if set, `repository_owner_id` must match `rule.RepositoryOwnerID`.
     - For GitLab: token `project_id` must match `rule.ProjectID`, and if set, `namespace_id` must match `rule.NamespaceID`.
     - Mutable display strings (e.g. `repository`) alone are never sufficient to authorize an exchange, preventing repository takeover/renaming attacks.

### 3. Global Replay Prevention
- Table `federation_jti (issuer VARCHAR, jti VARCHAR, expires_at TIMESTAMPTZ, PRIMARY KEY (issuer, jti))` in migration 00030.
- Because `jti` uniqueness is guaranteed per-issuer (RFC 7519 §4.1.7), the primary key is `(issuer, jti)`.
- Replay check uses `INSERT INTO federation_jti` during the exchange; a unique constraint violation returns 400 (`invalid_grant: token has already been exchanged`).
- Unexpired JTI records are retained until `exp + 1m skew`.

### 4. Downscoped Ingest Token Issuance and Option Tightening
- The issued token has `role = "ingest"` (rank 5, below `viewer` rank 10), granting access solely to report uploads and ingest runs.
- Token is bound to the matched `scan_source_id`.
- Claims context (repository, git ref, commit SHA) is bound to the token as scopes and enforced on every upload (D80). (This line said a `token_context` column held it; no such column was ever built.)
- **Tighten, Never Loosen (D22):** The client may pass query/scope parameters to raise `minimum_severity` (e.g. `high` instead of `medium`) or disable closing (`close_old_findings=false`). It can never lower severity below the ScanSource setting or turn closing on when disabled on the source.
- Structured audit event `federation.token_exchange` is logged on every successful exchange.


## D73. Rate limiting, replica-shared quotas and RFC 9457 throttling (Phase 3, milestone 3.3)

Milestone 3.3 Section 3.4 introduces systematic request rate limiting, payload size controls, and replica-shared usage quotas across API, ingestion, and webhook endpoints.

### 1. In-Memory Token Bucket Limiter (`internal/ratelimit`)
- High-performance, concurrent token bucket implementation in `internal/ratelimit`.
- Evaluates caller identity:
  - For authenticated API tokens: `api:tok:<tenant_id>:<subject>`.
  - For unauthenticated or address-bound callers: `api:ip:<client_ip>`.
- Token-level configuration:
  - Columns `rate_limit INT` and `quota BIGINT` on table `api_token` (migration `00031_rate_limiting.sql`).
  - When configured on `api_token`, custom limits override global defaults.
  - Global defaults from `limits` config block (`limits.apiPerSecond`, default 50 req/sec; burst `max(10, rate)`).
- **Zero-DB Fast Path (Benchmark Verified):**
  - Requests exceeding the in-memory token bucket are rejected in sub-microsecond time (~760 ns/op) without executing database queries or touching connection pools.
- Standard headers on every response:
  - `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`.
  - On 429: `Retry-After: <seconds>` header.

### 2. Replica-Shared Quotas (`quota_usage` table)
- Quotas that must hold across horizontally scaled instances (e.g. hourly uploads per tenant) are persisted in PostgreSQL table `quota_usage`:
  - `(tenant_id UUID, key TEXT, window_start TIMESTAMPTZ, used BIGINT, PRIMARY KEY (tenant_id, key, window_start))`
  - Row Level Security (RLS) enforced with tenant isolation policy.
  - Increments use atomic upsert:
    `INSERT INTO quota_usage ... ON CONFLICT (tenant_id, key, window_start) DO UPDATE SET used = quota_usage.used + EXCLUDED.used RETURNING used;`
- Ingest upload limits:
  - Evaluated on report uploads (`POST /ingest/v1/reports`, `/uploads`, `/sbom`).
  - Window: 1 hour (`time.Hour`). Limit from `token.Quota` or `limits.ingestPerHour` (default 1000/hour).
  - Exceeding the quota returns 429 Too Many Requests with `Retry-After` computed until the next window boundary.

### 3. Payload Size Bounds
- `limits.reportBytes` (default 50 MiB) enforces maximum request body size on direct report and SBOM uploads.
- Excessively large payloads return HTTP 413 (`payload-too-large`).

### 4. Public Inbound Connector Webhooks
- Specialized rate limiter in `InboundWebhookHandler` on `POST /hooks/{type}/{connectorId}` (moved there by D78; it was `/api/v1/t/{tenant}/connectors/{name}/webhook`):
  - Keyed by `webhook:<client_ip>:<connector_name>`.
  - Configurable via `limits.webhookPerMinute` (default 60 req/min, burst 5).
  - Evaluated immediately before reading the request body, connector lookups, or secret resolution, protecting Rampart from webhook amplification floods.

### 5. RFC 9457 Problem Details
- All 429 responses return `Content-Type: application/problem+json` with:
  - `type: "https://rampart.aspm.dev/problems/rate-limit-exceeded"` for burst/token rate limits.
  - `type: "https://rampart.aspm.dev/problems/quota-exceeded"` for tenant hourly upload quotas.
  - `status: 429`, `title`, `detail`, and `retry_after`.


## D74. Dependency-Track integration (Phase 3, milestone 3.4)

Milestone 3.4 implements the production integration with OWASP Dependency-Track as an upstream SCA source (Flows B & C, triage mode `import`, FPF parser, trailing-edge debounce, and CI gate linking per docs/10 and D23).

### 1. Division of Responsibility & Scoping
- Dependency-Track manages SBOMs, component graphs, and continuous vulnerability matching against NVD, GHSA, and OSV.
- Rampart correlates Dependency-Track SCA findings with SAST, DAST, secrets, and IaC, manages risk policies, SLAs, and gating.
- v1.0 ships Flow B (webhooks) and Flow C (pull findings & portfolio) with triage mode `import`. Write-back and SBOM forwarding are deferred post-v1.0.

### 2. Streaming FPF Parser (`internal/parsers/dependencytrack`)
- Implements `parsers.Parser` contract streaming records one by one without buffering full reports in heap (D15).
- Accepts both FPF export documents (FPF 1.0 to 1.4: `{"version": "1.4", "findings": [...]}`) and direct finding endpoints (`[...]`).
- Maps `component`, `vulnerability`, `analysis`, `attribution`, and `matrix` to `domain.RawFinding`.
- Normalizes severity (UNASSIGNED maps to `domain.SeverityInfo` per doc 10 §4 until enrichment), CVSS vectors (v3, v4, v2 fallback), and CWE IDs.
- Maps Dependency-Track analysis states (`NOT_SET`, `IN_TRIAGE`, `EXPLOITABLE`, `NOT_AFFECTED`, `FALSE_POSITIVE`, `RESOLVED`, `isSuppressed`) to standard OpenVEX statements and justifications.
- Tolerates malformed finding records via `pc.RecordError` without failing the surrounding report (D51).
- Registered in the default integrations registry (`internal/integrations/default.go`).

### 3. Hardened Safe REST Client & Capability Probe (`internal/upstream/dependencytrack/client`)
- Authenticates using `X-Api-Key` header.
- SSRF-safe: supports private network / in-cluster Dependency-Track installations (e.g. `http://dtrack.dtrack.svc:8080`) through platform SSRF allowlists (`domain.PlatformSSRFAllowlist`).
- Probes required capabilities (`VIEW_PORTFOLIO`, `VIEW_VULNERABILITY`) via `/api/v1/team/self`, with automatic fallback to endpoint probing if team self is unavailable.
- Integrated into `DefaultChecker.Check` in `internal/connectors/checker.go`.

### 4. Webhook Receiver with Trailing-Edge Debounce (`internal/upstream/dependencytrack/webhook`)
- Mounted at `POST /hooks/dependency-track/{id}` where `{id}` is the opaque `ScanSource` UUID.
- Authentication verifies `Authorization: Bearer <secret>` in constant time against stored credentials (`scansource:<name>:webhook` or `scansource:<id>:webhook`).
- **Thin event, fat fetch**: treated as an untrusted hint, extracting only project UUIDs from `notification.subject.project.uuid` or `affectedProjects[].uuid`. Acknowledges immediately with HTTP 202 Accepted.
- **Trailing-edge debounce**: Persisted in PostgreSQL table `dtrack_sync (tenant_id, project_uuid, state, dirty, last_sync_at)`. An event during a running sync sets `dirty = true`. Upon completion, if dirty, exactly one trailing sync pass is executed. A burst of 50 events triggers at most two sync runs.
- `BOM_PROCESSING_FAILED` and `BOM_VALIDATION_FAILED` are logged and mark associated ingest runs failed.

### 5. Settle Verification & Identity Mapping Engine (`internal/upstream/dependencytrack/sync`)
- **Settled analysis check**: Reads findings twice separated by backoff or verifies `ProjectMetrics.lastOccurrence > lastBomImport`. If identical or newer, analysis is treated as settled.
- **7-step identity mapping engine**:
  1. Project property: `group=integrations`, `name=rampart.application`.
  2. Project tag prefix: `rampart-app:<slug>`.
  3. Existing asset link: `dtrack_project_uuid` on asset.
  4. purl or repository match against known asset keys.
  5. Parent rule: root parent project name is the application.
  6. CEL rule: expression over project (`name`, `tags`, `classifier`, `purl`).
  7. Fallback: default application, or listed as unmapped in `dtrack_project` table with reason.
- Mapped projects create or link an asset of type `sbom_project` (`dtrack://<sourceID>/<projectUUID>`) and merge findings using `ingest.Merge` under tenant RLS transaction.
- Mass-close guard (D22/D71) prevents dropping findings when zero vulnerabilities are returned.

### 6. CI Gate Integration (`internal/query/gate.go`)
- The CI gate matches `dependency-track` and `dtrack` scanner families.
- When a pipeline uploads an SBOM with `expect: ["sbom"]`, the gate automatically detects any linked Dependency-Track sync run for that build.
- If the sync is still in progress, the gate returns waiting (`"waiting for dependency-track: the linked sync run is <status>"`).
- Once terminal, the findings from the sync run are evaluated against `failOn`, and the run ID is appended to `resp.Runs`.


## D75. Integration SDK, declarative mapping engine, and Wave 2 parsers (Phase 3, milestone 3.5)

Milestone 3.5 implements the Integration SDK extension framework, declarative parser mapping engine, conformance kit, and Wave 2 scanner parsers per docs/19, docs/21 §5, and D15.

### 1. Contracts & Unified Registry (`internal/integrations`)
- Standardized extension contracts:
  - `ParserContract`: streaming ingest (`Detect`, `Parse` via `iter.Seq2[domain.RawFinding, error]`).
  - `SourceContract`, `TrackerContract` and `NotifierContract`. **Superseded by D96:** no real connector ever implemented them, and they were removed.
- The `Descriptor` carries metadata and JSON Schema (`ConfigSchema`, `Secrets`, `Egress`, `Capabilities`), allowing dynamic UI configuration forms and server-side validation without hardcoding forms.
- ~~All built-in connectors are adapted to the contracts and pre-loaded in `DefaultRegistry()`.~~ This was never true (docs/23 K1, K2): the adapters were placeholders, removed by D82, and the contracts by D96.

### 2. Tier 1 Declarative Mapping Engine (`internal/integrations/mapping`)
- Declarative YAML specification (`runtime: mapping`) allows defining streaming parsers without writing Go code.
- **Streaming selector**: walks JSON tokens one record at a time matching JSON path selectors (e.g. `$.dependencies[*].vulns[*]`). Only a single record and its parent context are in heap at any moment. Strict limits enforced: `maxDepth: 64`, `maxRecords: 500,000`.
- **CEL Environment**: expressions compiled once with a cost limit per record (`cel.CostLimit(50,000)`). Standard helper functions: `lowerAscii`, `trim`, `split`, `regexExtract`, `parseCvss`, `toInt`, `firstNonEmpty`, `sha256`. Missing fields evaluate to empty strings/zero rather than panicking.
- **Record Error Isolation**: bad records or evaluation failures are reported through `pc.RecordError` (D51) and skipped, allowing the report to complete.
- **Memory Boundedness**: streaming 50,000 synthetic records operates in < 10 MB heap, verified by automated memory benchmarks.

### 3. Conformance Kit (`internal/integrations/conformance`)
- Test harness `RunSuite` verifies any parser contract:
  - Detection confidence scoring.
  - Parse execution and record error isolation.
  - Secret leakage prevention (D42): asserts raw secrets never leak into `Title`, `Description`, or `Location`.
  - Deterministic idempotency: guarantees identical findings count and keys across repeated runs and reordered inputs.

### 4. Wave 2 Scanner Parsers (`internal/parsers/`)
- Eight new scanners implemented and registered in `DefaultRegistry`:
  1. **Checkov** (`internal/parsers/checkov`): IaC scanner (Terraform, CloudFormation, K8s, Dockerfile) mapping to `domain.CategoryIaC`.
  2. **Bandit** (`internal/parsers/bandit`): Python SAST scanner mapping to `domain.CategorySAST` with CWE extraction.
  3. **Nuclei** (`internal/parsers/nuclei`): DAST template scanner parsing line-delimited JSON (JSONL) with web locations and CVSS vectors.
  4. **OWASP ZAP** (`internal/parsers/zap`): DAST scanner parsing JSON alert trees into web locations.
  5. **OWASP Dependency-Check** (`internal/parsers/dependencycheck`): SCA scanner extracting purls, packages, and vulnerabilities.
  6. **Snyk** (`internal/parsers/snyk`): SCA scanner parsing vulnerabilities, purls, fixed versions, and CVSSv3.
  7. **kube-bench** (`internal/parsers/kubebench`): CIS Kubernetes benchmark scanner filtering failed/warning checks to `domain.CategoryCompliance`.
  8. **Prowler** (`internal/parsers/prowler`): Cloud security and compliance scanner mapping to `domain.CategoryCSPM`.
- Added scanner families to `compliance.FamilyCategories` (`bandit`, `dependency-check`, `snyk`, `kube-bench`) for compliance matrix evaluation.

## D76. Groups, saved views, streaming exports, live updates SSE, and operational dashboards (Phase 3, milestone 3.6)

Milestone 3.6 implements finding groups, saved views, streaming exports, live updates via Server-Sent Events, threat intelligence & CODEOWNERS ownership, and operational monitoring per docs/20, docs/21 §6, and D16/D59.

### 1. Finding Groups & Correlation Group Ticketing (`internal/domain`, `internal/store`)
- **Finding Groups**: User-defined campaign groups (e.g. "Log4j remediation", "Q4 compliance drive").
  - Table `finding_group` (`id`, `tenant_id`, `name`, `description`, `owner`, `created_at`, `updated_at`) and `finding_group_member` (`tenant_id`, `group_id`, `finding_id`) with strict PostgreSQL Row-Level Security (RLS) tenant isolation.
  - API endpoints: `GET /api/v1/groups`, `POST /api/v1/groups`, `GET /api/v1/groups/{id}`, `DELETE /api/v1/groups/{id}`, `POST /api/v1/groups/{id}/members`, `DELETE /api/v1/groups/{id}/members`.
  - Links to ticketing: a finding group or correlation group (`correlation_key`, D24, D37) can be tracked by a single outbound ticket in `ticket_finding` instead of opening N redundant tickets.

### 2. Saved Views with EBNF Grammar Validation (`internal/query/groups_views.go`)
- Table `saved_view` (`id`, `tenant_id`, `owner`, `name`, `query`, `sort`, `scope`, `created_at`, `updated_at`).
- **Scope protection**: Supports `user` (visible only to the owner) and `tenant` (shared across the tenant). A view never widens what the caller is authorized to view.
- **Strict Grammar Re-Validation (D16, D59)**: Stored query text is parsed and validated using `grammar.Parse` on creation and retrieval. Queries containing unknown fields or malformed expressions are rejected with 400 Bad Request to prevent inadvertent broad matches during bulk operations.

### 3. Streaming Query Exports (`internal/query/exports.go`)
- `GET /api/v1/findings/export?format=csv|json|ocsf&q=<query>`:
  - **Memory-bounded streaming**: Writes findings directly to the response writer without holding the complete dataset in memory; capped at 50,000 records.
  - **Proxy Buffering Disabled**: Emits `X-Accel-Buffering: no` so reverse proxies (Nginx, Envoy) flush records immediately.
  - **CSV Export**: Standardized headers (`id`, `rule_id`, `scanner_family`, `title`, `severity`, `category`, `state`, `location`, `risk_score`, `first_seen`, `last_seen`).
  - **JSON Export**: Full JSON array of domain findings.
  - **OCSF Export**: Conforms to OCSF Class 2001 (Security Finding) with normalized `activity_id`, `category_uid`, `class_uid: 2001`, `severity_id` (1–5), and vendor metadata.

### 4. Live Updates via Server-Sent Events (`internal/query/events_sse.go`)
- `GET /api/v1/events`:
  - Real-time event stream for tenant notifications (`run_finished`, `finding_changed`, `held_close_pending`, `ticket_dispatched`).
  - **15-second Keep-Alive**: Emits periodic `: ping\n\n` comments to prevent intermediary proxies, load balancers, and browser timeouts from dropping idle connections.
  - Web client invalidates TanStack Query cache keys on incoming events, eliminating aggressive polling.

### 5. Threat Intelligence (NVD) & CODEOWNERS (`internal/enrich/nvd.go`, `internal/domain/codeowners.go`)
- **NVD API 2.0 Feed Parser (`internal/enrich/nvd.go`)**: Ingests CVE vulnerabilities, CVSS v3.1/v4.0 metrics, and CWE mappings into the persistent `feed_state` store.
- **CODEOWNERS Resolver (`internal/domain/codeowners.go`)**: Parses GitHub/GitLab `CODEOWNERS` rules; matches finding source file paths against glob patterns with last-rule-wins semantics. Only tenant members can be assigned as finding owners (D59).

### 6. Operational Dashboards & Prometheus Alerts (`deploy/helm/rampart`)
- **Prometheus Metrics (`internal/telemetry/metrics.go`)**:
  - `rampart_ticket_outbox_depth` & `rampart_ticket_dispatches_total`: Outbox lag and dispatch success/retry rates.
  - `rampart_connector_status`: Health probe state per connector (1=healthy, 0=disconnected).
  - `rampart_held_close_pending`: Count of held mass-close batches awaiting maintainer review.
  - `rampart_feed_syncs_total`: Threat feed synchronization outcomes.
- **Grafana Sidecar ConfigMaps (`deploy/helm/rampart/templates/dashboards-configmap.yaml`)**:
  - Curated dashboards for "Ingest & Security Overview" and "Operations & Connectors".
- **PrometheusRule (`deploy/helm/rampart/templates/prometheusrule.yaml`)**:
  - Alert rules for stalled ticket outbox (>1 hour), disconnected connectors (>15m), pending held closes (>1h), failing feed syncs, and elevated ingest error rates (>10%).

## D77. The SSRF allowlist is scoped to tenants and connector types (docs/23 C1)

D69 let a platform administrator allow private CIDRs and internal host patterns (an in-cluster Dependency-Track, an on-premise Jira) for **every** connector of **every** tenant. On a shared install that let any tenant admin point a webhook connector at `kubernetes.default.svc`, the bundled object store or any other internal endpoint the exception covered: the always-blocked list (metadata, loopback, link-local) does not include cluster service ranges.

- **The exception names its scope.** `connectors.ssrfAllowlist.tenants` (tenant ids from `Tenant.status.tenantId`, or `"*"`) and `connectors.ssrfAllowlist.connectorTypes` (`dependencyTrack`, `jira`, …, or `"*"`); env `RAMPART_CONNECTORS_SSRF_ALLOWLIST_TENANTS` and `…_CONNECTOR_TYPES`. Both are required whenever CIDRs, hosts or internal HTTP are set; an allowlist without them, a tenant that is not an id, or an unknown connector type is **refused at startup** with the reason, not guessed at (the same rule as D41 and D53). `"*"` must be written explicitly. Tenant ids rather than slugs because a slug can be renamed and the dial-time check only knows the id.
- **Applied where the connector is known.** `PlatformSSRFAllowlist.ScopedTo(tenant, type)` returns the allowlist as it applies to one connector; out of scope it grants nothing (only the test switch `AllowLoopback` survives). The operator validates a `Connector` against its scoped allowlist; the checker, the notifiers (Slack, Teams, webhook) and the trackers (Jira, GitHub) use `SafeClient.Scoped(tenant, type)`; the Dependency-Track probe uses the checker's scoped client.
- **Checked before sending and at dial time.** A scoped client puts its allowlist on each request; the dialer and the redirect check read it from there. A request is also checked just before it is sent (`domain.ValidateOutboundURL`, which refuses a name that does not resolve), because a pooled connection is reused without a new dial: without it a request outside the scope could ride a connection an in-scope connector opened. An unscoped client (for example CI federation key fetching, D72) gets the default policy: public addresses only.
- **Unchanged:** the always-blocked addresses are never allowed; internal HTTP is still allowed only for allow-listed host names, not for IP literals (D69); e-mail keeps refusing internal SMTP hosts.
- **Upgrade note.** An existing configuration with CIDRs or hosts and no scope now fails to start and says what to add. That is deliberate: the previous behaviour was the hole.
- **Not built:** several rules with different hosts for different tenants (one rule today; a list of rules is the next step if needed); an issuer of CI federation on a private network.
- **Tested:** `TestSSRFAllowlistScopedTo` (in scope, other tenant, other type, no tenant, `"*"`, nil, loopback switch), `TestValidateOutboundURLRefusesUnresolvableHost`, `TestSafeClientScopedAllowlist` (unscoped, other tenant and other type refused before any connection; in scope passes the guard), and the configuration refusals in `TestConnectorsSSRFAllowlistConfig`.

Sources: OWASP Server-Side Request Forgery Prevention Cheat Sheet (allow-list per use case; deny internal networks for user-supplied URLs), https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html ; docs/23 C1.

## D78. Inbound webhooks are `/hooks/{type}/{connectorId}` on the ingest gateway (docs/23 C2)

> **Changed by D287:** there is one address for every platform, `/hooks/tracker/{id}`. The rest holds: the tenant comes from the row, and the path names nothing else.

D70 and D73 put the Jira and GitHub callbacks at `POST /api/v1/t/{tenant}/connectors/{name}/webhook`, on the query API. Docs 04 (`status.webhookURL: …/hooks/jira/…`), 11 (the `/hooks` table) and 15 (the route split) put public callbacks under `/hooks` on `ingest-gateway`. The `/api/v1` form had three faults: in distributed mode the Ingress sends `/api` to `query-api`, the read path; it put unauthenticated routes inside the prefix whose rule is "session or API token"; and its URL carried the tenant id and a connector name anyone could guess.

- **The path.** `POST /hooks/jira/{connectorId}` and `POST /hooks/github/{connectorId}`, mounted with the ingest-gateway routes. `{connectorId}` is the connector row's id (UUIDv7, stable across re-applies: `ON CONFLICT` keeps it, and the operator and `rampart apply` read it back before writing the URL). The old route is removed, not kept as an alias: its shape was the problem.
- **The tenant comes from the row, never the path.** The caller is not signed in, so the request has no tenant and row-level security hides every connector from the application role. Migration `00035_connector_webhook_lookup.sql` (schema version 35, chart `minSchemaVersion` 35) adds one `SELECT` policy, `webhook_lookup`, that shows the single row whose id the handler sets in `app.webhook_connector_id` for the lookup transaction only (`set_config(…, true)`). `Store.GetConnectorByID` is the only reader. A security-definer function was not used: the connector table forces row-level security, so even its owner would see nothing without a tenant.
- **A wrong type answers like a missing connector** (404), so the path cannot be used to learn what a connector is. An outbound connector still refuses any delivery (400). The D70 order is unchanged: rate limit (now keyed by address and connector id), size, signature with that tenant's webhook secret, duplicates, payload.
- **Which connectors get a URL.** `domain.InboundWebhookPath`: only Jira and GitHub with two-way sync, the only ones that are called back. The generic `webhook` connector, which only sends, no longer shows a callback URL in its status.
- **Upgrade note.** A Jira or GitHub webhook registered against the old URL stops being delivered: copy the new `status.webhookURL` into Jira or GitHub. The registration itself is still done by hand (D70 part C).
- **Not built here:** Dependency-Track's `/hooks/dependency-track/{id}` (docs/23 K5, its own slice; its `LookupScanSource` reads `scan_source` without a tenant and needs the same kind of policy); a per-connector cap independent of the address (docs/23 C3).
- **Tested:** `TestInbound_PathIsTheConnectorIDAndType` (wrong type, unknown id, the old tenant path, a name instead of an id: all refused and nothing acted on; the right path works), the existing inbound tests on the new path, `TestInboundWebhookPath`, `TestApply_Connector`, and on PostgreSQL `TestGetConnectorByID_OnPostgreSQL` (the application role finds the row and its tenant by id, an unknown id finds nothing, and afterwards another tenant still sees none of the connectors).

Sources: docs 04 §4, 11 (Hooks), 15 (route split); D27 (`ingest-gateway` serves the write path), D70, D73; docs/23 C2.

## D79. A token can only tighten the platform's limits, and the limits in one table (docs/23 C4)

D73 let `api_token.rate_limit` and `api_token.quota` **override** the global defaults, so a token with `rate_limit: 1000` or `quota: 1000000` lifted its tenant above the platform's limit, and whoever can create a token could do it. The hourly upload quota was also counted on one tenant counter but compared with the token's own number, so one token's quota decided for the whole tenant.

- **Tighten, never loosen** (the rule D22 applies to upload options). A token's rate applies only when it is lower than `limits.apiPerSecond`; its burst is then at most the platform's. A token's quota applies only when it is lower than `limits.ingestPerHour`.
- **Two counters.** The tenant counter (`ingest:uploads`) always applies, with the platform limit. A token with a lower quota is also counted on its own counter (`ingest:uploads:token:<subject>`), so it is held to its number without changing what the tenant's other tokens may do. The token counter is checked first; an upload refused by the tenant counter after passing the token counter is counted once on the token, which errs on the strict side.
- **Unchanged from D73:** a failure of the quota store does not block ingest (the in-memory limiter still applies); the limits are per replica in memory (docs/23 C3 is separate).
- **Removed:** the middleware's skip for `/connectors/…/webhook` paths, dead since D78 moved webhooks to `/hooks`.

**The limits, in one place.** Every document that names a limit should point here.

| Limit | Where it is set | Default | Enforced |
|---|---|---|---|
| Requests per second to `/api/v1` and `/ingest/v1` | `limits.apiPerSecond`; a token may lower it | 50 (burst 50, at least 10) | yes, per replica (D73) |
| Uploads per hour per tenant | `limits.ingestPerHour`; a token may lower it for itself | 1000 | yes, shared across replicas in `quota_usage` |
| Request body of a direct upload (`Content-Length`) | `limits.reportBytes` | 50 MiB | yes, at the middleware |
| Direct multipart upload (`POST /reports`) | constant | 32 MiB | yes, in the handler (docs/11) |
| Declared size of a presigned upload | `ingest.maxReportBytes` | 512 MiB | yes, at create and signed into the URL (D9, D34) |
| Webhook deliveries per address and connector | `limits.webhookPerMinute` | 60 a minute, burst 5 | yes (D73, D78) |
| `Tenant.spec.quotas` (`maxIngestsPerHour`, `maxReportBytes`) | docs/04 | — | yes (D233): the smallest of platform, tenant, source and token wins |
| `ScanSource.ingestionPolicy.maxReportBytes` | docs/04 | — | yes, on both upload paths; it only lowers `ingest.maxReportBytes` (D224) |

- **Tested:** `TestTokenCannotRaiseLimits` (a token asking for rate 1000 and quota 1,000,000 is held to the platform's 5 a second and 2 an hour) and `TestTokenQuotaTightensOnItsOwnCounter` (a token with quota 1 gets one upload while another token of the tenant keeps the tenant's quota); the D73 tests unchanged.

Sources: D22 ("clients may tighten, never loosen"); D73; docs/23 C4.

## D80. A federated upload's repository, branch and commit are the token's (docs/23 H2)

D22 says the exchanged token is "bound to the source and the derived context", and D72 said the context was kept in `token_context`. No such column existed, and nothing compared the context: both upload paths took `repository`, `branch` and `commit` from the request (D30). Closing happens only for tracked refs (D10, D22), and the request named the ref, so a CI run on a feature branch could upload with `branch=main` and close `main`'s findings, or write into another repository's asset.

- **The binding.** At the exchange the token gets scopes from the verified claims: `bind:repo:<url>`, `bind:ref:<ref>` and, when the claim is present, `bind:sha:<sha>`. GitHub: `repository` (under `https://github.com` for the public issuer, or the host of a GitHub Enterprise Server issuer `https://HOST/_services/token`; under any other issuer the repository is bound by `owner/repo` alone), `ref`, `sha`. GitLab: the issuer plus `project_path`, `ref` (as `refs/tags/<ref>` when `ref_type` is `tag`), `sha`. Scopes are stored with the token, so every replica and both paths read the same binding.
- **The rule, on both paths** (`POST /ingest/v1/reports` and `/sbom`, and `POST /ingest/v1/uploads`, whose context the parse worker uses later). `BindUploadContext`: a field the request leaves empty is filled from the token; a field it states must agree, or the upload is refused with 403 and the reason. Repositories compare by their normalized key (D56), so `git@github.com:Acme/shop.git` and `https://github.com/acme/shop` agree. `refs/heads/main` and `main` agree; a pull-request or tag ref is kept whole, so a pull-request run stays ephemeral (D10). A commit may be given abbreviated (7 or more characters of the bound sha) and is then stored in full.
- **Tokens without a binding** (personal API tokens, device-login tokens, the UI's uploads) are unchanged: whoever holds them is trusted to state the context, as before.
- **Defence in depth in the exchange.** A trust rule without its immutable ids (`repository_id` and `repository_owner_id`, or `project_id` and `namespace_id`) now matches nothing. Validation already refused such a rule; this keeps a bad stored row from matching every repository of an issuer.
- **Not bound:** `imageRef` and `imageDigest` (no CI claim carries them; an image-scan upload still states them), `environment`, `service`. Optional trust-rule conditions on `ref`, `ref_protected` and `environment` (docs/23 H2 item 3) are not built. Items 1 and 2 are settled in D81.
- **Found while building it:** the tightening scopes `min_sev` and `no_close` reached the direct path only. Fixed in D81.
- **Tested:** `TestFederation_UploadContextIsTheTokens` (exchange, then: a feature-branch token claiming `main`, another repository and another commit are refused on the direct path; the presigned create with `main` is refused; nothing stated, the same values in other spellings, the long ref and the URL form are accepted), `TestFederationBindings` (public GitHub, GitHub Enterprise Server, an unknown issuer, GitLab tags), `TestBindUploadContext` (filling, pull-request ref kept, mismatches, a too-short sha, an unbound token untouched); the existing federation tests and the PostgreSQL token tests.

Sources: GitHub, OpenID Connect reference (claims `repository`, `ref`, `sha`; issuer of GitHub Enterprise Server), https://docs.github.com/en/actions/reference/security/oidc ; GitLab, ID token authentication (claims `project_path`, `ref`, `ref_type`, `sha`), https://docs.gitlab.com/ci/secrets/id_token_authentication/ ; D10, D22, D30, D56, D72; docs/23 H2.

## D81. An ingest token reaches only uploads and the gate; its options reach the presigned path (docs/23 H2)

Two defects found while building D80, and one item of docs/23 H2 that was already built.

- **A CI ingest token could read the whole tenant.** Role `ingest` (D72) is below `viewer`, and `RequireRole(viewer)` refuses it, but most `/api/v1` read routes check only that the caller belongs to the tenant (`resolveTenant`), not the role. A 15-minute federated token, or any API token with role `ingest`, could therefore list every finding, application, risk acceptance, run and export of its tenant. **Now** every route the query API registers passes through one guard: a caller whose role is `ingest` gets 403 everywhere except `POST /api/v1/gate`, which `rampart gate` calls from the pipeline with the token it uploaded with (D26, D37). The guard wraps the routes at registration, so a route added later is covered without remembering to. Callers with no credentials or another role pass through untouched; `/api/v1/me` and the sign-in routes are registered by the auth handlers and stay reachable (they tell a token who it is, nothing about the tenant's data). This is docs/23 H2 item 1: the fix is not to change the rank but to make the write-only role write-only.
- **The presigned path ignored the tightening options.** `min_sev:<severity>` and `no_close`, which a client may ask for at the exchange (D22), were read on the direct path only; the parse worker of a presigned upload never saw the token. **Now** `POST /ingest/v1/uploads` stores them in `upload.options` (a JSONB column the first migration created and nothing used; no migration needed) as `{min_severity, no_close}`, and the worker applies them. `TokenOptions` reads them the same way on both paths.
- **Already built, not documented:** refetching an issuer's keys on an unknown `kid` is limited to once per 15 seconds per issuer (`JWKSCache.GetKeySet`, with `TestFederation_JWKSCacheRateLimiting`). docs/23 H2 item 2 asked for it from the documents alone; the code had it.
- **Tested:** `TestIngestTokenReachesOnlyTheGate` (an ingest token gets 403 on findings, applications, risk acceptances, runs and exports, and is not refused by the gate; a viewer still reads); on PostgreSQL `TestPresignedUpload_AppliesTheTokensOptions` (a token with `min_sev:critical` and `no_close` uploads through a presigned URL; the upload keeps the options and the worker skips the findings below critical). The whole test suite passes.

Sources: D22, D26, D37, D72, D80; docs/23 H2.

## D82. Connectors are created only as resources; the UI lists, describes and validates them (docs/23 C5, K1, K7)

**Decision (user, 2026-11-16):** a `Connector` is created, changed and deleted only as a Kubernetes resource (kubectl, GitOps) or, without Kubernetes, with `rampart apply -f` (D3). The API has no route that writes a connector, and no secret value ever passes through the API or the browser. docs/20 §9.3 item 8 left this open; docs/22 part 3 planned a dialog that took URLs and credentials.

**Why.**
- **Configuration is Kubernetes, data is PostgreSQL** (ADR 0001, docs/02 §1). The same rule already governs `SLAPolicy`, `RiskPolicy`, `IdentityProvider` and `ScanSource`; a second write path for one kind would make two sources of truth.
- **A connector carries secrets.** D1 makes the operator the only reader of Kubernetes Secrets, which it copies, encrypted, into `secret_material`. A UI path would send the secret through the browser and `query-api` into the database, outside the Secret that is its source of truth, and would need its own roles, audit, write-only fields, rotation and the `NameTakenByUI` conflict (D21), all to duplicate what `kubectl apply` already does.
- **It is the product's distinguishing property.** "Configured as code" is one of the four claims of docs/24, and none of the competing products reviewed there documents it. A UI write path would weaken it for the one kind that matters most to an auditor.
- doc 13 §4 allows objects created in the UI in general; for connectors this decision narrows it.

**What was built.**
- `GET /api/v1/connectors`: the tenant's connectors with their spec (secret references only) and the status the operator wrote after its `Check` (D69), `managed_by: resource`.
- `GET /api/v1/connectors/catalogue`: the connector types of this build. Each has its kind, directions, description, the secrets it reads and what they must hold, a config schema **generated by reflection from the Go config struct the server decodes** (so the form cannot drift from the server; a field without `omitempty` is marked required; the server's validation remains the authority), and an example made of a `Connector` and a `Secret` template with placeholders. `TestConnectorCatalogueExamplesApply` applies every example through `internal/config/apply`, the library the operator uses, so an example the server would refuse fails the build.
- `POST /api/v1/connectors/validate`: a dry run. The body is the resource in YAML or JSON, or `{"resource": "<yaml>"}` from the UI. It runs `Connector.ValidateWithAllowlist` with the SSRF allowlist scoped to the caller's tenant and the connector's type (D77), as the operator does, stores nothing, and answers 200 with `{valid, reason, error}`, where `reason` is the one the operator would write (`InvalidSpec`, `NotSupported`, `UnsafeAddress`). A body whose first document is not a `Connector` (for example a `Secret`) is refused.
- **The UI** (`ConnectorCatalogueDialog`, `IntegrationsRoute`): the catalogue comes from the API; choosing a type shows what its secrets must hold and an editable resource; **Validate** calls the dry run and shows the server's answer; **Copy YAML** copies it for `kubectl apply`. Removed: the "Test connection" that waited 700 ms and printed "HTTP 200 OK with valid credentials" without calling anything; "Save", which added a row marked connected to the browser's state only; the YAML that the CRD refused; the four invented connectors the page showed when the list failed; the "Check" button that read the status already on the page. A connector's state is now the operator's `Connected` condition: connected, failing, or not checked yet.
- **The API Tokens tab** was also invented: tokens kept in browser state and a random string presented as a secret. There is no token API. The tab now says how tokens are issued: CI federation (D72, D80) and `rampart login` (D65). A token-management API is not built.
- **Registry placeholders removed (docs/23 K1).** `internal/integrations/builtin_adapters.go` registered a Jira "tracker" returning `RAMPART-101`, a GitHub one returning issue 42, notifiers that sent nothing and a Dependency-Track "source" yielding an invented CVE; nothing but their own test called them. They are deleted; the contract test now asserts that no tracker, notifier or source is registered until real implementations are (docs/23 §6).
- **Dev mock:** the catalogue and the dry run are served for local development.

**Tested:** `TestConnectorsAPI_ReadDescribeValidate` (list, catalogue of seven types, a catalogue example and its JSON form validate; a missing field, a private address, a `Secret` first and an unsupported type are refused with the reason; `POST /api/v1/connectors` does not exist); `TestConnectorCatalogueExamplesApply`; Vitest with axe: the list shows the server's rows and "Not checked yet" for an unchecked connector, the dialog validates against the server twice and never saves or asks for a secret, the tokens tab invents nothing. The Go suite, typecheck, lint, the 138 web tests and the build pass.

Sources: ADR 0001; docs/02 §1; D1, D3, D21, D69, D77; docs/13 §4; docs/23 C5, K1, K7; docs/24 §3–5.

## D83. A held close is superseded by a newer run, and never closes what another source still reports (docs/23 H1)

D71's confirm walks the held findings, skips one that a later run of the same scope saw again, marks the scope's occurrences not present and moves the rest to `fixed`. Reading the code corrected part of docs/23 H1: step 1 of D13 (the scope's occurrences become `present = false`) **was** done. Two defects remained.

- **Another source.** D13 keeps a finding open while any source still reports it. The confirm closed a held finding whatever other scanners said. **Now**, after this scope's occurrences are marked not present, the finding is closed only if no occurrence of any source is still present; otherwise it stays in its state, with its detection still present.
- **Nothing superseded a hold.** After a newer run of the scope, an old hold described a state that no longer existed, and stayed pending for ever: confirming it applied a stale list, and the "held close pending" alert (D76) never cleared. **Now** a hold has a fourth decision, `superseded` (next to confirmed and discarded):
  - On confirm, if a run of the same scope (source, scanner family, asset, track; read from `ingest_run_scope`) completed after the held run, the hold is marked `superseded`, nothing is closed, and the API answers 409 with the reason.
  - When a run's close step runs for a scope, held or not, every older pending hold of that scope is marked `superseded` (`decided_by = system:run:<id>`). A new hold therefore replaces the previous one instead of piling up.
- **Unchanged:** the advisory lock on the scope, the check that a held finding came back in a later run, the audit entry, D71's roles.
- **Kept as it is, for a later decision:** a held run still ends `completed_with_errors` with reason `close_held` (D22). docs/23 H1 suggested `completed` with a flag; the gate and the run page read the status, so changing it is a decision of its own.
- **Tested on PostgreSQL** (`TestHeldClose_SupersededAndOtherSources`): 30 findings, one also reported by another source; a run reporting nothing is held; confirming closes 29 and leaves the one still reported open; a second hold older than a completed run of the scope is superseded and closes nothing; a close step supersedes an older pending hold of its scope and leaves another scope's alone. `TestHeldClose_PostgresScenarios` (D71) unchanged and passing.

Sources: D13, D22, D71, D76; docs/23 H1.

## D84. Exports, the client address, and the Dependency-Track reads (docs/23 E1, C3, K6, DT1)

- **CSV export defuses formulas (E1).** Rule ids, scanner families, titles and paths come from scanners; a cell starting with `=`, `+`, `-`, `@`, a tab or a CR is prefixed with `'`, the same `csvSafe` the audit export uses (D46; CWE-1236, OWASP CSV Injection).
- **A cut export says so (E1).** The export reads one row more than its limit (50,000); when there are more, it answers with `X-Export-Truncated: true` and `X-Export-Limit`. The asynchronous export to object storage that docs 02, 11 and 13 describe for large exports is not built.
- **OCSF class: open, not changed (E1).** The export writes class 2001 (Security Finding), deprecated in favour of 2002, 2003 and 2004; ADR 0003 chose 2007. Reading the OCSF 1.3.0 schema showed that Vulnerability Finding (2002) requires `cloud` and `osint` objects, which an application finding does not naturally have. The class and version are therefore a decision to take with a test against the official schema, not a constant to swap. Until then the output keeps saying what it is ("Security Finding (OCSF 2001)").
- **The client address behind a proxy (C3, first part).** `server.trustedProxies` (env `RAMPART_SERVER_TRUSTED_PROXIES`, CIDRs, validated at startup). `X-Forwarded-For` is read only when the direct peer is one of them, from the right, skipping the trusted proxies; the first other address is the client. Without the setting, or from any other peer, the header is ignored, because anyone can send it (RFC 7239 describes the same chain). Before, the peer address was used always, so behind an ingress every caller shared one rate-limit bucket. Not built from C3: limits shared across replicas (Valkey) and a per-connector cap independent of address.
- **Dependency-Track responses are never cut (K6).** The client read each response through a 10 MiB limit and kept what fit, with no error; a cut finding list would read as findings that disappeared. Now the cap is 64 MiB and a larger response is an error (`ErrResponseTooLarge`), so the run fails and closes nothing (docs/10 §5, D35's rule of refusing rather than cutting).
- **"Settled" is read from the project (DT1).** `CheckSettled` waits until `project.lastVulnerabilityAnalysis >= project.lastBomImport`, read from `GET /api/v1/project/{uuid}`, then reads the findings once. Dependency-Track 4.14.6 sets that field at the end of every analysis, including the one a BOM upload starts, and sends `BOM_PROCESSED` before it (docs/23 DT1, from the sources). The two earlier signals are gone: `ProjectMetrics.lastOccurrence`, which moves only on periodic analysis, and two identical reads, which are also identical before the analysis starts. At the bound the findings are read and the result is "not settled". Still to verify against a running Dependency-Track (docs/23 DT7). The Dependency-Track sync itself is still not wired into the server (K5).
- **Found: NVD is not synced.** D76 lists an NVD API 2.0 parser; `enrich.LoadNVD` exists, but nothing in production calls it and `SyncAll` fetches KEV, EPSS and OSV only. What Rampart syncs is KEV, EPSS and OSV (D35); detection itself comes from the scanners and Dependency-Track (D39).
- **Tested:** `TestExportCSVDefusesFormulas`, `TestClientIPTrustsOnlyConfiguredProxies` (no proxy configured, behind the ingress, a forged leftmost entry, an untrusted peer), the settle tests rewritten for the verified signal (`TestSettleChecker_ImmediateSettle`, `_NeverSettles_Timeout`, `_SettlesWhenTheAnalysisEnds`).

Sources: OWASP, CSV Injection; RFC 7239; OCSF schema 1.3.0, Vulnerability Finding (https://schema.ocsf.io/1.3.0/classes/vulnerability_finding); Dependency-Track 4.14.6 sources (docs/23 §3); D35, D39, D46, D76.

## D85. How D70 part B was resolved, as the code does it (docs/23 C7)

D70 part B listed twelve redesigns; docs/21 marked them done without recording the choices here. Each item, as read in the code on 2026-11-16:

| # | Outcome | Where |
|---|---|---|
| B1 ticket table | `ticket` and `ticket_finding` (many to many); the ledger stays as "was it requested" | migration 28 |
| B2 look up before retry | before a retry, the tracker searches by the finding label (`FindIssueByLabel`) and records what it finds instead of creating a second issue | `connectors/tickets.go` |
| B3 ticketing policy | `spec.ticketing {onCritical, minBand, project, projects, maxPerHour}`; the resolver takes the connector with `onCritical: true`; the hourly cap is enforced per connector; due reservations are taken round-robin across tenants. **Not built:** the summary ticket for findings over the cap (they wait for the next hour) | `domain/connector.go`, `connectors/trackers.go`, `tickets.go` |
| B4 errors that will not heal | 400, 401, 403, 404 and 422 give up at once (`TrackerError`, `IsFatalTrackerError`); 408, 429 and 5xx retry | `domain/connector.go` |
| B5 not_affected request | a webhook mapped to `not_affected` creates a workflow request with its justification | docs/21 §2.4 |
| B6 accountId from /myself | built in D87: the Check reads `/rest/api/3/myself` and the operator stores `status.accountId`, which the inbound handler reads; the spec value stays as a fallback | `connectors/check_trackers.go` |
| B7 public endpoint limits | per address and connector (D73), moved to `/hooks` with the connector id (D78); a per-connector cap independent of address is not built | D73, D78 |
| B8 shared delivery cache | `webhook_delivery` table next to the in-memory cache | migration 28 |
| B9 Jira Data Center | **Jira Cloud only** (REST v3); the tracker's comment still names Data Center and should not | `connectors/trackers.go` |
| B10 project create metadata | built in D87: the Check reads the create metadata of the project and issue type; the tracker sends `priority` and `labels` only when accepted | `connectors/check_trackers.go`, `trackers.go` |
| B11 system role | the sweeper runs only with `database.systemUrl` and the server says so in the log when it is missing; no security-definer function was added | `targets/runner.go` |
| B12 the migration's blanket `skipped` | kept: only rows reserved before the outbox, with an empty result, were marked `skipped` | migration 27 |

D70 part C: closing and commenting on a ticket when its finding is fixed, and notifying on a reopened ticket, were built (docs/21 §2.3, §2.4); Jira webhook registration and its 30-day refresh are not.

Sources: the code paths in the table; D70; docs/21 §1, §2.

## D86. Detection comes from the tools; intelligence about what they report comes from feeds: OCSF 2007, the NVD sync and `ClusterFeedMirror`

**Two jobs, kept apart.** *Detection*, which package or code has which weakness, comes only from the scanners and from Dependency-Track (D39); Rampart has no matcher and never decides by itself that something is vulnerable. *Intelligence* about an identifier a tool already reported (is the CVE exploited, how likely is exploitation, which other ids name it, its CVSS and CWE) comes from public feeds into the global tables, written only by the system role from official sources (D19). Feeds never create a finding; they enrich one. This is the design of docs/00 §4 and docs/01 D2/D3, and D35 built KEV, EPSS and OSV. The two were found to be confused in conversation on 2026-11-16, so the line is written here.

**OCSF export is class 2007 (ADR 0003, docs/01 G4).** D76 wrote class 2001, deprecated; D84 left the class open. The design had already chosen 2007, Application Security Posture Finding. Built against the required attributes read from schema.ocsf.io 1.5.0: `activity_id` 1 (Create), `category_uid` 2, `class_uid` 2007, `type_uid` 200701, `severity_id` 1–5, `time`, `cloud{provider}` (stated as `unknown`: Rampart does not know where an application runs and does not guess), `finding_info{uid, title, desc, types, created_time, first_seen_time, last_seen_time}`, `metadata{version 1.5.0, product}`, and `application{uid}` with `vulnerabilities[]` (the CVE and each CWE) to satisfy "at least one of application, compliance, remediation, vulnerabilities". `status_id`: open 1, under investigation and affected 2, decided (accepted, not affected, out of scope, duplicate) 3, fixed 4. `TestOCSFExportIsClass2007WithRequiredAttributes` checks every required attribute.

**NVD is synced (docs/01 D3, D14).** D76 listed it as built; nothing called it (D84). Now `SyncAll` reads the NVD CVE API 2.0:
- paged by 2,000; the first sync reads every CVE, later syncs only what changed since the last success (`lastModStartDate`/`lastModEndDate`, cursor in `feed_state`), and a gap over 120 days (the API's limit) falls back to a full read;
- paced to NIST's limits: 6 s between requests without a key (5 per 30 s), 0.7 s with one (50 per 30 s); the key is a file (`feeds.nvdApiKeyFile`, sent as the `apiKey` header);
- writes, per CVE: the English description when none is stored, the CWEs, every CVSS metric as `{version, vector, score, source}`, and the best: NVD's **primary** score in the newest version (4.0, 3.1, 3.0), a secondary (CNA) score only when no version has a primary one (a bug found by the test: a secondary 4.0 had beaten a primary 3.1). KEV and EPSS columns are never touched;
- a page over 64 MiB is refused, not cut; on by default, `feeds.nvdDisabled` turns it off, `feeds.nvdUrl` points it at a mirror.
- **What it changes today:** CVSS and CWE on the vulnerability record. The stored risk score still uses severity, KEV and EPSS (D40); computing from the CVSS vector is P1 (docs/01 D4, D54).

**`ClusterFeedMirror` (docs/04; inside v1.0 by D29).** Feed endpoints were configuration-file settings only. Now they are a cluster-scoped resource, kept with the other cluster-wide configuration (`cluster_policy`, kind `feeds`, migration `00036_cluster_feed_mirror.sql`, schema version 36), reconciled by the operator with the policy reconciler and applied by `rampart apply` (one library, D3). The one named `default` is in force, else the first by name (the rule of D41). The sync reads it at the start of every round: each listed feed is read from its mirror; with `egress: deny`, a feed without a mirror is not read at all (air-gapped installs). Refused with the reason, not accepted and ignored (D41): a per-feed `schedule` (every feed runs every `feeds.interval`) and the `cwe` feed (not synced). A mirror change does not flag a re-score (it changes where feeds come from, not a score). CRD in both `crds` folders, operator RBAC in both places, `helm lint` clean.

**Why feeds are not plugins.** Plugins (docs/19) translate a tool's data into findings for one tenant. Feeds write the global tables every tenant reads; a plugin able to write them could change every tenant's severities and scores, which D19 exists to prevent. The feed code stays in the core; the resource decides where it reads from.

**Tested:** the OCSF test above; on PostgreSQL `TestFeeds_NVDSync` (full paged read, CWE and the primary 3.1 score chosen over a secondary 4.0, KEV and EPSS untouched, the API key sent, the second sync incremental) and `TestClusterFeedMirror_OnPostgreSQL` (default wins, a refused spec is never in force); `TestParseFeedMirrorSpec`, `TestApplyMirror` (mirror replaces URLs; deny skips the rest), `TestApply_ClusterFeedMirror`.

Sources: OCSF schema 1.5.0, class Application Security Posture Finding and the objects cloud, finding_info, metadata, application (https://schema.ocsf.io/1.5.0/classes/application_security_posture_finding); NIST, NVD CVE API 2.0 and its rate limits (https://nvd.nist.gov/developers/vulnerabilities, https://nvd.nist.gov/developers/start-here); ADR 0003; docs/00 §4, docs/01 D2–D4, G4; D19, D29, D35, D39, D40, D41.

## D87. The Jira and GitHub Checks call the tracker; the account and the accepted fields come from them (D70 B6, B10)

Two defects found while building B6 and B10:
- **Jira's Check did not call Jira.** `checkJira` validated the address against the SSRF policy and returned; the operator then wrote `Connected=True, AuthOK, "Connector verified successfully"` for credentials nothing had tried.
- **GitHub had no Check.** The switch had no GitHub case, so every GitHub connector answered "unsupported connector type for check" and showed `Connected=False`.

**Now:**
- **Jira:** (1) `GET /rest/api/3/myself` proves the credentials (401 or 403 fails the Check with that reason) and gives the `accountId` Rampart acts as; the operator stores it in `status.accountId`, which the inbound handler already reads to recognise Rampart's own changes (D70 B6; the spec's typed value stays as a fallback). (2) `GET /rest/api/3/issue/createmeta/{project}/issuetypes` must list the configured issue type (default `Bug`), or the Check fails with the reason. (3) `GET /rest/api/3/issue/createmeta/{project}/issuetypes/{id}` gives the fields that screen accepts; the operator stores them in `status.acceptedFields`, and the tracker sends `priority` and `labels` only when they are accepted (D70 B10), because Jira refuses the whole issue for one field its screen lacks. When the fields are unknown (no Check yet), everything is sent as before. A project whose screen lacks `labels` loses the lookup before a retry (D70 B2), which needs the label.
- **GitHub:** `GET /repos/{owner}/{repo}` with the token; the Check fails unless the repository is visible and `permissions.push` is true, because without push access GitHub creates the issue and silently drops labels and assignees (docs/20 §4).
- The checker's results travel in `domain.ConnectorCheckInfo` (`CheckDetailed`); `Check` keeps its signature.
- **Tested:** `TestJiraCheckLearnsAccountAndFields` (account and fields read; refused credentials and a missing issue type fail), `TestGitHubCheckNeedsPushAccess` (push, no push, an invisible repository), `TestJiraCreateSendsOnlyAcceptedFields`.

Sources: Atlassian, Jira Cloud REST API v3, "Get current user" and "Get create metadata issue types for a project" / "Get create field metadata for a project and issue type id" (https://developer.atlassian.com/cloud/jira/platform/rest/v3/api-group-issues/); GitHub REST API, "Get a repository" (permissions) and docs/20 §4; D70.

## D88. Every vulnerability database, free or licensed, as exploitation intelligence through `ClusterFeedMirror`

**The request (2026-11-16):** cover every vulnerability database, including paid ones. D86 already had KEV, EPSS, NVD and OSV. What was missing is the intelligence that separates a CVE someone is exploiting from one nobody is: exploitation reported outside CISA KEV, and whether public exploit code exists. That is what the market's paid feeds sell (VulnCheck, VulnDB/Flashpoint, Recorded Future, Mandiant). The design line of D86 still holds: these sources enrich a CVE a tool reported; none creates a finding (D39), and the code stays in the core because it writes global tables (D19).

**Sources built (optional; a block in the `ClusterFeedMirror` switches each on, `url` makes it a mirror, `tokenFile` is a mounted Secret):**

| Source | Licence | What it gives | How it is read |
|---|---|---|---|
| CISA Vulnrichment (`vulnrichment`) | CC0 | SSVC (stored in `vulnerability.ssvc`); Exploitation `active` means exploited, `poc` means public code; CISA's CVSS and CWEs where NVD has none | the repository archive, every `CVE-*.json`, the ADP container `CISA-ADP` |
| Exploit Database (`exploitdb`) | public (OffSec) | public exploit code: maturity `poc` | `files_exploits.csv`, CVE ids in `codes` |
| Metasploit (`metasploit`) | BSD | an `exploit` module: maturity `weaponized` (auxiliary modules do not count) | `db/modules_metadata_base.json` |
| ENISA EUVD (`euvd`) | public | exploited per ENISA; EUVD ids become aliases of the CVEs Rampart knows | `GET /api/vulnerabilities?exploited=true`, paged by 100, 1 s between pages |
| VulnCheck KEV (`vulncheckKev`) | community (free, token) or commercial | exploited (~80 % more than CISA KEV, per VulnCheck); an XDB exploit gives maturity `poc` | `GET /v3/backup/vulncheck-kev` (Bearer), signed link, archive SHA-256 checked, the token not sent to the storage host |
| Any licensed or in-house feed (`custom[]`) | the customer's licence | exploited and maturity, or full OSV advisories | format `intel-jsonl` (one `{"id","exploited","maturity","reportedAt","evidence"}` per line; a bad line refuses the whole file) or `osv-zip` |

**Why licensed feeds come in through a format, not built-in clients.** VulnDB, Recorded Future, Mandiant, Flashpoint and Snyk require a contract. Their terms restrict redistribution, and we cannot test their APIs without accounts. A client nobody can test is the "claimed but not wired" defect this review keeps finding. The customer who holds the licence exports or proxies the feed into `intel-jsonl` or OSV, the formats the free sources already prove. A custom feed cannot take a built-in feed's name, so licensed data never passes for CISA's or NIST's. The licensed data stays inside the installation; Rampart's exports carry findings, not feed records.

**Storage.** A new table, `vulnerability_exploitation (vulnerability_id, source, exploited, maturity none|poc|weaponized, reported_at, evidence_url)`, is added in migration `00037`, schema version 37, written only by the system role. There is no foreign key, because a source may name a CVE before NVD has it. Each sync **replaces** the source's rows in one transaction, because every source publishes its full list; a CVE a source withdraws therefore stops counting. Rows of a source switched off are deleted at the next round. A source that fails keeps its last good rows. With `egress: deny`, a source without its own `url` is off.

**Precedence.**
- CISA KEV stays in its own columns: `vuln.kev` is still only CISA's, and its due date alone caps SLAs (docs/06 §4).
- Exploitation is the OR over sources; maturity is the highest.
- For CVSS and CWE: NVD's primary score first (D86), then CISA ADP when NVD has nothing. The NVD write still replaces its own values on each sync.

**Risk (docs/06 §2).**
- The CEL environment gains `vuln.exploited`, `vuln.exploited_sources`, and `vuln.exploit_maturity`.
- Built-in factors:
  - `EXPLOITED_REPORTED` (`vuln.exploited && !vuln.kev`, +300, the KEV weight, because SSVC treats active exploitation the same whoever reports it, and KEV is not counted twice);
  - `EXPLOIT_WEAPONIZED` (+120, the "functional/weaponized" row docs/06 already had).
- A finding with no evidence scores exactly as before, so the built-in numbers do not move. A sync round re-scores through `OnSynced` (D28).

**Not built, and why.** These are left out with reasons, not silently:
- CVE List V5: Vulnrichment carries the CISA part we need.
- GitHub Advisory Database: already read through OSV.
- Nuclei templates: detection templates, not exploits.
- VulnCheck's paid indexes (NVD++ and others): through `custom`.

**Tested:**
- `TestParseSources`: each published format, auxiliary modules ignored, intel-jsonl refusals, the SSVC `active` decision, EUVD aliases.
- `TestParseFeedMirrorSpec_OptionalSources`: VulnCheck without a token, a relative or unclean token path, an unknown format, a custom feed named `nvd`, and duplicates are refused.
- `TestBuiltinExploitationFactors`: +420 for exploited and weaponized; KEV plus another source counts once.

Sources:
- CISA Vulnrichment (https://github.com/cisagov/vulnrichment).
- Exploit Database (https://gitlab.com/exploit-database/exploitdb).
- Metasploit Framework `db/modules_metadata_base.json`.
- ENISA EUVD API (https://euvd.enisa.europa.eu/apidoc, base https://euvdservices.enisa.europa.eu). The paths were read from a published OpenAPI description, because the page did not load; they are to be re-checked against ENISA in CI.
- VulnCheck docs, "VulnCheck KEV schema" and "Backup" (https://docs.vulncheck.com).
- VulnDB licensing (vuldb.com/kb/softwarelicense): commercial use requires a contract.
- docs/06 §2–3; D19, D28, D39, D86.

## D89. A vulnerability database can be added as a plugin: a container that fetches, and a format that Rampart loads

**Question (from the owner).** Can each vulnerability database be a plugin, its own container with its own code that fetches and updates, so that anyone can add a new one without changing Rampart?

**Decision: yes, with one boundary. A feed plugin fetches and translates. It never writes to the database.**

```
[feed plugin container]   fetches from its source (public API, licensed feed, in-house list), any language
        │  produces one file in a published format: intel-jsonl or osv-zip (D88)
        ▼
  serves it at a URL (pull)  — or —  posts it to the feed ingest endpoint (push, to build)
        ▼
[Rampart feed loader]      validates the whole file, refuses it on one bad record, writes as rampart_system (D19)
```

**Why the boundary.** The `vulnerability` and `vulnerability_exploitation` tables are global: every tenant's score and SLA read them. A plugin holding database credentials could, through a bug or a compromise, rewrite them for all tenants, and every plugin pod would carry a connection string. D19 keeps one writer for global tables. The contract between a plugin and Rampart is therefore a data format, not code, and not SQL.

**Why it is right.** It is how the established tools split the work:
- OpenCTI connectors are separate containers that talk to the platform's API, never to its database.
- Anchore splits vunnel, which fetches and normalises each provider into files, from grype-db, which builds the database.
- Dependency-Track and Trivy keep their built-in mirrors, which is why the core feeds below stay built in.

**How it differs from a connector (docs/19, docs/23 §6).** A connector is per tenant (namespaced, the tenant's own tracker or source). A feed is global intelligence, so a feed plugin is:
- registered in the cluster-scoped `ClusterFeedMirror`, by a platform administrator only, never by a tenant;
- named with the rule of D88: it cannot take a built-in feed's name, so a plugin's data never passes for CISA's or NIST's;
- detection-free: it only enriches what scanners and Dependency-Track already reported (D39, D86).

**What exists today.** The pull form already works: `ClusterFeedMirror.spec.custom[]` takes `{name, url, format, tokenFile}` (D88). Any container that serves `intel-jsonl` or `osv-zip` at a URL inside the cluster is a feed plugin now.

**What stays built in, and why.** KEV, EPSS, OSV and NVD. The risk score and the KEV due date depend on them, they must work on a fresh install with nothing extra deployed, and they are mirrored for air-gapped installs. The optional sources of D88 (Vulnrichment, ExploitDB, Metasploit, EUVD, VulnCheck KEV) stay in-process for now: they are written and tested, and moving them out is churn with no gain for users. New sources from here on are added as plugins.

**To build (tracked under the plugin design, docs/23 §6):**
1. Push mode: `POST /api/v1/feeds/{name}` with a per-plugin token that can reach that one feed and nothing else. Same validation as pull.
2. A Helm template per plugin: a CronJob or Deployment with its own secret, no database credentials, egress limited to its source.
3. A contract document with the two formats and a small reference plugin, so a licensed-feed customer can write one without touching Rampart.
4. Optional integrity: a `sha256` alongside the file, or a cosign signature checked against a key named in the mirror spec.

Refs: D19, D39, D86, D88; docs/19; docs/23 §6.

## D90. Finding groups belong to an application, and a group or a correlation group gets one ticket (docs/23 C8)

**Found.** The group endpoints (D76) checked nothing but a login. Anyone in the tenant could create or delete any group and put any application's findings in it. A group had no application, so docs 03, 07 and 12, which give it one, could not be applied. "One ticket per correlation group" (D24) and `POST /groups/{id}/ticket` (doc 11) did not exist.

**Decision.**
- **Scope.** `finding_group.application_id` (migration 38). Null means a tenant-wide group, which only an admin may create or delete. Otherwise:

  | Action | Needs |
  |---|---|
  | read | viewer |
  | create, delete | maintainer on the group's application |
  | add a finding | triager on the finding's application; the finding must exist and belong to the group's application (422 otherwise) |
  | remove a finding | triager on its application; a finding that no longer exists needs the group's own role |
  | `POST /groups/{id}/ticket` | maintainer on every application in the group |

  One call adds or removes at most 500 findings.
- **Group ticket.** `POST /groups/{id}/ticket` answers 202. It reserves the ticket on the group row (`ticket_status = reserved`); a second request answers 409 until the first fails. The ticket sweeper opens it: the tracker is never called inside a request (D70).
  - The issue's ID is the group's, so the retry's label search (`FindingLabel`) finds the group's issue, never a member's own.
  - Severity is the worst member's; the body lists the members, worst first, at most 50.
  - On success the ticket is linked to every member in `ticket_finding`, and each member's timeline gets a `ticket_created` event.
  - Retries, backoff, giving up, and treating a 4xx as fatal are the same as for single tickets. A group with no open finding, or a tenant with no tracker, fails at once with the reason stored on the group (`ticket.error`) and may be requested again.
- **One ticket per correlation group.** Before opening a ticket for a reserved finding, the sweeper asks for an open ticket on the same tracker. That ticket must already track another finding with the same `correlation_key` in the same application. If there is one, the finding is linked to it (event status `linked_correlated`). Two tools reporting the same issue therefore make one ticket. The key is read by the store query, because `GetFinding` does not load it.

**Why maintainer for the ticket, and on every application.** Opening an external ticket speaks for the team that owns the code (doc 07 gives groups to the scope's maintainer). A group that spans applications must not let the owner of one open a ticket on another team's behalf.

**Limits, stated:**
- A webhook about a group ticket carries the group's label, so `ticketBelongs` ignores it (`ignored_unknown_ticket`). Closing a group's issue in the tracker does not change its members; members still close one by one, by a rescan or by triage.
- The GitHub issue body links to `/findings/{id}` with the group's id. The group page is the right target; this is to correct when the tracker contract carries a link (docs/23 §6.2).
- Reads are not narrowed per application, as for findings (D48 "not built: restricting reads").

**Tested:**
- `TestFindingGroups_ScopedByApplication`: every row of the table, the 409, and an empty group.
- `TestGroupAndCorrelationTickets_OnPostgreSQL`:
  - two correlated findings make one tracker call, and both are linked;
  - a group makes one call and both members are linked;
  - the application role cannot read the outbox across tenants;
  - a done ticket is not opened again.

Refs: docs 03, 07, 11, 12; D24, D48, D70, D76; docs/23 C8.

## D91. Live updates: one stream, fed by triggers, fanned out by a poller on each replica (docs/23 S1)

**Found.** `GET /api/v1/events` (D76) sent a `connected` message and heartbeats, and nothing else; no code produced an event. Docs 11 and 13 name `GET /stream?topics=`. Nothing filtered by scope, capped streams, or resumed after a drop.

**Decision.**
- **One path:** `GET /api/v1/stream?topics=ingests,findings,operations` (all topics when omitted; an unknown topic is 400). `/api/v1/events` is removed, and the UI moved with it.
- **Producer: statement-level triggers write `live_event`** (migration 39):
  - `finding` insert or update → topic `findings`, with the application;
  - `ingest_run` insert or update → `ingests`, with the application;
  - `held_close`, `risk_acceptance` and `finding_group` changes, and a new `notification` → `operations`.

  A trigger writes at most one row per (tenant, topic, application) per transaction: a merge that upserts 100k findings one statement at a time writes one row per application. Rows are coalesced only within the writer's own transaction (`xact = pg_current_xact_id()`). Coalescing with another transaction's row would hide a change committed after the client had refetched for that row.

  **Why triggers.** Every writer is covered, including ones added later, VEX imports, sweepers and the rescore after a feed sync. No handler has to remember to publish.
- **Fan-out: each replica polls once for all its streams** (`LiveHub`, every 2 s, as the system role).
  - **Why not LISTEN/NOTIFY.** It needs a direct connection (D4) and does not pass through PgBouncer in transaction mode. A poll costs one indexed query per replica every 2 s, whatever the number of streams.
  - **Out-of-order commits.** Ids come from a sequence, so a row can commit below one already seen. The hub's cursor advances only over a run with no hole, and rows above a hole are remembered so they are not delivered twice. A hole still open after 2 minutes is taken as a rolled-back transaction and skipped.
  - Rows older than 1 hour are pruned.
- **What a stream sends:** one message per (topic, application) per poll, carrying the topic and application id and no data. The client refetches with its own permissions, so a message cannot leak what the caller may not read.
  - Rows of other tenants never reach the stream.
  - Rows for an application the caller's scope does not reach are dropped (`scope.allows`, D48). Today every member reads every application, so this is the hook for when reads are narrowed.
- **Resuming.**
  - The SSE id is `<row id>.<unix time>`.
  - On reconnect, `Last-Event-ID` (or `last_event_id` in the query, for a client reconnecting by hand) replays the tenant's rows after it, under row-level security.
  - An id older than the retention, or a replay of 1000 rows or more, gets `event: reset`: the client refetches everything instead of trusting a gap.
  - A stream that falls 64 polls behind also gets `reset`.
- **Limits.**
  - At most 5 streams per user per replica (429 with `Retry-After`).
  - Every write has a 10 s deadline through `http.ResponseController`. This also lifts any server `WriteTimeout` for the stream, so a long stream is not cut. A stuck client is dropped.
  - A stream ends after 30 minutes with `event: reconnect`, so a revoked session or token stops receiving at the next reconnect.
  - A heartbeat comment is sent every 15 s.
- **Without the system role** no hub runs and `/stream` answers 503 with `Retry-After`. The UI then polls every 30 s (docs/13 §3) and stops polling when the stream opens.

**Limits, stated:**
- The per-user cap is per replica, not global. Five streams on each of N replicas is bounded by N, and rate limiting covers opening them.
- `live_event` RLS is enabled but not forced, so a migration run by the owner that touches findings does not fail on the trigger. The application and system roles are bound as everywhere.

**Tested:**
- `TestLiveStream`: 503 without a hub; the old path is gone; unknown topic; another tenant's rows and an unsubscribed topic not sent; two rows coalesced into one message with the newest id; an expired `Last-Event-ID` gets `reset`; the sixth stream gets 429.
- `TestLiveHubOutOfOrderIDs`: ids 1, 3, then 2 are each delivered once; a hole is skipped after the wait.
- `TestLiveEvents_OnPostgreSQL`: 50 findings in one transaction write one row; a tenant replays only its own rows; pruning.
- Vitest `useLiveEvents.test.ts`: the path, and what each topic invalidates.

Refs: docs 11, 13 §3; D4, D48, D76; docs/23 S1.

## D92. Dependency-Track runs in the server: River jobs, a schedule, the webhook, one asset key, decisions as requests (docs/23 K5, K6, DT1–DT6)

**Found.** Nothing outside `internal/upstream/dependencytrack` used the sync or the webhook (K5). In detail:
- The webhook was never mounted.
- `LookupScanSource` ran with no tenant, so row-level security hid every row.
- The `ScanSource` could not name a connector.
- The syncer's `MergeEngine` interface did not match `ingest.Engine`, so it could not have been wired as written.
- A sync wrote occurrences under a run id that had no `ingest_run` row, which the foreign key refuses.
- Syncs were bare goroutines.
- The asset key was `dtrack://<sourceID>/<projectUUID>` (DT3).
- DT's analysis on a finding was dropped.
- A hand mapping was overwritten by the next sync.

**Decision.**
- **Configuration (doc 10 §8).** `ScanSource.spec` gains `connector`, `schedule` and `dependencyTrack` (migration 40: `scan_source.connector`, `dtrack_spec`, `schedule_seconds`).
  - The operator and `rampart apply` share one check (`domain.DTrackSourceInput.Check`).
  - The block is decoded strictly. The doc 10 §8 fields this version does not build are refused **by name, with the reason**: `policyViolations`, `sbom`, `manage`, `allowedCIDRs`, `authority`, `sbomForwarding`, `initialSync`, `closeOnInactive`, and triage modes `export` and `bidirectional`. A configuration therefore never claims what the server does not do.
  - `schedule` is a duration or `*/N * * * *`: default 30 min, at least 5 min. Other cron forms are refused rather than misread.
  - The CRD keeps the block as `x-kubernetes-preserve-unknown-fields`, because the operator validates it and its errors name the field.
- **Jobs (K6, ADR 0002, D25).** A sync is a `dtrack_sync` job on the `dtrack-sync` River queue: 4 workers, 5 attempts, 15 min timeout. It survives restarts, its number is bounded, and it takes its turn.
  - The `dtrack_sync` debounce row lets one sync of a project run at a time and turns a burst of events into one trailing job. River is not asked for uniqueness, because its uniqueness covers running jobs and would drop that trailing job.
  - A row still `syncing` an hour after its last touch (a worker that died) is taken as idle.
- **Schedule.** Every minute, one replica (advisory lock) enqueues the portfolio sync of each source whose schedule has passed. This is v1, not a fallback, because DT sends nothing when an analysis ends (DT1). The portfolio sync records every project with its mapping and enqueues the mapped ones; the debounce keeps one job per project.
- **Webhook.**
  - `POST /hooks/dependency-track/{scanSourceId}` is on the gateway like D78's hooks. It answers only when the source has `webhook.enabled`.
  - The source is found through the `webhook_lookup` policy on `scan_source`: `app.webhook_scan_source_id` is set for the one transaction, as D78 does for connectors.
  - The bearer secret is the source's `secretRef` with key `webhook`, compared in constant time.
  - A body over 512 KiB is refused, not cut.
  - The webhook only enqueues ("thin event, fat fetch").
- **The client** is built per job from the Connector: URL, and the API key from `connector:<name>:apiKey`. It goes through the SSRF-safe client scoped to the tenant and the type (D77).
- **Asset key (DT3, D10):** `dtrack://<connector>/<project name>`.
  - With `versions: latest` (default) only the project version DT marks `isLatest` is synced, on track `main`. A DT older than 4.12 does not send `isLatest`, so its projects are recorded as filtered out with that reason: use `versions: all`, where each version is a track.
  - Filters: `onlyActive`, `tags`, `nameRegex` and `classifiers`. A filtered project is recorded with the reason, not silently skipped.
- **Settle (DT1).**
  - A job waits up to 2 min for `lastVulnerabilityAnalysis >= lastBomImport`.
  - If not settled, it reschedules itself in 5 min instead of holding a worker.
  - Once the import is 30 min old, it reads anyway and the run ends `completed_with_errors` / `analysis_unsettled`. The mass-close guard always applies.
- **Reading findings (DT2).** The list is read once, with a cap that fails rather than cuts (D84). The count parsed must equal `X-Total-Count`, and a record that does not parse fails the run. Otherwise the run fails before anything is merged or closed (`ErrCountMismatch`).
- **A sync is an ingest run.** It creates `ingest_run` (`scanner_family dependency-track`, format `dependency-track/api`), merges with the scorer, and closes with the mass-close guard. A held close becomes a `held_close` row as for uploads (D22). The run appears on the Runs page.
- **Mapping.**
  - The seven rules of doc 10 §3 come from the block.
  - A project mapped by hand (`POST /sources/{id}/map`) keeps that mapping across syncs: rule 3 reads it and the upsert never overwrites it.
  - Rule 4 matches an asset whose key is the project's purl.
- **Decisions (DT5).** With `triageSync.mode: import` (default), DT's analysis on a finding is stored in `dtrack_decision`.
  - It is written to the finding's timeline (`upstream_decision`) once, when it first appears or changes.
  - By default it is a **request**: listed as pending at `GET /sources/{id}/decisions`, and applied only when a person decides the finding.
  - With `trustUpstreamDecisions: true` it is applied as a triage decision by `dependency-track:<connector>`. The exception is `risk_accepted`, which needs an owner and an expiry (docs/01 C5) and so always stays a request.
  - `mode: off` ignores DT's analysis.
- **API (DT6).**
  - `GET /sources`: Dependency-Track sources with real state, namely last portfolio sync and error, project, unmapped and pending-decision counts, and the last project error.
  - `GET /sources/{id}/unmapped`.
  - `POST /sources/{id}/map {project_uuid, application_id}`: needs maintainer on the application; only that source's unmapped projects; enqueues a sync of the project.
  - `GET /sources/{id}/decisions`.
  - The `/api/v1/dtrack/...` routes are removed.
- **Gate (DT4, option b).** In this version the gate does not wait for Dependency-Track. `expect: [dependency-track]` answers with that reason instead of waiting: a DT sync run is started by DT's schedule or webhook, not by the build, and carries no commit. Flow A (Rampart uploads the BOM and holds DT's token) is what can tie a sync to a build; it is Phase 5.

**Still to test against a running DT** (DT7, CI with testcontainers): that `lastVulnerabilityAnalysis` moves after an upload with a read-only key, the `BOM_PROCESSED` field names, whether project paging starts at 0 or 1, and DT 5.x.

**Tested:**
- `TestParseDTrackSourceSpec`: what is accepted; every not-built field refused by name; schedules.
- `TestSyncer_SyncProject_MappedAndUnmapped`:
  - the DT3 key;
  - an older version filtered out;
  - a short read against `X-Total-Count` merges and closes nothing;
  - the close step runs with the guard.
- Settle tests: not settled reads nothing; `ReadAnyway`.
- `TestDue`: the schedule.
- Webhook tests: enqueue, not goroutines.
- `TestDTrackAPI_UnmappedProjectsAndMapping`: the source routes; viewer refused; another source's project 404.
- `TestDTrackWiring_OnPostgreSQL`:
  - the webhook lookup with no tenant;
  - the block round-trips;
  - the system role lists all sources;
  - a hand mapping survives an upsert;
  - a decision is new once, and new again when changed;
  - debounce, and a sync stuck for two hours is taken as idle.

Refs: docs 10 §3, §5, §8, §9; D10, D22, D23, D25, D74, D77, D78, D84; docs/23 K5, K6, DT1–DT7.

## D93. Charts for applications: what the market shows, drawn in the workbench's own rules

**Asked.** Charts for the applications that show the vulnerabilities clearly. The owner asked that they follow the best charts in the market.

**What the market converges on** (searched 2026-11-16; vendor docs and guides). Invicti, Checkmarx, Mend, JupiterOne, GitLab's dashboard epic, Apiiro, and the AppSec metrics guides all show the same charts:
1. open findings over time, by severity;
2. time to fix by severity (Metabase recommends the median);
3. SLA compliance by band;
4. velocity: new against fixed, to show whether fixing keeps up (GitLab);
5. the age of what is open, with past 90 days as its own problem;
6. the riskiest applications.

They also agree that trends say more than snapshots.

**Decision.** The application page gains numbers 1, 4 and 5. Numbers 2 and 3 become bars, and number 6 is the list's own bar. The data comes from `GET /api/v1/applications/{id}/trend?days=30|90|180`, which returns, per day: open findings by band, new, and fixed, plus the age buckets of what is open. `AppBandTrend` and `AppAging` compute these from the finding table.

| Chart | Form, and why |
|---|---|
| Open findings over time | **Small multiples**, one panel per band, sharing the day axis and the hover. The validator (dataviz skill) fails the band colours as a categorical set: critical and high are ΔE 9.5 apart in dark mode, and low reads grey. Four coloured lines on one plot would ask the reader to tell them apart by colour. A panel names its band with its shape, its count today, the change over the period and its peak. Pointing at a day in any panel reads that day for all four in one line; arrow keys do the same. The numbers are in a table under the chart. |
| Arriving and fixed | Weekly bars: new above the line in ink, fixed below in the resolved teal. Position carries the meaning, not colour. The caption says whether fixing keeps up ("23 more arrived than were fixed"). |
| How long open findings have waited | Four bars: under 30, 30–90, 90–180 and over 180 days. The two past 90 are set darker, because they are the backlog, not the flow. |
| Time to fix | One bar per band on a shared scale, named with its shape and its value in words. |
| Deadlines | One bar: resolved in time, resolved late, still open past the deadline. These are not risk bands, so they are ink from light to dark, each part named below. |
| Applications list | The "open findings" cell is a bar of the bands, worst first, on **one scale for every row** so the rows compare. Segments are separated by a 2 px gap, and the counts are written under the bar. |

**Rules kept** (docs/13 §6):
- colour only for risk;
- no tiles, cards or pills;
- sentence case;
- every chart's numbers readable as text;
- light and dark checked in a browser (Chromium screenshots against the dev mock).

The hover marker is drawn in HTML, so the stretched plot does not squash it.

**Limit, stated.** A finding is counted in the band it has today. Bands are not stored per day, so a re-scored finding moves its whole history. The chart says so under it. The `trend_daily` read model of docs/12 would keep each day's band.

**Tested:**
- `TestAppBandTrend_OnPostgreSQL`: counts by band per day; a fixed finding leaves the count; new per day; age buckets.
- Vitest `overview.test.tsx`: the page shows the panels' sentence, the velocity caption, the age rows and the named parts of the bars, with axe clean.

Sources:
- appsecsanta.com/aspm-tools/appsec-metrics-guide
- invicti.com/blog/web-security/appsec-kpis-that-matter
- docs.invicti.com/appsec/dashboard
- gitlab.com/groups/gitlab-org/-/epics/16517
- docs.checkmarx.com (Vulnerabilities Dashboard)
- docs.jupiterone.io/features/vulnerability-management/executive-dashboard
- metabase.com/dashboards/vulnerability-management
- apiiro.com/blog/5-top-appsec-metrics-new-dashboards

## D94. Plugins, slice one: a notifier installed as data, and feed plugins that push (docs/23 §6, D89)

**Asked.** Any tool should be addable as a plugin, and vulnerability databases should be plugins too (D89). The full design (docs/23 §6.8) has seven steps. This decision builds the slice that passes its acceptance test, and the feed half of D89. The remaining steps are listed with what replaces them for now.

**Built:**
1. **`IntegrationPackage`, namespaced, data only** (CRD; migration 41 `integration_package`; operator reconciler; `rampart apply`).
   - `runtime: declarative`, `kind: notifier`: a templated HTTP request, the secrets it needs, the hosts it may reach, and a CEL `expect`. The engine is `internal/integrations/declarative`.
   - **Refused, by name:** `tracker`, `source` and `parser` kinds (their engines are not built), and `wasm` and `grpc` runtimes (code is tier 2, and never allowed in a tenant namespace).
   - A package that does not validate is stored with its error and never used, so the UI can say why.
2. **Templates are logic-free.** `{{ message.x }}`, `{{ config.x }}` and `{{ secrets.x }}`, with no filters or loops (docs/19 §6). A field that does not exist is refused at apply time. JSON bodies are rendered by walking the decoded document and re-encoding it, so a value cannot escape its string. Message text is refused in headers.
3. **Egress is enforced twice.** The rendered URL must be https, and its host must be in `egress` (names or `*.domain`; IP addresses refused). The request then goes through the SSRF-safe client scoped to the tenant (D77). A declared host that resolves to a private address is still refused, and so are cross-host redirects (docs/19 §11). `localhost` is accepted as a name: reaching it still needs the platform's loopback allowance.
4. **`Connector.spec.type: plugin`** with `plugin: {name, config, secrets}`.
   - The operator checks the package exists and validates, and checks `config` against its `configSchema`.
   - It requires every declared secret and refuses undeclared ones, and syncs each as `connector:<name>:<secret>`. The secret names come from the descriptor, not from per-type code (§6.4).
   - `Connected` stays `Unknown`/`NotProbed`: a declarative notifier has no check request, and claiming "connected" would be false.
   - The router builds the notifier from the package, so routing rules apply as for built-ins.
5. **Catalogue and UI.**
   - The connector catalogue gains "Installed package", with a complete, applied-in-test example.
   - `GET /api/v1/integration-packages` lists packages with what they may reach, what they need, which connectors use them, and their error.
   - The Integrations page shows them. A plugin connector reads "Package <name>".
   - The connector status pills were replaced by plain words (docs/13 §6).
6. **Feed plugins push** (D89).
   - A `ClusterFeedMirror` custom feed takes `pushTokenFile` instead of `url` (intel-jsonl only; an OSV zip is pulled).
   - `POST /api/v1/feeds/{name}` compares the bearer with that file in constant time. It gives one answer for an unknown feed and a wrong token. It parses the whole file and refuses it whole on one bad line (422), and stages it in `feed_push` (migration 42, max 64 MiB).
   - The feed syncer loads it as the system role on its next round. The API never writes the intelligence tables (D19); a test proves the application role cannot.
   - The Helm chart's `feeds.plugins[]` creates one CronJob per plugin. The CronJob has no database credentials and no service account token, and gets only `RAMPART_FEED_PUSH_URL` and `RAMPART_FEED_TOKEN`. The chart mounts the token into Rampart at `/var/run/rampart/feeds/<name>/token` and, with network policies on, allows the plugin's pods to the API port.
7. **The contract** for authors is docs/25 (both formats, every field, the answers, what is not built).

**Not built in this slice (docs/23 §6.8), and what stands in for them:**
- Step 1, one contract per kind: the built-in notifiers still implement `connectors.Notifier`. A plugin notifier implements the same interface, so the router has one dispatch path.
- Step 3, notifications as River jobs: delivery is still inline (K4).
- `/hooks/{integration}/{id}` for packages.
- Declarative trackers and sources.
- `GET /api/v1/integrations` across all kinds: parsers stay at `GET /api/v1/parsers`.
- Tier 2 (gRPC, WebAssembly, OCI packages with cosign).

**Why a tenant may install a package.** It is data: it can reach only the hosts it declares and those the tenant's allowlist permits. It reads only its own connector's secrets. It cannot run code. This is the tier docs/19 §2 gives to tenant administrators.

**Tested:**
- `TestDeclarativeNotifier`: doc 19's Google Chat example sends; a title with quotes and a brace is escaped; a 500 fails `expect`; a secret pointing at an undeclared host sends nothing; a missing secret is refused.
- `TestParseRefusals`: twelve refusals, by name; config schema checks.
- `TestIntegrationPackageAndPluginConnector`: install; a code runtime refused; a connector `Ready` with its secret synced under its name; `UnknownIntegration`, `PackageInvalid`, and a missing declared secret.
- **`TestPluginNotifierDeliversThroughThePackage`, the acceptance test of §6.8:** a message reaches a fake receiver through a package with no tool-specific code; an undeclared host gets nothing.
- `TestListIntegrationPackages`: the API, with tenant isolation.
- `TestFeedPush`: token, unknown feed, a bad line refused whole, a good file staged.
- `TestFeedPush_OnPostgreSQL`: the application role stages, the syncer loads; the application role cannot write the exploitation table.
- Catalogue examples apply.
- Vitest: the Integrations page lists packages, their reach, their user, and an error.
- `helm template` (offline) renders with and without a plugin; `helm lint` passes.

Refs: docs/19 §2, §6, §7, §11; docs/23 §6; docs/25; D19, D39, D77, D82, D88, D89.

## D95. SBOM export: CycloneDX 1.6 and SPDX 2.3, per asset and merged per application (docs/09 Phase 3.6)

Rampart stores the SBOM each upload carries (D15); until now it could show one and draw its graph, but not give it back as a document another tool reads. Customers hand SBOMs to auditors, to their own customers (the EU Cyber Resilience Act asks a manufacturer to keep one per product) and to tools such as Dependency-Track.

- `GET /api/v1/assets/{id}/sbom?format=cyclonedx|spdx` returns the asset's latest SBOM as a standard document. Without `format` the endpoint keeps its JSON view, so the UI is unchanged.
- `GET /api/v1/applications/{id}/sbom?format=…` merges the latest SBOM of every asset of the application into one document whose subject is the application. Components are merged by purl (else name and version), so a library used by two services appears once and names both assets it came from. It needs PostgreSQL, and answers 404 when no asset has an SBOM yet.
- **CycloneDX 1.6 JSON** (`application/vnd.cyclonedx+json; version=1.6`) and **SPDX 2.3 JSON** (`application/spdx+json`). Both are the versions the OWASP and Linux Foundation tools read today; SPDX 3.0 is not yet read by most of them.
- The SPDX `documentNamespace` is unique per export under `https://spdx.rampart.aspm.dev/`; SPDX 2.3 §6.5 asks only that it be unique, not fetchable.
- The download is an attachment named after the application (or `asset-<id>`), and needs the viewer role, as the SBOM view does. The application route used to read the application id as an asset id and found nothing; it now does what doc 11 says.
- Not built: VEX inside the CycloneDX export (VEX is its own endpoint, D47), signing the document.

Code: `internal/sbomexport`, `internal/query/sbom_export.go`.

Sources: CycloneDX 1.6 specification; SPDX 2.3 specification §6; EU Cyber Resilience Act Annex I part II.

## D96. The tracker, notifier and source contracts are removed; only the parser contract stays (docs/23 C6, K1, K2)

D75 defined one contract per integration kind (docs/19 §3) and said the built-in connectors were adapted to them. They never were: the real trackers implement `domain.Tracker`, the notifiers `connectors.Notifier`, and Dependency-Track is its own syncer (D92). The only implementations of the contracts were placeholder adapters, which D82 deleted. After that the three contracts had no implementation and no caller; only their own test used them.

**Decision.** Remove `SourceContract`, `TrackerContract`, `NotifierContract`, their types, their registry functions, and the unused canonical documents in `internal/domain/canonical.go`. The registry holds parsers only. The working list of what was removed is docs/26.

**Why not migrate the connectors onto them instead (docs/23 §6.2).** A shared contract earns its keep when a second implementation needs the same shape. Today:
- the only second notifier is the declarative package (D94), and it already plugs into `connectors.Notifier`;
- there is one tracker family (Jira, GitHub) behind one interface already;
- there is one source.

Migrating would rewrite working code to fit an interface nothing else uses. The contracts for code plugins (gRPC, WebAssembly, docs/19 §7) are written when that tier is built, from the code that exists then.

**Kept:** `ParserContract`, the parser registry and the conformance kit: the ingest gateway, the processor and parser packages (D98) use them.

## D97. Notifications are one River job per connector and message (docs/23 K4)

**Before.** The ingest worker called the router, which sent to every connector and waited. A slow chat service held the ingest worker, and a failed send was logged and lost. When the new findings could not be read back, the processor made up stand-in findings with random ids, whose links led nowhere.

**Now.**
- The router decides as before: routing rules, the digest above 20 findings (D25), skipping connectors that are not ready. It then queues one `notify_delivery` job per (connector, message) on the `notify` queue instead of sending.
- The job carries the tenant, the connector's name and the message. It carries no secret: the worker loads the connector and resolves its secrets when it sends, so a rotated secret is used.
- A failed send is retried by River, 8 attempts in all as for tickets (D70 A6). A job that runs out stays in River's table as discarded, with its last error.
- A connector deleted since the message was queued ends the job without a retry.
- Without PostgreSQL (the in-memory mode) the router sends inline, as before.
- The stand-in findings are gone: if the findings cannot be read, nothing is sent and the run logs why.
- The enrich, policy and notify job kinds, which had no handler and no caller, are removed.

**Not done:** the jobs are inserted after the merge commits, not inside its transaction. A crash between the two loses that run's notifications; it no longer loses them on every failed send. Inserting in the merge transaction needs the merge to return the routed messages, a larger change to the engine.

Code: `internal/jobs/notify.go`, `internal/connectors/router.go` (`SetDeliveryQueue`, `Deliver`), `internal/targets/runner.go`.

Sources: ADR 0002 (outbox); D25; D70 A6; River's retry policy.

## D98. A parser installed as data; GitLab and Generic JSON parsers (docs/19 §4, docs/09 Phase 3.5)

**Parser packages.** An `IntegrationPackage` with `kind: parser` and `runtime: mapping` describes a report format: how to recognise it, where its records are, and a CEL expression for each field (docs/19 §4). It needs no release, which was the point of the mapping engine D75 built and never connected.
- The package is checked when it is applied, as a notifier package is: the fields are decoded strictly (a misspelled field is refused, not ignored), every CEL expression is compiled, `ruleId` and `title` are required, and so is a way to detect the format.
- A package belongs to its tenant. It parses only that tenant's uploads, chosen by name (`--format pip-audit`) or by detection over the first 64 KiB, in competition with the built-in parsers.
- A built-in parser owns its name and wins a tie, so a package cannot take over a format Rampart already reads.
- Each record runs under the engine's limits: a CEL cost limit per expression, a maximum record count and depth. A bad record is reported as an unreadable record (D51), not a failed run.
- A `Connector` of type `plugin` that names a parser package is refused: a parser is used by uploads, not by a connector.
- The Integrations page lists parser packages with the notifiers.

**GitLab security reports.** One parser reads GitLab's five report types (SAST, secret detection, dependency scanning, container scanning, DAST), schema v14 and v15. Each type is its own scanner family (`gitlab-sast`, …): the close step works per family, and one family would let a SAST upload close the dependency findings of the same pipeline. Secrets are hashed and redacted from the stored record, and authorization and cookie headers are redacted from DAST evidence.

**Generic JSON.** A documented format for tools with no parser, a superset of DefectDojo's Generic Findings Import, so a DefectDojo user's existing exports load unchanged. It is detected only with low confidence unless the file carries `"format": "rampart-generic/v1"`, so it never takes a report another parser reads. The format is specified in `internal/parsers/genericjson`.

The format hint `generic` names it, as docs/04 does.

**Declarative trackers and sources move to Phase 4.** A tracker is not one request: it creates, finds by label, comments, closes, and takes a webhook back, with state between them (D70). A source pages through projects with a cursor and settles (D92). One templated request, which is what a declarative notifier is, describes neither, and an engine that does would be a small programming language. There is also no second tracker or source asking for it yet (D96's rule). Until then a new tracker is built in Go, and a tool that only needs to be told about findings uses a notifier package or the webhook connector.

Sources: docs/19 §4; GitLab security report schemas v15 (gitlab-org/security-products/security-report-schemas); DefectDojo Generic Findings Import documentation.

## D99. Housekeeping for the tables nothing cleaned (docs/23 R1)

Each retention sweep, under its advisory lock and as `rampart_system`, also removes:
- federation token ids (`federation_jti`) and inbound webhook delivery ids (`webhook_delivery`) past their expiry: they exist only to refuse a replay inside that window;
- hourly quota windows (`quota_usage`) older than 48 hours: the limiter reads only the current hour;
- held closes decided more than 90 days ago.

It runs even when retention is off: these rows are bookkeeping, not tenant data a policy keeps. The live events (D91) are pruned by their own poller; `feed_push` and `dtrack_sync` hold one row per feed or project and do not grow; River removes its own finished jobs.

Code: `internal/store/housekeeping.go`, `internal/retention`.

## D100. Outbound webhooks are signed the Standard Webhooks way; `sonarqube` is no longer a connector type (docs/23 C9, C10)

**Signature.** Docs 04 and 11 named two different headers, and the signature covered only the body. A webhook connector now sends:
- `webhook-id`: the message id, the same on every retry, so a receiver can drop a duplicate;
- `webhook-timestamp`: Unix seconds;
- `webhook-signature`: `v1,` + base64 of HMAC-SHA256 over `id.timestamp.body` with the connector's secret.

This is the Standard Webhooks specification, which Svix, Zapier and others verify with ready libraries. A receiver refuses a timestamp more than five minutes old. The old `X-Rampart-Signature-256` and `X-Rampart-Timestamp` headers are no longer sent; no release shipped them. A cross-host redirect of a signed request is refused, as for any credential.

**`sonarqube`.** It was a connector type with no implementation, refused at validation, and the CRD's enum did not allow it. docs/20 §9.3 removed unbuilt types; this one was left behind. It is removed. GitLab, Azure Boards and ServiceNow stay as named refusals: they are planned trackers, and their refusal says so.

Sources: Standard Webhooks specification (standardwebhooks.com, v1).

## D101. Scan coverage on the application page, by kind of testing, instead of a radar

*The drawing was replaced by D258. The table and its rules stay.*

ASPM products often draw an application's testing coverage as a radar: one axis per kind of testing (code, dependencies, secrets, infrastructure as code, images, running application, cloud). The question it answers is a good one: which kinds of testing does this application have, which is it missing, and what did each leave open. The radar answers it badly:
- its shape depends on the order of the axes, so the same data looks different when two axes swap;
- its area grows with the square of a value, so a doubling looks four times as large;
- values cannot be read off it, and two radars side by side cannot be compared.

**Decision.** The application page draws the radar, held to the rules that make it readable, and puts the exact table under it.
- **The radar.** The spokes are always in the table's order, so the shape of one application compares with another's. The distance from the centre is the number of open findings, on a linear scale with its rings numbered; the area is never the measure. The line is neutral ink, because colour is for risk (docs/13 §6). A kind never scanned is a dashed spoke labelled "not scanned", not a point at zero. Every spoke carries its name and its count, and each point names itself on hover.
- **The table** under it is the exact reading: one row per kind of testing, always in the same order (SAST, SCA, secrets, IaC, container images, DAST, cloud and cluster), then any other category something produced.
- **Scanned by** names the scanner families and the last completed scan. A kind with no scan reads "Not scanned", in words: a gap is not a clean result.
- A scan older than 30 days reads "stale".
- **Open findings** is the risk mix bar of the applications list (D93), on one scale shared by every row, with the counts in words beside it. Colour is only the risk of the open findings (docs/13 §6).
- A sentence above the table says how many kinds ran and names the missing and stale ones, so the table need not be read to learn the gaps.
- The per-asset, per-scanner table that was the old "Coverage" section stays, folded, under "By asset and scanner".

**Where the data comes from.** A scanner family counts for the categories `compliance.FamilyCategories` gives it, so this page and the compliance page agree on what was assessed. A family the map does not know (a SARIF tool such as CodeQL, a Generic JSON upload, a parser package) counts for the categories of the findings it produced; a run of such a tool that found nothing is not counted. D102 extends this: a parser id counts as its tool, and a parser package counts for the category it declares, here and on the Compliance page alike.

Code: `internal/query/scan_coverage.go`, `internal/store/aggregates.go` (`OpenByCategory`, `FamilyCategories`), `web/src/routes/applications/ScanCoverage.tsx`.

## D102. Compliance frameworks are resources; a status says why; exceptions, attestations and history are kept

**What a review found (2026-11-16).** D52 built six frameworks as data compiled into the binary, with three honest states (open, clear, not assessed). The review found:
1. A tenant could not add a framework of its own (an internal policy, SOC 2, CIS) without a release. D52 listed this as not built.
2. "Clear" said too much:
   - tenant-wide, one application's scan made a control clear for every application, including those never scanned;
   - a control matched by CWE was "assessed" by a dependency or image scan, so a Trivy scan cleared "Injection" for code no SAST ever read.
3. A risk-accepted finding vanished from its control: the control read "clear", and an auditor could not see the exception or who approved it.
4. Nothing was kept, so "what did 6.3.3 read on 30 June?" had no answer.
5. Scanners missing from the family-to-category map never counted as evidence:
   - CodeQL, OSV-Scanner, Generic JSON and parser packages;
   - and any clean run, which is recorded under its parser's id (`builtin:semgrep`), not the tool's name.
6. `complianceScope`, shown in the Application example of docs/04, was not in the CRD, so Kubernetes dropped it.
7. A control matched by CWE and by category gave a findings link that counted something other than the control.

**Decision.**

1. **Two resources**, the pattern of `RiskPolicy` and `ClusterRiskPolicy`:
   - `ComplianceFramework`, in a tenant's namespace, read by that tenant;
   - `ClusterComplianceFramework`, read by every tenant.

   Both are applied with `kubectl` or `rampart apply`. Details:
   - The spec is checked strictly, as a parser package is (D98): a misspelled field is refused, and every refusal names the control.
   - A name equal to a built-in framework's id is refused.
   - A spec that does not validate is stored with its reason. The last valid one stays in force, and the Compliance page lists the broken one under "Not applied".
   - A tenant framework with the name of a platform one replaces it for that tenant.
   - The six built-in frameworks are unchanged.
2. **A control** says how it is read:
   - **match** by `cwes`, `categories`, or scanner `rules` (`ruleId` may end in `*`), optionally only from `minSeverity` up;
   - **evidence**, the kinds of scan that must have run for it to be read at all;
   - or **manual**, attested by a person.
3. **When a control is assessed:**
   - A control matched by CWE alone needs a code scan, SAST or DAST. A dependency or image scan finds CWEs in other people's code; it does not assess the application's own.
   - Evidence the control names replaces the default.
   - Rules are evidenced by their own scanners.
4. **"Clear" needs evidence everywhere it applies.** Tenant-wide, a control is clear only if every application in the framework's scope had an evidencing scan in the window. Otherwise it reads "not assessed" and says "assessed in 2 of 3 applications".
5. **Scope.**
   - `Application.complianceScope` is a list of labels, such as `pci`, in the CRD and stored.
   - A framework with `appliesTo.complianceScope: pci` reads only the applications that list it.
   - A framework without one reads all of them.
6. **Every status has a sentence** that says why, in words a reader acts on. For example: "Assessed in 2 of 3 applications. The other one had no dependency (SCA) scan in the last 30 days." The same sentence is in the CSV export.
7. **Exceptions.**
   - A risk-accepted finding is counted apart as an approved exception. It does not make a control open.
   - It is always named in the sentence, linked to the findings, and in the CSV.
8. **Attestations.**
   - A maintainer or above (the people who approve risk acceptances, docs/07) records whether a manual control is met: what was checked, an optional https link to the evidence, and an expiry (one year by default, at most three).
   - Attestations are never changed or removed; the newest is the reading.
   - An expired one reads "not assessed".
   - An attestation may be for one application or for the whole tenant.
   - Recording one, and exporting the CSV, are audited.
9. **History.**
   - Every six hours, under an advisory lock, one replica keeps the day's reading of every framework of every tenant, whole and as shown.
   - `?at=2026-06-30` returns the day's kept reading, and the page offers the kept days.
   - Readings are kept 400 days (an annual audit plus a month) and removed by housekeeping (D99).
   - Only the whole-tenant reading is kept; a per-application past reading is not.
10. **Scanner families.**
    - The map gains CodeQL, OSV-Scanner, hadolint, Scorecard, CycloneDX and SPDX.
    - A parser id (`builtin:semgrep`) counts as its tool.
    - A parser package counts for the category it declares.
    - Any other family counts for the categories of the findings it produced.
11. **The findings link of a control** says when it lists only part of the count: "See part of the findings". The query language has no "or" across fields.

**Not built:**
- per-application history;
- CEL conditions in a control (a condition must run in SQL to count findings, and CEL does not);
- OSCAL import and export;
- signing the CSV;
- a stored mapping from a scanner's own control ids, such as kube-bench's CIS ids, other than `rules`.

**Why resources and not a screen to edit frameworks.** Frameworks are policy, like RiskPolicy. Kept in Git and applied by the operator, a change is reviewed, versioned and audited the same way as the rest of the configuration (D69, D82).

Code:
- `internal/compliance` (`spec.go`, `CategoriesOf`, `EvidenceCategories`);
- `internal/query/compliance.go` and `compliance_snapshots.go`;
- `internal/store/compliance.go` and `compliance_frameworks.go`;
- migrations 43 and 44;
- `deploy/crds/complianceframework.yaml` and `clustercomplianceframework.yaml`;
- `web/src/routes/compliance`.

The guide for authors is docs/27.

Sources: PCI DSS v4.0.1 requirement 6 and 12.5.2 (scope); SOC 2 Trust Services Criteria CC7.1, CC8.1 (evidence over a period); ISO/IEC 27001:2022 Annex A 8.25–8.29; NIST SP 800-218 (SSDF); Wiz, DefectDojo, Drata and Secureframe documentation on custom frameworks and controls.

## D103 to D111: decisions of the QA session of 2026-11-17

The test, the bugs and the evaluation of earlier decisions are in docs/28. These are the decisions it made.

| # | Decision | Why |
|---|---|---|
| D103 | **A parser the client names must match the file.** When the named parser scores 0 on the first 64 KiB and another parser recognises it with confidence 40 or more, the upload is refused (HTTP 400 `format-mismatch`; for a presigned upload the permanent error `format_mismatch`). A parser that scores above 0, or no better parser, is not refused. Checkov's `Detect` refuses SARIF | A JSON parser reads a foreign file as an empty scan, and the close step then closes the real findings of the scope |
| D104 | **NUL is replaced at ingest and refused at the API.** The ingest stream is scrubbed (0x00 to a space, `\u0000` to `�`, same length). The query API answers 400 for a NUL in a query parameter or a body that is not a file upload | PostgreSQL stores no NUL in text or jsonb; the result was HTTP 500 for a bad request |
| D105 | **A CVE is described by the feeds, not only by its report.** `GET /api/v1/vulnerabilities/{id}` (record by id or alias; 200 with `known: false` and the public links when no feed has it) and `/{id}/impact` (applications and assets of the tenant, by id or alias, at most 5000 findings) | docs/11; a finding from a report that carried only an id was undescribed |
| D106 | **Inventory is read from the database.** `GET /api/v1/inventory` (assets with open findings) and `/inventory/components?q=&limit=` (packages of the latest SBOM of each asset, default 500, at most 2000) | The page asked for routes that did not exist |
| D107 | **SARIF carries what it can.** A rule id that is a vulnerability id becomes `VulnIDs`; Trivy's `Package:`, `Installed Version:` and `Fixed Version:` lines become the package, with a generic purl; Trivy's category follows the rule tags; a multi-line message does not become the title | KEV, EPSS, the CVE page, the impact and the fingerprint all need the id and the package |
| D108 | **With `versions: latest`, a DT name that has no flagged version reads its newest BOM.** When DT flags one, that one wins | DT sets `isLatest` only on an upload with `isLatest=true`; the default skipped the whole portfolio |
| D109 | **A policy change is recomputed within 30 seconds**, by its own ticker; the breach sweep keeps its interval | The list and the inspector disagreed for up to 15 minutes |
| D110 | **`/readyz` is false until the runner says the server is ready** | Traffic reached a pod that was still migrating |
| D111 | **The mapping runtime fills the fields the built-in parsers fill**: `map.cwes`, `map.cvssVector`, `map.category` (per record, validated), `location.package.manifestPath`, and `PurlBase` derived from the purl. A direct upload answers with the application it was filed under and a warning when it differs from the one named (D10 is unchanged). Triage: a change to the justification or impact statement alone is a decision (`justification_changed`) | See docs/28 §2 and §4 |

Open, from the same session: the `kevDueDate` cap for non-federal use, `extends: default` for a tenant `RiskPolicy`, reads per application (D48, D90), the OpenAPI spec generated from the route table (D54), and the stored raw report of a direct upload. See docs/28 §3 and §5.

## D112 and D113: compliance per application, and framework marks

| # | Decision | Why |
|---|---|---|
| D112 | **An application page says what it meets today.** `GET /api/v1/applications/{id}/compliance` returns, for each framework that reads the application, its controls clear, open and not read, and a verdict (`meets`, `gaps`, `partial`). A framework with a scope reads only the applications that list it, and the others are named. It is the reading of the Compliance page, narrowed to one application: no second set of rules | docs/27 reads a framework for one application; nothing answered "which frameworks does this application meet" |
| D113 | **A framework may carry a logo, read by the server.** `spec.logoUrl` (https, at most 2048 characters) is fetched once by the server with an SSRF-safe client, checked by its bytes (PNG, JPEG, WebP, plain SVG), kept a day, and served from `/api/v1/taxonomies/{id}/logo` with `nosniff` and a sandbox policy; the browser never contacts the address and the CSP stays `img-src 'self' data:`. **Official logos are not bundled**: they are trademarks and recolouring them is an alteration. Built-in frameworks get a mark of Rampart's own (indigo; teal for a framework the organisation installed) | See docs/28 §9 |

## D114 to D116: applications from uploads, SBOM per track, schema version

| # | Decision | Why |
|---|---|---|
| D114 | **Creating an application from an upload is restricted (GitOps governance).** `createApplication=true` makes a missing one only for a maintainer or admin (a triager or CI token gets 403 Forbidden: CI tokens must never create applications, applications must be declared via Kubernetes Application CRD); `=false` answers 404 `application-not-found` and makes nothing; without the parameter it defaults to false (fail-closed, answering 404 for missing applications). The answer has `applicationCreated`. The upload dialog offers "New application..." to a maintainer. An asset that already belongs to an application keeps it (D10) and the answer says so | Prevent shadow applications and typos creating untracked empty apps; enforce GitOps Application CRD as source of truth |
| D115 | **An SBOM belongs to a track of an asset** (migration 45, `sbom.track`, default `default`). The inventory lists the newest SBOM of each track; the asset's single SBOM (export, graph) is the primary track's (`main`, then `default`, else the newest); an ephemeral run saves no SBOM (D10) | One slot per asset let branches replace one another, and a pull request replace the real SBOM |
| D116 | **The schema version is checked by a test.** `CurrentExpectedSchemaVersion` and the chart's `minSchemaVersion` equal the latest migration (45) | docs/21 asked for it; it was forgotten for 43 and 44 |

Open at the time: `ScanSource.spec.trackedRefs` (docs/04, D10) was not built; see D117.

## D117: `ScanSource.spec.trackedRefs`

`spec.trackedRefs` (docs/04) decides which refs of a source change the inventory: an exact name, a prefix ending in `*`, or `*`. The list replaces the defaults (`main`, `master`, `default`, `release/*`, `prod`, `production`); a pull request is always ephemeral; no list keeps the defaults. It is stored in the source's ingestion policy and read at the direct upload, the presigned upload and the runs list (`IsEphemeralFor`; a policy that cannot be read falls back to the defaults, so a read failure never makes a tracked run ephemeral). Validated by the CRD, `rampart apply` and the operator. `SaveScanSource` now overwrites the stored policy, so a list removed from the resource is removed from the source. The match is on the branch; an upload with an `environment` and no `branch` is tracked. docs/28 §10.

## D118: a person's Dependency-Track mapping is read, and the asset follows the mapping

In `SyncProject` and the portfolio sync the order is: the project's stored manual mapping (`manual_ui_mapping`), which bypasses the rules and the project filters; then the seven rules (D92); then the filters. A Dependency-Track asset moves, with its findings, to the application its mapping names when that changes (an upload's asset keeps its application, D10; the mapping is the declared truth for this kind of asset). `POST /sources/{id}/map` accepts any project of the source, and `GET /sources/{id}/projects` lists the mapped ones with the rule that put each there. `domain.DTrackManualMapping` is the rule name. Where `defaultApplication` is set, it takes every project no other rule claimed (docs/10 rule 7): leave it empty on a Dependency-Track that serves several teams. docs/28 §11.

## D119: what changed in an application

`GET /api/v1/applications/{id}/changes?from=&to=` answers which findings appeared, were closed (and how), came back, and were open at the end of a range of days (both included, UTC, at most 366, default 30), with exact counts, the counts of the range of equal length before it, and a count per day. A finding is "new" by `first_seen`, "closed" by `resolved_at` (any resolution), "came back" by a `reactivated` event, "open at an instant" when first seen before it and not closed by it. Lists are cut at 1,000 and the cut is named. No schema change. docs/28 §12.

## D120: a control is out of compliance only past a deadline; the finding page shows its controls

**Before.** Any open finding that bore on a control made the control `open` ("Not met"). That is stricter than the standards. PCI DSS 6.3.3 gives a month for critical patches and leaves the rest to the entity's own risk ranking; Vanta and Drata mark an item overdue only after its SLA, and an SLA miss can be acknowledged; CISA BOD 22-01 sets a due date per KEV entry (federal agencies only).

**Now.**
- `compliance.Control.Breaks` decides whether a finding counts against a control. The same rule exists in SQL (`controlBreaksSQL`); `TestControlBreaks_GoAndSQLAgree_OnPostgreSQL` runs both on the same data so they cannot drift.
- A control with open findings none of which is past its deadline has the new status `at_risk` ("At risk"), with the date the first falls due. Only a finding past its deadline makes the control `open` ("Not met"). The deadline is the finding's SLA due date, or `caps.kevDueDate` where it is earlier (D40/D41).
- At application level `AppFramework` has `at_risk`, `overdue_findings`, `earliest_due`; the verdict is `meets`, `at_risk`, `gaps` or `partial`.
- `GET /api/v1/findings/{id}` returns `controls`: the controls of every installed framework that the finding bears on, with status and deadline. The inspector shows them in a Compliance section (nothing is drawn until loaded; overdue is counted in whole days).
- The application page orders frameworks: pinned, then gaps, then at risk by nearest due date, then partial, then meets; shows 3 and "Show N more". Pins are kept in the browser (`rampart.pinnedFrameworks`).

**No deadline, no clock.** A finding with no deadline at all (no SLA policy applies) cannot be "inside" one, so a control whose open findings have none stays "Not met", as before.

**Known simplification.** The clock starts at `firstSeen` (`startFrom: firstSeen`), not at the release date of the patch as PCI DSS 6.3.3 reads. Rampart has no reliable patch date for every ecosystem; recorded as a limitation.

## D121: threat intelligence feeds as declarative Custom Resources and dedicated UI tab

**Problem.** Threat intelligence feeds (NVD, OSV, CISA KEV, FIRST EPSS) were historically perceived as built-in background processes, with `ClusterFeedMirror` only conceived as a mirror override. Operators need full declarative visibility: feeds should be explicit CRD instances in the Helm chart, inspectable via kubectl, customizable for airgap internal mirrors or private feeds, and removable cleanly.

**Resolution.**
- The Helm chart renders a default `ClusterFeed` / `ClusterFeedMirror` resource (`feeds.defaultMirror.enabled: true`), establishing declared upstream URLs, egress rules, and optional/custom feed endpoints.
- The CRD schema and operator support both `ClusterFeed` and `ClusterFeedMirror` kinds with shortNames (`cfm`, `feed`, `feeds`, `clusterfeed`, `clusterfeeds`), ensuring backward and forward compatibility.
- `GET /api/v1/feeds` queries active mirror configuration and correlated feed states (`records`, `last_sync`, `status`, `error`).
- A dedicated "Vulnerability Feeds" tab in the Integrations page surfaces feed health, synced record counts, egress policies, and an interactive Declarative CRD specification dialog with copyable manifests and kubectl commands.


## D121: a feed sync is run by the system role, and ends as a notification and a Kubernetes Event

**What was wrong (found on dev, 2026-11-17).** The Sync buttons on the Vulnerability Feeds page ran the sync inside the query API with the application pool. That role cannot write the global tables or `feed_state` (D19), the error was dropped, and the API answered 202 whatever happened. So Sync "succeeded", the status never changed, and a failed feed (NVD) stayed on "Error" with the old message. The button also ignored its `feed` parameter, did not use the scheduler's configuration (NVD key, OSV ecosystems, re-score after the sync), and any tenant could trigger a sync that is global.

**Now.**
- `enrich.OnDemand` runs it with the system pool and the scheduler's `FeedConfig`, under the same advisory lock (`ErrSyncBusy` → 409). `Only` limits a round to one feed. The feeds are marked `syncing` before the API answers, so the page sees it at once; a feed that no step ran is put back to `idle`; a `syncing` left by a restart is set to `error` ("interrupted") by the next round that holds the lock.
- Only an administrator may start a sync. A server without `database.systemUrl` or with feeds off answers 501, not 202.
- **Every round ends in one notification per tenant** (`feed_sync` or `feed_sync_failed`, one message for the round, linking to Integrations) **and one Kubernetes Event** in the operator's namespace (`FeedSynced` Normal, `FeedSyncFailed` Warning, about the ClusterFeed). This holds for the scheduled round and for the one asked for on the page. The rule going forward: what tenants are told about the platform's own work is also an Event in the namespace. Notifiers (Slack, webhooks) receive it through the same router as other notifications.
- The page follows the server: it polls every 2 s while a feed says `syncing`, shows the whole error, and when a Test answers but the sync failed it says so (the address is fine; the failure is in the sync).

**Known limits.** A scheduled round every 6 h with all feeds well is a notification every 6 h; there is no setting yet to send failures only. The Event is about `ClusterFeed/default`, in the operator namespace, so `kubectl describe clusterfeed` (which reads the `default` namespace) does not show it; `kubectl get events -n <namespace>` does. Outside a cluster there is no Event.

## D122: the application page's attestation section attests real manual controls

The section sent made-up control ids (`SEC-REVIEW`, `<framework>-APP-ATTEST`) and a framework-wide "sign-off". D102 allows an attestation only of a control the framework marks `manual`, and the API refuses any other (404 or 409), so no button on that section could ever succeed. It also repeated the framework table the Compliance section already shows. Now it lists the manual controls of the frameworks the application is in, with the reading, the date it is in force until, and Attest / Attest again for a maintainer, for that control and this application. With no manual control it says so.

## D123: attestations: decided where the caller may decide, the right one reads, an owner, reminders before the end

Checked against Drata (an evidence owner of its own; a renewal date, one year by default; past it the evidence is outdated and the control may not be audit-ready) and Vanta (document tests with a renewal date and reminders before it). D102's model matched: a person's reading of a manual control, a note, an https link, one year by default (three at most), append-only, audited, expired reads "not assessed". Four things did not.

1. **Where the caller may decide (D48).** The API's door was the tenant role alone, so a maintainer on one application, who is offered the button, was answered 403. The door is now the highest role held anywhere, and the decision is checked against the application the attestation is for (`maintainer` on it, a binding or the tenant role); an attestation for the whole tenant needs the tenant role. No privilege was widened; one was missing.
2. **Which attestation reads.** One for the application wins over one for the whole tenant, but only while it is in force. An expired application attestation used to hide a tenant-wide one that still held and the control read "not assessed". When none is in force, the newest that applies is shown, so the reading says when it expired.
3. **Owner.** `owner` (optional, at most 200 characters) is who renews it; empty means the person who made it. Shown on the application page and in the reminder. Migration 00046 (D124 raised the version to 47).
4. **Reminders.** The sweep that warns of risk acceptances ending (D45) also warns of the current "passed" attestation of a manual control ending, at 14 days and again at 1 day, once each (`compliance_attestation_warning` keeps the smallest threshold sent). One notification per sweep per tenant, listing the controls, application and owner (kind `attestation_expiring`). A superseded or failed attestation is not announced. Notifiers receive it through the same router.

**Not built.** The reminder goes to the tenant, not to the owner alone (per-user routing is not built, D45). Renewal tickets: D124.

## D124: renewal tickets for attestations, and migrations are expand-only

**Renewal tickets (Vanta opens a Jira ticket, due on the renewal date, for the document's owner).** An attestation that ends within 14 days gets one ticket on the tenant's tracker, whichever it is (Jira or GitHub; a tenant has one, D70), and the ticket closes by itself when the attestation is renewed.
- It follows the group tickets (D90): the table `attestation_ticket` (migration 00047) is the outbox; the reservation is written before the tracker is called; a retry first looks the issue up by its label (`rampart-f-<attestation id>`) because a failed call may have created it; a failure is retried with backoff up to `MaxTicketAttempts`; the existing ticket sweeper (one replica, advisory lock) runs it.
- Only the current "passed" attestation of a control and application counts. A tenant with no tracker gets no ticket and nothing is reserved, so adding a tracker later opens tickets only for what ends within 14 days then, not a backlog.
- The ticket names the framework, control, application, end date and owner. The trackers show it as a **compliance notice**: `Finding.Notice` marks the stand-in finding, and Jira and GitHub then drop "vulnerability", the severity labels and the link to a finding page that does not exist (they link the Compliance page, labels `rampart`, `compliance`).
- A renewed attestation (a newer "passed" one in force) closes the ticket with a comment. One that simply expires is left open: that is overdue, not done.
- **Not built.** Assigning the ticket to the owner in the tracker (an owner is free text, not a Jira account or GitHub login); due dates on the issue; a declarative tracker may render the stand-in as an ordinary finding.

**Migrations are expand-only (from 46).** A release upgrades in this order: the migrate job (a pre-upgrade hook, D4), then the new pods, whose init container waits for `minSchemaVersion`. Until the new pods are ready, the old ones keep serving on the new schema. So the whole release must be rolled, which Helm does, and a migration must never break the previous binary: it may add tables, nullable or defaulted columns, indexes and policies, and must not drop, rename or tighten anything the old version reads. `TestMigrationsAreExpandOnly` fails on DROP, RENAME, `SET NOT NULL`, a column type change, TRUNCATE, REVOKE, or a NOT NULL column without a default, in the Up part of 46 and later. A change of that kind is made in two releases; the second migration carries a `-- contract:` comment. 46 and 47 only add a column with a default and two tables. `CurrentExpectedSchemaVersion` and the chart's `minSchemaVersion` are 47 (D116).

## D125: corrections after a review of D119–D124 (2026-11-17)

Three independent readers went through the code written in this session. What was confirmed and changed:

**Compliance (D120).**
- The finding page showed a deadline the control did not use: with no stored due date it invented one from the built-in policy ("Due in 12 days") while the control already counted the finding. It now shows the stored date, and says "No deadline is set, so it counts these controls as out of compliance now."
- A control with some findings that have a deadline and some that have none read "At risk" and the finding with none could never fail it. Any open finding with no deadline now keeps the control "Not met", and the reason says so. `ControlDeadline.NoDeadline` carries the count.
- The totals on the application page counted a finding once per control it bears on (a CWE-89 finding in four controls was four). `DistinctFindings` counts each once. Where a control fails for another reason (a manual control attested as not met) the sentence no longer says "0 findings are past their deadline".
- A CISA KEV due date is a day: a finding is late from the next midnight UTC, not from the first moment of that day (`SLAPolicy.Due`).
- `GET /taxonomies/{id}/status?application=` refuses an application outside the framework's complianceScope (it used to evaluate it).
- The CSV gains `overdue`, `earliest_due` and `attestation_owner` (appended). A control with `open > 0` and `overdue = 0` is "at_risk", not a failure. Daily readings kept before D120 still say "open" for such controls; the history steps on the day D120 was deployed.
- The inspector says "Overdue, by less than a day" instead of "1 day" for a finding hours past its deadline.

**Feeds (D121).**
- Feeds the server's configuration does not run (NVD switched off, OSV with no ecosystem) answer 409 `feed-off` instead of being marked syncing and silently reset.
- The round's announcement (notification and Event) runs after the sync lock is released; the sync itself uses the server's context, not the request's, cleans up with a context of its own after a timeout, and recovers from a panic; a failing `pg_advisory_unlock` closes the connection rather than returning a connection that still holds the lock to the pool.
- NVD's success and an EPSS file that cannot be unpacked now reach the round's summary; a round of one feed is announced too.
- The Event is about the Pod that runs the sync, in its own namespace. The API server refuses a core/v1 Event whose involved object is in another namespace (a cluster-scoped `ClusterFeed` only allows `default`), so the first version would have been rejected and only logged.
- The page: the CRD it prints shows only what the server has (printing the public defaults defeated `egress: deny` and switched on two optional sources); Test errors are shown; probe results are cleared when a sync starts; a switched-off feed is not "Unreachable" and offers neither Test nor Sync; Sync is offered to administrators only; "Healthy" is said only when every enabled feed synced.

**Attestations (D123, D124).**
- The renewal ticket looks the issue up by its label whenever the reservation already existed (a crash between creating the issue and recording it used to open a second one). A ticket opened on another tracker than the tenant has now is not closed through the wrong one.
- The reminder's message is written in the same transaction as its "announced" marker. A notification that mixes a 1-day and a 14-day item says so.
- `owner` is one line (no control characters), since it is written into notifications and tickets.
- The ticket sweeper starts from the attestations that end soon (`idx_compliance_attestation_expiry`) instead of ranking every attestation of every tenant each minute.
- The dialog offers only days the server accepts (tomorrow to three years), and the application's summary is refreshed after an attestation.

**Known problem, left as it is on purpose.**
- Any administrator of any tenant can start the global feed sync. There is no platform-administrator role and no cooldown, so in a multi-tenant installation one tenant's administrator can start upstream traffic, a re-key and a re-score of every tenant. The options were a platform role (GitLab keeps its Admin Area for instance administrators apart from group owners), moving the sync to the operator and a CronJob only, or a cooldown with an audit entry; none is built. It matters only where more than one tenant runs.

**Dealt with afterwards (D126).** The changes ledger, tickets that gave up, the SBOM "Scan Now" button, the history across D120, and reminders for covered attestations.

## D126: what was left open by D125, and was then done

**The changes ledger replays transitions (D119).** "Open at start/end", "closed" and "came back" used to be read from the finding as it is now, and `resolved_at` is cleared on reopening, so a finding closed on 1 Oct and reopened on 10 Oct was counted open on 5 Oct, and a manual reopen was not a return. The ledger now reads each finding's closings and returns from its events (closed by a rescan, a state change, a risk acceptance approved, expired or revoked, a reactivation), and from `resolved_at` for a finding without events (older than them, or than the events' retention). A closing counts only when the finding was open, a return only when it was closed (fixed to risk_accepted is one closing; open to under_investigation is no return), except that an event that is a return by its nature counts even when the closing before it was never recorded. The point-in-time reading follows the usual event-sourcing pattern (replay up to the instant). The first version did it in SQL with a lookup per finding and took a minute on 10,000 findings; the transitions are now read once and replayed in memory (0.4 s). The lists keep the most recent transitions when they are cut. Counts are of findings: a finding that cycles twice in the range is one.

**A ticket that gave up is announced, shown and can be sent back (D124).** A `ticket_failed` notification is written when a renewal ticket gives up; the attestation shows its ticket (link, "opening", or "could not be opened" with why); an administrator can send it back (`POST /api/v1/attestation-tickets/{attestation id}/retry`, migration 00048 grants the application role `UPDATE` on four columns of `attestation_ticket` and nothing else).

**"Scan Now" no longer pretends to scan.** Matching packages to vulnerabilities is Dependency-Track's work, per project. `POST /api/v1/inventory/components/scan` re-scores the tenant's findings and says so; it needs the triager role (it was open to any role). The application's SBOM section has "Refresh from Dependency-Track" (`POST /api/v1/applications/{id}/refresh-vulnerabilities`, triager on that application): it queues a sync of each Dependency-Track project mapped to the application. It pulls what Dependency-Track has analysed; asking Dependency-Track to re-analyse first needs a client call this version does not make (its API has an analyse endpoint for a project, which appears in published OpenAPI documents and not in its own documentation: check it against the running version first).

**The history says which rule made it.** A reading carries `model` (`d120-deadlines`). A kept reading without it was written before D120, when any open finding made a control not met; reading it by day now carries a note saying so. Kept readings are evidence and are not rewritten.

**Attestations covered by a whole-tenant one.** An attestation of one application whose control a newer whole-tenant "passed" attestation outlasts gets no reminder and no ticket: the reading falls back to the tenant-wide one when it ends.

## D127: Parsers as CRDs ("All Come In Front Door") and Multi-Runtime Support (Native, Lua, WASM, Mapping)

**Context and Principles.**
Rampart previously treated built-in parsers (21 Go parsers, ~7,400 LOC) as special components hardcoded in the Go binary, while custom parsers were isolated in `IntegrationPackage`. To enforce the core architectural principle **"All come in front door"** (docs/29):
1. No parser is privileged merely because it is compiled into the binary. Every parser is expressed as a Kubernetes Custom Resource (`ClusterParser` cluster-wide, or `Parser` tenant-scoped).
2. The Helm chart ships all 21 standard parsers as default CRD resources in `templates/clusterparsers.yaml`.
3. The two foundational promises (docs/29 §1) are strictly preserved:
   - **Zero finding key regression:** Output finding keys (SHA-256 hashes of location, secret values, snippets, web endpoints, resource keys) remain identical.
   - **Zero performance degradation:** Standard heavy formats (SARIF, CycloneDX, SPDX, Syft, Trivy) run through compiled streaming iterators with $O(1)$ memory.

**CRD Architecture and Database Storage.**
- `deploy/crds/clusterparser.yaml` (and synced `deploy/helm/rampart/crds/clusterparser.yaml`): Cluster-scoped `ClusterParser` resource.
- `deploy/crds/parser.yaml` (and synced `deploy/helm/rampart/crds/parser.yaml`): Namespaced `Parser` resource for tenant-specific parsers.
- **Database Migration 49 (`00049_cluster_parser.sql`):** Updates `cluster_policy` and `policy_object` check constraints to allow `kind = 'parser'`. `CurrentExpectedSchemaVersion` in `internal/store/migrate.go` and `minSchemaVersion` in `deploy/helm/rampart/values.yaml` bumped to 49.
- `domain.ParserStore`: Implemented on both `PostgresStore` (`SELECT 'cluster' ... FROM cluster_policy UNION ALL SELECT 'tenant' ... FROM policy_object`) and `MemoryConfigStore`.

**Supported Runtimes.**
1. **`runtime: native`:** Wraps the compiled streaming Go parsers (`sarif`, `cyclonedx`, `spdx`, `syft`, `openvex`, `trivy`, `grype`, `semgrep`, `gitleaks`, `trufflehog`, `dependencytrack`, `checkov`, `bandit`, `nuclei`, `zap`, `dependencycheck`, `snyk`, `kubebench`, `prowler`, `gitlab`, `genericjson`). Eliminates any risk of finding key mutation or allocation explosion on massive standard reports.
2. **`runtime: lua`:** Sandboxed in-memory runner (`internal/integrations/lua`) using `github.com/yuin/gopher-lua`. Only safe base libraries (base, table, string, math) are loaded; OS and filesystem access are disabled. Provides built-in `json.decode` and `json.encode` plus an `emit(table)` callback. Yields `domain.RawFinding` iteratively, with instant cancellation if iteration stops or context expires.
3. **`runtime: wasm`:** Sandboxed WebAssembly execution (`internal/integrations/wasm`) powered by `github.com/tetratelabs/wazero`.
   - **Air-Gapped / Offline Ready:** Zero Network Syscalls (WASI Preview 1 with stdin/stdout only, no network sockets, no host filesystem bindings). Wazero memory is strictly bounded via `limits.maxMemoryMB`.
   - Standard UNIX filter model: Input report streams into `stdin`, output findings stream out of `stdout` as newline-delimited JSON (`JSONL`).
4. **`runtime: mapping`:** Declarative CEL mapping expressions for lightweight JSON transformations.

**Ingestion Resolution Precedence (`internal/ingest/package_parsers.go`).**
During report uploads or format detection, parsers are resolved in strict order:
$$\text{Tenant Parser (Parser CRD)} \succ \text{Cluster Parser (ClusterParser CRD)} \succ \text{Embedded Built-in Defaults}$$
- Built-in scanner names (e.g. `trivy`, `sarif`) are reserved so an unprivileged package cannot inadvertently shadow or misroute standard scanners.
- Format detection evaluates confidence scores across all active parsers; built-in readers win ties over packages.

**Operator and Deployment Integration.**
- `internal/operator/manager.go`: Adds controller for `ClusterParser` managed alongside cluster policies.
- `internal/operator/reconciler.go`: Provides `NewClusterParserReconciler` and `NewParserReconciler` with `apply.ValidateParser` spec validation.
- `deploy/helm/rampart/templates/rbac.yaml` and `deploy/operator/rbac.yaml`: Grants the operator RBAC rights for `clusterparsers`, `clusterparsers/status`, and `clusterparsers/finalizers`.
- `internal/config/parsers/`: 21 default manifests embedded into the Go binary with `//go:embed` for out-of-the-box operation in Docker Compose and single-binary environments. **Superseded by D141: nothing is embedded any more.**
- `deploy/helm/rampart/templates/clusterparsers.yaml`: Deploys all 21 default `ClusterParser` resources when `parsers.defaultParsers.enabled: true` (the default). **Superseded by D141: the resources come from the `rampart-parsers` and `rampart-sbom-parsers` charts.**

**WASM OCI Publishing, Rigorous Testing & CI/CD Pipeline.**
- Standalone WASM parsers live in `parsers/wasm/<name>/` (`custom-scanner`, `gitleaks`, `sarif`, `semgrep`).
- **Equivalence Testing:** Automated tests verify bit-for-bit parity of finding keys and field extractions between native Go parsers and compiled WASM modules under `wazero`.
- **CI/CD Pipeline (`.github/workflows/wasm-parsers.yml`):** Automatically discovers modules in `parsers/wasm/*/`, compiles to `wasip1/wasm`, runs tests, packages as scratch OCI images, publishes to `ghcr.io/rampart/parsers/<name>`, signs keyless with Cosign, and attests SLSA Level 3 provenance.
- **OCI Status & Observability:** CRD printer column `SYNCED` reflects condition `Type: ArtifactSynced` (`Status: True/False`, `Reason: Pulled/PullFailed`). Record errors are logged with line numbers and raw snippets to `ingest_run_error`.

## D128: Native SBOM Architecture, Streaming WASM Parsers, Hardcoding Eradication, Dedicated Analyzer CRDs, and Frontend Observability

**1. Separation of Concerns: Findings vs. SBOMs vs. Analyzers.**
Rampart decomposes security telemetry into three distinct Kubernetes Custom Resource definitions:
1. `ClusterParser` / `Parser`: Ingests vulnerability and misconfiguration finding reports (SAST, DAST, Container Scanning, Secrets).
2. `ClusterSBOMParser` / `SBOMParser`: Ingests pure software inventory and dependency graphs (CycloneDX, SPDX, Syft).
3. `ClusterSBOMAnalyzer` / `SBOMAnalyzer`: Configures the native in-process vulnerability matching engine, enabling/disabling it and tuning matching thresholds.
4. `ClusterExternalAnalyzer` / `ExternalAnalyzer`: Connects Rampart to external containerized analysis engines over gRPC (`analyzer.proto`).

**2. Eradication of Hardcoding and Native Go Readers.**
Previous implementations retained in-tree Go readers (`internal/sbom/readers/`) and hardcoded `switch format` cases as a fallback. To uphold the architectural guarantee that any format can be introduced or modified without modifying or recompiling the Go host:
- The entire `internal/sbom/readers/` directory was completely purged.
- All format parsing logic for CycloneDX (both JSON and XML) and SPDX (JSON, JSON-LD, Tag-Value) resides exclusively inside sandboxed WASM modules (`parsers/wasm/sbom-cyclonedx/` and `parsers/wasm/sbom-spdx/`).
- The WASM module decodes documents and streams line-delimited JSON events (`metadata`, `component`, `edge`, `vulnerability`) to `stdout`.
- The Go host (`internal/sbom/parser.go`) executes the WASM bytecode in a memory-bounded Wazero runtime (< 15MB) with zero network egress, remaining 100% generic and agnostic of format syntax.

**3. Complete Eradication of Upstream Dependency-Track.**
- Deleted `internal/upstream/dependencytrack/` (`client`, `service`, `sync`, `webhook`) entirely.
- Decoupled `internal/targets/runner.go` from external sync loops and webhooks. Telemetry is ingested and analyzed immediately upon upload without eventual consistency lag or external JVM container dependencies.
- Updated `internal/connectors/checker.go` to use native HTTP probes without importing legacy upstream packages.

**4. Dedicated Native SBOM Analyzer CRD & Helm Packaging.**
- Created `deploy/crds/clustersbomanalyzer.yaml` and `deploy/crds/sbomanalyzer.yaml` (`rampart.aspm.dev/v1alpha1`).
- Created Helm chart template `deploy/helm/rampart/templates/clustersbomanalyzer.yaml` driven by `sbomAnalyzer` in `values.yaml` (`enabled: true`, `engine: hybrid`, `rules.minConfidence: 0.8`, `sources.osv: true`).

**5. Hybrid Matching Engine Architecture.**
- **In-Process Go Matcher (`internal/analyzer/matcher/`)**: Executes deterministic $O(1)$ lookup by canonical PURL base followed by semantic version range checking (`IsAffected(v, intro, fixed)`) in < 50ms against local PostgreSQL OSV/advisory tables.
- **External Analyzer Protocol (`pkg/api/analyzer/v1/analyzer.proto`)**: A standardized Protobuf/gRPC interface (`Analyze`, `GetMetadata`, `HealthCheck`) allowing teams to deploy commercial or proprietary scanner containers in-cluster.

**6. Frontend Observability & Governance Extensions.**
- **Application Header Metadata (Version Swap)**: In `ApplicationRoute.tsx`, swapped the primary header metadata badge next to `app.name` from `tag` to `version` (e.g. `v1.4.0`), providing instant build and release identification alongside application name. Secondary tags (`tags?: string[]`) remain supported as pill badges.
- **Dedicated Licenses Tab (`ApplicationLicensesSection.tsx`)**: Aggregates all packages by license with automatic legal risk classification:
  - *Permissive* (MIT, Apache-2.0, BSD, ISC)
  - *Copyleft / Restricted* (GPL, AGPL, LGPL, MPL)
  - *Unknown / Unspecified*
  Includes metric overview cards, search/filter controls, and an interactive package drilldown panel.
- **Dedicated Dependency Graph Tab (`ApplicationDependencyGraphSection.tsx`)**:
  - Connects to `GET /api/v1/applications/{id}/sbom/graph` to display direct vs. transitive dependency counts, hierarchy trees, and Mermaid diagrams.
  - Features an interactive **Root-Cause Dependency Tracer** connecting to `GET /api/v1/applications/{id}/sbom/path?target={purl}` to trace the shortest path from the root application to any downstream vulnerable package.
- **Enhanced SBOM Table**: Displays colored badges for license compliance in `ApplicationSBOMSection.tsx`.

## D129: Elimination of Legacy Scanner Family Hardcoding and Purge of Upstream Sync Remnants

**Context & Problem:**
Following the migration from monolithic hardcoded parsers to dynamic Kubernetes CRDs (`ClusterParser`, `ClusterSBOMParser`), several legacy artifacts remained embedded in the Go host and React frontend:
1. `internal/query/gate.go` contained legacy `ScannerFamily` equality checks, hardcoded lists of SBOM formats (`cyclonedx`, `spdx`, `syft`), and a polling wait loop for external Dependency-Track background synchronization.
2. `internal/ingest/gateway.go` hardcoded specific scanner names (`trivy`, `grype`, `cyclonedx`, `spdx`, `syft`, `gitleaks`, `trufflehog`) in `categoryOf` to map parsers to findings categories (SCA, Secret, SAST).
3. `internal/ingest/processor.go` hardcoded format checks (`strings.Contains(id, "cyclonedx") || strings.Contains(id, "spdx") || strings.Contains(id, "syft")`) in `selectParser` to determine whether an upload was an SBOM.
4. `web/src/routes/ingestion/ParsersView.tsx` contained static arrays of parser IDs to determine format labels and category badges.

**Decisions & Implementation:**
1. **Dynamic CRD Category Metadata on `integrations.Descriptor`:**
   - Extended `integrations.Descriptor` with `Category string json:"category,omitempty"`.
   - Propagated `Category` across all parser runtimes: built-in ClusterParsers, WASM parsers, Lua parsers, and SBOM parsers.
   - Refactored `gateway.go` (`categoryOf`) to derive the finding category strictly from `parser.Descriptor().Category` (mapping `"sbom"` to `domain.CategorySCA`, `"secrets"` to `domain.CategorySecret`, etc.) with zero scanner name matching.
2. **Contract-Based SBOM Detection in Ingestion Processor:**
   - Refactored `processor.go` (`selectParser`) to check whether the resolved parser implements `sbomParser` (`ParseSBOM(...)`) or specifies `Category: "sbom"` / `"sbom"` descriptor metadata.
   - Completely eliminated the hardcoded list of `cyclonedx`, `spdx`, and `syft`.
3. **Pure Format/Name Matching in CI/CD Gate:**
   - Purged all Dependency-Track waiting loops in `internal/query/gate.go`.
   - Streamlined `runMatches` to evaluate against the run's dynamic format (`r.Format`) and parser descriptor without relying on static scanner family assumptions.
4. **Dynamic Frontend Ingestion Catalog:**
   - Refactored `categorizeParser` and `parserFormat` in `ParsersView.tsx` to inspect parser metadata and tags dynamically.
   - Replaced legacy `IntegrationPackage` references with standard `ClusterParser` YAML definitions.

## D130: the CLI names the parser and never detects (2026-11-18)

**Context.** `rampart sbom graph` and `path` tried a hard-coded list of readers (`cyclonedx`, `spdx`, `syft`), and `upload` sent no name unless `--parser` was given. A format added to the server as a resource (a `ClusterParser` or `ClusterSBOMParser`) did not work in the CLI until the list was edited, and a CLI of an older version silently disagreed with the server.

**Decision (owner).**
1. `rampart upload` and `rampart sbom upload` require `--parser <name>` (`--format` is an alias). `--detect` is the explicit opt-in to let the server choose from the content; giving both is an error. `--require-parser` is still accepted and ignored, so no pipeline that passes it breaks.
2. The CLI holds no list of formats. `rampart sbom graph` and `path` read the file locally, so they need `--parser` too, and only a reader the CLI can load (`RAMPART_WASM_DIR`); for any other the error says so and points to the server. They cannot ask the server for the module list: reading locally needs the module on the machine, not its name.
3. The server keeps its content detection for API callers that send no name and for `--detect`. A name it does not know is refused (400) with the names it does know, taken from the built-in, cluster and tenant parsers installed, not from a list kept by hand. The upload response now carries `parser` (the name a client sends) and `detected` (true when the server chose it), and the CLI prints them.
4. `rampart sbom upload` no longer prints a findings line unless a run created some: an SBOM reader fills the inventory (D128, docs/34 C2).

**Why.** A pipeline that names its parser reads the same way every time; detection can change its answer when a file changes shape. A new parser works in the CLI with no release. The flexible variant (the name optional by default, the server detects and the CLI prints the choice) was rejected as the default for the first reason; it remains available as `--detect`.

**Consequence.** An upload without `--parser` or `--detect` now fails in the CLI. The example commands in the UI (`emptyCommand` and the like) must add `--parser` (docs/34 §10). `GET /api/v1/parsers` still lists only the built-in parsers and the tenant's packages; it is to list ClusterParser, ClusterSBOMParser and tenant parsers with their kind (open).

## D131: an SBOM reader can extract the vulnerabilities a document states, behind an option (2026-11-18)

**Context.** C2 (docs/34) removed the extraction of vulnerabilities from SBOM readers, so an SBOM upload created no findings. The owner's design had always been an option, off by default (`extractVulnerabilities: false`, docs/32 section 4.1), not removal: some teams keep a VDR in the document and want it in the findings list.

**Decision.**
1. `options.extractVulnerabilities` (default `false`) on `SBOMParser` and `ClusterSBOMParser` (both CRD copies, the three YAML specs, the chart value `sbomParsers.defaultSBOMParsers.cyclonedx.extractVulnerabilities`). Off, an SBOM run is assets only, as D128 and C8 say. A format that states no vulnerabilities (SPDX, Syft) is unaffected by it.
2. **Only what the document states.** The CycloneDX module reads the `vulnerabilities` section (JSON and XML) and nothing else; the CPE of a component is never read, because it names a product and matching on it is a guess. The host asks for the events with `EXTRACT_VULNERABILITIES=true` in the module's environment and ignores a `vulnerability` line it did not ask for.
3. **One read.** With the option on, the document is read once; the inventory is stored as for any SBOM (not for an ephemeral run), and the statements go through the ordinary merge as findings, so the engine's idempotency, keys and close rules apply unchanged.
4. **Family `sbom-<format>`** (for example `sbom-cyclonedx`), also when the document states nothing now. It is its own family, so a rescan closes only what an earlier document stated (a statement dropped from the document closes its finding) and never a scanner's finding, and the matcher of phase E will have its own family (decision 8 of docs/35) and cannot be closed by this one.
5. **Severity:** of several ratings the one with the highest score is used, with its own vector; the label when it is known, else the band of the score (9.0, 7.0, 4.0), else unknown.
6. **A statement that names a component the document does not contain** is a record error (D13): the run ends completed-with-errors, nothing is closed on it, and the statement is not attached to anything.
7. XML ratings are read in both forms, `<score><base>7.5</base></score>` (the schema) and `<score>7.5</score>`.

**Why.** Removing the option took a choice from the operator that the design gave them, and it did so silently. Keeping it off by default keeps the position of C2: nothing in an SBOM becomes a finding unless someone asks.

**Tests.** The module (option off, unset, `0`, `false`: no events; on: one event per affected component, the best rating, aliases, no CPE; XML in both score forms), the host (events read only when asked, a statement with no id or component refused), the mapping of a statement to a finding, and the processor end to end (on: inventory and a finding; off or default: no finding; a rescan without the statement closes it and leaves a scanner's finding open; an unknown component is a record error).

## D132: the dependency graph is drawn from a server-built view, without Mermaid (2026-11-18)

**Context.** The Dependency graph tab printed the Mermaid source as text and asked the reader to draw it elsewhere; the tree and the edge list were text; the numbers it showed (a root counted as a direct dependency, "1 direct and 840 transitive" for an SBOM that states no dependency at all) came from three places that did not agree: a flag a module wrote, the edges, and the CLI.

**Decision (owner: draw it like Dependency-Track's graph, without Mermaid).**
1. **One view, built on the server** (`graph.BuildView`, `internal/graph/view.go`): every component as a node with one id, every dependency as an edge by id (duplicates, self edges and edges to a component the document lacks removed and counted), the depth of each component from the root by breadth-first search (cycles end), `direct` (depth 1) and transitive (deeper), the components no path reaches, and the open findings of each component by severity. The root is the declared one; without one it is the component nothing depends on that reaches the most, the smaller id on a tie, so the answer is the same on every call. The answer is deterministic (sorted nodes and edges).
2. **An inventory is not a graph.** A document with no dependency edges has `has_dependencies: false` and no direct or transitive counts; the UI says so instead of drawing a flat list.
3. **Inferred top.** Many generators (the Maven and npm CycloneDX plugins) list the dependencies of every component but none for the root. Then the components nothing depends on are placed under the root with edges marked `inferred`, `inferred_root` is true and the page says it. Nothing is inferred for a root that does state dependencies, nor for an inventory.
4. **`direct` is computed in one place.** The host (`readEvents`) sets each component's `Direct` from the same view, so the flag stored with a component, the web graph and `rampart sbom graph` agree. A module's own direct flag is no longer used (it could not know the root of a document that lists none).
5. **Findings per component** come from `ListPackageRisk` (PostgreSQL): the open findings of the asset and track of the SBOM, by purl without version, and by version when the scanner reported one, so two versions of a package in one tree do not share findings. A finding counts once however many occurrences it has.
6. **Mermaid is gone from the API and the UI.** The graph answer no longer carries `mermaid` or `tree`. `rampart sbom graph --format mermaid` stays as an export, now deterministic and with every syntax character of a label escaped (a name could inject a statement before).
7. **The drawing** (`web/src/routes/applications/graph/`) is SVG written for this screen, not React Flow (docs/13 section 1 names it): the data is a tree expanded from a DAG with open and close, which React Flow does not lay out, the library is not a dependency of the app, and a layout of our own is small, deterministic and unit tested. Left to right, a level to a column; a component is marked by the shape of its worst open finding (docs/13 section 6); the path from the root to the selected component is drawn in the accent colour and the rest recedes; a component reached by several paths is opened at its first appearance and is a pointer ("shown above") elsewhere, which keeps a shared subtree from exploding; at most 1,500 components are drawn. The same tree is available as an outline list for the keyboard and screen readers (WAI-ARIA tree: arrows, Right, Left, Enter), a search that opens the way to a component, a filter "only paths with open findings", and an inspector docked on the right (path from the application, who uses it, findings by band). No cards, shadows or pills; strings are in i18n.
8. The tab loads when it is opened (it was loading with the page).

**Tests.** Go: the view (diamond, inventory, root choice, bad edges, risk, inferred top, deterministic Mermaid with a hostile name), the API (shape, counts, risk per version) and the SQL (`ListPackageRisk` on PostgreSQL). Web: the model (index, visible tree, layout, path, search) and the tab (tree, keyboard, search, filter, list, no dependencies, inferred root, no SBOM, failure, axe in both views).

## D133: what the SBOM readers must emit for a graph, and the sibling repositories brought level (2026-11-18)

**Context.** The dependency graph (D132) is only as good as the edges and components the readers write, and the two sibling repositories (`Rampart-Aspm/sbom-parsers`, `Rampart-Aspm/parsers`) still held the earlier code: the Syft finding parser, no per-record error protocol, CycloneDX and SPDX readers from before D128.

**Decision.**
1. **SPDX** turns every relationship that states a dependency into an edge, whichever way round it is written, in one function (`edgeDirection`): `DEPENDS_ON`, `CONTAINS`, `DYNAMIC_LINK`, `STATIC_LINK` and the SPDX 3 spellings forward; `DEPENDENCY_OF`, `BUILD_`, `DEV_`, `OPTIONAL_`, `PROVIDED_`, `TEST_` and `RUNTIME_DEPENDENCY_OF`, and `CONTAINED_BY` reversed. A relationship about something else (`DEPENDENCY_MANIFEST_OF`, tooling) adds no edge. The same function serves JSON, tag-value and the SPDX 3 form.
2. **CycloneDX** reads components nested in components (JSON and XML), because a dependency can name one by its bom-ref and the edge would otherwise point at nothing.
3. **Where a document gives no data, the reader gives none.** A reader does not make up edges. The one inference that exists is made once, by the graph view, and is marked (D132).
4. **The sibling repositories** were brought level, uncommitted: `sbom-parsers` has `sbom-cyclonedx` and `sbom-spdx` as in this tree (the VDR option, nested components, the relationship types, SPDX refusing a document that is not SPDX), the new `sbom-syft` (Syft is an SBOM reader there, not a finding parser; the old `syft` module is removed), their YAML specs with `options`, and the README; `parsers` has the per-record error protocol (`RAMPART_RECORD_ERRORS`, four lines in each of the 13 `main.go`). The import paths are rewritten; the `.wasm` files are rebuilt from the same sources.

**Closed by D223.** The `pkg/` copies of the domain and the fingerprint in the two repositories could drift from this tree (docs/34 F32).

## D134: the feed scheduler keeps syncing: per-feed due checks, retry, and no stop on a panic (2026-11-18)

**Context.** The owner asked to be sure the feeds keep syncing. Reading `RunScheduler` found four ways it could stop being true: (1) a panic in a round (or in the re-score that follows it) was not recovered, so it ended the process; (2) the start-up round was skipped when KEV had synced recently, and nothing else was looked at, so a feed switched on later, or one that had failed while KEV succeeded, waited a whole interval (6 hours) after a restart; (3) a failed feed was tried again only at the next interval; (4) `OnSynced` (re-key and re-score everything) ran after every round.

**Decision.**
1. The scheduler looks every `min(interval, 30 minutes)` (`feeds.checkEvery`, tests) and at start, and syncs only the feeds that are **due**, each judged on its own state (`feed_state`): never synced is due at once; last round failed is due at every check (that is the retry); succeeded is due when its interval has passed; syncing now is not due. A manual sync, and a one-feed round, are not scheduled rounds and do every feed they are asked for.
2. A round that panics is logged and the loop goes on; it stops only when its context ends.
3. The re-key and re-score run only when a check synced at least one feed (a check that finds everything fresh costs one read of the state and changes nothing).
4. One replica syncs at a time (the advisory lock, as before; the sync buttons use the same lock). A `syncing` row left by a process that died is turned into an error at the start of a round, as before.

**Tests (PostgreSQL).** The due rule feed by feed (never synced, fresh, failed, syncing, older than the interval, manual); the scheduler syncs on each interval and not on each check, stops with its context, retries a failure at the next check with an interval of an hour, does not fetch a feed again inside its interval, survives a panic in `OnSynced` and does not re-score on a check that synced nothing. The panic test was run without the recovery and fails, so it tests what it says.

**What an operator should watch.** `rampart_feed_syncs_total{status="success"}` per feed should rise at least once in two intervals, and the Feeds page shows the last sync of each feed. An alert on "no successful sync of a feed for 2 intervals plus an hour" is not shipped yet (docs/35 phase D).

## D135: Feeds in the sidebar, one CVE section for the whole product, evidence by kind, and a location the screens can read (2026-11-18)

**Context.** Four things the owner asked for or that were found while doing them.

**Decision.**
1. **Feeds is an item of the sidebar** (`/feeds`, between Policies and Integrations), not a tab of Integrations. Everyone signed in reads it; Sync is for an administrator (the feeds are global). The page follows docs/13 section 6: a sentence where there were tiles, a table divided by rules, the selected feed in a docked inspector with Sync and Test, no uppercase labels, no pills, every string in i18n. The tokens it used did not exist (`text-11`, `border-border`, `bg-surface-2`, palette colours); the same replacement was made in 16 other files.
2. **What the databases know about a CVE is one component** (`VulnerabilityDetails`), used by the Finding inspector and by the Application page (it was the Finding page only; the Application page opened a separate modal with the scanner's description and nothing else). It is grouped in the order an analyst asks: what it is, is it being exploited, how severe, the record, where to read more, where else it is found. The Application modal also shows the evidence and the compliance controls the finding counts against.
3. **Evidence is shown by kind** (`EvidenceSection`): a code scanner gives file, lines, function and snippet; a dependency scanner the manifest and the dependency path; a web scanner the address, method and parameter; an infrastructure scanner the resource and its type; a container scanner the image; the tool's own rating. Nothing is shown that the scanner did not give. The text of a secret is not stored (only its hash) and is never shown; the page says so, and says when the scanner found the credential live.
4. **A real contract bug:** the server sends a finding's `location` nested by kind (`{ code: {...}, package: {...} }`, `domain.Location`), while the screens read `location.purl` and `location.file_path` flat, so against the real server the location of every finding was empty (the mock sent it flat and hid it). `lib/location.ts` (`locationOf`, `whereText`) flattens it once, and every screen reads it through that.
5. **Logout** left the person on the same page: the cache was cleared before the session was set to "none", which detached the mounted bootstrap from the session. The session is set first, then the data of the person who left is removed. A test fails on the old order.

**Not done, in docs/34 section 10:** the link from the dependency graph to the findings of a package (item 14); the affected ranges per package and which source said what in the CVE section (item 15); properties a parser adds itself (item 16); and the rest of the hard-coded English in the screens (`ApplicationSBOMSection`, `InventoryRoute`, `GroupsView`, `SavedViewsBar`, `WorkflowRoute`, `IntegrationsRoute`, `ApplicationAttestSection`, `ParsersView`, `PoliciesRoute`, `ApplicationLicensesSection`, `VulnerabilitiesRoute`, `ApplicationRoute`: about 300 strings counted by a script).

## D137: why a feed is not run, how a stopped feed is noticed, and doc 33 corrected (2026-11-18)

**Context.** The Feeds page showed a feed as "enabled" or not with no reason, and the refusal of a sync said "(egress deny without a mirror)" for every feed, including one switched off with `enabled: false`. The "enabled" state was worked out in four copies of the same block in `internal/query/feeds.go`, separately from the rule the sync itself uses, so the page and the sync could disagree (OSV with no ecosystem looked enabled; NVD switched off in the server configuration looked enabled and then refused). And a feed that silently stops being tried failed nothing, so `RampartFeedSyncFailing` could not see it.

**Decision.**
1. **One reason per feed that is not run**, in the list (`disabled_reason`): `switched_off` (the ClusterFeed says `enabled: false`; its own switch wins over a mirror address), `egress_denied` (egress is deny and the feed has no mirror address), `no_ecosystem` (OSV runs only for the ecosystems named), `server_disabled` (the server's own configuration: `feeds.nvdDisabled`). The first two come from the ClusterFeed; the last two only the server knows, through `enrich.OnDemand.Why`, which applies the ClusterFeed to the configuration the way a round does. The four built-in blocks became one function.
2. **The refusal says the reason** (409 `feed-disabled`), and the page shows it, with what to change.
3. **A stopped feed is noticed.** The gauge `rampart_feed_last_success_seconds{feed}` is read from `feed_state` at the start of the scheduler and after every check, so a sync by another replica or before a restart counts. The chart's `RampartFeedStale` fires when it is older than `metrics.prometheusRule.feedStaleSeconds` (default 46800, two sync intervals and an hour; set it with `feeds.interval`).
4. **docs/33 carries a section 0** that corrects it against the code (docs/34 section 8, points 1 to 13); the sections it corrects have a note. docs/04 describes the real `ClusterFeed`.

**Tests.** The list gives the right reason for each case (a switch, egress deny with and without a mirror, the server's two reasons, an optional source); the refusal names the real reason and not the egress rule; `Why` for NVD, OSV (also with the ecosystems from the resource) and the feeds that cannot be off by configuration; the page shows each reason.

**Not done:** attribution (D8; the terms of each source are being checked), source precedence (D9), the GHSA and JVN sources (D7: the owner has not decided).

## D138: a worked scoring example that a test applies, and the risk-policy example of doc 04 corrected (2026-11-18)

**Context.** The owner asked for an example of one application together with every resource that controls its score. Writing it showed three things: (1) the `RiskPolicy` example in doc 04 was refused by the server (it used `vuln.epss.score`, `app.business_criticality`, `finding.reachability`, `env.internet_facing` and a `recomputeOn` key, none of which exists); (2) a policy is chosen per tenant, not per application, so only the application's own facts differ between two applications of a tenant (`policySpec`: the namespaced policy named `default`, else the first by name, else the cluster policy by the same rule, else the built-in one); (3) a first draft of the example's `ClusterFeed` was refused because `epss` needs a `url` (the optional sources do not).

**Decision.**
1. **The example is a file that is applied in a test**, `docs/examples/payments-scoring/` (one commented file per resource), with the scores and deadlines of doc 36 section 15 asserted against the real scoring and SLA code, including the two caps (`maxDays`, `kevDueDate`). Text that quotes numbers is checked by the code that computes them.
2. **The `RiskPolicy` block of doc 04 is replaced by one that compiles**, with the variables a `when` can read listed, and a test parses that block from the markdown, so it cannot go stale again.
3. **`ScanSource` is not in the example** (see D139).
4. **Recorded, not decided:** a tenant that wants one factor changed must restate all twelve and does not receive a factor added later (doc 36 section 15.4, point 3). A way to change a built-in factor by name is an option for the owner; nothing is built.

**Tests.** `TestPaymentsScoringExample` (every document is accepted; three findings score as stated under both policies; the two SLA caps) and `TestRiskPolicyExampleOfDocs04IsAccepted` in `internal/config/apply`.

## D139: `ScanSource` is to be retired, and three roles need a new home first (2026-11-18)

**Context.** While writing the scoring example (D138) the owner said that `ScanSource` is not needed anywhere in the system, because the analyzers (D128: `SBOMAnalyzer`, `ClusterSBOMAnalyzer`, `ExternalAnalyzer`) took its role, and Dependency-Track, which it could point at, is gone. Reading the code for what depends on it (doc 36 section 15.5) shows the analyzers take over only one of its roles, pulling findings in (`connector`, `schedule`, `secretRef`, `dependencyTrack`), and that the analyzers are not built yet (docs/34 F26: nothing matches components to vulnerabilities; F30: the analyzer CRDs have no controller).

**Decision.** `ScanSource` is retired from the product. It is **not deleted in this change**: the working tree holds a large uncommitted change, and the kind carries three things that are not about where findings come from and that nothing else holds:
1. **CI trust** (`trustRules`, the `source_trust` table, the OIDC token exchange of D-entry "Trust Rules"): without it a CI job cannot authenticate to upload.
2. **Tracked branches** (`trackedRefs`): which branches are real and which runs are ephemeral (D10).
3. **What a report may close** (`ingestionPolicy`: `closeOldFindings`, `closeScope`, `maxClosePercent`, `minimumSeverity`, `acceptedFormats`).

**Needed from the owner before any code is removed:** where each of the three lives. Settled by D140 for the branches (the application names its branch); proposed in D140 for the other two.

**Not done:** no code, CRD, migration or chart change. When the three homes are decided: add them, migrate stored `scan_source` rows, remove the kind from `deploy/crds`, the chart, the operator, the apply library and `internal/domain/scansource.go`, and the `dependencyTrack` leftover with it (docs/34 phase F).

## D140: an application is one branch, with a `type`; `ScanSource` is replaced by fields on `Application` and `Tenant` (2026-11-18)

**Context.** Doc 36 section 14 had kept open whether every branch is an application. The owner's answer is that it is, and that it has been the rule from the start. The owner also proposed a `type`, the kind of thing that is watched (a repository, a machine, and so on). A first reading of it was too narrow (a switch between two field sets, with one value built); doc 36 section 16.1 states what the owner meant. This closes the question of D139 for one of the three roles of `ScanSource`.

**Decision.**
1. **An application is one branch of one repository.** It names `repository` and `branch` (flat, one of each) and carries its own `environment`. D10 (an asset is the repository, branches are tracks) and D56 (selectors match the repository address) are amended for applications of this kind: the asset key includes the branch, and selectors match the repository and the branch. An application with no `type` keeps today's behaviour, so no existing resource breaks.
2. **`type` is the kind of thing that is watched**: `repository`, `machine`, `image`, `url` (doc 36 section 16.1). It decides what names the application (`repository` and `branch`; `machine.hostname`; `image.repository`; `url.base`), which asset type it claims (D10), what can report on it and what its page shows. It does not decide the score: one risk policy serves every type, and a factor may read `app.type`. `repository` is the only value the CRD accepts until the others are built; the others are refused with a reason, as workload selectors are in D56. The owner's word `machine` is kept and maps to the `host` asset type inside; `node` is not used because the dependency graph calls a component a node. A branch is the version of a repository, so the type is `repository` and `branch` is a required field of it.
3. **The score reads the environment from the application**: `app.environment` and `app.type` join the variables of a risk policy; the built-in `PRODUCTION_ENV` reads `app.environment == "production"` instead of the branch name. `environment` has no default, so the score of an existing application does not change until its resource says one.
4. **`ScanSource` is replaced, not kept.** `trackedRefs` is dropped (the application names its branch); `ingestionPolicy` becomes `Application.spec.ingestion`; `trustRules` become `Tenant.spec.ciTrust` (proposed: an administrator's decision, per repository, so not on a team's application). Items 1, 2 and 3 are the owner's decision; the homes in item 4 for `ingestion` and `ciTrust` are my proposal until the owner confirms.

**Progress.** AB1 is done (docs/35): the Application resource, the score's variables, the environment, the settings tab. AB2 to AB6 are not. The slices are in docs/35 (AB1 to AB6); the first two make the rule real and let the guarded example of D138 be rewritten as doc 36 section 16 shows. Doc 36 section 16 lists the defaults taken (exact branch names only, no default environment, how an unclaimed branch is handled, the grouping of applications by repository).

## D141: Rampart is blind about parsers: no parser is compiled in, embedded or named in the server (2026-11-19)

**Context.** D127 principle 1 says that no parser is privileged because it is compiled into the binary, and docs/35 section 0 (owner, 2026-11-18) says the shipped modules reach the process from outside. D127 itself still embedded 20 manifests with `go:embed` "for out-of-the-box operation in Docker Compose and single-binary environments", and gave them the ids `builtin:<name>`, which also reserved their names. The owner confirmed the intent again on 2026-11-19: any parser, WASM, Lua or SBOM reader, can be supplied from outside, and the server knows none of them.

**Decision.**
1. **Nothing is embedded.** `internal/config/parsers` and `internal/config/sbomparsers` are removed. The server knows no parser by name.
2. **A parser reaches the server as a resource, in one of two ways.** (a) Through the control plane: `ClusterParser`, and the new `ClusterSBOMParser` (a reconciler, and `rampart apply`). Both are kept in the cluster's parser table; a `ClusterSBOMParser` is kept as the whole resource, so it is told apart from a report parser by its kind and not by its name. (b) From a directory of manifests, `RAMPART_PARSERS_DIR`, read at start: for a deployment with no control plane (Compose, one binary) and for tests. It is read the way `RAMPART_WASM_DIR` is for the modules the manifests name.
3. **One table, two kinds, so two name spaces.** A `ClusterSBOMParser` is named `sbom-*`; a `ClusterParser` may not be.
4. **One constructor builds every installed WASM or Lua parser** (`integrations.NewInstalledParser`), from the whole resource or from its spec alone. Its id is `builtin:<name>`, the form stored in runs and read by the compliance report (`CategoriesOf`) and the gate (`runMatches`). It says "installed for the whole cluster", not "compiled in".
5. **A name is resolved in this order: the registry, then the cluster's parsers, then the tenant's.** A name an administrator installed for the cluster is reserved: a tenant's mapping parser of the same name cannot take its uploads. The compiled-in copies gave the same protection; the order of D127 ("tenant before cluster") was not what the code did.
6. **The start-up module check reads the digest table**, since the server no longer knows which modules to expect: every module the table lists must be present and match. `GET /api/v1/parsers` lists what is installed.

**Found while doing it, hidden until then by the compiled-in copy.**
- The control plane keeps a `ClusterParser`'s spec alone. The WASM and Lua runtimes read a whole resource (`metadata.name`, `spec`), so a parser installed through the operator was refused ("source.oci or source.file is required", "script is required") and never ran. Every upload was served by the compiled-in copy. `NewInstalledParser` now wraps a spec alone into the resource before it reaches the runtime.
- A `ClusterSBOMParser` had a CRD, a chart template and RBAC, and no reconciler: the SBOM readers reached the server only through the embed.
- The adapter dropped the loader's error and kept a typed nil in a non-nil interface, so a parser that failed to build panicked at the first `Parse`. The error is kept and said ("runtime not loaded for builtin:x: ...").

**Consequences.**
- An administrator's own cluster parser now has the id `builtin:<name>` for new runs (it was `lua:<name>` or `wasm:<name>`), and the support level `builtin`, which the Integrations page words "Built in". Runs already stored keep their old id. Nothing reads the `lua:` or `wasm:` prefix except the name matching, which still accepts both.
- The start-up check no longer catches a parser installed with a module the table does not list; that parser is refused when it is used (the store checks the digest), so it never runs unverified.
- A server with nothing installed answers an upload with "Unknown parser ... Available parsers:" and an empty list. A Compose or one-binary deployment must set `RAMPART_PARSERS_DIR` or apply the resources.
- A `ClusterParser` with `runtime: native` resolves only against what the registry holds; no manifest of the project uses it.

**How the defaults are delivered now.**
- **Kubernetes.** Two charts own the default resources, each next to the code of its parsers: `rampart-parsers` (13 WASM and 4 Lua `ClusterParser`) in the parsers repository and `rampart-sbom-parsers` (3 `ClusterSBOMParser`) in the sbom-parsers repository. Rampart's chart depends on both (aliases `parsers` and `sbomParsers`, on by default), so `parsers.defaultParsers.*` and `sbomParsers.defaultSBOMParsers.*` are the values they always were. The chart renders every resource with exactly the spec of its manifest; each repository's CI checks that, and the manifests in `internal/testdata/parsers` are the same files.
- **Compose and one binary.** `RAMPART_PARSERS_DIR` and `RAMPART_WASM_DIR`, filled by `deploy/compose/fetch-parsers.sh`.
- **Tests.** Fixtures are in `internal/testdata`. The WASM modules are built from the two repositories by `hack/test-modules.sh` (CI: `.github/actions/parser-modules`, refs pinned in `.github/parser-modules.env`).

**Found on the way: the chart's `detect` was older than the embedded one.** All 20 resources the chart rendered had the first, simple `detect` (filenames and probes), while the embedded manifests, which the tests check and which the server used, have the scored one (`rules`, `filenameWeight`, `reject`). Removing the embed without replacing the chart's copy would have changed detection for every Helm install. The chart's copy is now the embedded manifests, moved to the parsers repositories (without `source.file`, a path of this repository's layout).

**Also fixed.** `templates/clustersbomanalyzer.yaml` used `default true`, which turns an explicit `false` into `true`: `sbomAnalyzer.sources.osv: false` could not be set (nor `minConfidence: 0`). Each key is now looked up by name. The matcher is still not wired (docs/34 F26, F30); this only makes the values mean what they say.

**Not done.**
- The two charts must be published (`chart-v0.1.0` tags in the two repositories, public packages) before this repository's CI can run `helm dependency update`; and the parser repositories hold uncommitted changes (the record-error support in 13 WASM parsers, the rewritten CycloneDX and SPDX readers, `syft` renamed `sbom-syft`) that Rampart's tests need. The refs in `.github/parser-modules.env` are `main` until then; pin them to commits.
- No Dockerfile step puts parsers in the image: Compose reads the two directories, and Kubernetes gets the modules as image volumes (`parsers.modules`).
- The tenant-scoped `SBOMParser` has no controller.
- The Integrations page words every cluster-installed parser "Built in"; "Installed for the cluster" would be accurate.
- `internal/targets/runner.go` applies `/etc/rampart/resources.yaml`, while the Compose quick start mounts a directory `/etc/rampart/resources/`, so its `default-resources.yaml` is not applied in the container (seen, not fixed).

## D142: Sonatype OSS Index is an external analyzer, not a feed (2026-11-19)

**Context.** The owner asked for Sonatype OSS Index as a gRPC analyzer, in a repository of its own with a Helm chart, shown in the UI, as a cluster and a namespaced resource. docs/30 says the commercial sources of Dependency-Track (OSS Index, Snyk, VulnDB) are lost "unless a feed brings them"; docs/33 section 1.1 says scanners are never feeds; docs/34 noted the two disagree. The owner's instruction is to do what Dependency-Track does, whatever the docs say.

**Decision.** It is an analyzer. A feed (D88, D89) brings bulk data that is downloaded and keyed by vulnerability id; OSS Index is a service that is asked about packages (`POST /api/v3/component-report`, at most 128 package URLs per request: the service answers 400 above that) and has no data set to download that this work found. It is attached as a `ClusterExternalAnalyzer` or an `ExternalAnalyzer` (the same fields). It lives in its own repository, `sonatype-analyzer` (service, image, chart, CI), outside this one; the contract it implements, `pkg/api/analyzer/v1`, is owned here and copied there.

**How it behaves, taken from Dependency-Track's source and checked against the real service.** The package URL is sent without qualifiers and subpath (with `?type=jar` the service answers no vulnerabilities for log4j-core 2.14.1, which has 7), answers are matched by a key that ignores what the service rewrites in the coordinate it echoes, only the types Dependency-Track asks about are looked up (the others are counted, not guessed), a token that starts `sonatype_pat_` is a Bearer token and any other is basic authentication, answers are cached per package. It differs in one place on purpose: a batch that fails after its retries fails the whole call and returns nothing, where Dependency-Track's analyzer returns an empty list, so a caller cannot read the silence as "fixed".

**What Dependency-Track does around its analyzers, which is the caller's side (not built here).** An analysis starts on a BOM upload, on a manual request, and on a schedule: every 60 s it looks for projects last analysed longer ago than the maximum age (24 h by default), oldest first, at most 50 in flight. One call per project per analyzer per run, with the whole BOM. Findings are attributed to the analyzer that reported them, are removed when it stops reporting them, and are kept when it fails. So an analyzer is called on upload and again daily, not once and not continuously.

**Verified.** With a Sonatype Guide personal access token, on 2026-11-19: `https://api.guide.sonatype.com/api/v3/component-report` answers 200 in OSS Index's format with a Bearer token and 401 without; Log4Shell, Lodash's command injection and the others are found through the built image; the chart renders both scopes with a resource the CRDs accept and refuses seven configurations that cannot work (an empty `networkPolicy.ingressFrom` among them: Helm's `required` accepts an empty list, which a NetworkPolicy reads as "from anywhere").

**Not verified.** Basic authentication with a real OSS Index account; the rate limits (no header was seen); the OSS Index terms of service, which could not be read, so use inside a commercial product is not checked; which package types the service supports (Dependency-Track's list is used). OSS Index is moving to Sonatype Guide; the original `ossindex.sonatype.org` still answered 401 to a made-up token.

**Not built when this was written, and built since.** Rampart had no controller, storage, API, page or caller for external analyzers, so the analyzer did not show in the UI and nothing called it. D143 builds all of it, in the order this paragraph listed.

## D143: Analyzers run like Dependency-Track's, the matcher and the services alike (2026-11-19)

**Context.** After D142 the owner asked that analyzers work the way Dependency-Track's do (analysis on upload, on request and on a schedule; findings attributed to the analyzer; a failed analyzer never closes findings; retries; states), for both kinds: the matcher inside
the server (`SBOMAnalyzer`, `ClusterSBOMAnalyzer`) and a service called over gRPC (`ExternalAnalyzer`, `ClusterExternalAnalyzer`, such as `sonatype-analyzer`); with a way to test an analyzer, to see its events (did it work, did it fail), and an Analyzers tab in the UI with its kinds.
Dependency-Track's behaviour was taken from its own source and documentation, as in D142; the full description and the checks are in [docs/38](38-analyzers.md).

**Decisions, and why.**

1. **One job per SBOM and analyzer, for every analyzer that is on, with the whole SBOM.** Dependency-Track does the same (a workflow step per analyzer; "analysis of individual components is not supported"). One analyzer answering for all would hide the others; one call per component would cost the service a request each.
2. **An analysis is an ingest run.** The answer is merged through the existing pipeline (`Processor.Process` with a parser that yields the answer's findings and `ScannerOverride = analyzer:<name>`): merge, close, the mass-close guard (D22), scoring and notifications are not written twice. The run is created
   only after the analyzer answered, so a failure leaves no run and reaches the merge with nothing. The scanner family `analyzer:<name>` (`analyzer:<namespace>/<name>` for a tenant's) is the attribution: the close scope is (source, family, asset, track), so an analyzer closes only what it reported.
3. **Failure is not silence.** A failed call returns an error and the merge is not reached (nothing is closed); five attempts with River's backoff; the last failure raises an in-app notification `analyzer_error`. An empty answer without an error is a success, and the mass-close guard holds a close that would remove more than half of the findings and more than 20: this is what protects against an
   analyzer whose own data is down. Dependency-Track's OSS Index analyzer returns an empty list when its batch fails (D142), which is what this design refuses to copy.
4. **Claim in the database, not River's unique jobs.** `sbom_analysis` has a row per (SBOM, analyzer); a claim succeeds only if none is pending or running (a row older than an hour is stale and freed). River keeps a finished job as a duplicate until its cleaner removes it, which would refuse a person who asks again.
   The row is also the state (`pending`, `running`, `completed`, `failed`, `timed_out`, `cancelled`, `not_applicable`) and what the sweep reads.
5. **The sweep: every 60 s, `analysis.maxAge` 24 h, `analysis.maxInFlight` 50, oldest first, never-analysed first.** The numbers are Dependency-Track's. It reads every tenant, so it runs on the system role with an advisory lock (one replica), like the SLA and ticket sweepers. A failed analysis is tried again by the sweep after an hour, not every minute.
   An SBOMAnalyzer's `schedule` is a cron expression (UTC, five fields; `internal/cron`): the SBOM is due when the schedule has fired since its last analysis. It is validated when the resource is accepted. No cron library was added: the reader is small and tested.
6. **Only the newest SBOM of an application and track is analysed.** An older one would reopen what the newer one dropped; it settles `cancelled`.
7. **Storage and refusals.** Migration 52 adds the two kinds to `cluster_policy` and `policy_object` and the `analyzer_event` table; migration 53 adds `sbom_analysis`. Last-valid-spec semantics as for the other policy objects. A spec the server cannot honour is refused with its reason, not accepted and ignored: `protocol: http` (no client),
   `tls.caSecretRef` and `auth.secretRef` (the server cannot read a Secret to use them), a tenant's `endpoint` (SSRF: a tenant may name only a `service`), a `timeoutSeconds` over 600, a bad cron expression. `tls.insecure: false` is honoured (TLS against the system roots); `timeoutSeconds` is honoured.
8. **Test and events.** Test is an action of an administrator: a service is asked for health and metadata (no component is sent, nothing is changed); the matcher is asked whether advisory data is loaded. Every test and every analysis is an event of the tenant that caused it, newest 200 kept per analyzer. This answers "does it work" without waiting for an upload.
9. **The page.** Ingestion gets a third tab, Analyzers: by kind (service, built-in matcher), scope, address or engine, status with the reason a resource was refused, the last result, Test, Analyze every SBOM, and the history. It says plainly which matcher settings do not change the matching yet.
10. **Rollout.** `analysis.enabled` (default true) is the switch. The built-in matcher stays off by default in the chart, so an upgrade analyses nothing until an analyzer is turned on; when one is, every existing SBOM is analysed 50 at a time and opens findings for applications that had none.

**Verified.** The service tests on the real merge engine and again on PostgreSQL with row-level security (the close queries match on the scan source: the doubt before this work), including a mutation check that a failure continuing to the merge fails four tests; the claim, due and in-flight queries; the matcher over `vulnerability_affected`
(which found that an advisory with a CVSS score and no severity word was graded `unknown`: fixed); the cron reader; the routes with their roles; the page with accessibility checks and in Chromium at desktop and phone width (which found a collapsing table on a phone, fixed); the chart render and its schema; the analyzer service with a 5 MiB request (it refused one: its receive limit was gRPC's 4 MiB, and is now 64 MiB, as Rampart's client allows).

**Not verified.** The Sonatype analyzer called by a running Rampart in a cluster (no cluster was touched); River's retry backoff and priorities against a live River; the page against a running Rampart (it was opened in Chromium against the dev mock server only); the version ordering of ecosystems beyond dotted numbers.

**Known limits, recorded rather than hidden.** The matcher reads `engine`, `rules.minConfidence`, `rules.includePreRelease` and `sources` but does not use them (one matcher, exact matching); it uses `rules.matchDirectOnly` and `schedule`. Severity comes from the CVSS score (the table keeps no severity word). Per-application roles are not consulted by the asset route.
There is no "analyze again" button on an application's page (the route exists). `openapi.json` documents only a small part of the API and was not extended. The in-memory store does not run analyses. `examples/external-analyzer` keeps gRPC's default 4 MiB receive limit.

## D144: The smaller decisions of the analyzer work, with their reasons (2026-11-19)

D143 records the design. These are the choices made while building it that D143 does not give, each with why. Where a choice is a limit, it is also listed in docs/38 section 9.

**Storage and naming**

| Decision | Why |
|---|---|
| Migration 53 (`sbom_analysis`) is a separate file; 52 was not edited. | Migration 52 may already be applied to a development database; goose skips a file it has run, so an edit would leave that database without the table. `database.minSchemaVersion` and `CurrentExpectedSchemaVersion` move to 53. |
| The analyzers are kept in the existing `cluster_policy` and `policy_object` tables, with their `kind` check widened, not in tables of their own. | They are policy objects with the same last-valid-spec rule (`applied_spec`, `compiled_ok`, `compile_error`): an edit that is refused keeps the spec in force and shows the reason. One mechanism, not two. |
| Two sets of kind names: `external_analyzer` and `sbom_analyzer` in the store, `external` and `sbom` (with scope `cluster` or `tenant`) in the API, the events and `sbom_analysis`. | The store kinds sit beside `risk`, `sla`, `parser`; the API names are what a person reads. `AnalyzerRef` is the one value that carries the API form everywhere above the store. |
| The scanner family of a tenant's analyzer is `analyzer:<namespace>/<name>`; a cluster one's is `analyzer:<name>`. | A cluster analyzer and a tenant's can share a name in one tenant. Without the namespace they would share a close scope, and one would close the other's findings. |
| `analyzer_event` and `sbom_analysis` carry row-level security by tenant; an event belongs to the tenant that caused it; the newest 200 events of each analyzer are kept. | A tenant must not read another's test results or analyses, which name SBOMs and findings. Cluster analyzers are seen by all, but what happened to them for one tenant is that tenant's. 200 is enough to see a pattern and bounded. |

**Who may do what**

| Decision | Why |
|---|---|
| Listing and reading the history need only a signed-in user (viewer for the history); Test and "Analyze every SBOM" need an administrator; "analyze one asset" needs the triager role. | Seeing whether an analyzer works helps everyone who reads a finding. Test makes the server dial an address, and analysing every SBOM queues work for the whole tenant, so both are an administrator's. Analysing one asset is what an upload already lets a triager do. |
| The list shows the address of a cluster analyzer to every user of the tenant. | The address is an in-cluster Service name, not a secret, and a person who sees "Could not reach …" needs it to act. A secret never appears: `auth.secretRef` is refused. |
| A tenant's `ExternalAnalyzer` may name only a `service`. | An `endpoint` would let a tenant make the server call any address (SSRF; docs/34 F29). |
| `POST /api/v1/assets/{id}/analyze` does not consult per-application roles. | The tenant role is enough to upload an SBOM for the asset; narrowing it by application is the access model's work, not this feature's. Recorded as a limit. |

**Test**

| Decision | Why |
|---|---|
| A test of a service calls `HealthCheck` and `GetMetadata` and sends no component. | A test is an answer to "is it up", and a component could cost money (Sonatype) or change nothing useful. |
| A test is cut off at 30 seconds, whatever the spec's timeout. | The spec's timeout (up to 600 s) is for a job; a person waiting on a button needs an answer. |
| Every test is recorded as an event, successful or not, with the person who ran it. | An analyzer that fails its test is exactly what the history is for. |
| The matcher's test checks that advisory data is loaded (the count of affected ranges and ecosystems), and says so when the OSV feed has not synced. | A matcher with no data matches nothing and looks healthy: this makes the silence visible. |

**Running**

| Decision | Why |
|---|---|
| Analyses run on their own queue, `analysis`, with 10 workers and a 20-minute job timeout. | A slow or down analyzer holds one of its workers, never an ingest worker (the reason the notification queue is separate, D97). 20 minutes is the longest analyzer call (10) and the merge after it. |
| River priority: manual 1, upload 2, scheduled 3. | River has four priorities and serves 1 first; this keeps Dependency-Track's order (manual 75, upload 50, scheduled 0). |
| The sweep tries a failed or timed-out analysis again after one hour (`FailedRetryAfter`), not at the next minute. | A completed analysis has a time to wait (24 h); a failed one has none, and would be queued every minute against an analyzer that is down. |
| A pending or running analysis older than an hour is stale and can be claimed again. | A worker that died leaves its row behind; without this the SBOM would never be analysed by that analyzer again. |
| An analysis creates its ingest run only after the analyzer answered. | A failed call must reach no merge and leave no run in the Ingest runs list; the failure is in the event and in the analysis record. |
| The trigger is a hook after `SaveSBOM` (`ingest.AnalysisTrigger`), and a failure to queue is logged, not returned. | An upload must not fail because the queue is down; the scheduled sweep finds the SBOM. A parse job that is retried stores the SBOM again and queues again: the older one is `cancelled` as replaced. |
| The service is built twice in the runner: on the application role for uploads, requests and the worker, on the system role for the sweep only. | The first respects row-level security per tenant; the sweep must see every tenant, which only the system role may. Without `database.systemUrl` the sweep is not started and the log says why (as for the ticket sweeper). |
| The finding's package (purl, name, installed version) is filled in from the component the analyzer named by reference. | The contract's `affected_component_ref` returns the reference it was given, and the client stores it in the package's purl field. Without this the finding would carry a reference where the identity of a finding needs the package. |
| The client sends and accepts messages up to 64 MiB; the Sonatype analyzer's receive limit was raised to match. | A whole SBOM in one call is more than gRPC's 4 MiB default (25 000 components are about 8 MiB); the analyzer refused one in a test. |
| The cron reader is written here (`internal/cron`); it reads numbers, `*`, ranges, lists, steps and five macros, in UTC; names (`mon`, `jan`) are refused. Day of month and day of week are "either matches" when both are set. | No cron library is in the module and none was added for forty lines of logic; refusing what it cannot read (rather than guessing) is the rule of D143 item 7; "either matches" is Vixie cron's rule, which operators know. |
| `analysis.enabled` defaults to `true`, while the chart's built-in matcher defaults to off. | The switch is for the whole mechanism; what makes an upgrade quiet is that no analyzer is on until the operator turns one on. |

**The matcher**

| Decision | Why |
|---|---|
| `engine`, `rules.minConfidence`, `rules.includePreRelease` and `sources` are accepted and not used; `rules.matchDirectOnly` and `schedule` are used. | The first four are in every resource the chart creates with their CRD defaults, so refusing them would refuse the default resource. They cannot change the result today: there is one matcher and a match is exact. (`tls.caSecretRef` and `auth.secretRef` are refused because accepting them would silently drop a security setting.) The page, the chart's comments and docs/37 say which is which. |
| A pre-release version is not filtered out by default. | The CRD default `includePreRelease: false` would read as "skip pre-release components", which hides vulnerabilities in them with no sign. Doing nothing is the lesser silent loss, and it is stated. |
| A range with `last_affected` ends at an affected version; a `VERSIONS` row lists exact versions. A withdrawn advisory is left out. | These are OSV's own meanings; `vulnerability_affected` stores them as given. |
| An advisory with no severity word is graded by its CVSS score; with no score it is `unknown`, not `info`. | The `vulnerability` table keeps a score and no word. `info` would say "harmless" about something that is only unscored. A test found that `unknown` (what an empty word parses to) was not being graded at all: fixed. |

**The page**

| Decision | Why |
|---|---|
| The Analyzers are a third tab of Ingestion, next to Ingest runs and Parsers & Formats, not a new place in the navigation. | The owner asked for a tab; analyzers belong beside the readers of reports. |
| The list shows plain words (Service, Built-in matcher, Ready, Switched off, Refused), no coloured pills; a failure is shown by text with an icon, in the red the Feeds page uses for errors. | The design rule: colour is for risk, and state is said in words. |
| A button an administrator alone may press is shown disabled with the reason beside it, not hidden. | A reader needs to know the action exists and who may do it. |
| "Analyze every SBOM" is disabled for an analyzer that is switched off or refused. | The server would queue nothing; the page says why instead of answering "0 queued". |
| The inspector says that engine, minimum confidence, advisory sources and pre-release do not change what the matcher matches yet. | A page that shows a setting implies it works. |
| The history lists tests and analyses together, newest first, in one phrase style ("Test worked", "Analysis failed"), with who and how long. | One list answers "did it work lately", whichever way it was started. |

**What was left alone**

| Decision | Why |
|---|---|
| `openapi.json` was not extended. | It documents findings, bulk and gate only; the parsers, feeds and every other route are missing from it too. Extending it for these five alone would make it look complete when it is not. |
| The in-memory store (no PostgreSQL) does not run analyses; the server starts them only with a database. | River, the claim table and the sweep are PostgreSQL's; a second implementation would test the copy, not the thing. The in-memory store implements the store interfaces so that the service is tested on the real merge engine. |
| `examples/external-analyzer` keeps the default 4 MiB receive limit. | It is a sample with two toy rules; the limit is noted (docs/38) rather than changed there. |
| There is no "analyze again" button on an application's page yet. | The route exists; the application page has its own design work. |

## D145: The WASM modules can reach the pod by an init container as well as by image volumes (2026-11-20)

**Context.** `parsers.delivery.mode: imageVolume` (docs/35 B1) needs a container runtime that supports image volumes. The owner's dev cluster runs containerd without it, so no module reached the pod and every WASM parser, the SBOM readers included, was listed and could not run (docs/34 items 20 and 21).

**Decision.** A second mode, `initContainer`, and both are kept. An init container, `fetch-wasm-modules`, pulls each module image by digest, takes `/parser.wasm` out of it, checks the SHA-256 listed for it and exits non-zero on a mismatch, into an `emptyDir` that the server mounts read-only at the same path and layout (`<mountPath>/<name>/parser.wasm`). The server still reads the digest table (`RAMPART_WASM_DIGESTS`) and still refuses to start when a module is missing or different, so the two modes give the same guarantee; the init container's own check only stops the pod earlier, with a message that names the module.

**Why this shape.** The module images are `scratch` (one file), so nothing in them can copy a file; the pulling needs a tool, and the smallest one that is pinned and has a shell is crane's debug image, pinned by digest (`parsers.delivery.fetcherImage`, overridable for a private mirror). `crane export` reads the image from the registry, not from the node, so it does not depend on the runtime. It runs as 65532, with no privileges and no capability. **Not done:** a pull secret for private module images (the images are public today), and signature verification of the module images (the cluster's admission policy owns it, as for `imageVolume`). **Checked:** the rendered chart in the three modes; the script run with the pinned image against the registry (16 modules, about 45 s); a wrong SHA-256 stops it. **Not checked:** the pod on a real cluster.

## D146: Elimination of builtin parser prefix in favor of Kubernetes CRD coordinates (2026-11-21)

**Context.** D127 and D141 established that no parser is compiled into the binary. Shipped parsers and SBOM readers reach the pod as external artifacts governed by Kubernetes Custom Resources (`ClusterParser`, `ClusterSBOMParser`, `Parser`). However, earlier code iterations retained `builtin:<name>` as an internal database identifier string and support level, causing confusion in the UI, CLI error messages, and documentation (docs/34 item 20).

**Decision.**
1. **Canonical Identifiers**: Platform-wide parsers are identified as `cluster:<name>` (report scanners) and `cluster:sbom-<format>` (SBOM readers). Tenant declarative parsers are identified as `mapping:<name>`.
2. **Support Levels**: The obsolete `builtin` support tier is removed. The official tiers are now strictly `cluster` (`SupportCluster`), `certified`, and `community`.
3. **UI Representation**: Tables and inspectors display explicit Kubernetes Custom Resource coordinates: `ClusterParser/<name>`, `ClusterSBOMParser/<format>`, and `Parser/<name>`, alongside clean CLI upload flags (`--parser <format>`).
4. **Root-Level Elimination**: The keyword and fallbacks for `builtin:` and `builtin:sbom-` are purged from the engine, including `internal/sbom/wasm.go`, `internal/integrations/registry.go`, `internal/ingest/package_parsers.go`, `internal/query/gate.go`, and frontend UI filters.

## D147: Unified Scanner Evidence Pipeline and Dynamic Key-Value UI governed by CRD metadata (2026-11-21)

**Context.** Previously, parsers extracted rich scanner-specific metadata (e.g. Git commit author/hash in Gitleaks, cURL reproducers in Nuclei, remediation guides in Checkov, layer hashes in Trivy), but 70% of this data was discarded because `RawFinding` had fixed fields. Hardcoding each tool's fields in Go and TypeScript would break the Kubernetes extensible CRD architecture.

**Decision.**
1. **Zero-Hardcoding Hybrid Architecture**: Extended `domain.RawFinding` with generic `Attributes map[string]any` and `RawPayload json.RawMessage`. Synchronized `pkg/domain/entities.go` across both `defectdojo` and the standalone `parsers` repository.
2. **Lossless Ingestion & Occurrence Storage**: In `internal/ingest/merge.go`, occurrences store the complete raw scanner record in `occurrence.raw` (JSONB) and all extracted dynamic key-value attributes in `occurrence.normalized` (JSONB). Secrets and sensitive credentials (`secret`, `secret_value`) are strictly redacted before normalization.
3. **CRD Display Schema**: Extended `ClusterParser` and `Parser` CRDs with optional `spec.display` schema (`title`, `icon`, `summary`, `highlightedAttributes`, `attributeLabels`) without forcing every parser to write complex UI layout code.
4. **Smart Auto-Adaptive Evidence Section**: Implemented `ScannerEvidenceSection` in `web/src/features/finding-inspector/`:
   - Auto-infers data types: Safe clickable links for URLs, mailto links for emails, monospace with one-click copy for Git commits/hashes/PURLs/ARNs, styled markdown blocks for remediation instructions, and badges for booleans/statuses.
   - Multi-scanner occurrence switcher for findings reported by multiple scanners.
   - Interactive, collapsible Raw Scanner Record JSON viewer with search and one-click JSON copy.

## D148: CRD-Driven OpenVEX Reader and Decoupled VEX Extraction Architecture (2026-11-22)

**Context.** VEX (Vulnerability Exploitability eXchange) documents state triage and exploitability assessments (e.g. `not_affected`, `under_investigation`, `fixed`) for components and CVEs. Previously, an experimental attempt introduced OpenVEX as a vulnerability report scanner in `rampart-parsers`, mistakenly producing finding occurrences instead of modulating triage dispositions. Furthermore, hardcoded fallback parsing violated the zero-builtin principle (D127, D141), and the system lacked CRD-level declarative switches to selectively govern VEX extraction during SBOM and VEX ingestion.

**Decision.**
1. **Domain Boundary Separation**:
   - `rampart-parsers` (report parsers) is strictly reserved for tools that discover findings (SAST, SCA, Secrets, IaC, DAST, Compliance). OpenVEX was completely eliminated from `rampart-parsers`.
   - `rampart-sbom-parsers` (SBOM readers) is the authoritative home for software inventory formats and VEX triage documents.
2. **`ClusterSBOMParser` with OpenVEX Format**:
   - Introduced `sbom-openvex` as a standalone WASM module (`wasm/sbom-openvex/parser.wasm`) governed by `ClusterSBOMParser/sbom-openvex` (`format: openvex`).
   - The reader parses OpenVEX v0.1.0/v0.2.0 JSON streams and emits normalized NDJSON events: `type: "metadata"` and `type: "vex_statement"`.
3. **Declarative `extractVEX` Option**:
   - Extended `ClusterSBOMParser` and `SBOMParser` CRD specifications (`spec.options.extractVEX: bool`) across `deploy/crds/` and `deploy/helm/rampart/crds/`.
   - Enabled `extractVEX: true` by default on `sbom-cyclonedx` and `sbom-openvex`, and `false` on `sbom-spdx`.
4. **Streaming Protocol & Ingestion Processing**:
   - `internal/sbom/host.go`: Extended the streaming reader to unpack `type: "vex_statement"` events (vulnerability, aliases, PURL, canonical PURL base, status, justification, impact, action, timestamp) into `domain.VEXStatement` structs when `Limits.ExtractVEX` is active.
   - `internal/ingest/processor_sbom.go`: Implemented VEX statement processing via `st.FindFindingsForVEX`. Matching active findings have their triage state transitioned (e.g. `not_affected`, `affected`), updating justification and impact statements and creating `timeline` audit events.
5. **Helm Chart & Builtin Elimination**:
   - Upgraded dependency chart `rampart-sbom-parsers` to `0.2.0` and Rampart Helm chart to `0.3.23`.
   - Added the visual `NO-BUILTIN` badge to `web/src/components/Logo.tsx` next to the Rampart wordmark, reinforcing the core guarantee that all 16 vulnerability scanners and 4 SBOM readers reach the server dynamically as Kubernetes CRDs.

**Correction (2026-11-26, docs/51 step 1.1).** D147 item 2 says secrets are "strictly redacted before normalization". They were not: `occurrence.raw` kept the parser's record as given and the redaction removed three top-level keys in one branch only. D149 makes it true.

## D149: Secrets are redacted by the core, whatever the parser emits; and CI that hid failing tests (2026-11-26)

**Context.** The review of 2026-11-26 ([docs/51](51-fix-plan-after-review-2026-11-26.md)) found two things that each invalidate a guarantee the project relies on.
1. The PostgreSQL job of CI ran `go test ... | tee` without `pipefail`, so it took `tee`'s exit code: from 2026-11-11 it passed while the store suite failed (it timed out at 10 minutes under `-race`, and `TestMigrationsAreExpandOnly` failed on 00057).
2. D42 says a secret is never stored, but since D147 `occurrence.raw` stored a parser's raw record as given, and the WASM host filled an empty raw payload with the whole emitted line, `secret_value` included. Parsers come from outside (D141), so the core cannot rely on them to redact.

**Decision.**
1. The two `| tee` steps set `pipefail`; the store job has `-timeout 25m` (the suite takes about 5 minutes without the race detector). Not set file-wide: with `pipefail`, `helm template ... | grep -q` can fail on SIGPIPE when `grep -q` exits first. The 00057 marker is fixed (a comment; goose tracks version numbers, not content).
2. `internal/ingest/redact.go`, applied by the processor to every finding before the merge: a finding of category `secret` keeps no raw payload; for every finding, the keys `secret`, `secret_value`, `secretValue` are removed at any depth, and for a secret finding also `Match`, `Line`, `Raw`, `RawV2`; any string that contains the secret value (four characters or more) becomes `[redacted]`. The WASM host no longer uses the emitted line as the raw payload of a secret finding.
3. Migration 00058 removes what is stored: the raw record of secret findings and the same keys from `normalized`. It lifts `FORCE ROW LEVEL SECURITY` inside its transaction, because the policy applies to the owner that runs migrations and the UPDATE would otherwise match nothing where the owner is not a superuser (00056's backfill does exactly that).

**Why not trust the parsers.** The first-party parsers redact some fields (`../parsers/wasm/gitleaks` redacts `Secret` and `Match`, not `Line`), and any third-party module may redact none. One rule in the core covers every parser that exists and every one that will.

**Verified.** Unit tests with a hostile record (secret in a nested attribute, a renamed key, the raw payload); the PostgreSQL test of native reports now also checks `normalized` for TruffleHog credentials; the migration applied on PostgreSQL 16. **Not verified:** the number of rows 00058 changes on a real database (run it with a count first on the dev cluster, docs/51 Q3).

## D150: VEX inside an SBOM decides only for someone who may decide (2026-11-26)

**Context.** D148 applied the VEX statements of an SBOM upload to findings with no role check, across the whole application, also from a pull request's ephemeral run, and let an undated statement override a person. `/api/v1/vex` requires the triager role and the application scope (D47). A CI token could therefore set findings to `not_affected`, which the gate and the SLA then ignore.

**Decision.**
1. The gateway writes `context.vex_decider` on every upload from the authenticated caller ("user:<email or subject>" for the triager role and higher, empty for an ingest, federated or source token) and never takes it from the client.
2. Without a decider the statements are not applied and are counted (`stats.vex_skipped`); this is the owner's question Q2 of docs/51 answered with the proposal (a CI token never decides). Making them requests a triager approves is left for later.
3. Only the findings of the uploaded asset; never from an ephemeral run; a statement without a time never overrides a person's decision; a decided finding is scored again, as a triage action is; applied and skipped are counted in the run.
4. A document with VEX statements and no component is a VEX document whatever its format, so a CycloneDX VEX BOM no longer becomes the asset's newest SBOM with zero components.

**Not done.** CycloneDX statements still take the document's `metadata.timestamp` when the analysis has none, so a CI-built SBOM is "newer" than a person's earlier decision; with item 1 this only matters for a triager's own upload. Per-application roles are not consulted (the tenant role decides, as for the upload itself).

## D151: A federation binds the job to its repository and branch, and removing it revokes it (2026-11-26)

**Context.** docs/48's `ScanSource.auth.federation(s)` with `boundClaims` produced trust rules with no provider. The token exchanged under them was bound only to the commit (D80 binds repository and ref only for GitHub and GitLab), so a feature-branch job could upload as `main`; the rule skipped D22's immutable-id check, so `repository: acme/payments` trusted whoever owns that name next; and the reconciler replaced the stored rules only when the new list was not empty, so a removed federation kept working. `rampart apply` ignored `auth` entirely (two mappings, against D55).

**Decision.** A federation names `provider: github|gitlab` (and then binds `repository_id` and `repository_owner_id`, or `project_id` and `namespace_id`, D22), or for any other issuer names `repositoryClaim` and `refClaim`; a federation that names neither is refused with its reason. The exchanged token is bound to those claims. The operator and `rampart apply` replace the stored rules on every reconcile, with an empty list too, and disabling a source deletes its rules (D21). Migration 00061 adds `source_trust.repository_claim` and `ref_claim`. The CRD (both copies, bundle) and the chart example changed accordingly.

**Consequence.** A federation applied under docs/48 without a provider or claim names is now refused at reconcile (`InvalidFederation`) until it says how the job is bound. That is intended: it was not safe.

## D152: External trackers and the advisory refresh (2026-11-26, recorded after the fact for f1f90f1)

1. **The tracker contract returns.** `pkg/api/tracker/v1` with `ClusterExternalTracker` and `ExternalTracker` (f1f90f1, docs/49) reverses D96 for trackers, and namespaced gRPC trackers amend D94; neither had been recorded. Why: the owner's direction that tools are installed without a core change (docs/19), as analyzers already are (D142, D143).
2. **A tracker connection uses TLS** unless `tls.insecure: true` is written, because every call carries the tenant's tracker credentials; it was clear text by default. `tls.caSecretRef` and `auth.secretRef` are refused until the server reads Secrets, as for analyzers (D143 item 7).
3. **A namespaced `ExternalTracker` or `ExternalAnalyzer` names a Service only in its own namespace** (otherwise a tenant could make the server dial any Service in the cluster); checked at reconcile, at apply and again when a stored tracker is used.
4. **One gRPC connection per tracker**, re-dialled when its spec changes and closed at shutdown; it was one per pending ticket, never closed.
5. **A ticket reference belongs to its connector**: `FindingHasTicket` and `FindFindingByTicketRef` filter by the connector the webhook came through.
6. **The advisory refresh** (docs/43, docs/44): a vulnerability page reads only the database; only `POST /vulnerabilities/{id}/refresh` fetches live, with the triager role, one fetch per id at a time and a 5-minute cooldown per id (429, `Retry-After`); it writes through the system role (the application role may not write `vulnerability`, so every write had failed silently), uses the scheduled sync's NVD key, and never echoes the upstream error. The docs/44 sweeper's two bugs are fixed (River priority within 1 to 4; lock and unlock on one connection) but it is **still not wired**, and `ClusterAdvisorySource` is **still read by nothing** (docs/51 Q5; the mode is always hybrid). `POST /inventory/components/scan` answers 501: it re-scored the whole tenant per request and ignored its package.

## D153: Analyses: a held claim, a cooldown that survives, a cap that counts (2026-11-26)

1. While River waits to retry a failed analysis, its row stays `pending` (with the error), so a person or the sweep cannot claim it and run a second merge beside the retry; `failed`/`timed_out` is written on the last attempt. The stale rule (one hour) still frees a row a dead worker left.
2. Migration 00062 keeps `sbom_analysis.last_manual_at` apart from the trigger the next claim overwrites; the 5-minute cooldown of docs/39 reads it, and covers `POST /assets/{id}/analyze` too (429, `Retry-After`).
3. The platform cap on manual analyses counts through the system store: on the application role row-level security made it 0, so the 429 never fired. Without `database.systemUrl` the cap is not applied.
4. A failed dispatch answers 503 instead of "already running or up to date".

## D154: Smaller corrections of the review (2026-11-26)

| Decision | Why |
|---|---|
| A report with no findings closes under the parser's name (`trivy`), not its id (`cluster:trivy`). | The findings carry the tool's family; with the id a clean rescan closed nothing. |
| Migration 00059 rewrites stored `builtin:`/`lua:`/`wasm:` parser ids to `cluster:` and scope families to the tool's name. | D146 removed the code that read the old ids 12 minutes after adding it, so compliance evidence, the gate and "last run" lost every earlier run. |
| Migration 00060: `scan_source.application_id` is `ON DELETE SET NULL`. | With 00056's cascade and `ingest_run.scan_source_id ON DELETE CASCADE`, deleting an application erased its ingest history (D21, D49). |
| An `applicationRef` that matches several applications is refused (`AmbiguousApplicationRef`); `.git` is matched as a suffix. | Under D140 one repository has an application per branch, and `LIMIT 1` without an order picked one at random; `rtrim(repository, '.git')` turned `acme/rampart` into `acme/rampar`. |
| A scan source that cannot be read (other than absent) refuses the upload with 503. | Its application binding and categories are checked from it; the error was ignored and the checks skipped. |
| The chart's bootstrap Application renders `displayName`, not `name`, `lifecycle` and `tags`; chart 0.3.27. | The CRD prunes fields it does not list. |
| `/integrations` is retired for `/notifiers`; `GET /api/v1/connectors` items carry `kind`; the UI takes bands from the server; a test refuses colour and size classes outside the theme. | docs/50 as revised: `/notifications` is the inbox (D45); two hard-coded type lists drifted; the UI invented a medium band at 400 and an `info` band, the server's default is 300 with no `info`; 13 files used classes that compile to nothing, so severity had no colour. |

## D155: What was left before Phase 4, and testing in CI only (2026-12-04)

**Context.** After D149 to D154 (docs/52) some steps of docs/51 were still open, the docs had drifted from the code, and CI's unit job timed out at 20 minutes in `internal/ingest` under the race detector (run 45781918062, no test stuck). The owner asked for all testing to happen in CI from now on, on a branch with a pull request, and not on their machine.

**Decisions, and why.**

| Decision | Why |
|---|---|
| `internal/ingest` runs in its own race step with a 45-minute timeout and prints its 15 slowest tests. | The package runs every WASM parser over real reports; under `-race` on a hosted runner it takes more than 20 minutes. Raising the whole unit job's timeout would hide a real hang elsewhere; the printed times say where to make it faster. **Changed 2026-12-23:** the step took 22 minutes of a 32-minute job (1326 s; the slowest test 126 s, most of them 36 s or more, one after another). It is now the `test-ingest` job: four shards dealt by `hack/test-shard.sh`, as the PostgreSQL tests are, each with a 30-minute timeout, printing its 10 slowest tests and uploading its coverage, which was not collected before. The jobs that need the unit tests need it too. The rest of the unit job was split the same day: the other packages over three jobs (round-robin by package, 7 minutes in one before), and the 14 fuzz targets over two jobs (`hack/fuzz.sh`). |
| The presigned completion refuses a named parser whose module is missing, before any asset or run is created (503 `parser_unavailable`, one helper shared with the direct path). | AGENTS.md section 1 (fail fast); docs/51 step 2.9. A report left to detection is still checked by the worker. |
| An `applicationRef` selector matches each label against the Application's tags (`k=v`, `k:v`) or its `attributes`, all labels required. | The PostgreSQL store read only `tags`, which no field of the resource fills, while the in-memory store matched attributes too: tests passed and production could never match (docs/51 step 2.5). |
| Migration 00063: `ticket`, `action_ledger` and `tracker_event` raise the `operations` live event. | The Ticketing queue went stale; the UI already refreshes tickets and trackers on `operations` (D91), so no new topic was needed (docs/51 step 1.4). |
| The vulnerability refresh names a refusal by its status (403 role, 429 cooldown, 409 stored mode). | The page called every refusal an upstream failure and promised a sweeper that is not wired (D152). |
| `hack/test-modules.sh` rebuilds a module when its repository's commit or uncommitted Go sources change, not by file times. | A checkout left a module newer than its changed source; a store test then ran a stale semgrep module and failed for no fault in the code (docs/52 section 3, 0.4). |
| `.github/parser-modules.env` pins both parser repositories to commits. | A change pushed to a parser repository reached Rampart's CI unseen (docs/51 step 4.6). |
| Corrections written into docs/09, 12, 13, 35, 42 to 49 as boxes "checked 2026-12-04" that say what the code does; the original text is kept. | The documents claimed things the code did not do (docs/51 steps 4.2, 4.4, 4.5). Keeping the text keeps the reasoning; the box wins where they disagree. |
| Tests run only in GitHub Actions, on a branch with a pull request (PR #1). | The owner's instruction: local test runs used their machine's resources, and CI runs the whole battery anyway. |

**Already done before this entry, found while checking.** A second analyzer with the same name and another kind is refused at reconcile (docs/51 step 2.4, in 91d1257); every scan-source read in the gateway fails closed (2.6; docs/52 said one read was left, which was wrong).

## D156: `ScanSource` stays, as where reports come from; the Dependency-Track leftovers are removed (2026-12-04)

**Context.** D139 retired `ScanSource` and D140 proposed new homes for its three roles (CI trust on the `Tenant`, ingestion rules and the branch on the `Application`). docs/48 then extended the kind instead (an application binding, categories, token and federation authentication), and the owner settled the question (docs/51 Q1): a `ScanSource` represents the source a report comes from.

**Decision.**
1. `ScanSource` stays. It is the contract between a source of reports and the application they belong to: which application (`applicationRef`), which kinds of testing (`categories`), who may send them (`auth`: an API token or a federation bound to a repository and branch, D151), and what a report may close (`ingestionPolicy`). This reverses the retirement of D139 and the homes proposed in D140 item 4; D140's other rules stand (an application is one branch with a `type`). docs/35 AB3 and AB4 are dropped.
2. Everything Dependency-Track left in it goes:
   - from the `ScanSource` CRD: `connector`, `schedule`, `dependencyTrack`, and the `type` values `apiPull` and `webhook` (`type` is now `upload`, `ci` or `manual`);
   - from the `Connector` CRD: the type `dependencyTrack` and its block;
   - from the database, by migration 64 (`-- contract:`, the second half of D129's removal): `dtrack_sync`, `dtrack_project`, `dtrack_decision`, the `scan_source` columns `connector`, `dtrack_spec`, `schedule_seconds`, `last_portfolio_sync_at`, `last_portfolio_error`, and the policy `webhook_lookup` on `scan_source`;
   - the comments and the chart text that still named it as a live part, and the screenshot script's Dependency-Track tab.
   No Go code read any of them any more (checked by search). Comments that cite Dependency-Track as the model for how analyzers behave (D143) stay: they are the reason for that design.

**Why a contract migration now.** D124 makes migrations expand-only, and a removal happens in two releases: first the code stops using the objects, then a `contract` migration drops them. The code stopped in D129 (2026-11-18), and every release since has run without it.

**Consequence.** A `ScanSource` that still sets the removed fields is accepted with those fields pruned by the API server (the CRD's schema no longer lists them); one with `type: apiPull` or `webhook` is refused by the schema. What Dependency-Track does that Rampart does not yet do is written in docs/53.

**Not done.** The other legacy fields of `ScanSource` (`scannerFamily`, `secretRef`, `trackedRefs`, `trustRules`) still work beside their replacements; `auth.tokenSecretRef` is still copied and not read for authentication (docs/48's correction box).

## D157: The Dependency-Track parity plan is adopted; versions are compared per ecosystem with OSV's comparators (2026-12-04)

**Context.** docs/53 compared Rampart with Dependency-Track's source and docs/54 planned what is missing (W1 to W9). The owner adopted the plan with its proposed answers ("do what is right, to the best standard").

**Decisions taken with the plan (docs/54 section 9).**

| Q | Decision | Why |
|---|---|---|
| Q1 | Maintained libraries, each checked for licence and upkeep; our own code only where none is good. | A version scheme or an SPDX expression grammar written from scratch repeats bugs these libraries fixed long ago. |
| Q2 | The new comparator runs one release in shadow mode before it decides. | Findings change on the switch; the shadow report on each analysis is the evidence that the switch is right. |
| Q3 | Registries, licence groups and example policies ship in the rampart-policies chart, off by default. | The core ships mechanisms, not opinions (the rule of that repository). |
| Q4 | No public registry is called unless a `ClusterPackageRegistry` exists. | Egress is the administrator's choice; air-gapped installs must not try. |
| Q5 | `asset_version` (never written) is dropped by a contract migration in W4. | The SBOM list per track replaces it. |
| Q6 | SBOM retention keeps 50 per track and 400 days, never the newest. | Bounded storage, and enough history for a year of diffs. |
| Q7 | A component-policy finding can fail the gate by its severity; `mode: audit` writes `info` only. | One gate, one rule. |

**W1, as built.**
- **Library.** The built-in matcher compares versions with `github.com/google/osv-scalibr/semantic`. It is Apache-2.0, it is Google's OSV team's own comparator, and it imports only the standard library. It is pinned to v0.5.3 (2026-09-22), not v0.5.4 (2026-11-26, newer than two weeks).
- **Why this one.** The ranges in `vulnerability_affected` are OSV's, so reading them with OSV's own per-ecosystem rules makes a range mean what its publisher meant. The alternatives were one library per scheme (go-version, go-pep440-version, go-deb-version, go-rpm-version, go-apk-version, go-mvn-version), or Dependency-Track's `versatile`, which is Java.
- **The scheme.** A `SEMVER` range is read as SemVer 2.0; an `ECOSYSTEM` or `VERSIONS` range by its ecosystem, release suffix included (`Debian:12`).
- **Not compared, never guessed.** A version or bound the scheme cannot read decides nothing: in `ecosystem` mode the component is not matched, and the analysis counts it as not compared.
- **The mode** is `analysis.versionComparison` (`legacy`, `shadow`, `ecosystem`; Helm value and `RAMPART_ANALYSIS_VERSION_COMPARISON`), default `shadow`. In shadow the old comparator decides, and each completed analysis records:
  - how many pairs were compared;
  - how many the two comparators decided differently;
  - how many could not be compared;
  - up to 20 samples, in its event detail (the Analyzers tab history).
- **The metric** `rampart_matcher_version_comparisons_total{mode, outcome}` (`agreed`, `disagreed`, `not_compared`) adds every analysis up, so the switch can be judged across the whole install, not one analysis at a time.
- **Next.** Switch the default to `ecosystem` in the following release, after the shadow reports are read. The sweep then re-analyses every SBOM, and the mass-close guard holds any large close. `version.go` goes one release after that.

**Tests.** Every case of docs/53 section 4 as a table, each row also stating what the old comparator decided; the not-compared rule; the three modes over the same components; the configuration and its environment variable; the metric by outcome; and on PostgreSQL, over the real advisory table, that shadow keeps the old finding and reports the disagreement while ecosystem drops it.

## D158: Licences are read as SPDX on the server, and licence groups are resources (W6, 2026-12-04)

**Context.** docs/53 section 6 and docs/54 W6: licences were stored as the reader gave them, and a permissive/copyleft classification was a list hard-coded in the browser (`web/src/lib/license.ts`), which no one could audit, change, or give to a gate or a policy. That is close to the "no invented values" rule (AGENTS.md section 1).

**Decisions, and why.**

| Decision | Why |
|---|---|
| The SPDX grammar and licence list come from `github.com/github/go-spdx/v2`, pinned to v2.8.0 (2026-10-22). MIT licence; GitHub maintains it; it embeds the SPDX licence list 3.29.0 and depends on nothing at run time but the standard library (cobra and testify are for its command and tests). v2.8.0 was the newest release more than two weeks old on 2026-12-04. | D157 Q1: a maintained library rather than a grammar of our own. The alternatives seen were writing the grammar (refused by Q1) and Dependency-Track's Java code (not usable from Go). |
| go-spdx validates and normalises but does not export its parse tree, so `internal/license` reads the canonical string go-spdx returns back into a tree (`tree.go`, about 100 lines). It is only ever given a string go-spdx accepted. | Group resolution needs the AND/OR structure. Satisfies() was considered: it expands "X+" into licence ranges, which would make membership depend on ranges the group never listed. |
| `sbom_component` keeps `licenses` as given and gains `license_expression` (one valid SPDX expression for all entries, or NULL) and `license_ids` (the SPDX list ids named; LicenseRef- and exceptions are not ids). Migration 66, expand-only. | The raw string is evidence and is never rewritten; the columns are for queries (component policy W5, snapshots W8). |
| Several licence entries of one component are joined by AND. | CycloneDX does not say how a list of licences combines. AND is the reading that cannot hide an obligation, and it is what Rampart's own SBOM export already writes. |
| An entry is recognised when it is an SPDX expression, an SPDX id in any case, a name in a short alias table, or an opensource.org/spdx.org URL that names an id. Anything else (including NOASSERTION, NONE, lower-case `or`) stays raw and is "Not recognised"; the expression is then NULL. | A name is in the alias table only when it names one licence: "GPL", "GPLv3", "LGPL", "BSD" and "BSD License" are not mapped, because they do not say which version or whether "only" or "or later". A partial expression would read as the whole licence. |
| `ClusterLicenseGroup` and `LicenseGroup` (spec `description`, `licenses`, `basis`) are policy objects of kind `license_group` (migration 67 widens the kind CHECKs as 52 and 57 did), with the last-valid-spec rule (D41), reconcilers, `rampart apply` support and RBAC in the chart and the standalone manifest. A tenant's group is named `namespace/name`. | One mechanism for every policy kind. The namespace keeps a tenant's group apart from a cluster group of the same name, as analyzers do (D144). |
| Every id in a group must be an id of the embedded SPDX list (active or deprecated) or a `LicenseRef-`; anything else is refused with its reason and the list version. | A misspelt id would silently put nothing in the group. |
| **The rule.** A component is in group G when every way of complying with its licence involves a licence of G: a licence is in G when G lists it (case ignored); A OR B is in G only when both are; A AND B is in G when either is. An exception after WITH is not considered; "X+" is compared as written. Unrecognised entries are left out of the AND (they can only add obligations), so a recognised GPL entry still places the component. | `MIT OR GPL-3.0-only` may be used under MIT, so it is not strong copyleft; `MIT AND GPL-3.0-only` is. Consequence: `MIT OR GPL-3.0-only` is not "permissive" either, since not every choice is. The rule answers "which obligations can I not avoid", which is what a deny rule needs. An allow rule ("may be used under a licence of G") is its dual and can be added with W5 when a policy needs it. |
| `GET /api/v1/license-groups` (viewer) lists the groups with state `ready` or `refused` and the reason, and the SPDX list version. The component rows of `/applications/{id}/components` and `/inventory/components` carry `licenses`, `license_expression`, `license_ids`, `licenses_not_recognised` and `license_groups`, computed from the raw strings. If the groups cannot be read, the request fails with 500. | Reading the raw strings makes rows stored before migration 66 read the same as new ones. Failing rather than answering "in no group" keeps the status honest. |
| The Licenses tab reads the groups from the API, shows what each holds and its basis, counts packages per group, and says "No licence groups installed" when there is none. The SBOM tab shows the expression and the groups in words. `web/src/lib/license.ts` keeps only formatting helpers, and a test refuses a screen that names a licence group or an SPDX id. | docs/13: colour is for risk and state is said in words; the old copyleft warning icon in orange is gone because a licence group is not a risk level. |
| The core ships no groups. Example groups (permissive, weak copyleft, strong copyleft, network copyleft, not open source), each with its basis, belong in the rampart-policies chart, off by default. | D157 Q3. |
| The `spdxLicenses` source in `ClusterFeed` is not in this slice. | The embedded list is enough to validate ids; the feed adds OSI/FSF flags and newer ids, and it is a separate piece of work (a feed, a global table, the system role). |

**Verified.** Table tests of normalisation (ids, case, expressions, aliases, URLs, ambiguous names, partial recognition) and of group resolution for AND, OR and their nesting; spec validation; the reconcilers (ready, refused with reason, no tenant, removal) and `rampart apply`; the API (list, scopes, tenant isolation, refused groups, component fields, the 500 when groups cannot be read); on PostgreSQL 16 locally and in CI: the new kind, the last valid spec kept on a refused edit, tenant isolation, and SaveSBOM writing the two columns; the UI tests and the guard. What go-spdx accepts was checked by running it (lower-case operators are refused; deprecated ids and LicenseRef- are accepted).

**Not verified.** How Dependency-Track resolves an expression with WITH or "+" to a licence group was not read in its source; the rule above is ours. Rows stored before migration 66 keep NULL columns until their SBOM is stored again (the API does not depend on them). No index on `license_ids` yet: it comes with its first query (W5 or W8).

## D159: Component history is read from the stored SBOMs, SBOMs are bounded by retention, and `asset_version` is dropped (2026-12-04)

**Context.** docs/54 W4. Rampart keeps every SBOM, one per upload and per asset and track (D114), so it holds the history Dependency-Track throws away when a new BOM replaces the old one (docs/53 section 2). No API read that history, and nothing bounded it: D53 listed SBOM retention as not built. The owner's answers Q5 and Q6 (D157) fix the two choices left open.

**Decision.**
1. **Three read endpoints**, viewer role, tenant row-level security, and every id checked against the application in the path (the same door as `/changes` and `/freshness`: `requireRole(viewer)`, then the application must exist in the caller's tenant):
   - `GET /api/v1/applications/{id}/sboms?track=` lists the SBOMs of the application, newest first, on one track or on all: id, asset, track, time, ingest run, component count, format and spec version, and `newest` (the newest of its asset and track). At most 200 rows, with `truncated` said. `tracks` lists every track the application has, so a page can offer them.
   - `GET /api/v1/applications/{id}/sboms/diff?from=&to=` compares two SBOMs by `purl_base`: added, removed, version changed, licence changed, and the count unchanged. A package listed more than once in one document (two versions bundled) is compared as a set of versions and a set of licences; one whose versions and licences both changed is in both lists. Both SBOMs must belong to an asset of this application in the caller's tenant, or the answer is 404. Two SBOMs of different tracks of the same application may be compared.
   - `GET /api/v1/applications/{id}/components/history?purl_base=&track=` gives first seen, last seen, whether the newest SBOM of some asset and track still lists the package, and each version with its first and last sighting, how many SBOMs list it and on which tracks. `purl_base` is a query parameter, not a path segment as docs/54 sketched, because it holds slashes (`pkg:maven/org.apache/commons`). The answer also says how many SBOMs are held and the oldest one's time, because retention removes old SBOMs and a first sighting on the oldest one held may be older in fact; the UI then says "on or before".
2. **No new index.** The diff reads each document through the primary key `(tenant_id, sbom_id, ref)`; the history reads `idx_sbom_comp_tenant_purl (tenant_id, purl_base)` and then `sbom` by its key; the list and retention read `idx_sbom_asset_track (tenant_id, asset_id, track, created_at DESC)`. No migration for an index was needed.
3. **"Newest" means one thing everywhere.** The newest SBOM of an asset and track is the one with the latest `created_at`, ties broken by the smaller id: the order `LatestSBOMs` already uses for the analyzers (D143). The list's `newest` flag, the history's "present", and retention's "never the newest" all use it, so retention can never remove the SBOM the analyzers read.
4. **SBOM retention** sits beside D53's values: `retention.sboms.keepPerTrack` (default 50) and `retention.sboms.maxAgeDays` (default 400), in the file, as `RAMPART_RETENTION_SBOMS_KEEP_PER_TRACK` and `RAMPART_RETENTION_SBOMS_MAX_AGE_DAYS`, and as Helm values with a schema (integers, at least 0) and the env in the shared `rampart.retentionEnv` template.
   - An SBOM is removed when it is outside the newest `keepPerTrack` of its asset and track, **or** older than `maxAgeDays`. The newest of each asset and track is never removed, whatever its age. 0 switches a bound off; a negative or unreadable value is refused at startup, as D53 refuses.
   - An SBOM an analysis is still working on (`pending` or `running`) waits for the next sweep.
   - It runs in the server's per-tenant sweep, as `rampart_app` under row-level security, 20 SBOMs per transaction (each takes its components, thousands of rows for a large image). docs/54 named the maintenance CronJob; the CronJob holds the owner's credentials and only maintains partitions (D53), and SBOMs are tenant data, so the tenant sweep is the right place.
   - What goes with an SBOM: its `sbom_component` rows and its `sbom_analysis` records (both `ON DELETE CASCADE`; the cascade runs as the table owner, so `rampart_app` needs no DELETE on `sbom_analysis`). What stays: the ingest run and every finding, because findings hang on the ingest run and the asset, not on the SBOM. A queued analysis job for a removed SBOM settles as cancelled ("the SBOM no longer exists", already in `analysis.Service.Run`), and its state update touches no row. Nothing else references `sbom` (checked by search of the migrations and `internal/`).
   - Evidence: the counts join D53's single `retention.purge` audit entry per tenant (`sboms`, `sbom_components`), with the policy in force.
5. **`asset_version` is dropped** by migration 00065, marked `-- contract:`. It was created in 00001 and no Go file, SQL query or UI file ever named it (checked by search on 2026-12-04), so no binary in service reads it and the drop is safe in one release (D124). The SBOM list per track replaces it (Q5). The Down migration restores the empty table with its grants.
6. **UI.** The application's SBOM tab has two views, Packages and History. History lists the uploads (time, track, asset when there are several, packages, format, run, and "Current" or "Earlier upload" in words), compares the newest two by default with two selects to choose any pair, and shows the four lists as tables with a one-line summary. Each package opens its history below the list (docked, not over it): first and last seen in a sentence and the versions as a table. The package inspector (the CVE drawer of a package row) says when the package was first and last seen and whether it is in the current SBOM. No pills, no tiles, state in words (docs/13 section 6). The mock server serves the three endpoints with the Go shapes.

**Why.** Reading history from the documents means nothing can drift from them; a second "component seen" table would have to be kept in step with every upload and every retention pass. 50 per track and 400 days bound storage while keeping a year of diffs for a yearly audit, and keeping the newest always means retention can never empty an application's inventory.

**Verified.** On PostgreSQL 16 locally and in CI (`internal/store/sbom_history_test.go`), as `rampart_app`: three SBOMs on one track plus others on two more tracks, another application and another tenant; the list order and the `newest` flag; the diff (added, removed, a version set that changed, a licence that changed, unchanged); refusal of another application's, another tenant's and an unknown SBOM; the history across one track and all tracks, of a removed package and of an unknown one; retention removing the third SBOM of a track and a 450-day-old one while keeping a 500-day-old newest, waiting for a running analysis, removing the components and the analysis record by cascade, keeping the ingest run, a third pass removing nothing, and one audit entry per pass that removed something, none for the other tenant. Handler tests for every validation, 401, another tenant's 404, and 501 without PostgreSQL. The configuration, its environment variables and its refusals. Vitest with axe for the History view, the comparison, the package history and the inspector sentence. `helm lint` and `helm template` with both parser value files, and the schema refusing a negative value.

**Not verified.** Timing on a large tenant (thousands of SBOMs of thousands of components): the queries use the indexes above, but no load test was run. The migration was numbered 00067 while 00065 and 00066 were reserved for other workstreams; W4 merged first, so it was renumbered 00065 before the merge: goose without `allowMissing` refuses a lower number added after a higher one ran, so numbers follow the merge order, not the plan.

## D160: A component carries the identity its SBOM states; a tenant names its internal packages, which never leave the cluster (2026-12-04)

**Context.** docs/53 section 1 and docs/54 W7: Dependency-Track keeps a component's CPE, supplier, authors, publisher, copyright, CycloneDX type and external references, and Rampart dropped them in the reader. Nothing told Rampart which packages are a tenant's own, so their names went to Sonatype OSS Index with the rest.

**Decision.**
1. **Reader contract version 2** (`domain.SBOMReaderContract`). A `component` line may carry `cpe`, `supplier`, `authors`, `publisher`, `copyright`, `component_type` and `external_refs` (a list of `{type, url}`). Every key is optional. A reader that writes none (every reader released before Rampart-Aspm/sbom-parsers#1) gives components without them, and nothing is filled in.
2. **The host cleans what it reads** (`internal/sbom/host.go`, `domain.Clean*`):
   - `component_type` is kept only when it is a CycloneDX 1.6 type, lower-cased;
   - a CPE only when it starts with `cpe:2.3:` or `cpe:/`;
   - a reference only with an absolute http(s), git or ssh address, or mailto, at most 50; at most 20 authors; 1024 bytes a value;
   - `NOASSERTION` and `NONE` are nothing;
   - a key written in the wrong shape loses that key only, not the SBOM. The identity keys are optional, so failing the whole upload for one of them would be out of proportion.
3. **Storage.** Nullable columns on `sbom_component` (migration 00068, expand-only, D124). NULL means the SBOM did not say. They are read by `GetSBOM`, `GetSBOMByID` and the inventory, returned on the package rows of `/api/v1/inventory/components` and `/api/v1/applications/{id}/components`, and written into the CycloneDX and SPDX exports. The SPDX export writes no supplier or author, because SPDX needs to know whether each one is a person or an organisation, and the stored name does not say.
4. **The CPE is stored and never matched.** `internal/sbom/findings.go` still attaches a stated vulnerability only by reference or purl, and a test proves that a CPE attaches nothing (docs/53 section 4).
5. **Internal packages.** `Tenant.spec.internalPackages` is a list of purl patterns, such as `pkg:maven/com.acme/*` or `pkg:npm/@acme/*`:
   - `*` stands for any run of characters after the type, slashes included;
   - the scope is decoded, so `%40acme` and `@acme` are the same;
   - a pattern has no version, qualifiers or subpath, names its type, and names more than `*`, so `pkg:npm/*` is refused;
   - at most 200 patterns.
   The CRD checks the shape. The operator and `rampart apply` check the rest (`domain.ValidateInternalPackages`). A list that is refused is not stored, the previous list stays in force, and Ready says `InvalidInternalPackages`. The list goes to `tenant.internal_packages`, written apart from the rest of the row (`SaveTenantInternalPackages`), so the default tenant saved at start cannot clear it.
6. **Internal is computed on read, not stored per component.** A flag written at save time would be stale as soon as the list changed. A pattern added after an upload would then not protect the SBOMs already stored, and the leak it is meant to stop would happen on the next daily sweep. Reading the list costs one indexed row per analysis; matching costs a string compare per component.
7. **Never sent out.** Before an `ExternalAnalyzer` is called, the analysis reads the tenant's list and drops the components that match. Their count is `internal_skipped` in the analysis event detail, and the message says how many were not sent. When the list cannot be read, the analysis fails and is retried; sending everything is the one wrong answer. The built-in matcher runs in the cluster, so it still sees internal packages: a fork or a vendored copy can carry a public advisory.
8. **UI.** On the application's SBOM & Packages tab, a package whose SBOM states any identity has an "Identity of <name>" toggle. It opens a definition list with the type, supplier, authors, publisher, copyright, the CPE (marked as not used for matching) and the references; only http(s) references are links. An internal package is labelled "Internal" in plain text (docs/13).

**The readers.** Rampart-Aspm/sbom-parsers#1 (branch `feat/component-identity`):
- CycloneDX (JSON and XML, nested components) emits all seven keys;
- SPDX 2 (JSON and tag-value) emits `cpe`, `supplier`, `authors` (from the originator), `copyright`, `component_type` (only for the eight purposes with a CycloneDX equivalent) and `external_refs`;
- Syft emits `cpe`.
It was merged on 2026-12-05 (b7e10dd), and `.github/parser-modules.env` pins that commit, so the CI tests run the readers that emit the fields.

**Tests.**
- Domain: the type list, the cleaning rules, pattern validation, the matcher (encoded scope, slashes, look-alike namespaces) and the glob.
- Host: identity kept, a reader without it, wrong shapes, and a CPE never attaching a vulnerability.
- Analysis: an internal package is not sent; with no list everything is sent; the matcher still sees internal packages; an unreadable list stops the call.
- PostgreSQL: the round trip, NULL for what was not stated, the inventory columns, the list kept when the tenant is saved again, and the application role refused.
- Operator: unit and envtest, including the CRD refusing a pattern that is not a purl. `rampart apply`.
- API: identity on the package rows, and internal on read.
- Exports.
- Vitest and axe for the inspector.

**Not done.**
- W2 (registries) does not exist yet. When it does, it must use the same filter.
- `component.internal` in CEL is W5.
- SPDX 3 readers emit none of the keys.
- Syft's CPEs may be Syft's own guesses, stored as the document states them.
- The migration was written as 00069 while 00065 to 00068 were reserved for other workstreams. W7 merged after W4 (00065) and W6 (00066, 00067), so it was renumbered 00068 to follow the merge order; schema version 68.

## D161: Package registries are declared as `ClusterPackageRegistry` and `PackageRegistry`; nothing fetches yet (docs/54 W2, 2026-12-07, state corrected 2026-12-22)

**Context.** docs/53 §2: Dependency-Track records each package's latest version, its publication date and when it was last checked (`RepositoryMetaComponent`, 13 meta analyzers). Rampart records none of it. docs/54 §3 planned a CRD per registry, a cache, a queue and one client per ecosystem.

**Decision.** Which registries Rampart may call is declared as a resource, as feeds are: `ClusterPackageRegistry` for the cluster and `PackageRegistry` in a tenant's namespace (`kind = 'package_registry'` in `cluster_policy` and `policy_object`). The answers are cached in `package_metadata`.

**Why.** It is an administrator's decision. It has to be declarable in Git, mirrorable in an air gap, and able to carry credentials for a private registry (docs/54 §3).

**Built (PR #11).**
- Both CRDs, their reconcilers, and `domain.ParsePackageRegistrySpec`, for 7 ecosystems.
- Migration 70: `package_metadata`.
- `GET /api/v1/registries` and the Feeds → Package registries tab.

**Not built** (docs/56 P1, R6):
- No registry client exists, and `UpsertPackageMetadata` has no caller, so the cache is always empty and no latest version is shown.
- `package_metadata` has no `tenant_id` and no row-level security. It must have both before any client for a tenant's private registry is written, or that registry's packages would be shown to every tenant.
- Also missing:
  - `package_version_metadata`;
  - the `metadata` queue and its single-flight claim;
  - Check now;
  - the SSRF guard and `egress: deny`;
  - the filter that keeps internal packages away from public registries (D160).

## D162: Outdated, version distance and age are computed on read from W1 and W2; not wired yet (docs/54 W3, 2026-12-07, state corrected 2026-12-22)

**Context.** docs/53 §2: Dependency-Track flags an outdated component and has version-distance and component-age policies.

**Decision.** `outdated`, the distance in majors, minors and patches, and the age are computed on read from the installed version and `package_metadata`. They are not stored.

**Why.** Stored values would go stale every time a registry publishes. Read-time values cannot drift.

**Built (PR #11).** `domain.OutdatedDistance` (`internal/domain/package_registry.go`).

**Not built** (docs/56 P2):
- It has no caller, so no API or screen shows outdated.
- It compares as semver only. It must use W1's per-ecosystem schemes, because Debian epochs, Maven qualifiers and PEP 440 versions come out wrong in semver.
- Age needs the installed version's publication date, which is not stored (D161).

## D163: Component policies are `ClusterComponentPolicy` and `ComponentPolicy`, and a violation is a finding (docs/54 W5, 2026-12-07; evaluated since D202)

**Context.** docs/53 §5: Dependency-Track's policies read components (15 subjects), and the licence and operational violations that the old integration imported were lost with D129.

**Decision.** A component policy is a resource with CEL over `component`. A match is a finding with category `license` or `supplychain` and scanner family `policy:<name>`, so it reuses triage, SLA, VEX, tickets and the gate (docs/54 §6). `mode: audit` makes the finding `info`. `mode: enforce` uses the configured severity.

**Why.** A second kind of object, "violation", would need its own triage, notifications and gate. Findings already have all three.

**Built (PR #11).**
- Both CRDs, their reconcilers, and `domain.ParseComponentPolicySpec` (it compiles the condition and refuses a non-boolean one).
- `domain.EvaluateComponentPolicy`.
- `GET /api/v1/component-policies` and the Policies page.

**Evaluated since D202** (2026-12-23), which also settles the fields of the resource.

## D164: Daily component and posture counts are kept in `tenant_snapshot` (docs/54 W8, 2026-12-07; written since D201)

**Context.** docs/53 §3: Dependency-Track keeps metrics snapshots over time. Component counts cannot be rebuilt once retention (D159) removes old SBOMs, while finding trends can be rebuilt from `finding_event`.

**Decision.** Counts per tenant, and per application, per day are kept in `tenant_snapshot`, under row-level security.

**Why.** It is the only record of component counts that outlives SBOM retention.

**Built (PR #11).** Migration 70 (`tenant_snapshot`), `ListSnapshots`, `GET /api/v1/snapshots`, and the Overview section.

**Written since D201** (2026-12-23), which also says why there is a row every day. The direct, vulnerable and per-licence-group counts and the chart on the application page came with D221.

## D165: The UI stays in English; the Arabic locale is dropped from Phase 4 (2026-12-05)

**Context.** docs/09 listed an Arabic locale in Phase 4. The UI has one locale (`web/src/lib/i18n/en.ts`); the strings go through the i18n layer, so a locale could be added.

**Decision.** The owner decided there will be no Arabic locale. It is removed from Phase 4 and from the v1.0 exit. The i18n layer stays, because it keeps the strings in one place.

**Why.** The owner's call (2026-12-05). A second locale, and a right-to-left layout with it, would be tested and maintained on every screen for users who have not asked for it.

## D166: CI tokens never apply VEX statements (docs/52 Q2, 2026-12-07)

**Context.** docs/52 §9 Q2 asked whether VEX statements in an upload authenticated with a CI or ingest token should change triage, or become approval requests. `internal/ingest/gateway.go` (`vexDecider`) already lets only callers with the `triager` role or higher decide findings through VEX.

**Decision.** Keep the current behaviour. A CI or ingest token's VEX statements are skipped and counted in `stats.vex_skipped`. Turning them into approval requests for a triager is deferred until after v1.0.

**Why.** A pipeline or pull-request token can be leaked or forged. It must not be able to suppress or close vulnerabilities on its own.

## D167: Data migrations 00058 and 00059 are timed on `dev` first, after a manual backup (docs/52 Q3, 2026-12-07)

**Context.** `00058_scrub_secret_evidence.sql` and `00059_cluster_parser_ids.sql` are data migrations. Inside their transaction they lift `FORCE ROW LEVEL SECURITY` to update existing `occurrence`, `ingest_run` and `ingest_run_scope` rows, and they run automatically in Helm's pre-upgrade hook.

**Decision.**
- Upgrade `dev` first, and measure how long the pre-upgrade hook takes against the size of `occurrence`, to check that it fits the hook timeout.
- Take a manual database backup before upgrading production.

**Why.** A hook that times out leaves the release half upgraded. The scheduled backups of H13 had not been tried at the time (docs/56 B6).

## D168: `ClusterAdvisorySource` and `AdvisorySweeper` are deleted; Refresh honours `ClusterFeed` `egress: deny` (docs/52 Q5, 2026-12-07)

**Context.** docs/52 §9 Q5 asked whether to wire or delete docs/44's `AdvisorySweeper` and `ClusterAdvisorySource`.
- Nothing reconciled `ClusterAdvisorySource`, and `SetAdvisoryMode` was called only in tests, so the mode stayed `hybrid`.
- As a result, Refresh on a vulnerability page still reached the internet when `ClusterFeed` set `egress: deny`.
- The Feeds page had an "Advisory Sources" tab that generated YAML for a CRD nothing read (AGENTS.md §1).

**Decision.**
1. Delete:
   - the `ClusterAdvisorySource` CRD (`deploy/crds/`, `deploy/helm/rampart/crds/`, `deploy/rampart-crds.yaml`);
   - `internal/domain/advisory_source.go`;
   - `internal/enrich/sweeper.go` and `sweeper_test.go`;
   - `AdvisoryMode` and `SetAdvisoryMode` on `FeedSyncer`.
2. `LiveAdvisory` (`internal/enrich/advisory_live.go`, `internal/targets/runner.go`) reads `GetClusterFeedMirror`. It returns `ErrLiveFetchOff` (`409 Conflict`, `live-fetch-off`) when `ClusterFeed` sets `egress: deny`, without calling upstream.
3. Remove the "Advisory Sources" tab and its manifest builder from the Feeds page (`web/src/routes/feeds/`).

**Why.** A resource nothing reads is a setting that silently does nothing, and in this case it let egress through where the administrator had denied it.

**Verified.**
- Go tests `TestAdvisory_RecordNeverFetchesLive_RefreshHonoursStoredMode` and `TestRefreshVulnerability_RespectsClusterFeedEgressDeny`.
- `crds-bundle.py --check`.
- Vitest (`feeds.test.tsx`).

## D169: The `NO-BUILTIN` badge is removed from the UI (docs/52 Q6, 2026-12-07)

**Context.** The badge remained in:
- `web/src/routes/login/LoginPage.tsx`;
- `web/src/components/Logo.tsx`;
- `web/src/lib/i18n/en.ts`;
- a `PENDING` exemption in `web/src/styles/themeClasses.test.ts`.

**Decision.** Remove the badge, its strings and the exemption.

**Why.** Architecture details about how parsers are installed belong in the documentation, not on the sign-in screen.

**Verified.** `themeClasses.test.ts` has no `PENDING` exemption left, and `web/src/app/app.test.tsx` checks that the sign-in screen renders no badge.

## D170: A row is "done" only when its code runs end to end and a test runs that path (2026-12-22)

**Context.** The audit of 2026-12-22 ([docs/56](56-audit-2026-12-22.md)) found 26 items marked done in docs/55 that do not work, or work only in part. Most followed one pattern: a CRD, a table, a parse function and a list endpoint were added, while the part that does the work was not:
- the registry fetcher (D161);
- the policy evaluator (D163);
- the snapshot writer (D164);
- the `ReportIngest` ingester;
- the SAML login handler.

The tests checked parsing and listing, so CI stayed green. Two of these hold invented values: the CVSS v4 score, and the CIS and SLSA controls.

**Decision.**
1. A row in docs/55 (or any status table) says **done** only when:
   - the code path from its trigger to its effect exists;
   - something in the product calls it;
   - a test runs that path.
   Otherwise the row says what exists and what is missing.
2. A decision in this file records what was built and what was not, with the reason for the decision. A one-line entry is not a decision.
3. Values shown as a standard (scores, controls, frameworks) come from the publisher's text, and say where they came from. Otherwise they are not shipped (AGENTS.md §1).

**Why.** A green CI and a "done" row are what the owner reads to decide a release. Both said v1.0 was close when the Dependency-Track parity, SAML and four P1 rows did not run.

## D171: CVSS v4.0 is scored with FIRST's method; ASVS comes from OWASP's file; CIS and SLSA are removed; `machine` is refused again (2026-12-22)

**Context.** docs/56 found three sets of invented values in PR #12 (B3, B5) and one rule reversed in PR #11 (A2):
- `scoreCVSS4` computed a v4.0 score from made-up weights and exponents. FIRST's v4.0 method is a lookup of MacroVectors plus a distance within each one.
- `owasp-asvs-4.0.3.json` had 9 chapter ids, with hand-picked CWEs.
- `cis-benchmarks-1.0.json` held 4 controls (`CIS-1` to `CIS-4`) that no CIS document defines.
- `slsa-1.0.json` held `SLSA-SRC`, `SLSA-DEP` and `SLSA-BLD`, while SLSA 1.0 defines only the Build track levels.
- `type: machine` was accepted with no host source, so such an application could never receive a report (against D140 item 2).

**Decision.**

1. **CVSS v4.0 is ported from FIRST's reference calculator**: `FIRSTdotorg/cvss-v4-calculator` at `c5b0d409`, files `cvss_score.js`, `metrics.js`, `cvss_lookup.js`, `max_composed.js` and `max_severity.js`, under BSD-2-Clause.
   - `internal/domain/cvss4.go` follows the reference step by step, including two of its edge cases:
     - when no max vector fits, the distances of the last one tried are kept;
     - in the 00 case the left neighbour is taken only when it is strictly higher.
   - `cvss4_tables.go` is generated by `hack/cvss4/tables.py` from the reference files (270 MacroVectors).
   - `hack/cvss4/gen.js` runs the reference files unchanged and writes the expected scores to `internal/domain/testdata`:
     - all 104,976 base vectors, one byte each, gzipped (2.4 kB);
     - 2,000 seeded vectors with threat, environmental and supplemental metrics.
   - The parser accepts only the specification's metrics and values, requires the eleven base metrics, and refuses duplicates.
   - v2.0 and v3.x are unchanged: their constants and formulas were checked against the specifications.
   - `ParseAndScoreCVSS` still has no caller. Its first use, a score for a vulnerability that has only an OSV vector, is listed in docs/55.
2. **ASVS 4.0.3** is generated by `hack/compliance/asvs.py` from OWASP's official JSON (`OWASP/ASVS` at tag `v4.0.3`).
   - There is one control per chapter: all 14, V1 to V14.
   - A chapter's CWEs are every CWE that OWASP assigns to its requirements: 286 requirements.
   - Licence: CC BY-SA 3.0, as `LICENSE.md` at that tag says. It is named in `NOTICE`.
3. **CIS and SLSA are removed.** Neither can be assessed from the category of a finding:
   - a CIS Benchmark is a per-platform document of configuration checks;
   - SLSA 1.0 is about build provenance.
   G3 stays "in part" until either can be built from what the publishers define:
   - for CIS, the benchmark ids that scanners such as kube-bench or Checkov report;
   - for SLSA, the provenance of the build.
4. **`type: machine` is refused again**, in the domain and in both CRD copies, with the reason, until a host source exists (AB6).
   - The database check from migration 70 still allows the value. Narrowing it needs a contract migration (D124), and nothing writes it once the domain refuses it.
5. `NOTICE` lists the embedded third-party material, and no longer says that GHSA, JVN and the SPDX list are synchronised (docs/56 P6, P7).

**Why.** The values in this decision are shown to users as a standard: a score, a control, a framework. D170 item 3 and AGENTS.md §1 require that such values come from the publisher's text, and that the place they came from is named. A port checked against the reference's own output on every base vector cannot drift unnoticed. A wrong control or score would be read as an audit result.

**Verified.**
- `go test ./internal/domain -run CVSS`: every base vector and every full vector equals FIRST's score.
- The parser refusals.
- The compliance tests, which expect 7 frameworks and 14 ASVS chapters.
- The application-identity tests, which refuse `machine`.
- `crds-bundle.py --check`.

**Not verified.**
- ASVS chapter names are OWASP's short names ("Authentication", not "Authentication Verification Requirements"), as the JSON gives them.
- The ASVS licence was read in the repository at the tag, not on the OWASP site.
- ASVS 5.0 (OWASP, 2025) is the current version and is what docs/07 plans; 4.0.3 is kept because it is the version PR #12 shipped and its CWE mapping is published per requirement. Moving to 5.0 is a separate change.

## D172: SAML 2.0 sign-in is built on crewjam/saml, SP-initiated only, with a signed assertion required (2026-12-22)

**Context.** docs/56 C1 found that `ParseSAMLResponse` never verified the XML signature and that no ACS handler existed, although the metadata advertised one. Anyone could have forged a response once the handler was wired. docs/14 §5 already chose `crewjam/saml` and set the requirements: signed assertions, audience, 60 s skew, `InResponseTo`, a replay cache, SHA-256 or stronger.

**Decision.**
- The hand-written parser is removed. `crewjam/saml` v0.6.3 verifies the signature against the certificates in the IdP's metadata, and checks Destination, Recipient, audience, time conditions and `InResponseTo`.
- On top of the library, Rampart:
  - requires a signed `<Assertion>`; a signed `<Response>` around an unsigned assertion is refused;
  - refuses SHA-1 signatures (`RejectSHA1Signatures`);
  - refuses IdP-initiated responses (`AllowIDPInitiated: false`), plus a sealed state cookie that must match RelayState and the AuthnRequest id;
  - refuses the artifact binding (`SAMLart`), because the library would resolve it by calling out;
  - records every accepted assertion id in `saml_assertion_seen` (migration 72), keyed by IdP, until the assertion expires. This works across replicas, where an in-memory cache would not.
- Every address (entity id, ACS, metadata) comes from `server.publicUrl`; the request's Host header is never used. Without `publicUrl`, SAML answers 503.
- Validation now refuses a SAML IdP without exactly one of `metadataURL` and `metadataXML`. It also refuses `allowIdPInitiated: true`, which is designed but not built, instead of ignoring it. The CRDs say so too.
- After the assertion is checked, the flow joins the OIDC path at the same function (`finishLogin`): domain approval, provisioning, role mapping, session.

**Why.**
- A signed assertion, not only a signed response, is what SAML 2.0 Web Browser SSO requires of the IdP when the response travels through the browser (saml-profiles-2.0-os §4.1.3.5, lines 499-500: "The <Assertion> element(s) in the <Response> MUST be signed, if the HTTP POST binding is used"; read in the OASIS PDF on 2026-12-22).
- The OWASP SAML Security Cheat Sheet names these checks: validate the signature, validate the recipient, prevent replay, and do not trust an IdP-initiated flow by default.
- The library is used instead of our own code because XML signature wrapping attacks are a known failure of hand-written verification.
- Keying the replay record by IdP avoids clashes between two IdPs that issue the same id.

**Built.**
- `internal/auth/saml.go`, `ConsumeSAMLAssertion` in the store, migration 72, `PublicURL` and `SAMLReplay` wired in the runner.
- Tests in `internal/auth/saml_flow_test.go`, using a test IdP that signs with its own key. They cover:
  - sign-in succeeds, and a replayed assertion is refused;
  - a response signed on both levels succeeds;
  - refused: nothing signed, only the response signed, a key not in the metadata, the NameID changed after signing, another audience, an expired assertion, another request's `InResponseTo`, a SHA-1 signature, no state cookie, another RelayState, and `SAMLart`;
  - the metadata uses `publicUrl` even under a forged Host header.

**Not built.** IdP-initiated sign-in. Single Logout, encrypted assertions and signed AuthnRequests were added in D199.

**Not verified.** No sign-in with a real IdP (Okta, Entra ID, Keycloak); the tests use a test IdP and the same signing library. The OWASP cheat sheet was cited from its known content and not re-read for this entry. The library's checks were read in its source (`service_provider.go`, `validateAssertion`); they were not audited further.

## D173: an application of type repo claims its branch and its releases; every release goes on one track, `release` (2026-12-22)

**Context.** The owner asked that an application be bound to a release or a tag, not only to a branch, as other ASPMs do. docs/56 found five faults in what was there:
- R1: a `type: repo` application did not claim uploads by branch (AB2 not built).
- R2: a tag build was ephemeral by default.
- R3: an upload could not say that its ref is a tag.
- R4: the track put the environment before the ref.
- R5: a tracked tag would become a track of its own and stay current forever.

**How others model it.**
- Dependency-Track: one Project per name and version, with `isLatest`.
- DefectDojo: an Engagement with `version`, `branch_tag` and `commit_hash`.
- Snyk: a free-text target reference.

In all three, a release is kept apart from the moving line, and one release is the latest (docs/56 §5.1).

**Decision.**
1. **The claim (AB2).** An upload of repository R on branch B belongs to the application with `type: repo`, `repository: R` and `branch: B`. Its asset is `R@B` (docs/36 §16.3), so two branches are two assets, and its track is B.
   - Repositories are compared without their scheme, so `github.com/acme/shop` written in a resource matches an upload stating `https://github.com/acme/shop` or `git@github.com:acme/shop.git`.
   - The asset key is taken from the application, so every form of the address names one asset.
   - The claim comes before selectors. A ScanSource bound to an application keeps precedence, as before.
2. **Releases.** `spec.releases.tags` lists tag names, or patterns with one trailing `*` (at most 20; a bare `*` is refused). An upload of a matching tag belongs to that application:
   - it goes on its asset, on the one track `release`;
   - it is recorded in `application_release` (migration 73), with its commit and run;
   - when two applications match, the most specific pattern wins (an exact name over the longest prefix), and then the smaller slug.
3. **The ref says its kind.** `UploadContext.ref_type` (`branch` or `tag`; the form field is `refType`) is added. A full ref (`refs/tags/v1.2`) says its own kind, so a federated upload does not depend on the client.
   - The CI-token binding compares kind and name, so a run on branch `v1.2` cannot report as tag `v1.2`.
   - Any other `ref_type` is refused with 400.
4. **One ephemeral rule** (`RunIsEphemeral`) for the direct path, the presigned path and the runs API, which used to decide differently:
   - an older release than the latest is ephemeral, so scanning it again does not undo a newer release;
   - on an application with a branch, only that branch is not ephemeral;
   - an unclaimed tag is judged by `refs/tags/<name>`, so a tag called `main` is not the branch `main`;
   - otherwise the tracked refs decide, as before.
5. The upload response gains `track` and `ephemeral`, so a pipeline sees that its run changed nothing.
6. `GET /api/v1/applications/{id}/releases` lists the releases, latest first, each with its SBOM id for `sboms/diff` ("1.2 against 1.3"). It also returns the patterns, so an empty list is not mistaken for "no releases made".

**Why one release track, not one track per tag.** The inventory and the posture read the newest SBOM of each asset and track (`inventory.go`), and closing works per track. With one track per tag, every release would stay in the inventory, and its findings would never close (R5). With one track, a release replaces the previous one exactly as a commit replaces the previous one on a branch, and the older releases stay in the SBOM history. This is Dependency-Track's `isLatest` without a project per version.

**Not changed.** `ResolveTrack` for unclaimed uploads still puts the environment first (R4). Changing it would split the tracks of existing data. Claimed uploads use the branch, or `release`.

**Removed.** `LookupApplicationByRepoBranch` (#11): it had no caller, compared without normalizing, and took `LIMIT 1` with no order.

**Built.**
- `internal/domain/release.go`, `internal/ingest/claim.go`, `internal/store/application_release.go`, migration 73, the CRD field (both copies and the bundle), and `internal/query/releases.go`.
- Tests: `internal/domain/release_test.go`, and `internal/ingest/release_flow_test.go`, which goes through the gateway on both paths: the claim, two assets, pull requests, a release replacing the previous one and closing what it fixed, an older release changing nothing, the most specific pattern, unclaimed tags, refusals, and the federated tag binding.

**Not built.** A releases view in the UI (AB5). Image applications that claim by tag. The runs API recomputes ephemeral from the current releases, so a run that was the latest release when it ran shows as ephemeral after a newer one.

**Not verified.** The PostgreSQL queries (`ListApplicationReleases` with its LATERAL join, the latest-release query) run in CI only. The flow tests ran on the in-memory store.

## D174: a vulnerability with only a CVSS vector is scored with FIRST's method (2026-12-22)

**Context.** The matcher takes a finding's severity from `vulnerability.cvss_best_score` when the advisory names no severity word (`matcher.go:141`). OSV records give a vector and no score, and the comment in `osv_affected.go` said there was no calculator. A vulnerability NVD has not scored yet (GHSA-only, or still in NVD's backlog) therefore had score 0, and was graded **info** whatever its vector, so a CVSS 10 took 10 base points instead of 600. This was the missing caller of D4 (D171).

**Decision.** The OSV sync and the live OSV lookup compute the score of the vector they keep with `domain.ParseAndScoreCVSS` (FIRST's method; v4.0 checked against FIRST's calculator on every base vector, D171).
- The score is stored only where no source gave one, and only for the vector kept. A score from NVD always wins, and a score and a vector from two sources never mix.
- A vector the calculator refuses leaves the score empty, as before.

**Why.** The FIRST v3.1 and v4.0 specifications define the qualitative ratings from the base score (Critical 9.0-10.0, High 7.0-8.9, Medium 4.0-6.9, Low 0.1-3.9), which is what the matcher applies. Without a score, the rating cannot be made.

**Built.** `internal/enrich/sync.go`, `internal/enrich/advisory_live.go`, test `internal/enrich/osv_score_test.go` (10.0, 9.8, and FIRST's 9.3 for a v4 vector; no score for no vector or a refused one).

**Not verified.** The SQL `CASE` in the sync runs in CI only (PostgreSQL). The rating boundaries above are from the specifications as already used in `cvss.go` and were not re-read for this entry.

## D175: package registries are asked in-process, internal packages only of internal registries, the first answer wins (2026-12-22)

**Context.** W2 and W3 (docs/54) were skeletons (D161, D162; docs/56 P1, P2, R6). The two registry CRDs existed, but no client was built and nothing wrote `package_metadata`. That table had no tenant, so the first private registry built on it would have shown one tenant's package names to every tenant. `credentialsSecretRef` was accepted and never read. `OutdatedDistance` compared as semver only and nothing called it.

**Decision.**
- **In-process.** A `PackageRegistry` or `ClusterPackageRegistry` is configuration, not a service. The server asks the registries itself (`internal/registry`), as Dependency-Track's `RepositoryMetaAnalyzerTask` runs inside its API server. A sweep (`internal/registry/sweep`, every 10 minutes, one replica by advisory lock, system role) asks about the packages of each tenant's current SBOMs (the newest of every asset and track) that were never asked about or whose answer has expired. It asks at most 200 per tenant per round.
- **Clients.** There are 7, each following Dependency-Track's endpoint for that ecosystem:
  - npm: `/-/package/<name>/dist-tags`;
  - PyPI: `/pypi/<name>/json`;
  - Maven: `maven-metadata.xml`, `<release>` then `<latest>`, with the POM's `Last-Modified` as the date;
  - Go: `/@latest`;
  - Cargo: `/api/v1/crates/<name>`, `max_stable_version` first;
  - NuGet: the flat container's `index.json`, the highest stable version; a v3 service index is followed to `PackageBaseAddress/3.0.0`;
  - RubyGems: `/api/v1/versions/<name>/latest.json`.

  The CRD lists exactly these 7 ecosystems. Each of the other 6 in Dependency-Track (Composer, CPAN, GitHub, Hackage, Hex, Nixpkgs) is added with its client, never before.
- **Who is asked.**
  - An internal registry names the packages it owns (`internal: true`, `packages`, exact or with a trailing `*`). A package it names is asked of the internal registries that name it, and of no other registry.
  - Any other package is asked of the non-internal registries only, which is Dependency-Track's rule.
  - A package the tenant lists in `Tenant.spec.internalPackages` (D160) is asked of internal registries only, whatever the registries' lists say. When that list cannot be read, nothing is asked.
  - A tenant that declares no registry for an ecosystem is asked about nothing in it. No package name leaves the cluster unless a registry was declared (docs/54 Q4).
- **The first answer wins.** Registries are asked in `resolutionOrder`, lowest first, then by name, and the first that has the package answers. Dependency-Track asks every registry and keeps the last answer (its own FIXME in `RepositoryMetaAnalyzerTask`), so its order means the opposite of what it says.
- **Credentials.**
  - Only a namespaced `PackageRegistry` may name a Secret. The operator reads it from the registry's own namespace and stores it encrypted, one slot each for `username`, `password` and `token`. Every slot is written, the unused ones empty, so a registry moved from a password to a token stops sending the password.
  - With `key` set, that key is a token (Bearer). Otherwise the Secret has `username` and `password` (Basic), or `token`.
  - Credentials are sent only over `https`, are never part of `url`, and are never sent across a redirect to another host.
  - A `ClusterPackageRegistry` that names a Secret is refused: a cluster resource has no namespace to read it from, the rule `analyzer_spec.go` and `tracker_spec.go` already apply.
  - `rampart apply` refuses credentials too, because it cannot read Secrets.
  - A registry whose Secret is not synced yet is left out, not asked without its credentials.
- **SSRF.** Every call goes through the connectors' guarded client, scoped to the tenant and to the new scope `packageRegistry`. A tenant's `url` cannot reach the metadata service or a private address. An in-cluster registry (Nexus, Artifactory) is opened to one tenant with `connectors.ssrfAllowlist` (`connectorTypes: [packageRegistry]`), as for connectors (D77). The response limit is 16 MiB, not the connectors' 2 MiB, because PyPI's JSON for a package with many releases is several megabytes.
- **Storage.** Answers are stored in `package_latest`: per tenant, with row-level security, keyed by the purl without its version (migration 00074). The table `package_metadata` (global, no caller in any release) is dropped.
  - A failed attempt keeps the last good answer, records the reason, and is retried after an hour.
  - A package no declared registry has is asked again when the cache expires (`cacheValidity`, default 24h).
- **Outdated (W3).** The inventory reads the latest version with each component. `outdated` is:
  - `current` when the installed version is the latest or newer (a pre-release ahead of the latest stable);
  - `major`, `minor` or `patch` when both versions are plain numbers;
  - `behind` otherwise;
  - empty when the versions cannot be compared.

  The comparison is the ecosystem's own (osv-scalibr's `semantic`, the same as W1: PEP 440, Maven, NuGet, RubyGems, SemVer), not text order. `domain.OutdatedDistance` is removed.

**Why.** The owner asked for Dependency-Track's package tracking, including private registries with Secrets, and for the registry to be a CRD and not a separate container. Dependency-Track's source was read for every endpoint, for the internal-repository rule and for the order. Where it is wrong, we do otherwise and say so above:
- Maven: its `release != null` check never fires, and `lastUpdated` is not a release date.
- npm: it can return "" as the version.
- Cargo: it takes `newest_version` over `max_stable_version`.
- Order: it keeps the last answer instead of the first.

The tenant column follows docs/54 §3, which required row-level security.

**Built.**
- `internal/registry` (clients, resolution, `Outdated`, purl reading) and `internal/registry/sweep`.
- `internal/domain/package_registry.go`: the new fields, `ParseClusterPackageRegistrySpec`, `ParseAppliedPackageRegistrySpec`.
- The operator's secret sync (`NewPackageRegistryReconciler`).
- `SafeClient.HTTPClient` and the `packageRegistry` scope.
- Migration 00074 and `internal/store/package_latest.go`.
- The inventory join.
- A "Latest" column in Inventory that says "Not checked" or "Not found" rather than guessing.
- The CRDs (both copies and the bundle).

**Tests.**
- `internal/registry/registry_test.go`: real answers saved from each public registry on 2026-12-22; credentials Basic, Bearer and none; no credential across a redirect; an internal package never reaching a public registry; resolution order.
- `outdated_test.go`.
- `sweep/sweep_test.go`: two TLS registries; the internal registry gets Basic and the public one gets nothing; an `@acme/*` name and a tenant-internal name never reach the public one; failed, not found and expiry; an unreadable internal list asks nothing.
- `internal/operator/package_registry_test.go`: Secret slots, trimmed newline, refusals, nothing secret in the status.
- `internal/connectors/ssrf_scope_test.go`: metadata address, other tenant, in scope.
- `internal/store/package_latest_test.go`: current SBOM only, expiry, last good answer kept, RLS, the inventory join.
- `inventory.test.tsx`.
- Mutation checks: dropping the internal rule, or the tenant's internal list, makes the sweep test fail.

**Not built.**
- The installed version's publish date, so a component's age: built later (D222).
- A "Check now" action.
- Hash comparison (integrity).
- The 6 other ecosystems.
- A per-registry status on the resource (the inventory shows the last error per package instead).

**Not verified.**
- No run against a real private registry (Nexus, Artifactory, GitHub Packages) or in a cluster.
- The PostgreSQL test runs in CI only.
- Public registries change their answers: the saved fixtures show the format as of 2026-12-22.

## D176: an application's team, on-call and labels are stored from its resource (B4) (2026-12-22)

**Context.** `ApplicationSpec` had `team`, `onCall` and `labels`, and migration 71 added the columns. `domain.Application` had no such fields, and no store code wrote them, so they were always empty. The coverage view (B6) read them as empty (docs/56 B2, B8).

**Decision.**
- `domain.Application` carries `Team`, `OnCall` and `Labels`. `ToApplication` validates them and trims them:
  - team: one line, at most 128 characters;
  - on-call: one line, at most 256 characters;
  - labels: at most 32. A key is a label name with an optional DNS prefix, as in Kubernetes. A value is one line of at most 256 characters.
- `SaveApplication` writes them, and every application read returns them.
- A resource that drops a field clears it. A changed resource replaces the labels; it does not merge them, because the resource is the truth for a `crd`-managed row (D55).
- The CRD states the same limits.

**Why.** These are the ownership fields docs/04 describes, and the coverage view already shows them. Limits keep one resource from filling a row. The key rule follows Kubernetes label names, which the people writing these resources already know.

**Built.** `internal/domain/application_spec.go`, `entities.go`, `internal/store/postgres.go`, and the Application CRD (both copies and the bundle).

**Tests.**
- `TestApplicationSpec_Ownership`: trimming and the refusals.
- `internal/store/application_ownership_test.go`: read by id and by slug, the coverage view, a dropped field cleared, labels replaced. It runs in CI.

**Not built (rest of B4).**
- **CODEOWNERS.** `domain.ParseCodeowners` exists, nothing calls it, and nothing brings a repository's CODEOWNERS file to the server.
  - Its matcher also differs from GitHub's rules. `docs/*` matches nested files, where GitHub matches only direct children. A pattern without a slash is not matched at any depth. `**` is not handled.
  - It is to be rewritten against GitHub's documented rules before it is wired.
- **Backstage.** None.

## D177: a ReportIngest becomes the run a presigned upload would make; the server starts it and the operator reports it (A3) (2026-12-22)

**Context.** The `ReportIngest` reconciler validated the spec and stored it. Nothing read the object, ran a parser or made a run (docs/56 B1).

**Decision.**
- **Who does what.** The server starts the run, because it holds the gateway, the object store and the job queue. A loop runs every 30 seconds, as the system role, on one replica (advisory lock). It reads every tenant's `ReportIngest` rows that are in force. For each one without a run for its current spec, it calls `Gateway.StartReportIngest`.
- **One run per spec.** The report becomes an upload that is complete from the start, then the same run the presigned `complete` makes, through the same code (`startRunTx`): the same claim (D173), asset, track and parse job, in one transaction.
  - The upload's idempotency key is the resource plus a hash of its parsed spec. Re-applying the same resource starts nothing; a changed spec starts one new run. Concurrent replicas meet on the key.
  - The object is read once to take its SHA-256, or to check the one `spec.sha256` gives. The worker checks it again before parsing (D9).
- **Tenant boundary (D20).** The object must lie under `tenants/<tenant id>/` in Rampart's raw bucket.
  - The operator refuses any other key with `Ready=False`, reason `ObjectOutsideTenant`.
  - The server checks again before reading, and refuses a `bucket` other than the raw bucket.
- **Nothing is created for what cannot run (fail fast, AGENTS.md §1).** In these cases no upload, asset or run is made:
  - an unknown parser;
  - a parser whose WASM module is not installed;
  - a missing object;
  - an object larger than `ingest.maxReportBytes`;
  - a wrong SHA-256;
  - an application that does not exist.

  The server records the reason in `report_ingest_state` (migration 00075, per tenant, RLS). A missing object, a missing application or a missing module are tried again each round. The others wait for a new spec.
- **Status.** The operator writes `Ready` from that state and the run:
  - `Unknown`, reason `Pending` or `Running`: the resource is looked at again every 30 seconds;
  - `True`, reason `Completed` or `CompletedWithErrors`, with the counts;
  - `False`, with the reason why it cannot start, or `Failed` with the run's error.

  Deleting the resource removes the state row. The run and its findings stay, as for every upload.
- **Spec.**
  - `track` is refused: the track comes from the branch and the application, as for every upload (D10, D173).
  - `ephemeral: true` is the upload option `noClose`: the run adds and updates findings and closes none.
  - `repository`, `refType`, `imageRef` and `sha256` are added, so a ReportIngest names what an upload names.

**Why.** docs/04 describes a declarative request for a report already in storage, and D20 bounds it to the tenant's prefix. Going through the presigned path's own code means a report gets the same claim, track and closing rules whichever way it came. A separate path would drift from it. The state table exists because the operator cannot otherwise know why the server did not start a run. Status throttling (D21) is kept: status is written only when it changes.

**Built.**
- `internal/domain/report_ingest.go`.
- `internal/ingest/report_ingest.go`: `StartReportIngest`, the round and the loop.
- `startRunTx`, extracted from `handleCompleteUpload`.
- `internal/operator/reconciler.go`: the tenant check, the status and the cleanup.
- `internal/store/report_ingest_state.go` and migration 00075.
- The CRD (both copies and the bundle).

**Tests.**
- `internal/ingest/report_ingest_test.go`: no object, then a run with findings after it appears; no second run for the same spec; one new run for a changed spec; every refusal with its reason; another tenant's object never read. A mutation that removes the prefix check makes it fail.
- `internal/operator/report_ingest_test.go`: pending, refused, running, completed, failed, a state for an older spec ignored, `ObjectOutsideTenant`, cleanup.
- `internal/store/report_ingest_state_test.go`: RLS, replace, delete. It runs in CI.

**Not built.**
- `ttlSecondsAfterFinished` and garbage collection of finished resources (docs/04).
- A `findingsURL` in status (docs/13).
- Per-resource closing options beyond `ephemeral`.

**Not verified.** No run in a cluster: the loop and the operator's 30-second requeue together were tested as separate parts.

## D178: more than one replica is supported, and the kind e2e runs three (C4) (2026-12-22)

**Context.** `values.yaml` told people to keep one replica: "there is no leader election yet". `values-ha.yaml` ran three. The operator has had leader election since D1's split, and no test ran more than one replica (docs/56 C4).

**Checked in the code.** Every background loop the server starts (`internal/targets/runner.go`) takes a PostgreSQL advisory lock before it works, so only one replica runs it at a time:
- the SLA and acceptance sweeps (`scoring`, `workflow`);
- retention;
- the feed scheduler (`enrich/fetch.go`);
- analysis (`analysis/sweeper.go`);
- tickets (`connectors/tickets.go`);
- compliance snapshots;
- package registries (D175);
- ReportIngest (D177).

Two do not, by design:
- the live hub polls `live_event` for its own streams in every replica;
- River's own leader runs its periodic jobs.

Sessions, OIDC and SAML state, the SAML replay record and the analysis cooldown live in PostgreSQL or in signed cookies, not in a replica's memory. The operator uses controller-runtime leader election on a Lease in the release namespace.

**Decision.** The comment in `values.yaml` and docs/37 say that more than one replica is supported. The kind e2e (`hack/e2e/kind.sh`) gains a step:
1. upgrade to three replicas;
2. require three ready;
3. find the operator Lease's holder and delete that pod;
4. require another replica to take the Lease within 120 s;
5. apply an Application and require `Ready=True`, so a resource is still reconciled after the failover;
6. require three ready again.

**Not verified.**
- Several nodes and zones: kind has one node, so anti-affinity and the zone spread are not exercised.
- Load across replicas.
- A failover while an ingest run or a sweep is in progress. The locks are session locks, so a dead replica's lock goes with its connection, but no test kills a replica in the middle of a sweep.


## D179: CI upgrades from the last release tag to the commit and rolls back (C3) (2026-12-22)

**Context.** `hack/e2e/kind.sh` upgraded only to the same build; `UPGRADE_TO_IMAGE_*` was never set in CI, so no upgrade from a released version ran (docs/56 C3). Tags `v0.3.x` exist.

**Decision.** A CI job `upgrade` runs `hack/e2e/upgrade-from-tag.sh` on a kind cluster:
1. check out the last `v*` tag reachable from the commit (`git describe --tags --abbrev=0 --match 'v*' HEAD^`: from the parent, so a tag push does not upgrade from itself) in a worktree, and build its image and this commit's image with ko;
2. install the tag's chart and image, create a Tenant and an Application;
3. apply this commit's CRD bundle server-side (Helm does not upgrade `crds/`), then `helm upgrade` to this commit's chart and image;
4. require: the schema version equals `CurrentExpectedSchemaVersion`, the Application keeps its id, the session key is kept, a new Application using a new field (`team`) becomes Ready;
5. `helm rollback` to revision 1; require the old image to run, the schema not to go back (migrations are expand-only, D124), and the old operator to still reconcile a change (`businessCriticality`) into the database;
6. require no container restarts in a crash loop.

Publishing on `main` now also waits for this job.

**Why the last tag and not a fixed one.** The test should follow the release a user would upgrade from. A tag that does not build any more fails the job, which is what we want to know before a release.

**Not verified.**
- More than one release back (v0.2 → now): only the last tag is tested.
- An upgrade with large data or while an ingest run is in progress.
- The tag's CRDs are replaced by the commit's before the upgrade; a rollback keeps the newer CRDs, so an old operator meeting a field it does not know is covered only for `team`.

## D181: the air-gap bundle lists the images of the rendered chart, and a release publishes the image its chart names (B7) (2026-12-23)

**Context.** `hack/airgap-bundle.sh` wrote `images.txt` by grepping `repository:`/`image:` lines from two values files. That gave keys, not image references, and left out the parser modules (docs/56 B7). Rendering the chart to fix this found a worse gap: `values.yaml` set `image.tag: "v0.1.1"`, which beats the `appVersion` that `helm-release.yml` stamps on a release. CI published the image only under the commit SHA, and only from `main`. So a released chart asked for an image tag nobody published.

**Decision.**
- The bundle runs `helm dependency update` and `helm package`, so the OCI dependencies are inside the chart. It renders the chart with `values-airgap.yaml` and each parser profile (`values-parsers-v1.yaml`, `values-parsers-v1-init.yaml`). It collects every `image`, `reference` (image volumes) and `imageName` (CNPG), plus the module images on the init container's `fetch` lines.
- It refuses an image without a tag or digest, or tagged `latest`. It requires parser module images in both profiles.
- With `SAVE_IMAGES=1` it saves each image with `crane pull` and writes `mirror.sh`, which pushes them to `$MIRROR` keeping the path.
- The `helm` CI job builds the bundle (without the images) on every pull request.
- `image.tag` defaults to empty, so the chart's `appVersion` decides.
- CI runs on `v*.*.*` tags. Publish also runs there and adds the version without its `v` as an image tag (`v1.0.0` → `1.0.0`, the same string `helm-release.yml` gives `--app-version`).

**Not verified.**
- `SAVE_IMAGES=1` and `mirror.sh` were not run end to end. No CI job pulls 20 images.
- No install with the `values-airgap.yaml` NetworkPolicy runs (the kind e2e does not set it).
- The published repository is `ghcr.io/<owner>/<repo>`. The chart's default is `ghcr.io/rampart-aspm/rampart`, so they agree only when the release runs in that organisation.
- No release tag has gone through the new path yet.

## D182: every registered route is in openapi.json, and a test keeps it so (G6) (2026-12-23)

**Context.** The server registered 117 `/api/v1` operations; `openapi.json` documented 40 of them. `web/scripts/check-openapi-sync.mjs` compared `openapi.json` with `web/src/api/schema.d.ts`, two files people write. It never looked at the server (docs/56 C6).

**Decision.**
- `internal/query/openapi_routes_test.go` `TestOpenAPIDocumentsEveryRoute` reads every `HandleFunc("METHOD /api/v1/...")` in `internal/` and `cmd/` (routes live in auth, ingest and query). It fails on a route that is not documented, and on a documented route that no handler registers.
- `TestOpenAPIOperationsAreWellFormed` checks each operation:
  - it has a summary and responses;
  - each `{name}` in its path is declared once as a required path parameter;
  - no parameter is declared twice;
  - every `$ref` resolves.
- `hack/openapi-routes.py` added the 77 missing operations. It reads each handler: the path parameters, the query parameters it reads, whether it decodes a JSON body, and the HTTP statuses it writes. The summary comes from the handler's comment, or from a short table where the comment does not say what the route does. Existing entries are not changed.
- Each generated operation carries `x-generated`, naming its handler and saying that its response schema is not written yet. Removing that marker is the job of whoever writes the schema.
- `web/src/api/schema.d.ts` is regenerated with openapi-typescript 7.13.0. Its existing types are unchanged; only formatting a person had compressed by hand differs. `bun run typecheck` passes.

**Why not generate the whole document from Go types.** The handlers write `map[string]any` in many places, and some routes stream (SSE, CSV). A generator from types would document less than it claims. The route test is what keeps the document honest: a missing route now fails CI.

**Not verified / left.**
- 77 operations have `{"type": "object"}` for their responses and bodies, and query parameters typed `string`. The shapes are in the handlers and not yet in the document.
- There is still no generated client; the web uses its own fetch wrappers.
- Query parameters read through a helper rather than `Query().Get` are not picked up.

## D183: backups through the Barman Cloud plugin, a restored cluster archives under its own name, and the drill runs in CI (B6) (2026-12-23)

**Context.** The chart's backups used CloudNativePG's in-tree `barmanObjectStore`. CloudNativePG's documentation on `main` (`docs/src/recovery.md`, read 2026-12-23) says this way was deprecated in 1.26 and "has been removed in CloudNativePG 1.32.0". The latest release is 1.31.0 (2026-12-10), so it still works today, and our e2e scripts installed the CloudNativePG chart without a version. Reading the templates for the drill found two more faults:
- The PITR example in the runbook restores with backups on, into the same `destinationPath`, under the cluster's own name. CloudNativePG refuses a non-empty archive: "ERROR: WAL archive check failed for server ...: Expected empty archive" (same document, "Restoring into a Cluster with a Backup Section"), and the cluster stays in "Setting up primary".
- `bootstrap.recovery` had no `database`/`owner`, so nothing would create the `<cluster>-app` Secret that the migration Job signs in with.

The runbook also named the cluster `rampart-db`; the chart names it `<release>-rampart-postgres`.

**Decision.**
- `database.cnpg.backup.method`: `plugin` (default) or `barmanObjectStore`. With `plugin`, the chart renders an `ObjectStore` (`barmancloud.cnpg.io/v1`) and the cluster's `plugins` entry (`barman-cloud.cloudnative-pg.io`, `isWALArchiver: true`, `barmanObjectName`, `serverName`). The ScheduledBackup uses `method: plugin`, and recovery reads through an external cluster's `plugin`. These follow the plugin's documentation, v0.16.0 (`web/docs/usage.md`, `parameters.md`, `retention.md`). The `ObjectStore` leaves `serverName` empty, as those docs require. The plugin needs CloudNativePG ≥ 1.30 and cert-manager.
- `database.cnpg.backup.serverName` (default: the cluster's name). When recovery and backup are both on, the chart refuses to render if this name equals `recovery.sourceClusterName`.
- `bootstrap.recovery` sets `database: rampart` and `owner: rampart_owner`.
- The CloudNativePG chart is pinned to 0.30.0 (operator 1.31.0) in `kind.sh`, `upgrade-from-tag.sh` and the drill.
- `hack/helm-tests/cnpg-backup.sh` (CI `helm` job) renders 8 cases:
  1. off by default;
  2. the plugin method;
  3. the in-tree method;
  4. an unknown method refused;
  5. required values;
  6. recovery;
  7. the archive-name guard;
  8. a restore into another release.
  A mutation check: without the guard, or without the recovery `owner`, it fails.
- `hack/e2e/backup-drill.sh` (CI job "Backup and PITR drill on kind"; publishing waits for it):
  1. installs cert-manager v1.22.0, CloudNativePG 0.30.0 and the plugin chart 0.9.0;
  2. archives to the bundled SeaweedFS and waits for `ContinuousArchiving=True`;
  3. creates a Tenant through the operator and a marker row, then takes a base backup;
  4. writes a row before and a row after a recorded time T, then switches and archives the WAL;
  5. restores to T into another release and namespace (`operator.enabled=false`);
  6. requires rows 1 and 2 without row 3, the tenant, the same schema version, a promoted cluster, the `-app` Secret and a ready server;
  7. requires the source to still be archiving.
- The runbook is rewritten to match: requirements, plugin backups, the cluster's real name, and a PITR with its own `serverName`.

**Not verified.** The drill had not run when this was written; the CI run on its pull request is the evidence. The in-tree method is now covered only by the render tests. A restore into the same release and namespace (replacing a cluster in place) is not drilled.

## D184: fuzzing covers the server's untrusted inputs, each target checks a property, and a ReportIngest key must be clean (2026-12-23)

**Context.** Three fuzz targets existed (`FuzzCheckProof`, `FuzzParse`, `FuzzFederationToken`); CI ran two. The inputs that reach the server from outside without a fuzz target were:
- a CVSS vector from a scanner or feed;
- a release tag;
- a ReportIngest object key;
- a purl from an uploaded SBOM;
- a version from a registry;
- the query filter that becomes SQL;
- the page cursor a client sends back;
- the SAMLResponse posted to the ACS before anyone is signed in.

**Decision.** Eight new targets. Each asserts a property, not only "no panic":
- `FuzzParseAndScoreCVSS`:
  - the score is within 0..10 and rounded to one decimal;
  - the version is known;
  - the severity agrees with the score (v3 and v4 scales);
  - the vector it returns re-scores to the same result.
- `FuzzReleaseMatch`: for every pattern `validate` accepts, an exact name scores `1<<20`, a prefix scores its length plus one, anything else scores 0, and a pattern never scores like an exact name.
- `FuzzCheckReportIngestObject`: an accepted key stays under the tenant's prefix after `path.Clean`, and has no parent step.
- `FuzzPackageOfPurl`: an accepted purl has an ecosystem with a client and a name.
- `FuzzOutdated`:
  - the answer is one of six values;
  - a version is never behind itself;
  - two versions are never each behind the other.
- `FuzzBuildFindingQuery`:
  - for every filter the grammar accepts and any sort, every `$N` has an argument and every argument is used, for the page and for the count;
  - the first argument is the tenant.
- `FuzzCursor`: the fields round-trip, and an arbitrary token never panics. Forgery is covered by `TestDecodeCursorRefusesEveryOneCharacterChange` (in `sqlbuilder`), which tries every one-character change.
- `FuzzSAMLACSNeverSignsInUnsigned`: posts each input into a real SP-initiated sign-in, with "REQID" replaced by the live request id. It requires that no session is ever made. The seeds come from the test IdP: unsigned, signed and then broken, signed by another key, and with the NameID changed after signing.

The CI unit job runs all 11 targets for 20 seconds each. To support this, the SAML test helpers take `testing.TB`, so one IdP and server serve a whole fuzz run.

**Fixed while writing them.** `CheckReportIngestObject` checked only that the key starts with `tenants/<id>/`. S3 reads a key literally, but a store built on a file system (SeaweedFS's filer) may resolve `..`, so `tenants/<A>/../<B>/r.json` could name tenant B's object. A key must now already be in its clean form (`path.Clean`): no `..`, `.`, `//`, trailing `/`, backslash or control characters. `TestCheckReportIngestObject` has 17 cases; without the fix, 9 of them were accepted.

**Not verified.** Whether SeaweedFS actually resolves `..` in an S3 key was not tried. The fix does not depend on it. Twenty seconds per target finds shallow faults only. No long-running fuzzing (OSS-Fuzz or a nightly job) exists.

## D185: the parser modules are signed OCI images, and CI verifies every pinned digest against its signer (A18) (2026-12-23)

**Context.** docs/56 B4 recorded A18 as partial: the server can check a detached `.sig` with `RAMPART_WASM_PUBKEY`, but the chart delivers neither a key nor a `.sig`. Whether the module repositories publish signatures was unknown.

**Checked in the registry (2026-12-23, read only).**
- Every one of the 16 digests in `values-parsers-v1.yaml` has a cosign signature tag (`sha256-<digest>.sig`).
- The signed payload names the pinned digest and repository.
- The Fulcio certificate's subject is `https://github.com/Rampart-Aspm/parsers/.github/workflows/ci.yml@refs/heads/main` (`sbom-parsers` for the four SBOM modules), with issuer `https://token.actions.githubusercontent.com`.
- `cosign verify` with that exact identity succeeds. cosign 3 needs `--new-bundle-format=false` for this older signature format.

**Decision.**
- The signature is checked **where the digest is pinned**. `hack/verify-module-signatures.sh` runs in the CI `helm` job: each module pinned in either parser values file must verify keyless against its own repository's `ci.yml` on `main`. The script also checks that one module does not verify under the other repository's identity, which proves the check pins the identity.
- A pinned digest names its bytes. The cluster pulls by that digest, and the server refuses a `parser.wasm` whose SHA-256 differs from the pin. So a chart that passed this check installs only signed modules.
- Verification inside the cluster at admission (Sigstore policy-controller, Kyverno) is left to the operator of the cluster: Rampart cannot make a cluster run an admission controller.
- The detached `.sig` with `RAMPART_WASM_PUBKEY` stays, for modules a tenant builds and signs with its own key.

**Not verified.** The release workflow does not re-run the check on the published chart; the `helm` job runs on every pull request and on `main`.

## D186: CODEOWNERS is read as GitHub reads it, sent by CI, and sets an owner only where no person chose one (B4) (2026-12-23)

**Context.** docs/55 B4 recorded the CODEOWNERS parser as present but unused, and its matcher differed from GitHub's rules. Nothing stored a file or applied it to findings.

**GitHub's rules (docs "About code owners", read 2026-12-23).**
- A pattern follows gitignore's format, except that `!`, `[ ]` and `\#` do not work; such a line is skipped.
- The last matching line wins. A line with no owners removes ownership from what it matches.
- `#` starts a comment, also after a pattern.
- `docs/*` matches the direct children of `docs` only. `/docs/` matches everything under it. Paths are case sensitive.
- The file must be under 3 MB.

**Decision.**
- **Matcher.** `domain.ParseCodeowners` and `Match` follow those rules. Invalid lines are reported by line number, not refused, as GitHub reports them.
  - The tests use GitHub's own examples.
  - `FuzzCodeownersMatch` checks two properties: a match is always the owner list of one valid rule, and `*` owns every non-empty path. It found a newline-in-path fault, now fixed with `(?s)`; that input is kept as a corpus file.
- **Source.**
  - CI sends the default branch's file: `PUT /api/v1/applications/{id}/codeowners` with `{"content": ...}`. This needs maintainer. An empty content removes the file.
  - `GET` returns the file and how Rampart reads it: rules and invalid lines (viewer).
  - Rampart does not fetch the file from the forge. CI already has the repository, and a push from CI needs no forge token stored in Rampart.
  - One file per application (migration 76, `application_codeowners`, forced RLS). This is the default branch's file, the one GitHub itself uses.
- **Applying.**
  - On every `PUT`, and after every ingest run of the application (before notifications are routed, so they name the owner), each finding of the application gets `codeowners`: the owners of its path.
  - The path is the code file. Failing that, it is the dependency manifest (`location.package.manifest_path`), so an SCA finding is owned by whoever owns the manifest.
  - A finding with no path gets an empty list.
  - The finding's `owner` becomes the first owner who is an e-mail of an active tenant member. Rampart does not resolve `@user` or `@org/team`: it holds no forge identities. Those stay visible in `codeowners` and are filterable.
  - Only changed rows are written, and each bumps the finding's version.
  - A failure after a run is logged, not fatal: the next run or `PUT` applies the file.
- **A person's choice wins.**
  - `owner_source` records who set the owner: `codeowners` or `manual`. Any owner change through triage, including clearing it, sets `manual`.
  - The file sets or clears only owners it set itself, or findings nobody owns.
  - An owner set before migration 76 (source empty) counts as a person's choice.
  - Removing the file empties `codeowners` and clears only the owners the file had set.

**Why not alternatives.**
- Overwriting manual owners on each scan would undo triage work every build.
- Fetching from GitHub would add a stored token and a second source of truth for a file CI already has.
- A per-branch file adds little: findings are deduplicated per application, not per branch.

**Tests.**
- `internal/domain/codeowners_test.go`: GitHub's examples, last match, un-owning, invalid lines, the assignee, and the fuzz target.
- `internal/store/codeowners_test.go` (PostgreSQL), end to end over HTTP:
  - roles (viewer and triager refused);
  - last match, un-owning, and `docs/*` not recursive;
  - a team gives no owner;
  - re-sending the same file writes nothing (versions unchanged);
  - a manual assignment and a manual clear both survive a new file;
  - a new scan's finding is owned without another `PUT`, and `owner:` filters find it;
  - removing the file takes back only what it gave;
  - refusals (unknown field, no content, NUL, exactly 3 MB, unknown application) store nothing;
  - a file just under 3 MB is taken.
- `internal/query/codeowners_test.go`: the handler without PostgreSQL, including 501 from a store that does not keep the file, and the body bound.
- `TestCodeownersMayAssign` covers the rule; a mutation to "any source but manual" fails two of its cases.
- The finding inspector shows the code owners and marks an owner the file set as "(from CODEOWNERS)"; Vitest covers both, and the absence of the line.

**Not verified.**
- Whether GitHub matches a pattern with a trailing space or a Windows line ending exactly as this does. Lines are trimmed, and `\r` is removed.
- Team resolution through a forge, and Backstage `catalog-info.yaml` owners, are not done (B4 stays in part for Backstage).
- The manifest-path fallback is not in GitHub's rules: it is Rampart's (marked Ours).

## D187: tenant coverage reads scans as the compliance page does, and says when it cannot (B6) (2026-12-23)

**Context.** Re-reading B6 found three faults in `GET /api/v1/coverage`, which the overview's "Scan coverage gaps" list reads:
1. It mapped `ingest_run.parser` with the built-in family map only. A parser package, a generic upload, or any family Rampart does not name counted for nothing, so the application showed every category as missing. The application page (D101) and compliance (D102) also count what the tenant knows: a parser package's declared category, and what the family found.
2. It counted only `completed` runs. A `completed_with_errors` run scanned too, and compliance counts it.
3. A store that cannot compute coverage answered 200 with no items. The UI then said "Every application has recent SAST, SCA, secret, and container scans", a claim no data supported. A failed request did the same. An invalid `days` silently became 30.

**Decision.**
- The store lists only the applications with their team, on-call and labels (`ListCoverageApplications`).
- The API reads the scans with `RecentScans` and `FamilyFindingCategories`, the readers compliance uses, and maps them with `compliance.CategoriesOf` and the tenant's `familyCategories`. The three views now share one rule for "assessed".
- A store without these readers gets 501. `days` outside 1–365, or not a whole number, gets 400.
- The overview shows four separate states:
  - loading;
  - not available (501);
  - could not be loaded (any other error);
  - no applications.
  "Every application is covered" appears only when applications exist and none has a gap.

**Tests.**
- `TestTenantCoverageCategories`: the built-in map, case, a parser id, the tenant's own family with `secrets` → `secret`, an unknown family that ran (last scan, no category), an application not listed, and no scans.
- Two mutations were caught: dropping the `secrets` normalisation, and passing no tenant knowledge.
- `TestTenantCoverageEndpoint`:
  - the window passed to the store;
  - categories computed, not trusted from the store;
  - six bad `days` values refused, and the bounds 1 and 365 accepted.
- `TestTenantCoverageNeedsAStoreThatReadsIt`: 501.
- Five overview tests cover the list with team, all covered, no applications, 501 and 500.

**Not verified.** No PostgreSQL test runs the whole endpoint; it uses `RecentScans`, which the compliance tests cover on PostgreSQL.

## D188: a note mentions a member as @<e-mail>, and only that member is notified (C8) (2026-12-23)

**Context.** C8 asks for notes, attachments, mentions and history. Notes and the timeline exist (D38). Attachments exist as proof files on risk acceptances (D60). Mentions did not exist. In-app notifications (D45) went to every member of the tenant; none could go to one person.

**Decision.**
- **Form.** A mention is `@` followed by an e-mail address, as in `@mona@acme.example`. It must not be glued to a word or another address. Rampart knows people by e-mail (D59: owners are e-mails), so this names exactly one person; `@mona` would have to guess among members.
  - Matching is case-insensitive, each person counts once, and at most 20 per note are read (`domain.NoteMentions`).
  - The form is Ours. GitHub and GitLab use `@username`, which needs forge identities Rampart does not have.
- **Who is notified.** The note is stored first, as before. Each mentioned address that is an active member of the tenant then gets an in-app notification:
  - kind `mention`;
  - title "<who> mentioned you on <finding title>";
  - the note as the body (300 characters at most);
  - a link to the finding.
  A stranger is not notified. Notifying them would tell an outsider's address that the finding exists, and leak data. Mentioning yourself notifies nobody. "Yourself" is the identity the notification list reads for (`actorOf`): the e-mail, or the subject of an API token that has none. The first version compared the e-mail only, so a token whose subject is an address notified itself; the PostgreSQL test caught it in CI, and `TestNotifyMentionsSkipsTheAuthor` (no database) now covers token, session, case, and an e-mail that differs from the subject.
- **Only that member sees it.** `notification.recipient` (migration 77, nullable) holds `user:<e-mail>` in lower case, the name the API gives the caller. The list and the unread count show notifications for everyone (recipient NULL) plus those for the caller. NULL keeps the old meaning, so older code during a rolling upgrade still reads the table; it would show a mention to everyone until it is replaced.
- **Bulk notes notify nobody.** The same note on hundreds of findings would send hundreds of notifications. Mentions are read on a single-finding `PATCH` only.
- **The answer says who was notified.** `PATCH` returns `mentioned`, and the dialog's message names them ("State changed. Notified …"). The note field says how to mention someone.
- A notification that fails is logged, and the note stands.

**Tests.**
- `TestNoteMentions` (15 cases: case, punctuation, start of line, a bare address, inside an address, glued, bare name, no TLD, `@@`, tab and no-break space), `TestNoteMentionsAreBounded`, and `FuzzNoteMentions` (each result is lower case, unique, has one `@`, and appears in the note). The CI fuzz step (D184) now also runs `FuzzNoteMentions` and `FuzzCodeownersMatch`, 13 targets in all.
- `TestNoteMentionsNotifyTheMember` (PostgreSQL), over HTTP:
  - only the member is notified, once, though named twice and in another case;
  - a stranger and the writer are not notified;
  - the note stands on the timeline;
  - nobody else sees the mention, and nobody else's unread count includes it;
  - a notification for everyone still reaches everyone;
  - reading clears it;
  - an address without `@` notifies nobody, and neither does a bulk note.
- Vitest checks the hint, the note sent as written, and the message naming who was notified or nobody.

**Not verified.** Mentions do not go out by e-mail or chat: the notifiers (D94) send tenant events to channels, not messages to people. No mention autocomplete in the note field.

## D189: a tracker described as data; one request per ticket operation, read back with CEL (F9) (2026-12-23)

**Context.**
- F9 asks for declarative trackers and notifiers. Notifiers were built (D94).
- Trackers were refused by name with "replaced by gRPC tracker containers" (D152). That gives two-way sync, but a team must build and run a container for each tool.
- docs/19 §6 places a declarative tracker in tier 1: data a tenant administrator installs, for a tool that needs a few HTTP calls. docs/09 Phase 3 lists it.

**Decision.**
- **`kind: tracker`, `runtime: declarative`.** It uses the same `IntegrationPackage`, `configSchema`, `secrets` and `egress` as a notifier. A `tracker` block holds up to five operations:
  - `create` is required, and its `result.key` names the ticket;
  - `find`, `comment`, `close` and `check` are optional.
  
  Each operation is a templated request with a CEL `expect` on the status. `create` and `find` read the ticket from the answer with CEL `result.key` and `result.url`, over `status`, `body` (decoded JSON, else text) and `config`.
- **One open `tracker` field in the CRD**, checked by the operator like `send`. docs/19 §6 sketches top-level `create`/`update`/`get`; a block keeps the tracker's fields apart from a parser's. `update` is named `comment`, which is what Rampart does with it. `get` (status polling) is not built.
- **Each operation reads only what it needs.**
  - `create` reads `issue.*`: the fields of the gRPC `IssuePayload`, with Rampart's link, label and project.
  - `find` reads `issue.label`.
  - `comment` reads `ref.key` and `comment.text`.
  - `close` reads `ref.key`.
  - `check` reads only config and secrets.
  
  A placeholder outside these lists is refused at install, and text from findings or comments is refused in a header.
- **Values in a URL are encoded.** `issue`, `ref` and `comment` values are percent-encoded to RFC 3986's unreserved set where they land in a URL, and a value that is `.` or `..` has its dots encoded. A ticket key or label therefore cannot add a segment, a query, a fragment or a host. `config` and `secrets` are written as given, because they hold the base URL.
- **Same path as every tracker.**
  - `DefaultTrackerResolver` picks a `plugin` connector whose package is a tracker, under the existing rule: the one connector with `ticketing.onCritical`. A notifier plugin is neither picked nor counted.
  - The outbox's retries, hourly cap (`MaxPerHour`), idempotency record and fatal-error rule apply unchanged. A status that fails `expect` is a `domain.TrackerError`, so 400/401/403/404/422 stop retries.
  - The connector list files a plugin connector by its package's kind, so a tracker appears on Ticketing.
- **What is not declared says so.**
  - Missing `comment`, `close` or `check` returns `ErrNotDeclared`. The caller logs it, and a ticket that could not be closed stays open in Rampart.
  - Missing `find` reports no ticket, and the outbox's own record prevents a second one.
  - The connector reads `Connected=Unknown` ("not probed; the first ticket tests it"), as a notifier plugin does.
- **Fixed on the way.** docs/25 said built-in Jira and GitHub trackers were the alternative (removed in Slice 6), and listed gRPC trackers as not built (D152 built them).

**Why not alternatives.**
- Only gRPC: a container per tool is too much for a tool that needs two calls, and a tenant cannot install one (tier 2).
- A filter language in templates (docs/19's `| host`, `| map`): D94 kept templates logic-free. Anything computed belongs in CEL, which is bounded by a cost limit.

**Tests.**
- `TestDeclarativeTrackerLifecycle`: docs/19's Redmine example creates, finds, finds none, comments, closes and checks. It covers the exact methods, URLs, headers and bodies, and a title with quotes and braces escaped into its JSON string.
- `TestDeclarativeTrackerEscapesValuesInTheURL`: path traversal, query, fragment, `@host`, `..`, a space and non-ASCII in a key; a label cannot add a query parameter.
- `TestDeclarativeTrackerAnswers`:
  - 422/401 are fatal, 500 and an unexpected 200 are retried;
  - a missing id, a non-JSON answer to a JSON expression, a number as key and an empty key are refused;
  - a `javascript:` URL is dropped;
  - a plain-text answer is readable, and an answer over 4 MiB is refused.
- `TestDeclarativeTrackerRefusesBeforeSending`: an undeclared host, http, a lookalike host and a userinfo trick each send nothing; a missing secret and a notifier spec are refused.
- `TestDeclarativeTrackerUndeclaredOperations` and `TestDeclarativeTrackerParseRefusals` (21 refusals). `FuzzEscapeComponent` (in the CI fuzz step) checks that only unreserved characters and `%XX` remain, that no output is a dot segment, and that the input round-trips.
- `TestDocs25TrackerExampleInstalls`: the docs/25 example installs, its connector config validates, and it opens a ticket.
- `TestPluginTrackerResolvesAndOpensATicket` (connectors, a real HTTP server):
  - it is resolved and opens a ticket with the auth header, the per-application project, the label and the deep link;
  - a notifier plugin is not counted;
  - two trackers with `onCritical` are refused;
  - a package that stopped validating is an error.
- The operator test installs a tracker package, accepts its connector, syncs its secret, and refuses a tracker without `create`.
- `TestConnectorsAPI_PluginKindFollowsThePackage`.
- Mutations, each caught: rendering URLs without encoding, ignoring `expect`, skipping the egress check, and counting a notifier plugin as a tracker.

**Not verified.**
- No real Redmine, Linear or YouTrack instance was called. The example's request shapes follow Redmine's REST API documentation as docs/19 wrote them, and were not re-read for this decision.
- Status sync (polling with `get`, or webhooks) is not built for declarative trackers. Neither is a catalogue entry under Ticketing for "Installed package": the catalogue has one entry per connector type, and the plugin type's entry is filed under notifiers.

## D190: connector forms generated from the config schema; one registry per integration kind; no Source contract without a source (F8) (2026-12-23)

**Context.** F8 (docs/01) asks for unified `Tracker`, `Notifier` and `Source` contracts with a registry, built-ins on the same contracts, and connector forms generated from each integration's config schema. Before this decision:
- The catalogue (D82) sent `config_schema`, but the dialog showed only the example YAML in a text box.
- Enum fields were not in the schema, and the server did not check them. `tlsMode: implict` was read as STARTTLS, and `format: Raw` as CloudEvents, without a word.
- A plugin connector's package `configSchema` was not sent at all. The packages API listed only the names of its properties.

**Decision.**
- **The form.** The catalogue dialog draws a form from the schema; the YAML view stays one click away.
  - Fields by type:
    - a string or an enum (a select);
    - an integer (a number input);
    - a boolean (a checkbox);
    - a list of strings (one per line);
    - a string map ("key: value" lines, split at the first colon);
    - nested objects (fieldsets);
    - anything else as JSON.
  - A line or JSON the form cannot read is reported at the field, and the resource keeps the last valid value.
  - The form starts from the example's own values. The server reads them from the example as `example_name` and `example_config`, so the form and the example cannot differ.
  - Each change rewrites the YAML, and the dry run (D82) remains the authority.
  - Strings are written double-quoted (JSON escapes are valid YAML), so `yes`, `#appsec` or `1.0` stay strings. Numbers are written bare, and lists as JSON flow.
  - Empty optional fields are left out.
  - The example's Secret template is kept after the Connector. The form never asks for a secret value, only for a reference to a Secret.
- **Enums from one tag.**
  - A config field carries `enum:"a,b"`. `jsonSchemaOf` writes it into the schema, and `Connector.Validate` checks it through `checkEnum`, so the form and the server cannot list different values.
  - Tagged now: `email.smtp.tlsMode` (starttls, implicit, insecure) and `webhook.format` (cloudevents, raw). Empty is the default and stays accepted.
  - A connector with any other value now reads `InvalidSpec` instead of running with a guessed mode. This follows the fail-fast rule.
  - **Found on the way: the CRD pruned `tlsMode`.** The Connector CRD declared `host`, `port`, `credentialsSecretRef` and `tls` under `email.smtp`, but not `tlsMode`, and that object does not preserve unknown fields. The API server dropped the field before Rampart read it. `implicit` on port 587 became STARTTLS, and `insecure` was never honoured. `tlsMode` is now in the CRD with the same enum (both copies and the bundle).
  - `TestCRDDeclaresEveryConfigField` walks every catalogue schema against the CRD and fails on any field the API server would prune, or an enum that differs from the Go tag. It found only `tlsMode`, and its own test shows it finds a missing field, a missing nested field and a differing enum. `TestConnectorCRDKeepsTLSMode` (envtest, a real kube-apiserver, in CI) applies `implicit`, reads it back, and sees `implict` refused.
- **Plugin connectors follow their package.**
  - `GET /api/v1/integration-packages` returns `config_schema` in full.
  - The plugin form offers only packages that validate and are of the page's kind: trackers on Ticketing, notifiers on Notifiers. Parser packages are never offered.
  - It then draws the chosen package's config, and one Secret reference (name and key) per secret the package reads. Choosing another package clears the old one's fields.
  - The plugin entry is now listed on both pages. This closes D189's note that a tracker package had no form on Ticketing.
- **The registry, per kind.** There is no single list of everything. Each kind already has its registry endpoint, and each lists built-ins and installed ones in one shape:
  - connector types and their schemas: `/api/v1/connectors/catalogue`;
  - installed packages: `/api/v1/integration-packages`;
  - parsers: `/api/v1/parsers`;
  - analyzers: `/api/v1/analyzers`;
  - external trackers: `/api/v1/trackers`.

  Built-ins and plugins share the runtime contracts:
  - built-in Jira and GitHub, gRPC trackers (D152) and declarative trackers (D189) are all `domain.Tracker`;
  - built-in and declarative notifiers (D94) are all `connectors.Notifier`.
- **No `Source` contract.**
  - D96 removed it because nothing implemented it. This is still true: no pull integration exists in v1.0. Findings enter through parsers, SBOM readers and analyzers, which have their own contracts (`ParserContract`, the reader ABI, the gRPC analyzer service).
  - A contract with no implementation would be guessed, not derived. It is written with the first pull source: docs/19 §13 puts declarative and gRPC sources in Phase 5.
  - F8 is therefore done for trackers, notifiers and forms. The Source part is moved to Phase 5 by this decision, not left as a gap.

**Why not alternatives.**
- **A form library driven by JSON Schema** (react-jsonschema-form and similar). The schemas are a small subset (type, properties, required, items, additionalProperties, enum, description). Some 200 lines cover it, and a library would add a large dependency and its own styling.
- **Writing the connector from the UI.** No: connectors are resources (D82). The form writes YAML and checks it, and the user applies it.
- **One `/api/v1/integrations` endpoint merging all kinds.** Each kind's page needs its own fields (an analyzer's last event, a parser's last run, a tracker's bound connectors). A merged list would repeat them or drop them.

**Tests.**
- Go:
  - `TestConnectorEnumsAreValidated`: every listed value and empty pass; a typo, a case change, a space and a list are refused, with the field named.
  - `TestCatalogueSchemaCarriesTheEnums`: the schema lists the tag's values, an untagged field has none, and every listed value validates.
  - `TestCatalogueExampleBlock`: every entry has `example_name` and `example_config`, every example key is in the schema, and the email values are exact.
  - `TestListIntegrationPackages_ConfigSchema`: full schema with description, enum and required; none for a package without one or one that does not validate.
  - `TestConnectorFormOutputIsAccepted`: the two files in `internal/query/testdata/connector-form` pass the dry run and read back exactly, including a header value with a colon, a bare port and a two-item list. The same files with `Raw`, `implict` or a quoted port are refused.
  - `TestConnectorFormQuotingKeepsStrings`: `yes`, `no`, `on`, `null`, `~`, `#appsec`, `1.0`, `0x1F`, `a: b`, a tab, quotes and backslashes, written as the form writes them, read back as the same strings.
- Web:
  - `schemaForm.test.ts` (15): the form writes those same two files byte for byte, so the TypeScript writer and the Go reader are tied by one fixture. It also covers each schema's control, `setAt` immutability, `parsePairs` (colon in value, no key), `prune` (keeps `false` and `0`), quoting and escaping, the Secret template and `pluginSchema`.
  - `ConnectorCatalogueDialog.test.tsx` (9), on the rendered app:
    - the email form starts from the example and writes port, enum, list and name into the YAML;
    - validate posts and nothing is saved;
    - the default enum option drops the field;
    - a bad header line is an alert with `aria-invalid`, and the last valid value is kept;
    - a schema without fields opens on the YAML;
    - the plugin form offers notifier packages only, then draws the config and the Secret reference;
    - clearing the package clears its fields;
    - a packages error is said;
    - on Ticketing, tracker packages only, and a note when none is installed;
    - no password input anywhere, and axe passes.
- Mutations, each caught:
  - accepting any enum value;
  - not writing the enum into the schema;
  - not clearing on a package change;
  - writing a map with an unreadable line.

**Not verified.**
- The form was not tried in a browser by hand. The tests render it in jsdom.
- `credentialsSecretRef` of SMTP is shown with `key` required, because `SecretKeyRef` has no `omitempty`. The server does not require it there (the Secret's keys are fixed: username, password). The form marks more than the server needs; it does not mark less.

## D191: the runtime roles cannot name a partition of finding_event or audit_event (D4) (2026-12-23)

**Found by.** `TestEveryTenantTableHasForcedRowLevelSecurity` (C5), on its first CI run. The monthly and default partitions of `finding_event` and `audit_event` have `tenant_id` and no row-level security.

**What was wrong.**
- PostgreSQL applies a parent's policies, and checks its privileges, only to a query that names the parent. A query that names a partition is checked against the partition alone.
- 00001 created the first three months and the two default partitions *before* its `GRANT ... ON ALL TABLES`, so `rampart_app`, `rampart_system` and `rampart_ro` held privileges on them. `SELECT * FROM finding_event_default` would have read every tenant's events. The server never names a partition, so this needed SQL injection to use, but it broke D4's guarantee.
- Months created later by `MaintainPartitions` had no grants, so they were closed by accident, not by design.

**Decision.**
- Migration 00078 revokes every privilege on every partition of the two tables from the three runtime roles (expand-safe: nothing uses them).
- `MaintainPartitions` does the same for each month it creates.
- The schema version is 78.
- The owner keeps its access. Retention drops months and trims the default partitions as the owner (`DropExpiredPartitions`), and a forced policy there would have made that trim delete nothing.

**Why not row-level security on each partition.**
- Forcing it would bind the owner, and break retention's trim, which runs with no tenant set.
- Enabling it without forcing, plus a policy, would be a second copy of the parent's policy to keep in step.
- With no privilege at all, there is nothing to keep in step.

**Tests.**
- The catalogue test now checks partitions apart: no runtime role may hold any table privilege on one, and at least four partitions must be seen.
- `TestPartitionsAreReachedOnlyThroughTheParent`:
  - `rampart_app` reads the parent;
  - it gets `42501` (insufficient privilege) on both default partitions and on months that `MaintainPartitions` created in 2031;
  - the owner can still trim a default partition.
- Every PostgreSQL test that writes a finding event, as `rampart_app` through the parent, shows that routing a row to a partition does not need a privilege on it.

**Not verified.** No released database has been upgraded with this migration outside CI. The upgrade job (`hack/e2e/upgrade-from-tag.sh`) runs it from the last tag.

## D192: the CIS Kubernetes Benchmark from kube-bench's checks; a clean scan evidences rule-matched controls (G3) (2026-12-23)

**Context.** D171 removed an invented CIS framework, and kept G3 "in part" until CIS could be built from the benchmark ids scanners report. The kubebench parser (Rampart-Aspm/parsers, at the commit CI pins) makes each FAIL or WARN result a finding:
- the scanner family is `kube-bench`;
- the rule id is kube-bench's `test_number`, e.g. `1.1.1`.

kube-bench (Aqua Security, Apache-2.0) ships each CIS Kubernetes Benchmark version as check files. At v0.17.0 it maps Kubernetes 1.34 and 1.35 to `cis-2.0` (`cfg/config.yaml`, `version_mapping`).

**Decision.**
- **One built-in framework, `cis-kubernetes-2.0`.** It is generated by `hack/compliance/cis_kubebench.py` from the five files of `cfg/cis-2.0` at v0.17.0, read at the tag's commit.
  - There is one control per check: 131 controls. The control's id is the check's id, and its name is the check's text as kube-bench writes it.
  - A check kube-bench tests (103 of them) is matched by the rule `{scannerFamily: kube-bench, ruleId: <id>}`. The id is exact, so `1.1.1` is not broken by `1.1.10`.
  - A check kube-bench marks `type: manual` (28) cannot be tested, and kube-bench always reports it as WARN. It becomes a control a person attests, so the WARN does not decide it.
  - The framework's kind is `rule`.
- **Built-in frameworks may now match by rules or be manual**, as resource frameworks already could (D102). Built-in validation states the same rule as resources do: a control is either manual or matched, never both and never neither, and every rule has a well-formed family and id.
- **A clean scan evidences rule-matched controls.**
  - A run that found nothing is recorded under its parser's id (`cluster:kubebench`), while a rule names the tool (`kube-bench`). The status code read the family as stored, so a cluster where every check passed read "not assessed". *(Corrected 2026-12-23: the id can also be stored bare, `kubebench`, and the first version missed that. The PostgreSQL test found it when it first ran.)*
  - `compliance.CanonicalFamily` maps a parser id to its tool, as `CategoriesOf` already did for categories. The status code records both forms.
  - This also fixes resource frameworks that match by rules.

**Why kube-bench's wording, not CIS's.**
- CIS publishes the Benchmarks as documents under its own terms. kube-bench's check files are Apache-2.0, and are what the scanner reports against, so ids and texts agree with the findings by construction.
- `NOTICE` carries kube-bench's NOTICE text, as Apache-2.0 §4(d) requires.

**Why one version.**
- Findings carry the check id, not the benchmark version. The version is in the raw report (`Controls[].version`), not in a field the compliance query reads.
- Two built-in versions would count the same finding twice, under ids that may mean different checks. The newest mapping is shipped. The note on the framework says that a report from another benchmark is matched by the same ids.
- A tenant on another version can generate a resource framework from the same script.

**Tests.**
- `TestCISKubernetesFromKubeBench`:
  - 131 controls, 28 manual;
  - each tested check has exactly its own kube-bench rule;
  - two texts are compared with kube-bench's files;
  - 1.1.1 is broken by its own finding, but not by 1.1.10, by 1.1, or by another scanner's 1.1.1;
  - a control is assessed only once kube-bench ran;
  - a manual control is never assessed from scans.
- `TestBuiltinFrameworkValidation`: six refusals (both, neither, a bad family, an empty rule, a space in a rule, an unknown category) and four accepted shapes. Mutation: accepting a control that matches nothing is caught.
- `TestCanonicalFamily`, including a clean kube-bench run evidencing a kube-bench rule.
- `TestCISKubernetesReadsAKubeBenchReport` (PostgreSQL, the real kubebench module):
  - a FAIL breaks 1.1.1;
  - 1.1.2 and 1.2.1 are assessed in both clusters (one of which reported only passes) and are not open;
  - a WARN on manual 5.6.4 leaves it waiting for a person.
- The framework count in `TestCompliance_StatusPerControl` is 8.

**Not verified.**
- CIS's own Benchmark PDF was not read. The ids and texts are kube-bench's.
- kube-bench was not run against a cluster here. The report shapes in the tests follow kube-bench's JSON fields as the parser reads them.

**Left in G3.** SLSA from build provenance.

## D193: Backstage's catalog-info.yaml is sent by CI; its owner is the team only where the Application resource names none (B4) (2026-12-23)

**Context.** B4 lists Backstage owners next to CODEOWNERS (D186). D176 stores team, on-call and labels from the Application resource.

Backstage's descriptor format (backstage.io, "Descriptor Format of Catalog Entities", and "References", read 2026-12-23) says:
- an entity reference is `[<kind>:][<namespace>/]<name>`, compared without case;
- `spec.owner` is required on Component, API, Resource, System and Domain;
- the owner's kind defaults to Group (User is also allowed), and its namespace defaults to the entity's own;
- a name is 1–63 characters of `[a-zA-Z0-9]`, separated by `-`, `_` or `.`;
- a namespace is `[a-zA-Z0-9]` separated by `-`;
- one file may hold many entities, as YAML documents.

**Decision.**
- **CI sends the file, as for CODEOWNERS.**
  - The endpoint is `PUT /api/v1/applications/{id}/catalog-info` with `{"content": "...", "entity": "<ref>"}`, for a maintainer. `GET` returns it to a viewer.
  - `""` removes the file.
  - Rampart does not call a Backstage server. That would need a URL and a token per tenant, and would add another outbound client. The file is in the repository CI already checks out, and that is the same file Backstage reads.
- **The file is parsed as Backstage defines it** (`domain.ParseCatalogInfo`):
  - every document is read;
  - the kinds that must have an owner must have one;
  - an owner is Group or User, after defaults;
  - names and namespaces are checked with Backstage's rules;
  - refs are lowercased;
  - a duplicate ref is refused;
  - there are at most 200 documents and the file is under 1 MiB.
  - A file that breaks these rules is a 422 that names the document and field. Nothing is stored then.
- **One entity describes the application** (`domain.ChooseCatalogEntity`). It is picked in this order:
  1. the one named in the request;
  2. the only entity;
  3. the only Component;
  4. the one whose name is the application's slug.

  Anything else is a 422 that lists the refs, so CI can name one. Rampart does not guess.
- **The owner is the team only where the resource names none.**
  - The Application resource is what a team declares to Rampart (D176), so a catalog never replaces its `team`.
  - The owner is kept in its own table (`application_catalog_entity`, forced RLS). It is never written into `application.team`, so when a resource drops its team, the owner shows again, and when a resource sets one, the resource's team wins.
  - The coverage query and the catalog-info response return `team_source` (`resource`, `backstage` or empty). The overview shows "(owner in Backstage)" next to such a team.
  - The full ref (`group:default/payments`) is shown, not a shortened name, because two namespaces may hold the same name.
- **A save is only for an application of the caller's tenant.** The store inserts from `application` filtered by tenant, and returns `ErrNotFound` otherwise.
  - The foreign key to `application(id)` alone would have accepted another tenant's application id.
  - The same guard was added to `SaveApplicationCodeowners` (D186), which had the same gap, though no handler reached it: both handlers look the application up first.
  - An application removed between the lookup and the save is a 404, not a 500.

**Why not more of the entity.**
- `spec.system`, `spec.lifecycle` and the entity ref are stored and returned, but nothing else uses them yet.
- Groups are not resolved to members: that needs the Backstage server, which Rampart does not call. Notification routing by team stays as D176 defines it.

**Tests.**
- `TestParseEntityRef`, `TestParseCatalogInfo`, `TestParseCatalogInfoRefusals`, `TestChooseCatalogEntity` and `FuzzParseCatalogInfo` (fuzzed for 20 s, no failure). Two mutants were caught: defaulting the owner's namespace to `default` instead of the entity's, and accepting a System as an owner.
- `TestCatalogInfoHandler`, `TestCatalogInfoKeepsTheResourceTeam`, `TestCatalogInfoRefusals` (413, 400 for NUL, a missing field or an unknown field, 422, viewer refused on PUT), `TestCatalogInfoNeedsAStoreThatKeepsIt` (501), `TestCatalogInfoSaveFailures` (404 for a vanished application, a 500 that does not leak the store's error). Mutation: dropping the 404 branch is caught.
- `TestCatalogEntityOwnership_OnPostgreSQL`:
  - the owner becomes the team;
  - a resource team wins, and the owner comes back when the resource drops it;
  - `application.team` is never written;
  - a second save replaces the first;
  - another tenant can neither read the entity nor write an entity or a CODEOWNERS file for the application;
  - an entity for no application is refused;
  - the database refuses an owner that is not a group or a user;
  - removal clears the team.
- The overview test checks that the Backstage mark is shown only for `team_source: backstage`.

**Not verified.** No Backstage server was run here. The rules come from Backstage's published descriptor and reference documents, not from its source code.

## D194: SLSA Build levels from verified provenance; the roots of trust decide the level, never the provenance (G3) (2026-12-23)

**Context.** D171 removed an invented SLSA framework: SLSA is about how an artifact was built, and no finding says that. G3 stayed "in part" until Rampart could read build provenance.

Primary sources read on 2026-12-23:
- SLSA v1.2 (tag `v1.2`, commit 19e4e2f), `build-track-basics.md`: Build L1 "Provenance showing how the package was built", L2 "Signed provenance, generated by a hosted build platform", L3 "Hardened build platform". L4 exists only on the main branch, as a draft.
- SLSA "Verifying artifacts" (main):
  1. the consumer maps roots of trust (signer identity, builder id) to a maximum level;
  2. it verifies the envelope's signature;
  3. a subject digest must match the artifact;
  4. the predicate type must be `https://slsa.dev/provenance/v1`;
  5. it checks the package's expectations;
  6. the level comes from the roots of trust.
- GitHub's documentation (github/docs, `artifact-attestations.md`): "Artifact attestations by itself provides SLSA v1.0 Build Level 2". `increase-security-rating.md`: reusable workflows "can provide isolation between the build process and the calling workflow, to meet SLSA v1.0 Build Level 3", verified with `--signer-workflow`.
- `actions/toolkit` `packages/attest/src/provenance.ts`:
  - build type `https://actions.github.io/buildtypes/workflow/v1`;
  - `runDetails.builder.id` is the job's workflow ref;
  - `externalParameters.workflow.repository` is the repository.
- The GitHub CLI's verifier (`cli/cli`, `pkg/cmd/attestation/verification/sigstore.go`):
  - one sigstore-go verifier per certificate issuer;
  - public-good Sigstore needs a certificate timestamp, a transparency log entry and an observed time;
  - GitHub's own instance needs a signed timestamp.

**Decision.**
- **CI sends the provenance:** `PUT /api/v1/applications/{id}/provenance` with `{"bundle": <Sigstore bundle>, "artifact_digest": "sha256:<hex>"}`, for a maintainer. That bundle is the file `gh attestation download` writes, or what the attest action outputs. Rampart verifies it and keeps it only if it verifies, with the bundle, so an auditor can verify it again (`GET .../provenance/{pid}/bundle`). The same bundle for the same artifact is one record (200, not 201).
- **Verification follows SLSA's steps, with sigstore-go v1.3.0**, the library `gh attestation verify` and cosign are built on. Rampart writes no cryptographic code of its own.
  - The signature is checked against the trusted roots, with the GitHub CLI's options per issuer.
  - The certificate must be issued to GitHub Actions on github.com.
  - The artifact digest must be a subject.
  - The predicate must be SLSA v1.0 provenance, with GitHub's build type.
  - The predicate is written by the build, so it must agree with the certificate, which Fulcio wrote from the OIDC token: builder id equals the Build Signer URI, and the repository equals the Source Repository URI.
  - An application of type `repo` expects its builds from its own repository.
- **The level comes from the roots of trust:**
  - L3: signed by a reusable workflow the Application resource lists in `spec.provenance.signerWorkflows`, on a GitHub-hosted runner. GitHub documents that reusable workflows can isolate the build; the owner says which ones do. That is SLSA's "roots of trust" step, done by the consumer.
  - L2: a GitHub-hosted runner, as GitHub documents.
  - L1: signed provenance from a runner GitHub does not host (the certificate's Runner Environment). SLSA L2 needs a hosted build platform.
- **The SLSA Build track (`slsa-build-1.2`) is a built-in framework** with three controls of a new kind, `buildLevel`.
  - A control is now exactly one of: manual, matched to findings, or a build level.
  - An application reaches a level when its newest verified provenance in the last 30 days does. One with none in the window is "not assessed", as a scan that never ran says nothing.
  - Open means an application's newest build is below the level. Clear needs every application in scope to reach it.
  - A build level is not a finding: nothing is counted as open findings.
- **Roots of trust are a file the operator gives**, not fetched by the server: `provenance.trustedRoots` (Helm, `--set-file` with the output of `gh attestation trusted-root`) or `provenance.existingConfigMap`.
  - Without roots, an upload is refused with 503 and the screen says "Not configured". Nothing unverified is stored.
  - A file that is set but cannot be read stops the server at start: a mistake to fix, not a feature to switch off quietly.
  - The server needs no egress for this, so an air-gapped cluster works the same.
  - The cost: when Sigstore or GitHub add keys, the file must be refreshed (docs/37 §3.14 says so).
- **The screens:** the application's compliance tab lists its verified provenance (level and why, artifact, source and commit, signing workflow, runner, a link to the bundle). The framework has its own mark (steps).

**Why not more builders.** Only GitHub Actions is a built-in root of trust, because it is the only one whose levels were read from its publisher. Another builder needs its own identity and level rules, and none is guessed. A bundle signed with a key, not a certificate, is refused: it names no builder.

**Dependencies.** sigstore-go v1.3.0 is the newest release that builds with Go 1.26 (1.4.x needs Go 1.27). GitHub's advisory database lists no advisory for it; the three it lists are fixed in 1.2.1 or earlier. It adds 34 modules, all from the Sigstore, in-toto, TUF and certificate-transparency projects that cosign uses. One of them is `golang.org/x/crypto/openpgp` (deprecated), through Rekor's types.

**Tests.**
- `internal/provenance`, with real, public fixtures: the trusted roots from `gh attestation trusted-root`, and the SLSA provenance and release attestation GitHub keeps for `cli/cli`'s `gh_2.108.0_linux_amd64.tar.gz`.
  - The real bundle verifies, offline, to L2. Every field read is checked.
  - The levels for nine signer lists, the runner rules, and the matching of signer paths.
  - Fifteen refusals: another artifact or repository, a repository off github.com, bad digests, junk, too big, a release attestation, a changed payload, predicate type or signature, no log entry, no certificate. Plus a public-good bundle with only GitHub's root configured, and bad trusted-root files.
  - `checkSigned` on its own, for what the signature covers: SLSA v0.2, another predicate or build type, a builder or repository that differs from the certificate, another application repository.
  - Nine mutants caught: dropping the predicate type check, the builder or repository agreement, the application's repository, the runner rule, the signer ref or path match, the identity policy, and the public-good log requirement.
- `internal/domain`: signer workflows are normalised and refused as the server refuses them. The CRD's pattern takes and refuses the same examples.
- `internal/compliance`: exactly one kind per control; levels 1–3 only; the framework is SLSA v1.2's three levels.
- `internal/query`:
  - `TestReadBuildLevel`: twelve cases;
  - the handlers, with the real verifier and bundle, and with a fake: expectations from the application, 400, 404, 409, 413, 422, 501, 503, and a 500 that does not leak the store's error.
- `internal/targets`: the roots load, and a missing, empty or broken file stops the start.
- `internal/config`: the environment variable.
- `TestBuildProvenance_OnPostgreSQL`:
  - the real bundle is uploaded through the API to an application that trusts cli/cli's workflow and is kept at L3; the same bundle again gives 200;
  - the bundle comes back byte for byte;
  - the SLSA status of the application reads the newest record (L1 and L2 clear, L3 open);
  - another tenant reads and writes nothing;
  - the database refuses levels outside 1–3 and malformed digests.
- Web: the section's rows, the not-configured and empty states, a failed read, the workflow label, accessibility; the framework mark.

**Not verified.**
- No build of Rampart's own was uploaded. The fixture is GitHub's real provenance for cli/cli, which verified.
- A self-hosted runner's bundle and a GitHub private-instance SLSA bundle were not available. Their paths are tested through the level rules and the issuer selection.
- GitHub Enterprise Server (another OIDC issuer) is not a root of trust.

## D195: the operator gives up its Lease when it stops; the kind scripts name resources as Helm does (2026-12-23)

**Context.** On PR #20 the kind jobs ran for the first time since they were added, and two failed:
- The backup drill looked for the Secret `rampart-rampart-objectstore`. For a release named `rampart`, Helm's fullname rule (`rampart.fullname`: the release name when it holds the chart's name) gives `rampart`, so the Secret is `rampart-objectstore`, and the database cluster `rampart-postgres`.
- The e2e test read the operator Lease right after a rollout. It still named a pod of the old ReplicaSet, which was gone, because a stopped replica kept its Lease until it expired.

**Decision.**
- The drill computes names with Helm's rule (`fullname`), for the source and the restored release.
- The Lease check waits until a running pod of the release holds the Lease.
- The operator manager sets `LeaderElectionReleaseOnCancel`. A replica that stops gives the Lease up at once, so a rolling update hands over without waiting up to the Lease's duration. controller-runtime allows this only when the program stops right after the manager does. It does: every leader-only task runs inside this manager, and `Start` returns only once they stopped.

## D196: the air-gapped profile opens nothing to the internet, its mirror keeps the pinned digests, and both run in CI (2026-12-23)

**Context.** H12 promises "no egress by default" and a bundle that can be mirrored. While checking both, four faults were found:
- `values-airgap.yaml` set `feeds.egress: deny`. The chart has no such key; the egress setting is `feeds.defaultMirror.egress`. So the profile installed a ClusterFeed with `egress: allow` and every public feed address.
- In the NetworkPolicy: with `operator.enabled` (the default) and `networkPolicy.kubeApiCidrs` empty (the profile's default), the operator's rule had ports 443 and 6443 and no destination. A rule without `to` allows every address, so the profile opened HTTPS to the internet.
- The bundle saved each image with `crane pull` as a tarball. That keeps one platform, in the docker format. The parser modules are pinned by the digest of a multi-platform index, so after `mirror.sh` pushed them, the mirror had no manifest with the pinned digest: every module pull would have failed. Seen on a local registry: the mirror did not serve `parsers/sarif@sha256:613c…`.
- `mirror.sh` dropped the first part of every reference as the registry. For Docker Hub's `chrislusf/seaweedfs:4.53` it pushed `$MIRROR/seaweedfs:4.53`, losing the organisation.

No CI job had installed the chart with the NetworkPolicy on, or run the save and the mirror.

**Decision.**
- The operator's rule names the Kubernetes API's addresses:
  - `networkPolicy.kubeApiCidrs` when it is set;
  - otherwise the chart reads them at install from the EndpointSlices of the `kubernetes` Service in `default` (Helm `lookup`). Each address becomes a /32 or /128, and the ports of those endpoints join 443 and 6443. Both are needed: a pod calls the Service's address on 443, and the policy sees the endpoint behind it (6443 on kind and kubeadm).
- When no address is known and HTTPS egress is off, the render fails. The message names `networkPolicy.kubeApiCidrs` and the command that prints the addresses. With HTTPS egress open (the default), the rule stays as it was, since 443 is open anyway.
- `kubeApiCidrs` entries must be CIDRs. An address without its prefix fails the render, rather than producing an ipBlock the API server would refuse.
- The profile sets `feeds.defaultMirror.egress: deny` and switches every public source off. With egress deny, the server refuses a source whose address is public (D86). A source is switched back on with the URL of the user's own mirror.
- `hack/airgap-bundle.sh` renders the chart with the policy off when it lists images. The image list does not depend on the policy, and the render needs no cluster.
- The bundle saves each image as an OCI layout (`crane pull --format=oci`): the whole index, every platform. `mirror.sh` pushes the layout as it is (`crane push` without `--index`, which would wrap it in a new index), so the digest is the source's.
  - A reference pinned by digest is pushed by digest, with no tag.
  - The first part of a reference is the registry only when it names a host (a dot, a port, or `localhost`), as Docker's own rule reads it.
- `IMAGE_FILTER` saves only the images it matches, for a mirror that already holds the rest. The CI test uses it to keep the download small.

**Why the lookup and not a fixed range.**
- The addresses differ by cluster: the node's address on kind, the control-plane addresses on kubeadm, a managed endpoint on EKS, GKE or AKS.
- A guessed range is either wrong or too wide. Failing with the exact command is the honest answer when the chart cannot know them.
- `helm template` and dry runs without a cluster read nothing, so they need the value set.

**Limits.**
- The addresses are read at install and at each upgrade. If the control plane's addresses change between upgrades, the operator loses the API until the next `helm upgrade`. A cluster whose control plane moves should set `kubeApiCidrs` to a range that covers it.
- The installing user needs `list` on EndpointSlices in `default`. Without it, the lookup reads nothing and the air-gapped render fails, asking for the value.

**Tests.**
- `hack/helm-tests/networkpolicy.sh` (the Helm CI job). Ten render checks:
  - off by default;
  - the profile without addresses fails and names the value;
  - with them, every egress rule has a destination, the API rule has 443 and 6443, and no open block exists;
  - several addresses, IPv6 included, each listed once;
  - four values that are not CIDRs are refused;
  - the default profile with the policy on renders;
  - without the operator there is no API rule;
  - `egressExtra` is appended;
  - the profile's ClusterFeed has egress deny and every source off;
  - logos are off.
- Seven mutants were caught: a source switched on, egress allow, no failure without addresses, no CIDR check, no deduplication, no 6443, a rule without `to`.
- `hack/e2e/airgap.sh`, the kind job "Air-gapped install on kind". It installs the profile with no `kubeApiCidrs`, so the lookup path runs on a real API server. Then it checks:
  - the policy names every address of the `kubernetes` EndpointSlice, has no open block and no rule without a destination;
  - a Tenant and the ClusterFeed become Ready, so the operator reaches the API through the policy;
  - the ClusterFeed's egress is deny;
  - from inside the Rampart pod (ephemeral containers, which share the pod's network): DNS works, and the object store (8333) and the API (6443) are reached;
  - 1.1.1.1 on 443 and 80 is not reached;
  - a control pod outside the release does reach 1.1.1.1:443, so the refusal is the policy's.
- kind enforces NetworkPolicy since v0.24 (kube-network-policies, per kind's release notes).
- `hack/helm-tests/airgap-mirror.sh` (the Helm job, with a `registry:2` service):
  - saves two modules pinned by index digest, an SBOM module and SeaweedFS from Docker Hub;
  - runs `mirror.sh`;
  - checks that the mirror serves each image with the source's digest, that the pinned digest is the mirror's, that the index manifest is the same bytes, and that the Docker Hub organisation is kept.
  - It was run locally against `crane registry serve`. With the old tarball save put back, it fails: the mirror does not serve the pinned digest.
- `mirror.sh`'s target for six kinds of reference was checked with a stub `crane`: Docker Hub with an organisation, a bare name, a host, a tag with a digest, `localhost:5000`, and `registry.k8s.io`.

**Not verified.**
- An install that pulls every image from the mirror (the kind job loads the server image and pulls the others from their public registries).
- The full save of every image (CI saves four; the other images go through the same commands).
- The chart's default server image, `ghcr.io/rampart-aspm/rampart`, is not published yet: CI publishes `ghcr.io/<owner>/<repo>` (D181). A bundle built now cannot save it; set `image.repository` to the published one.
- Clusters with other CNIs (Calico, Cilium). The ipBlock rules are standard NetworkPolicy, but whether a CNI matches the Service address or the endpoint was seen only on kind.
- A managed control plane (EKS, GKE, AKS): its EndpointSlice was not read.

## D197: the finding search's cve:, rule: and path: filters use indexes, never treat a typed value as a pattern, and path: reads the location (2026-12-23)

**Context.** The query SLO at 200k findings (PR #20, run 51257850160) gave these p95 times:
- `cve:CVE-2024-10042` (10 results): 242 ms, against a 250 ms budget;
- `rule:rules.r42` (400 results): 164 ms.

Times that grow with the table and not with the result mean a scan, so at 5M both would fail. Reading the builder found three faults:
- `cve:` compared with `ILIKE`, even for an exact id, on `finding` and on both sides of `vulnerability_alias`. A btree index serves neither. `rule:` had no index on `(tenant_id, rule_id)`.
- Typed values went into `LIKE` patterns as they were, in `cve:`, `rule:` prefixes, `path:`, `purl:`, `asset:` and the application name. So `path:src/my_file.go` also matched `src/myXfile.go`, and `cve:CVE-2024-%` matched every 2024 CVE.
- `path:` never matched anything. It read the `file_path` column, which nothing writes, and `location->>'path'`, which does not exist. The path is `location.code.file_path`, or `location.package.manifest_path` for a package finding.

**Decision.**
- `cve:` compares on `upper()`:
  - an exact id with `=`;
  - a prefix with `LIKE 'PREFIX%'`, escaped.
  IDs keep the case the feeds give them (GHSA ids are mixed case), and people type them in any case.
- Migration 00081 adds four indexes:
  - `(tenant_id, rule_id)` on `finding`;
  - `(tenant_id, upper(vulnerability_id) text_pattern_ops)` on `finding`;
  - `upper(alias)` and `upper(vulnerability_id)` on `vulnerability_alias`, both `text_pattern_ops`.
  `text_pattern_ops` serves both `=` and a prefix `LIKE`. It is expand-only (indexes only). Schema 81.
- `likeEscape` escapes `\`, `%` and `_` (PostgreSQL's default `LIKE` escape is the backslash) in every value that goes into a pattern. `app:<name>` now passes two arguments: the slug as typed and the escaped name.
- `path:` matches `location.code.file_path`, `location.package.manifest_path`, and the legacy column, as the CODEOWNERS match reads them (D186).

**Tests.**
- `sqlbuilder`:
  - `likeEscape` on nine values;
  - an exact `cve:` is `=` on `upper()`, never a pattern, with the id passed upper-cased;
  - a `cve:` with `%` or `_` is not a pattern;
  - a prefix is escaped and upper-cased;
  - every LIKE filter escapes its value;
  - `app:` numbers both of its arguments; every placeholder has its argument.
  - Five mutants were caught: no escaping, `ILIKE` back on `cve:`, one index for `app:`'s two arguments, no upper-casing, an unescaped `asset:`.
- `TestSearchFilters_OnPostgreSQL` (CI):
  - fourteen searches on real rows: ids without case and through an alias, prefixes, `_` and `%` as characters, paths from the code location and from a package manifest, rule prefixes;
  - another tenant's identical rows never return;
  - with sequential scans off, the plans of the shapes the builder writes use each of the four indexes.
- The Query SLO workflow runs on this change (it touches `internal/query` and the migrations).

**Not verified.**
- The 5M run. It is dispatched after this merges, since the nightly runs only on `main`.
- A prefix `LIKE $n` under a generic plan. PostgreSQL may switch a prepared statement to a generic plan after five runs, and a generic plan cannot use the prefix index. The exact id, the common case, is served either way.

## D198: identity providers declared as resources are reconciled, and their Secrets are read, checked and kept sealed (2026-12-23)

**Problem.**
- The IdentityProvider and ClusterIdentityProvider CRDs were installed, but no controller was registered for them. A provider applied with `kubectl` stayed without status, and sign-in never saw it.
- The operator's RBAC did not include the two resources, so a registered controller could not have read them.
- `oidc.clientSecretRef` was never read. The only working path was an inline `clientSecret` in the spec, stored readable in the `spec` column.
- `saml.spKeyPairRef` was in the CRD and ignored. There was no SP key, so no signed requests, no Single Logout and no encrypted assertions (D199 needs it).

**Decision.**
- Both controllers are registered. The namespaced one watches Tenants like the other tenant resources (D17, D20). Both requeue every 15 minutes, as connectors do, so a rotated Secret is read again. A provider that is not Ready is retried sooner by the generic controller.
- The RBAC (`templates/rbac.yaml` and `deploy/operator/rbac.yaml`) grants both resources, their status and their finalizers. `TestOperatorRBACCoversEveryController` checks both files.
- The operator reads the Secrets and checks them before it stores anything:
  - `oidc.clientSecretRef`: the key's value, with a trailing CR/LF trimmed (`kubectl create secret --from-file` keeps the newline). An empty value is refused.
  - `saml.spKeyPairRef`: a `kubernetes.io/tls` Secret (`tls.crt`, `tls.key`). The pair must match, the certificate must be valid now, and the key must be RSA with at least 2048 bits. ECDSA is refused: SAML signing and XML encryption with crewjam/saml use RSA.
  - On any failure the provider is `Ready=False` and is not stored or updated. The reasons are `SecretNotFound`, `SecretEmpty`, `InvalidKeyPair`, `InvalidSpec`, `SecretsUnavailable` (no `auth.session.keyFile`, or the operator does not know its namespace) and `SecretSyncFailed`.
- The values are sealed with the per-tenant cipher already used for `secret_material` (AES-256-GCM). The scope is the tenant, or `uuid.Nil` for a ClusterIdentityProvider. The name is `identity-provider/<name>`, so sealed bytes copied to another tenant or another provider do not open. They are stored in a new column, `identity_provider.sealed_secrets` (migration 00082, expand-only). Schema 82.
  - Not in `secret_material`: its `tenant_id` is NOT NULL and references `tenant`, and a ClusterIdentityProvider has no tenant.
- The spec stored in the database never holds a client secret. The reconciler clears `oidc.clientSecret` before it saves.
- The server opens the sealed bytes when it loads one provider (`openingIdPStore.Get`), with the key from `auth.session.keyFile`, and fills the client secret and the SP key pair in memory. A provider whose secrets cannot be opened is an error, never a provider without its secret. Listing providers opens nothing.
- A ClusterIdentityProvider's Secret lives in the release's namespace. The operator must not read Secrets there (D1, asserted on kind), so a Role grants `get` on the Secrets named in `operator.clusterIdentityProviderSecrets`, by name, and nothing else. A first version granted every Secret in that namespace and broke the D1 assertion. Named Secrets keep D1: the session key and the database passwords stay unreadable.
- The CRDs describe both refs. `spKeyPairRef` requires `name` and has no `key`: the TLS Secret's keys are fixed.

**Known limit.**
- A provider written through `rampart apply` (config mode, not the operator) can still carry an inline `clientSecret`, stored in the spec as before. The operator path never stores it. Moving `apply` to sealed secrets needs the cipher in the CLI's write path. It is left for the decision review.

**Tests.**
- `internal/operator/idp_secrets_test.go`:
  - an OIDC provider is sealed: no plaintext, the inline secret is dropped, the newline is trimmed, and the bytes do not open for another tenant, another name or the platform scope;
  - rotation: the new value is sealed on the next reconcile;
  - ten refusals: no secret storage, missing Secret, a Secret only in another namespace, empty value, a ref without a key, a key pair without `tls.key`, RSA 1024, ECDSA, an expired certificate, the key of another certificate;
  - a ClusterIdentityProvider reads from the operator's namespace and is sealed with `uuid.Nil`.
  - Six mutants were caught: no trim, no key-pair check, the tenant's scope for a cluster provider, an empty value allowed, the inline secret kept, the tenant namespace for a cluster provider.
- `internal/auth/idp_secrets_test.go`: the store wrapper opens and fills the secrets of a tenant provider and a cluster provider, passes a provider without secrets and an unknown one through, and refuses bytes sealed for another provider, bytes sealed with another key, junk, and a sealed value that is not the secrets' JSON. Without a key, the error names `auth.session.keyFile`. Listing opens nothing. `ParseSPKeyPair` refuses junk.
- `internal/store/idp_sealed_secrets_test.go` (PostgreSQL, CI): the column round-trips through create, get and list, for a tenant provider and a cluster provider, and approving a domain keeps it.
- `hack/e2e/kind.sh`, on a real cluster:
  - an OIDC provider and a SAML provider (key pair made with `openssl`) in a tenant namespace become Ready, and so does a ClusterIdentityProvider whose Secret is listed in the values;
  - a provider with a missing Secret, and a cluster provider whose Secret is not listed, are `SecretNotFound` and are not stored;
  - `can-i`: the listed Secret yes; an unlisted Secret and the session key no;
  - the database has sealed bytes for the three ready providers, and neither the client secret nor a private key appears in `sealed_secrets` or `spec`. The client secret is not in the logs.

**Not verified.**
- A sign-in against a real OIDC or SAML provider with the opened secret. The kind test stops at the database; the OIDC flow tests use a test issuer, not a provider reconciled on a cluster.
- The 15-minute requeue on a cluster. It is the setting connectors use; no test waits for it.

## D199: logout reaches the identity provider, and the provider's logout reaches Rampart (2026-12-23)

**Problem.**
- docs/14 §2 said that logout performs RP-initiated logout and that OIDC Back-Channel Logout revokes sessions. Neither existed. `oidc.backchannelLogout` was in the CRD and ignored.
- SAML had no Single Logout, no signed requests, and refused encrypted assertions (D172).
- A session did not record which provider made it, so no provider could have ended it.

**Decision.**
- A session records its provider: the provider's id and name, the person (`sub` or NameID) and the provider's session (`sid` or SessionIndex). Migration 00083, expand-only. Schema 83. Switching tenant keeps the record.
- The OIDC ID token is kept for `id_token_hint`. It is sealed with AES-256-GCM, under a key derived from the session key for this use only, and bound to the session's id.
- `POST /auth/logout` ends Rampart's session first in every case, whatever the provider does. It then answers 200 with `redirectTo` when the provider can take the logout, and 204 otherwise. The web UI follows `redirectTo` only when it is an http or https address.
  - The logout stays local when the provider was removed or replaced since the sign-in, when an OIDC provider has no `end_session_endpoint` (or a plain http one off loopback), and when a SAML provider has no key pair or no HTTP-Redirect logout service.
- With `saml.spKeyPairRef`, AuthnRequests and logout messages are signed with RSA-SHA256, encrypted assertions open, and the metadata publishes the certificate for both uses. The assertion inside an encrypted one must still be signed: anyone can encrypt to a published certificate.
- `/auth/saml/<idp>/slo` takes the IdP's signed LogoutRequest and answers with a LogoutResponse. If the sessions could not be ended, the answer is `Responder`, not `Success`.
- `/auth/oidc/<idp>/backchannel-logout` checks the logout token as OpenID Connect Back-Channel Logout 1.0 §2.6 says: signature, `iss`, `aud`, `iat`, `exp` when present, the logout event, a `sub` or a `sid`, no `nonce`, and `jti` used once. `iat` must be within 5 minutes; that number is ours.
- These two calls arrive without a Rampart cookie. A tenant's provider name is unique only within its tenant, so its addresses carry `?tenant=<slug>`. A tenant's address never reaches a cluster-wide provider of the same name.
- Ending sessions runs on the system connection, because a cluster-wide provider's sessions are in many tenants and row-level security hides them from the application role. Without that connection, back-channel logout is refused and SAML answers `Responder`.
- A request that names neither a person nor a session is refused, so it can never end every session of a provider.

**Limits.**
- A session from the static `auth.oidc` configuration has no provider record: its logout is local.
- Sessions made before this change have no record either. They end at their own timeout, 24 hours at most by default.
- SAML logout started in Rampart needs the IdP's HTTP-Redirect logout service. An IdP with HTTP-POST only can still start a logout itself, and is answered by HTTP-POST.
- The LogoutRequest names the person by NameID value, with the format from the configuration, not the one in the assertion.
- A logout from a cluster-wide provider is in the server log, not in a tenant's audit log.

**Tests.**
- `internal/auth/logout_oidc_test.go`: logout to the provider, local logout in three cases, back-channel logout by `sid`, by `sub` and by both, replay, 20 refusals, the audit record, and the sealed ID token.
- `internal/auth/logout_saml_test.go`: metadata and signatures, four encrypted-assertion cases, logout in both directions, nine refused LogoutRequests, five refused LogoutResponses, and the HTTP-POST answer with its content security policy.
- 32 mutants of this code were caught. Three survived at first, and each led to a new case or assertion.
- `internal/store/session_idp_link_test.go` (PostgreSQL, CI): the record round-trips, sessions end in two tenants, nobody else's do, and the application role cannot end them.
- `web/src/app/logout.test.tsx`: the redirect is followed, and a `javascript:` address is not.

**Not verified.**
- A logout with a real provider (Okta, Entra ID, Keycloak). The tests use a test provider and a test IdP.
- The specification sections are cited from known content; the texts were not re-read for this entry.

## D200: a CI token reaches only the gate in either header; every mutating route is walked for CSRF; the rendered database credentials are tested (2026-12-23)

**Context.** The security checklist named three things no test ran. Writing the tests found one fault.
- `ingestOnlyGuard` (D80) keeps a CI ingest token out of the query API. It looked for a token in `Authorization` only. The server also takes tokens in `X-API-Key`, and there the guard did not apply: a short-lived CI token could read its own tenant's findings, runs and exports. It could not reach another tenant.

**Decision.**
- `auth.HasToken` says whether a request carries a token, using the same function that reads it. The guard uses it, so the two cannot disagree about where a token may be.
- `TestEveryMutatingRouteNeedsTheCSRFToken` reads every POST, PUT, PATCH and DELETE route from the source and calls it with a session, without and with the CSRF token. A new route is covered when it is written. The routes that take no session are listed in the test, each with its reason.
- `hack/helm-tests/db-credentials.sh` renders the chart and lists which Secret keys each workload reads. The application reads `rampart_app` and `rampart_system`; the migration and maintenance jobs read `rampart_owner` and nothing else. It holds for the bundled database and for an external one.

**Limits.**
- With an external database, all four addresses are keys of one Secret. The pods get only the keys they need, but whoever can read that Secret reads all four.
- The application holds `rampart_system`, which bypasses row-level security. That is D4's design (one binary, `-target=all`), not a separation this test proves.

**Tests.** The guard test runs for both headers and failed before the fix. Disabling the CSRF check was caught on 40 routes. Four mutants of the chart were caught.

## D201: the counts of the day are written for every tenant and application, one row a day (docs/54 W8, 2026-12-23)

**Context.** `tenant_snapshot` and its page existed, and nothing wrote a row (docs/56 P4).

**Decision.**
- `TakeSnapshots` writes today's row (UTC) for the tenant and for each of its applications. It runs at start and every six hours, in the same round and under the same advisory lock as the compliance readings, so one replica writes. A later round the same day replaces the row: the row is the last reading of its day.
- The numbers are the ones the screens show. Open findings and the posture score come from the functions behind the overview and the application list. Components are those of the newest SBOM of each asset and track.
- A component is outdated when a newer version is known. The comparison is the ecosystem's own (D175), so 1.9.0 is behind 1.10.0. A package with no known latest version is not counted as outdated.
- The tenant's row includes assets without an application, so it can be more than the sum of its applications.
- A row is written every day, also when nothing changed. docs/54 §8 proposed Dependency-Track's rule of writing only on a change. We do not follow it: a missing day would mean either "unchanged" or "the server was down", and the reader could not tell. The cost is one small row per application per day.

**Limits.**
- A day with the server down has no row, and it is not filled in later.
- The rows are not removed by retention. They go with their tenant or application.
- The direct, vulnerable and per-licence-group counts and the trend on the application page came later (D221).

**Tests.** `internal/store/snapshot_take_test.go` (PostgreSQL, CI): the counts of a tenant and two applications, only the newest SBOM, version order, a second reading of the day, the next day, and another tenant. `internal/query/posture_snapshots_test.go`: one tenant's failure does not stop the others.

## D202: component policies are evaluated like analyzers, with one typed condition per policy (docs/54 W5, 2026-12-23)

**Context.** The resources were stored and compiled, and nothing evaluated them (D163, docs/56 P3).

**Decision: the resource.**
- One policy has one `condition`, with `category`, `severity`, `mode` and `title`. docs/54 proposed a list of `rules`. Several policies say the same, and each can be switched off, put in audit or deleted alone.
- There is no `appliesTo`. The condition reads `app`, the variable the risk policy already has (D62), so there is one way to describe an application and not two.
- `component` is a declared type: a misspelt field is refused when the policy is applied. `licenseGroup` became the list `licenseGroups`, because a component can be in several. `ageDays` was removed: nothing knew the installed version's date, so it was always 0. It is back since D222, which knows it. No finding depended on either, since nothing was evaluated.

**Decision: the evaluation.**
- A policy is a third kind of analyzer in `internal/analysis`. It has the same queue, claim, retries, record, event and ingest run, and its own scanner family, so a policy closes only its own findings.
- It is evaluated when an SBOM is stored and when somebody asks for an analysis. The sweep, every minute, evaluates what changed: each evaluation keeps a digest of the spec, the licence groups and the internal packages, and another digest makes the SBOM due. It also evaluates every SBOM once a day, because a latest version may have moved.
- A policy that is deleted or switched off is evaluated once more as one that matches nothing. Its findings close, and its records are then removed.
- The mass-close guard (D22) protects against a broken report. It holds for a new SBOM. It does not hold when the same SBOM is evaluated with changed rules, or when the policy is gone: a person decided that.
- A condition that cannot be decided for a component is an error, never "no", since a "no" would close findings. The evaluation fails without a retry, the findings stay, and the tenant is told.
- A stored spec that no longer compiles is not evaluated, and its findings stay.

**Also changed.** A `license` finding for a component without a purl is identified by the component's name. Before, two such components were one finding. Existing `license` findings without a purl get a new identity at their next scan: the old one closes and a new one opens.

**Limits.**
- An application's own change (its environment, an attribute) is seen at the next SBOM or within a day.
- `outdated` is empty until a registry has been asked about the package.
- Two versions of one package in an SBOM are one finding, as with vulnerabilities.
- With `analysis.enabled: false` nothing is evaluated.

**Tests.** `internal/componentpolicy/policy_test.go` (18 refusals, 13 conditions), `internal/analysis/policies_test.go` (the life of a policy, the guard, failures, retries) and, on PostgreSQL in CI, `internal/analysis/policies_postgres_test.go`. 19 mutants were caught; one survived at first and led to the test of a worker that dies in the middle. The kind e2e applies a valid and a misspelt policy.

**Not verified.** The cost on a very large SBOM was not measured.

## D203: each field of a vulnerability records its source, and an order decides who is believed (docs/35 D7 and D9, 2026-12-23)

**Context.** Several feeds write the same row of `vulnerability`. Which description or score it showed depended on who wrote first or last:
- OSV replaced any description. NVD and KEV filled only an empty one.
- NVD always wrote its score and CWEs, also when it had none. A CVE that NVD had not analysed yet lost the score CISA or OSV had given it.
- `ClusterFeed.spec.sourcePrecedence` was accepted, and nothing read it (docs/56 P8).

**Decision: the order.**
- Migration 00085 adds `description_source`, `cvss_source` and `cwes_source`. A source sets a field when the field is empty, when the source set it before, or when the source comes earlier in the order than the one that set it.
- A source that no longer states its own field clears it, and the next source fills it at its next write. OSV and the custom feeds are the exception. They have several advisories for one CVE, so an advisory without a score says nothing about the others.
- The default order is ours. A description: `ghsa`, `osv`, `nvd`, `kev`, because an advisory explains more than NVD's paragraph. A score: `nvd`, `vulnrichment`, `ghsa`, `osv`. A CWE: `nvd`, `vulnrichment`. It gives the result the feeds usually gave before.
- `sourcePrecedence` is one list for the three fields. What it leaves out follows in the default order. A name that is not a source, or is listed twice, is refused.
- An OSV record with a `GHSA-` id counts as `ghsa`, since OSV republishes GitHub's advisories under their own ids.

**Decision: no new sources (D7).**
- No GHSA REST source: the OSV archives already carry those advisories, and a second path to the same data would need a token and give nothing new for the ecosystems read.
- No JVN source: nobody asked for it, and we have not checked its format or its terms against the publisher.
- `ghsa` and `jvn` are removed from the CRD, because a key that does nothing misleads. The server still reads a stored resource that has them.

**Limits.**
- A changed order applies to a vulnerability when a source next writes it. Stored rows are not recomputed: the values that lost are not kept.
- NVD's incremental read and OSV's skip of unchanged records mean that this can take long for an old CVE.
- A row written before the migration names no source. Its score and CWEs count as NVD's (OSV's when the metric says so), and any source may replace its description.
- Two advisories of one source for the same CVE still replace each other, the last one read winning.
- The summary, the dates and the references are not ordered.

**Also corrected.** docs/04 said that NVD runs without a block. It is opt-in in the resource (docs/34 item 21, F4).

**Tests.** `TestFeeds_SourcePrecedence_OnPostgreSQL` (three write orders with one result, no value, a dropped value, two advisories, a revision, a configured order, unranked custom feeds, old rows), `TestSourcePrecedence` and `TestAdvisorySource`. 12 mutants were caught; one survived at first and led to the test of the two custom feeds.

## D204: the SPDX licence list is a feed, and the Licenses tab shows what the OSI and the FSF say (docs/54 W6, 2026-12-23)

**Context.** `spdxLicenses` was a key of `ClusterFeed` that nothing read (docs/56 P6), so Rampart could not say which licences the OSI approved.

**Decision.**
- The feed reads `licenses.json` from spdx.org, or from `url`, and replaces the table `spdx_license` in one transaction. A file that is not the list is refused, and the last good list stays. Switched off, the list is removed. It is on in the chart, like the other free sources.
- `isFsfLibre` is missing for most licences. We keep that as "Not stated". A missing flag is not a "no".
- `GET /api/v1/licenses` gives the list. The Licenses tab shows an OSI and an FSF column, and a filter for licences the OSI did not approve. Without a list there are no columns, and the page says why.
- For an expression with several licences the page names each one. It does not say whether the whole expression is open source.
- The ids of an SBOM are still checked against the list embedded in go-spdx, not against the feed. An SBOM must read the same with and without a network.

**Limits.**
- The embedded list and the feed can be of different releases. A licence that only one of them has shows "Not stated" or "Not recognised".
- A component policy cannot ask whether a licence is OSI approved. It can use a licence group.
- The publisher's repositories state no terms for the data (checked 2026-12-23). `NOTICE` said CC0 1.0, and we found no source for that, so it is corrected.

**Tests.** `TestParseSPDXLicenses`, `TestSPDXLicensesSource`, `TestSPDXLicenses_OnPostgreSQL` (flags, a bad file, an error, a new release, switched off, no write by the application) and three on the Licenses tab. The real file of 2026-09-16 (3.29.0, 740 licences) was read by hand to write the parser. No test downloads it.

## D205: the applications list says which branch of which repository a row is, and a version is a release (docs/35 AB5, 2026-12-23)

**Context.** An application of type repo is one branch (D140), so a repository with four branches is four rows.
- The list could not say which row is which branch. The page's types had `repository`, `branch` and `environment`, and the server never sent them.
- The application page showed `v7` beside the name. That was the row's edit counter, not a version of the application.

**Decision.**
- The list and the page send `type`, `repository`, `branch` and `environment`. A row reads "main of github.com/acme/shop, Production".
- `version` is the tag of the latest release (D173), and is absent when there is none. It is shown as it was tagged, without an added "v".
- The list can be grouped by repository. The repository of the riskiest application comes first, and each group sums what is open in its branches. Applications that are not a branch come last. The choice is in the address (`?group=repository`), so a link keeps it.
- The application page lists the releases, each with its commit and whether an SBOM is kept. It says "Not configured" when `releases.tags` is empty, and that is a different message from "none scanned yet".

**Limits.**
- An application is created and edited in its resource. The settings tab stays read only.
- A finding on two branches is counted in both, so a group's sum counts it twice. The branches are separate applications with separate findings.

**Tests.** `TestApplicationSummary_IdentityAndVersion_OnPostgreSQL` and `applications_repository.test.tsx` (9 tests).

## D206: a server with the operator disabled starts (2026-12-23)

**Found by.** The restore drill (D183). The database came back, and the restored server never became ready. The drill installs that release with `operator.enabled=false`.

**What was wrong.**
- `operator.enabled=false` removed the ServiceAccount token from the pod but left `RAMPART_OPERATOR_MODE` at `auto`.
- In `auto`, the server took `KUBERNETES_SERVICE_HOST`, which every pod has, to mean that it could reach the API. Reading the missing token then ended the process.
- So the documented switch `operator.enabled=false` crashed every install that used it.

**Decision.**
- The chart sets the mode to `off` when `operator.enabled` is false, and refuses `enabled=false` with `mode=on`.
- In `auto`, a pod with no token is the same as no cluster: the server logs it and carries on, or uses an explicit kubeconfig. In `on`, it still refuses to start, and the message names the missing token. Any other failure to read the cluster configuration still ends the start.
- When the drill fails, it now prints Rampart's own logs, the previous container's included. They were missing, so the cause was found by reading the code.

**Tests.** `TestOperatorWithoutAServiceAccountToken` (the three modes, the kubeconfig, another failure), `hack/helm-tests/operator-switch.sh` in CI, and the drill.

## D207: an application can be one machine (docs/35 AB6, docs/36 section 16.1, 2026-12-23)

**What was missing.** `type: machine` was refused because nothing could report to it (D171). The readers were never the gap: a scan of a host by Trivy, or an SBOM of one, is in formats that the installed parsers read. An upload had no way to say that its report is about a machine.

**Decision.**
- An upload names the machine with `hostname`: the direct and presigned uploads, `ReportIngest`, and `rampart upload --hostname` and `rampart sbom upload --hostname`. Its asset is then a `host` asset, whatever kind of finding the report holds.
- `type: machine` with `machine.hostname` claims the uploads that name that host. The claim wins over the application the upload names, with a warning, as for a branch (D173). Between two applications that name one host, the smaller slug wins.
- A host scanned before any application names it waits in Unassigned. It moves with its findings when the resource is applied, as D56 does for repositories.
- A machine has one track, `default`, whatever `environment` an upload states: it has a state over time, not versions. Its runs are never ephemeral.
- The name is lower-cased and loses a final dot. A short name and a full one stay two machines, because nothing in a report says that they are one.
- `hostname` together with a repository, branch, ref type, commit or image is refused with 400: a report is about one thing.
- A federated CI token may not name a machine (403). It is trusted for one repository (D80), and must not be able to close a server's findings. An API token can.
- Migration 00087 adds `application.hostname`; the schema version is 87.

**Not built.** An agent that scans hosts; a machine's address or cloud instance id as a second name; `type: image` and `type: url`.

**Not verified.** No report from a real host scan was uploaded: the tests use the SARIF and Semgrep fixtures with a host name.

**Tests.** `hostname_test.go`, `machine_flow_test.go` (both upload paths, refusals, the CI token), `TestMachineApplication_OnPostgreSQL`, `TestCLIUploadAboutAMachine`, and `applications_machine.test.tsx`.

## D208: the kind jobs start with the tests, not after them (2026-12-23)

**Measured** on run 51276397254: 46 minutes. `Tests - unit` took 28.7 of them, and the four kind jobs started only when it ended, at minute 30.

**Decision.**
- `Tests - unit`, `internal/ingest` and the fuzz targets are separate jobs, split into 3, 4 and 2 shards.
- The kind jobs (e2e, backup drill, air-gapped install, upgrade) need only the chart checks and the web bundle, which is all they use. They run beside the Go tests. The bundle has a job of its own, apart from the checks of the UI's source.
- No test waits for the lint job. The image build does.
- Publishing still waits for every job. It now also waits for the browser and Docker Compose jobs, which it did not before.

**Measured** on run 51286136194, before the split: inside `Tests - unit`, `internal/ingest` took 15.6 of 27.1 minutes, the fuzz targets 5.8 and the other packages 4.7. Each PostgreSQL shard spends about 2 minutes on the build cache and on compiling before its first test, so more shards gain less and less. Much of the rest was parsers compiled again for each report (D211).

**Why not more shards.** A free account runs 20 jobs at a time. This layout starts 21.

**Cost.** A commit whose lint or unit tests fail also runs the other jobs.

**Measured after** on run 51297393591: 13.7 minutes from the first job to the last, against 46. The longest jobs are the operator on kind (6 minutes), the backup drill and one PostgreSQL shard (5.5 each).

## D209: the API document is written from the Go code, and the UI is checked against it (G6, 2026-12-23)

**What was wrong.** `openapi.json` listed every route (D182), but 77 response schemas said only "an object", and those written by hand had 376 differences from what the handlers send (`sla_due` for `sla_due_date`, for one). The UI's own types were written by hand too, so nothing tied a screen to the server.

**Decision.**
- `hack/openapi-schemas` type-checks `internal/query`, `internal/auth` and `internal/ingest`, finds the handler of each route, and writes the schema of each 2xx JSON answer from the Go type it sends. CI runs it with `-check` and fails when the document is stale.
- An operation that documents JSON without a type the code shows is an error. So is a handler that encodes by itself instead of through `internal/httpjson` (D210).
- Request schemas stay written by hand. The generator marks what it writes with `x-schema-from` and touches nothing else.
- `web/src/api/schema.d.ts` is generated from the document (`openapi:types`), and CI fails when it differs.
- `types:check` compares the type of every API call in the UI with the schema of its operation. It fails when a screen reads a field that is never sent, takes for granted one that may be absent or null, or calls an operation that does not exist. `--all` lists the fields that the API sends and the UI has no type for.
- The UI keeps its own named types, because they carry the comments and the narrower unions the screens use. The check makes them as safe as generated ones.

**Found by it, and fixed.**
- `POST /api/v1/uploads*` on a server without the ingest gateway recorded a "completed" run for a file nobody had read, and accepted any digest. The three routes are now the gateway's own; without one they answer 503 and store nothing.
- `omitempty` does nothing on `uuid.UUID` and `time.Time`: a tenant-wide role was sent with `application_id` all zeros, and a run with a scan start in the year 1. These fields are now `omitzero`.
- The change details of an application read `occurrences[].scanner`; the field is `scanner_name`, so "Detected by" was empty when only occurrences were known.

**Not built.** Generated request schemas, and error (4xx) schemas.

**Tests.** `hack/openapi-schemas/main_test.go` over a small server in `testdata`, `TestQueryAPI_UploadsGoThroughTheGateway`, `TestQueryAPI_UploadsWithoutAGateway`, and the three checks in CI.

## D210: the API never sends null for a list or a map (2026-12-23)

**What was wrong.** A nil slice in Go is `null` in JSON. About 100 fields could be null where the UI reads `.length` or `.map` at once. Making the UI's types say so gave 296 places to guard.

**Decision.**
- Every JSON body of the API is written by `internal/httpjson`: a nil list is `[]` and a nil map is `{}`, at any depth. The value itself is not changed, because a cache or another request may hold it.
- A nil pointer is still `null`: there it means "no value". Bytes and types that write themselves are left alone.
- Pointers that are never nil (the finding in a finding's answer, for one) became values, so the document does not call them nullable.

**Cost.** About 10 µs for a row of a list on the development machine (2.1 ms against 0.4 ms for 200 rows).

**Why not the client.** Every other client of the API would need the same guards.

**Tests.** `internal/httpjson/httpjson_test.go`.

## D211: a parser is compiled once, not for every report (2026-12-23)

**Measured.** Compiling one WebAssembly parser takes 2.1 to 3.7 s of CPU on the development machine, and every report paid it. The hosts passed a wazero `CompilationCache`, but wazero drops the code when the last `CompiledModule` that uses it is closed, and each host closed its own at the end of each report.

**Decision.** `internal/wasmcache` keeps one reference to each of the last modules used: 16 parsers and 6 document readers. The second report of a format starts in about 0.1 s.

**Cost.** About 25 MB of memory for each parser in use, so at most about 550 MB with all 22 places full. The chart's limit is 4 GiB. A parser that is replaced leaves the cache when others push it out.

**Why not wazero's cache on disk.** It would survive a restart, but it is native code in a writable directory. The root file system of the container is read-only (docs/14), and the gain is one compile for each parser after a start.

**Effect on the tests.** The gateway and federation tests of `internal/ingest` went from 55 s to 12.6 s.

**Tests.** `internal/wasmcache/wasmcache_test.go`: which modules are held, use from many goroutines while code is dropped, and the time of the second report.

## D212: a tenant's identity provider vouches for its own people only (2026-12-23)

**What was wrong.** A person was stored under the issuer and the subject of the sign-in (D8), one row for all tenants. The issuer of a SAML sign-in is the provider's entity id, which is only what the provider's metadata says of itself. So a tenant could configure its own provider with the entity id of another tenant's provider, or of the server's, sign its own assertion for a person of that tenant, and get a session as that person. The tenant switch then led into the other tenant with that person's role. The same sign-in also replaced the person's address, which access bindings are matched by. A provider that took `rampart:local` as its entity id met the local administrators' rows in the same way.

An OIDC provider cannot claim another issuer, because the keys come from the issuer's own address. But a tenant's OIDC provider chooses which claim is the address, so it could change the address of a person it shares with another tenant.

**Decision.**
- A person who signs in through a tenant's own provider is stored under that tenant and the issuer. The row is that tenant's alone, whatever the provider claims.
- People of a server-wide provider (`ClusterIdentityProvider` or `auth.oidc`) are shared by the tenants, as before, and can switch between them. An administrator of the server chose that provider.
- The role that a person already holds in the provider's tenant comes along at their first sign-in after the update, once. A role in another tenant does not, and neither does a local administrator's.

**What changes for people.** Someone who belongs to two tenants through two tenants' own providers signs in to each one. To switch without signing in, the provider has to be a `ClusterIdentityProvider`.

**After the update.** A session made before it lasts until it expires (`auth.session.absoluteTimeout`). To end them all at once, replace the session key.

**Why not refuse an entity id that is already used.** Two tenants of one company may use the same provider, and the first tenant to claim an id would lock the others out.

**Tests.** `internal/auth/tenant_idp_test.go` runs the attack against another tenant's provider and against the server's; `TestTenantProviderPerson_OnPostgreSQL`. With the old key, all of them fail.

## D213: a role can be given to a group, by a resource (2026-12-23)

**What was wrong.** `rampart apply` turned an `AccessBinding` into rows and forgot the resource, so removing a subject from the file, or the file itself, left the role in place. The operator did not watch either kind, although the CRDs were installed. A binding of a group was accepted and never matched, because the groups of a sign-in were read for `requireGroup` and then dropped.

**Decision.**
- `AccessBinding` and `ClusterAccessBinding` are stored as resources, like the other policies. What they grant is worked out at each request and never copied into rows. An edit or a deletion takes effect at the next request, and there is nothing to clean up.
- The operator and `rampart apply` store them through the same code.
- The groups that the identity provider gives are kept with the session (at most 1,000, each up to 256 bytes). A binding of a group holds for the sessions of its members.
- `idp` on a subject means that this provider must have signed the person in. Without it, any provider that the tenant accepts will do.
- The name of a group is compared exactly; people and tokens without regard to case.
- An `AccessBinding` gives roles in the tenant of its namespace only. `ClusterAccessBinding` names tenants, or all of them.
- `admin` is given on the whole tenant only.
- What a resource grants is shown in the Access screen with the name of the resource, and cannot be removed there (409). The next reconcile would bring it back.

**How it behaves.**
- Groups are as old as the sign-in. Someone removed from a group keeps its roles until the session ends (`auth.session.absoluteTimeout`).
- When an edit is refused, the last valid spec stays in force (D41), and the resource says why.
- A role on an application that does not exist yet waits for it.
- Several bindings for one person add up: the highest role wins. (Since D234 what they allow is added up; between built-in roles that is the same.)

**One name, one binding.** The rows made in the UI are unique by name and place, whatever the kind of the subject. So a group could have replaced the binding of a person of the same name. The API now answers 409 instead.

**After the update.** The rows that an earlier `rampart apply` wrote for a subject are removed when a resource that names the subject is applied again. The rows of a resource that was deleted before the update have to be removed in the Access screen.

**Why not rows with an owner column.** Rows need a clean-up for every way a resource can change: a subject removed, an application renamed, a tenant added to `allTenants`. Each one that is missed leaves a role that nobody sees.

**Not built.**
- Groups do not apply to API tokens or to the CLI: they have no sign-in to take groups from.
- A binding raises the role of someone who is in the tenant. It does not let in someone who is not: the first role comes from `auth.oidc` in the server's configuration (its bindings, or the default role).
- `platform-admin` as a role. It is refused with a message. (`custom:<name>` was added by D234.)
- Whether the VEX statements of an upload decide findings, and whether it may create an application, is asked of the whole tenant and not of one application. A binding on the whole tenant counts since D234.
- D27 accepts a person named by address alone only when the tenant has exactly one provider with verified addresses. That is not enforced: name the provider in `idp` when there are several.

**Tests.** `internal/domain/access_binding_spec_test.go` (with a fuzz test), `internal/store/binding_resources_test.go` on PostgreSQL, `internal/operator`, `internal/config/apply`, and `access.test.tsx` for the screen.

## D214: a distribution package is matched in its own release, by its source package (2026-12-23)

**What was wrong.** The built-in matcher looked a component up by its package URL without the version and the qualifiers. For the packages of a Linux distribution that is wrong in two ways:
- OSV has an ecosystem for each release (`Debian:12`, `Alpine:v3.19`), and the same version is affected in one and not in another. A Debian 12 package was held to the ranges of every release. For `openssl 3.0.17-1~deb12u2`, OSV gives 51 advisories in Debian 12 and 96 in Debian 13.
- The advisories of Debian, Ubuntu and Alpine name the source package (`openssl`). An SBOM lists what is installed (`libssl3`). OSV gives nothing for `libssl3`, and neither did the matcher.

Only installations that read a distribution's ecosystem in the OSV feed were affected. The default is Go, npm, PyPI and Maven.

**Decision.**
- The release comes from the `distro` qualifier of the component's package URL, by number or code name. An advisory of another release is not considered.
- Debian, Ubuntu and Alpine packages are looked up by the source in the `upstream` qualifier, and compared with the source's version when it has its own. Red Hat, Rocky and AlmaLinux advisories name the installed package, so those are looked up by name. Wolfi and Chainguard have no releases and are looked up by both names.
- The `epoch` qualifier is part of the version when the version does not have it.
- A component without a release, or of a distribution the matcher does not know, is counted as not compared and is never matched by a guess. This holds in all three modes of version comparison.
- `Ubuntu:Pro` advisories are not used: they list fixes that only subscribers get. For Red Hat, only the main product (`enterprise_linux`) is used, because the others have builds of their own.

**After the update.** With a distribution's ecosystem on, the next analysis closes the findings that came from another release and opens those that the source name finds.

**Not built.**
- An SBOM whose package URLs do not name the source is looked up by the installed name only. Trivy writes the source as a CycloneDX property, which is not read yet, so for Debian, Ubuntu and Alpine an SBOM made by Syft finds more.
- SUSE, openSUSE, Mageia, openEuler, Azure Linux and other distributions that OSV has.

**Checked against.** OSV's records for openssl (api.osv.dev), and the code of Syft and Trivy that writes the package URLs, all on 2026-12-23.

**Tests.** `internal/analyzer/matcher/distro_test.go`.

**Also fixed.** The nightly query SLO never measured anything on 5 million findings: a multiplication in its seed left the range of an integer after 271,000 rows. The run on pull requests has 200,000 and passed. After that, the database container had too little shared memory for a parallel vacuum of 5 million rows.

## D215: a distribution's advisory is about the CVE it names (2026-12-23)

**What was wrong.** OSV's records for the distributions have no aliases. They name the vulnerability in `upstream`, which was not read. So a finding on a Debian package was called `DEBIAN-CVE-2025-15467`: it had no KEV entry, no EPSS score and no NVD score, and did not agree with the same CVE reported by another scanner. A Red Hat advisory about ten CVEs was one finding.

**Decision.**
- A record about one CVE takes the name of that CVE. Its own id becomes an alias.
- A record about several (RHSA, ALSA, USN) keeps its id and lists the CVEs. The matcher gives one finding for each, with the CVE's own text and score. The advisory's score is used for a CVE that has none.
- An alias still wins over `upstream`.
- What a distribution says of the vulnerability itself is a copy. It fills a description or a score that nobody else gave, under the source name `distribution`, and every other source replaces it.
- The matcher gives one finding for a package and a vulnerability. Two advisories, or the range and the version list of one, used to give two.

**Why not a row for each CVE of an advisory.** A Red Hat kernel advisory can name hundreds of CVEs and dozens of packages. Splitting when the matcher asks keeps the table at one row for a package and an advisory.

**After the update.** The OSV archives are read in full once. With a distribution's ecosystem on, the next analysis replaces the findings named after an advisory with findings named after the CVE. A decision made on the old ones does not carry over.

**Tests.** `internal/enrich/identify_test.go`, `internal/store/distribution_advisories_test.go` on PostgreSQL, `TestMatcher_OneFindingForAPackageAndAVulnerability`.

## D216: the matcher is compared with Grype, Trivy and osv-scanner on 20 real SBOMs (2026-12-23)

**Context.** docs/30 set a condition before the built-in matcher was trusted: it finds at least 98% of what two other scanners agree on, and every difference is explained. The comparison had never run (docs/56 P5). These three were chosen by the plan, after Dependency-Track was removed from the reference set; results are not compared with Dependency-Track here.

**How.** `matcher-corpus.yml` runs weekly and on a pull request that touches the matcher.
- 20 SBOMs of public images, kept in `internal/testdata/sbom-corpus`: Debian, Ubuntu, Alpine, Rocky, AlmaLinux and Red Hat, and Go, npm, PyPI, Maven, NuGet, Composer, RubyGems and Cargo applications.
- Grype, Trivy and osv-scanner read the same SBOMs, at pinned versions, with the advisories of the day.
- The matcher runs as in production: the shipped SBOM reader, the OSV feed's own code, PostgreSQL.
- A pair is a package and a CVE. Two scanners that agree make a pair that is expected. A pair that OSV has no record of is counted apart: the matcher cannot find it, whatever its code does.

**Result** (run 51344302938).

| | |
|---|---|
| Pairs that two scanners agree on | 4,634 |
| Found by the matcher | 4,302 (92.8%) |
| OSV has no record | 331 |
| Found, of those on record | 4,302 of 4,303 |

The workflow fails under 98% of what is on record.

**What it found, and is fixed.**
- *Rocky.* Its advisories name the source package in some records and the installed one in others. Both are looked up, and the source is read from the name of the `.src.rpm`.
- *Epochs.* The file name of a source RPM leaves the epoch out. When its version is the one compared, the epoch of the advisory is left out too.
- *NuGet.* A name has no case, and the advisories of one package write it in more than one way.
- *Kernel headers.* They are built from the kernel's source and hold none of its code. They made hundreds of findings on an image without a kernel. They are left out, as Grype does.
- *Ubuntu.* One notice covers several releases, and says in `cves_map` which of its CVEs concern each. That was not read, so 24.04 was reported for CVEs that the notice gives to 25.10 only. In OSV's archive of the day this was 16,114 of 722,803 pairs of a release and a CVE. Migration 00093 keeps the list with the release's row.
  - An empty map is not a statement: the notice of Shellshock has one for the very release that it fixes.
  - What the map leaves out is not lost. In a sample of 1,500 pairs, Ubuntu's own record of the CVE named the package and the release in 501, and the matcher reads that record too.

**What is left.**
- *Debian 11.* OSV's data starts at Debian 12. An image on Debian 11 shows only what the applications in it have. 305 of the 331 pairs without a record are here.
- *Rocky.* 26 pairs have no advisory of Rocky in OSV.
- *One pair is missed, and rightly:* a CVE of curl in Grafana starts at 8.5.0, and the image has 8.0.1. osv-scanner agrees.
- *An SBOM made by Trivy* gives the source package in a property and not in the package URL. For the same nginx image the matcher finds 202 pairs from Trivy's SBOM and 583 from Syft's. The reader has to learn the property.
- *Found by the matcher alone:* 43 pairs. OSV's own service, asked about each, confirms 42. The other is a CVE of Airflow whose two records in OSV disagree about the first version. Before the Ubuntu fix there were 122, and the fix removed 79 that were all wrong.

**Tests.** `internal/analyzer/matcher/distro_test.go`, `TestAffectedRowsKeepTheCVEsOfTheirRelease`, `TestDistributionAdvisories_OnPostgreSQL`, `hack/corpus/compare`, and the workflow itself.

## D218: `cve:` finds the ids first, and an index is checked as the role the server uses (2026-12-23)

**Context.** D197 gave `cve:` an index on `upper(vulnerability_id)`. At 200k findings the search still took 189 ms (p95) to return 10 rows (run 51309133107), so it still grew with the table. The plan, read as `rampart_app`, shows why:
- Under row-level security PostgreSQL lets a condition into an index only when its functions are leakproof. The `=` of `text` is; `upper()` and `LIKE` are not. Only `tenant_id` reached the index, and every finding of the tenant was read.
- The aliases were joined with `OR vulnerability_id IN (SELECT …)`, which no index can serve either.
- The test of D197 looked for the name of the index in the plan. The name was there, for `tenant_id` alone, and the test read the plan as a role that row-level security does not apply to.

**Decision.**
- The ids are found first, and the findings are then compared with a plain `vulnerability_id = ANY(…)`, which `idx_finding_tenant_vuln` serves. The ids are:
  - the id as typed, in capitals, and in GitHub's spelling (`GHSA-` and small letters), which is how ingestion stores CVE and GHSA ids;
  - every id in `vulnerability` that is equal without case;
  - their aliases, in both directions, as before.
- Migration 00089 adds `upper(id)` on `vulnerability`, which has no row-level security, and drops `idx_finding_tenant_vuln_upper`. The server's role could never use it, and each write to `finding` paid for it. Older code gives the same answers without it. Schema 89.
- A test of an index on a tenant's table reads the plan as `rampart_app`, and looks for the column in `Index Cond`, not for the name of the index.

**What changes for a user.** One case only: an id that is neither a CVE nor a GHSA, that no feed knows, and that a scanner wrote in unusual case, is now found only when it is typed in that same case. Before, any case found it.

**Not changed.** A prefix (`cve:CVE-2024-*`) still reads the tenant's findings: it matches many of them anyway.

**Tests.** `TestSearchFilters_OnPostgreSQL`: the answers, and the plan of the server's own query. With the old query the plan check fails.

## D220: every published image is checked from outside (2026-12-23)

**Context.** CI signs the image, attests its SBOM and its SLSA provenance, and nothing read them back. It was the last item of the security checklist without a test. A signature that nobody can verify looks the same in CI as one that everybody can.

**Decision.** After the image is published, the job "Verify the published image" runs `hack/verify-image.sh` with no login. It wants:
- a signature by this repository's `ci.yml`, at the ref that was built;
- a CycloneDX SBOM attested by the same workflow, with more than 50 components;
- SLSA provenance signed by the SLSA generator and not by our workflow, which names this repository and this commit;
- another signer to be refused by the same commands.

**Tried** on the image of commit `0edfea6`: it passes, with 172 components. Another commit, another repository, another ref, an unsigned image, and a tag in place of a digest are each refused.

**Not covered.** The Helm chart. Its own workflow (`helm-release.yml`) signs it at a release tag, and nothing reads that signature back yet.

## D219: a page of findings is read from an index, and the total stops at 10,000 (2026-12-23)

**Context.** The query SLO was measured on 5 million findings for the first time (`perf-slo.yml`, run 51307528451, a GitHub runner with 4 cores, through the API and as `rampart_app`). Most searches were over the budget, and one took 15 seconds. The plans gave three causes:
- PostgreSQL read every match and sorted it to give 50 rows. The indexes held the column of the filter and not the order of the page.
- The next page was found with `score < x OR (score = x AND id < y)`, which filters what was read. It does not move to a place in an index.
- The total counted every match, so it took as long as the page or longer.

**Decision.**
- Migration 00090 adds four indexes: by score, by application and score, by rule and score, and by first seen, each with the id last. Three older indexes that they cover are dropped. Schema 90.
- The place of a page is a row comparison, `(risk_score, id) < (x, y)`. It is leakproof, so row-level security lets it into the index (D218).
- The total is exact up to 10,000. After that it is 10,000 with `total_more: true`, and the screens say "More than 10,000". D28 already said this, and it was not built.
- An application that a search names by slug or name is looked up first, and the findings are compared with its id. With the name inside the query, the planner took every application for average. It read the list of all findings from the top and dropped what belonged to others, which for a small application is almost all of it.

**Measured**, p95 on 5 million findings (after: run 51319229040):

| Search | Before | After |
|---|---|---|
| Everything, by score | 331 ms | 7 ms |
| Open | 279 ms | 6 ms |
| Open and critical | 1.41 s | 72 ms |
| One application, open | 1.50 s | 14 ms |
| A small application (200 findings) | not measured | 6 ms |
| One rule | 11.96 s | 7 ms |
| One CVE | 15.29 s | 7 ms |
| Score of 900 or more, oldest first | 1.89 s | 7 ms |
| Open, critical and high, last seen first | 4.80 s | 2.79 s |
| Open, by severity | not measured | 5.52 s |
| Free text | 5.89 s | 4.30 s |

D28 asks for 500 ms. The run fails at 250 ms.

**The last three are reported and not held to the budget.**
- *Last seen.* Every import changes `last_seen` on every finding that it sees again. With an index on it, PostgreSQL would have to write a new entry in all the indexes of `finding` for each of those rows, where it can now leave them alone. The cost would be on every import, for an order that no screen offers. The API keeps it.
- *Severity.* The same order is available by score, which contains the severity. No screen offers this one either.
- *Free text* looks inside four columns of every finding. It needs another kind of index, which row-level security makes difficult: the operators of text search are not leakproof.

**What changes for a client.** `total` no longer exceeds 10,000. A client that needs all the matches follows `next_cursor` or uses the export.

**Tests.** `TestFindingListPagesAndTotal` on PostgreSQL: seven orders page by page against the whole list, the total at its limit and one over, the plans read as `rampart_app`, and applications by slug, by name, by shared name, negated, unknown and of another tenant.

## D217: three replicas on three nodes, and what a lost node costs (2026-12-23)

**Context.** `values-ha.yaml` sets three replicas and three database instances, and nothing had run it on more than one node. `hack/e2e/ha.sh` now does, on a kind cluster of three workers in three zones: it drains nodes as for maintenance, and stops the node of the database primary without warning, while a pod reads the API several times a second.

**What it found.**
- *The CloudNativePG operator has to be on two nodes.* It is what promotes another instance. Its chart runs one copy, and in the first run that copy was on the node that was lost: after 180 s there was still no primary, because Kubernetes moves a pod off a silent node only after five minutes. With two copies on two nodes another instance was the primary after 66 s.
- *The server closed its listener at the moment of the stop signal.* Kubernetes sends the signal and takes the pod out of the Service at the same time, so a request could still reach a closed port. No request failed for this in the test; the code allowed it.

**Decision.**
- `values-ha.yaml` says that the operator needs `replicaCount: 2` and a pod anti-affinity. It is installed apart from this chart, so the chart cannot set it.
- `server.drainDelay` (`RAMPART_SERVER_DRAIN_DELAY`): after the stop signal the server reports not ready and goes on answering for that time, and then finishes the open requests for up to 10 s. The chart sets 5 s, inside the default grace period of 30 s. The default of the binary is 0, so that stopping it by hand is immediate. More than 15 s is refused.
- The port of the API is open before the process says that it is ready (corrected 2026-12-31). It said so a moment earlier, so the first request to a new pod could be refused. A process that cannot open the port stops with the reason and is never ready.

**What to expect** (two runs, the last 51314853617).

| Event | Failed requests | Longest gap |
|---|---|---|
| A node without the primary is drained | none | – |
| The primary's node is drained | a few (2 of 136) | 3 to 5 s: PostgreSQL stops and another instance is promoted |
| The primary's node is lost without warning | those of the outage | 74 to 76 s, of which 40 s pass before Kubernetes calls the node lost |

Nothing that was written was lost in either case. The test accepts up to 30 s and 180 s.

**Limits.**
- The bundled object store (SeaweedFS) has one replica. While its node is down, uploads and stored reports are not available. A production installation uses an S3 service (`seaweedfs.enabled: false`, `objectStorage`).
- Database replication is asynchronous, CloudNativePG's default. A primary that is lost can lose the writes of the last moment. The test does not write at that moment.

**Tests.** `hack/e2e/ha.sh` in `.github/workflows/ha.yml` (weekly, and on a pull request that touches the chart or the shutdown), `TestRunnerAnswersWhileItDrains`, `TestServerDrainDelay`.

## D221: a day also keeps the direct and vulnerable components and those of each licence group (docs/54 W8, 2026-12-23)

**Context.** D201 kept two counts of components, all and outdated. The plan also asked for direct, vulnerable and per licence group, and for a chart on the application page.

**Decision.**
- Migration 00091 adds the three to `tenant_snapshot`. They are empty for a day that was counted before them. The API gives `null` and the screen says "not counted", because zero would be a number that nobody counted. Schema 91.
- The numbers are those of the inventory. A component is vulnerable when the inventory shows a vulnerability for it on that asset and track. Its licence groups are read from the raw licences (D158).
- Every licence group in force that day is kept, also with zero components. A component can be in several groups, so the groups do not add up to the total.
- **A licence finding or a policy finding on a package is not a vulnerability of it.** The inventory and the dependency graph counted every open finding on a package, so a component that broke a licence policy (D202) was shown with "1 CVE". Both now leave out the categories `license` and `supply_chain`, and so does the count of the day.
- The application page shows four small charts, each with its own scale: all, with a vulnerability, outdated, direct. They are drawn in ink. Colour means risk in this UI (D93), and these are amounts. The licence groups are a list with the change since the first counted day.
- The chart reads `GET /api/v1/snapshots?application_id=`. The plan proposed an endpoint of its own; the rows are the same.
- `limit` on that endpoint was ignored and 90 rows were always given. It is now the number of days up to today, from 1 to 365.

**Not built.** Counts per track, which the plan proposed: the rows are per application (D201).

**Tests.** `TestSnapshotComponentCounts_OnPostgreSQL` holds the counts against the inventory and the graph, with two versions of a package, a fixed finding, a finding of another track, and a licence and a policy finding. `TestParityAPI` has the limits, and `components_trend.test.tsx` the chart: a day without the count, a day without a row, the keyboard, and accessibility.

## D222: the age of a component is the age of the version that is installed (docs/54 W3, 2026-12-23)

**Context.** D175 stores the latest version and its date. The age of what is installed was missing, and component policies (D202) could not ask for it. Dependency-Track compares the `published` date of its repository record, which is kept per package and not per version, so its age is most likely that of the latest version (docs/53 §10).

**Decision.**
- The age is that of the installed version. A component that has not been updated for four years is old, also when its project released something yesterday.
- The registries that a tenant declares are asked, with the rules of D175: the order, the credentials, the rate limit, and an internal package only of internal registries. The sweep asks about at most 200 versions per tenant per round, apart from its 200 packages.
- Where the date comes from:

| Ecosystem | Request | Field |
|---|---|---|
| npm | `/<name>` | `time`, for all the versions in one answer |
| PyPI | `/pypi/<name>/<version>/json` | the earliest upload of its files |
| Maven | `HEAD` of the POM | `Last-Modified` |
| Go | `/@v/<version>.info` | `Time`, which is the time of the commit |
| Cargo | `/api/v1/crates/<name>/<version>` | `created_at` |
| NuGet | the registration leaf, found through the service index | `published`; the year 1900 means unlisted and is not used |
| RubyGems | `/api/v2/rubygems/<name>/versions/<version>.json` | `version_created_at` |

- The dates are in `package_version_published`, per tenant and under row-level security (migration 00092, schema 92). A date is asked for once, because it does not change. A version without one is asked about again when the cache expires, and after an hour when the request failed.
- The inventory shows the age under the version, and nothing when it is not known. The API has `published_at`.
- A component policy has `component.ageDays`, in whole days. It is `-1` when unknown, so "older than" is never true of an unknown age. A condition for versions that are too new has to say `component.ageDays >= 0` as well. docs/04 has both.

**Limits.**
- npm gives dates only in its full document, which is 11 MB for `@types/node`. The limit of an answer is 16 MB. A larger one is recorded as an error.
- A NuGet registry that is declared by its flat container, and not by its service index, has no dates.
- Go's standard library and packages of a Linux distribution have no age: no registry here has them.
- The rows of versions that are no longer installed are kept, as those of `package_latest` are.

**Checked against.** The seven public registries, asked on 2026-12-23 for a known version each. The answers are the test data.

**Tests.** `published_test.go`, `sweep_test.go`, `TestVersionsPublished_OnPostgreSQL`, `TestPolicy_ReadsTheTenantsFacts`, `inventory.test.tsx`.

**Not verified.** A private registry (Nexus, Artifactory). They may not serve every one of these addresses; the version then has no age.

## D223: the parsers share five files with the server, and CI compares them (2026-12-23)

**Context.** The two parser repositories carried copies of `internal/domain` and `internal/normalize`, the finding key among them (docs/34 F32). They had drifted: `application_spec.go` by 193 lines, `entities.go` by about 80. docs/34 asked for one shared module and a golden test of the finding key in each repository.

**What was found.** Almost nothing in the copies had a user.
- The server computes the finding key itself, from what a parser emits. The parsers' copy was called by tests only, which asked that the key was not empty. A golden test would have guarded code that never runs.
- The SBOM readers use one function, `CanonicalPURL`.

**Decision.**
- The copies without a user are deleted: about 1,400 lines in `parsers` and 3,400 in `sbom-parsers`.
- What a parser is given and what it emits is one file, `internal/domain/contract.go`. The parsers have the same file, and `enums.go`, `id.go`, `location.go` and `normalize.go`. The SBOM readers have `normalize.go` only.
- `hack/parser-contract.sh` compares them, apart from the import path. It runs wherever CI builds the parser modules. It also refuses a file in those packages that it does not compare, so a new copy cannot come in unseen.

**Why not a module that all three import.** The server would depend on a parser repository, or a fourth repository would be needed, with a release for every new field. For five files that seldom change, a comparison gives the same guarantee.

**To change the contract:** change it here and in `parsers`, then move the pins in `.github/parser-modules.env`. CI refuses one without the other.

**Tests.** `hack/parsercontract`: the script accepts the copies as they are. It refuses a field less, a changed function in `sbom-parsers`, a missing file, a new file and a new package. `TestRawFindingReadsWhatPublishedParsersWrite` holds the JSON names, which the parsers already published depend on.

## D224: every setting of `ingestionPolicy` is applied or refused (2026-12-23)

**Context.** The review of D13 and D22 against the code found that a `ScanSource` accepted seven settings that nothing read: `minimumSeverity`, `closeOldFindings`, `closeScope`, `doNotReactivate`, `fieldMerge`, `maxReportBytes` and `acceptedFormats`. A source with `closeOldFindings: false` closed findings all the same. The merge had the options, and the processor never set them.

A second error was in what did work. A token with `min_sev` had its records dropped before the merge. The scanner still reported them, and the close step saw them as gone, so findings that exist were marked as fixed.

**Decision.**

| Setting | Effect |
|---|---|
| `minimumSeverity` | A record below it creates no finding and reopens none. A finding that exists is refreshed, so it is not closed (D13). The stricter of the source's value and the token's `min_sev` applies (D22). A severity the scanner does not state counts as below every minimum |
| `closeOldFindings: false` | What is no longer reported stays open, with `detection` `absent` and one event. The mass-close guard has nothing to hold |
| `doNotReactivate: true` | A fixed finding that is reported again stays fixed |
| `fieldMerge: keep` | The stored title, description and severity stay |
| `maxReportBytes` | Lowers `ingest.maxReportBytes` for the source. It cannot raise it |
| `acceptedFormats` | The names of `Parser` resources; `sbom-` may be left out. Empty allows any |
| `closeScope` | `asset` only. `application` is refused |

- Size and format are refused before an asset or a run exists. A report whose format was left to detection is refused by the worker, with `format_not_accepted`.
- A value that is not in the table is refused by the CRD, by the operator (`Ready=False`, `InvalidPolicy`) and by `rampart apply`. `rampart apply` also ignored a `ScanSource` or `Tenant` spec it could not read; it now says so.
- A policy that cannot be read stops the run, which is tried again. The defaults close findings, so they are not a safe stand-in.
- A finding that one tool's source left open is not closed by another tool's report on the same asset.

**Why `closeScope: application` is refused and not built.** A run describes one asset. Closing over the application would close, at each upload, all that the source reported for the other assets: two images of one application would close each other's findings in turn. DefectDojo's product scope has the same effect.

**When upgrading.** A `ScanSource` that has one of these settings starts to follow it. One with `closeScope: application` becomes `Ready=False` and keeps its last valid policy.

**Not changed.** `no_close` on a token still skips the whole close step, so `detection` does not change either.

**Tests.** `internal/domain/ingestion_policy_test.go`, `internal/ingest/ingestion_policy_test.go`, `internal/store/ingestion_policy_test.go` on PostgreSQL, and the apply and operator tests.

## D225: what a pull request is compared with (2026-12-23)

**Context.** An ephemeral run was always compared with the track `main` on its own asset. D10 promised `mapping.baselineTrack`, and nothing set it. Two common cases were therefore wrong, and the CI gate called every old finding new:
- a repository whose branch is `master` or `develop`;
- an application of type `repo`. Its findings are on the asset `repository@branch` (D173), and a pull request is filed on the asset of the repository, which has none.

**Decision.** The baseline is the first of these that applies:
1. The branch of the run's application, on the run's asset.
2. The application of type `repo` that names the repository: its branch, on its own asset. Between several, `main` comes first, then `master`, then `default`, then the smallest slug.
3. On the run's asset, the branches that `trackedRefs` names exactly, `main` first; or `main`, `master`, `default` when it names none. The first that ever had a finding is used.

- A finding that is below the minimum severity is not a result of the run, and the baseline's is not counted as fixed.
- A clean baseline is still the baseline. "Ever had a finding" counts fixed ones, so a clean `main` is not passed over for another branch, which could hide what is new.

**Not built.** The branch a pull request is for. The upload does not say it, so a pull request for `lts` in a repository with applications for `main` and `lts` is compared with `main`. It needs a new field in the upload context, which the parsers share (D223).

**Tests.** `TestBaseline_*` in `internal/ingest` and `internal/store`.

## D226: a report without findings says which tool it is from (2026-12-23)

**Context.** Findings are closed per tool (D13). The server read the tool from the findings, so a report without any had none, and the parser's name was used instead. For four parsers that is not the family of their findings: `sarif` (`semgrep`, `codeql`, …), `gitlab` (`gitlab-sast`, …), `dependencycheck` (`dependency-check`) and `kubebench` (`kube-bench`). The clean report closed nothing, and the last finding of the tool stayed open after it was fixed. A client could name the tool with `scanner`, on the direct path only.

On a pull request the parser's id (`cluster:trivy`) was used, which no finding carries, so a clean pull request counted nothing as fixed for any parser.

**Decision.**
- `ParseContext.Scanner` receives the family of each tool whose results a report holds, also when there are none. A module is asked for it with `RAMPART_SCANNERS=1` and answers with a line `{"__scanner": "semgrep"}`. An older module does not answer, and an older server does not ask, so either can be upgraded first.
- Each tool that is named is a scope of the run. In a report of two tools, the clean one closes its findings too.
- A tool is not named when its scan failed (`executionSuccessful: false` in SARIF, `scan.status: failure` in GitLab), or when the report has no list of results. SARIF 2.1.0 (3.14.23) keeps an empty list for "the tool looked and found nothing".
- `POST /ingest/v1/uploads` takes `scanner`, as the direct path does. What the client says comes first.
- A report that names nobody keeps the parser's name as its scope.
- A kube-bench report that is cut short fails. It was read as a clean one, which would now close everything.

**Rejected.** Using the tool that the source reported before. The first report of a new tool can be clean, and it would have closed the findings of the other tool.

**Tests.** `wasm/scanner_test.go` in the `parsers` repository runs the four parsers, and checks the name against the family of the findings of every sample report. `internal/ingest/named_scanner_test.go` has the scopes. `internal/store/clean_report_test.go` sends real reports of the four tools through both paths on PostgreSQL.

## D227: every setting of an identity provider is applied or refused (2026-12-23)

**Context.** The review of D27 and D64 found settings of `IdentityProvider` and `ClusterIdentityProvider` that were accepted, stored and read by nothing:
- `login.allowedDomains` and `login.requireGroup`. docs/14 says they restrict who may log in at all. Everyone the provider vouched for was let in.
- `provisioning.jit`, `groupFilter` and `stripGroupPrefix`, all of `session`, and `oidc.acrValues`, `claims.email`, `claims.name` and `pkce`.
- `oidc.requireEmailVerified` was off when absent. docs/14 says verified unless disabled.

`login.emailDomains` was applied, and nobody could approve a domain: the API server pruned `status.domains`, which the CRD did not have, and no command or route called `ApproveDomainClaim`. A provider with that setting refused everyone.

On the sign-in page, a SAML provider had no button. A tenant's own provider was never listed, because the page did not say which tenant it was for. A single provider from a resource was asked for as `default` and answered 404.

Changing tenant made a session with a new 24 hours, so a session could go on without end.

**Decision.**
- Each setting works as the table in docs/14 section 3 says, for OIDC and SAML, in the one function both end in. What cannot be applied makes the resource not Ready. This is the rule of D224.
- A refused person sees why: `domain_not_allowed`, `domain_unverified`, `group_required` or `acr_not_met`.
- `requireGroup` is checked on the names the provider sends, before the filter and the prefix. A filter that cannot be read keeps no group.
- The timeouts of a provider only shorten those of the server. A tenant writes its provider, and must not weaken the platform's limit. The idle timeout is kept with the session (`session.idle_timeout_seconds`, migration 00094).
- A changed tenant keeps the end and the idle timeout of the session.
- `acr_values` is a wish that a provider may ignore (OpenID Connect Core 1.0, section 3.1.2.1), so the `acr` of the ID token is checked.
- `status.domains` is in the CRD, and a platform admin approves there. The tenant can write the resource and not its status, which is the separation D27 asks for. What the status says about a domain wins over the store, so an approval can be withdrawn. `rampart admin approve-domain` is for an installation without the operator.
- A `ClusterIdentityProvider` is written by the platform admin, so its domains need no approval. `emailDomains` restricts it too, which it did not before.
- `revalidateInterval` is refused, because re-validation is not built (D32).

**Rejected.** Reading `requireEmailVerified` as off when absent, to change nothing for those who have it that way. An address nobody verified decides roles (`auth.oidc.bindings`) and now the domain check.

**When you upgrade.** A provider that worked may now refuse people, because its settings count. Before the upgrade, check `allowedDomains`, `requireGroup` and `jit`. Set `requireEmailVerified: false` for a provider that does not send `email_verified`. Remove `revalidateInterval`.

**Not built.** Finding the provider from the email address (docs/14 section 4). Sessions made before the upgrade keep the limits of the server until they end.

**Tests.** `internal/domain/identity_provider_signin_test.go` has each setting and each refusal. `internal/auth/idp_settings_test.go` signs in through a test provider with each setting, for OIDC and SAML, and changes tenant. `TestApprovingADomainInTheStatus` approves and withdraws a domain on a real API server. The session limit and the approval are tested on PostgreSQL, and the sign-in page in `web/src/app/app.test.tsx`.

## D228: automation policies, a condition on a finding and what to do (2026-12-23)

**Context.** docs/06 section 5 designs a policy engine, and nothing of it was built except one fixed rule. People decided the same thing about the same kind of finding again and again.

**Decision.**
- `AutomationPolicy` belongs to a tenant and `ClusterAutomationPolicy` to every tenant. One policy has one CEL condition over `finding` and `app`, as D202 has for components. It is compiled when it is applied, against a declared type, so a misspelt field is refused with its name.
- `simulate` is the default. It records what the policy would do and changes nothing. DefectDojo Pro has the same idea.
- Policies run in the transaction that merges a scan, after the findings are stored. They write a change the way a person's decision is written: the same rules (D18, D38), the same events, and the next version of the finding. The actor is `policy:<namespace>/<name>` or `policy:cluster:<name>`.
- A policy acts once on a finding. Otherwise the next scan would overrule a person who undid it.
- What stands is not replaced. A finding that is already decided, or whose severity is already overridden, refuses another decision or severity from a policy. It does not matter whether a person or an earlier policy made it. The refusal is recorded with its reason.
- `risk_accepted` cannot be set. It needs an owner and an expiry (docs/01 C5), which exceptions will bring. `fixed` is what a scan says, and `duplicate` needs the other finding.
- The gate of a pull request follows the enforced policies, although its findings are not stored. The answer is then the same before and after the merge. A finding that a policy decided is not new, and one whose severity a policy set is judged by it.
- `automation_match` (migration 00095) keeps the last result of each policy on each finding. Deleting a policy deletes its results, so one made again under that name starts afresh.

**Rejected.**
- Running policies afterwards in a job. The gate could then answer before they ran.
- Applying a new policy to every stored finding at once. One mistake in a condition would decide a whole inventory. A policy acts on what scans report from then on.

**Fixed on the way.** When a scanner changed a finding whose severity a person had overridden, the score was computed from the scanner's severity, although the finding kept the override. The merge now keeps the override in the score too.

**Known limits.**
- An edited policy does not act again on the findings it already acted on.
- CODEOWNERS are matched after the merge (D186), so `finding.codeowners` is empty on a new finding. It is known from the first `finding.updated`.
- In a pull request `finding.created` is the only trigger.
- Webhooks, notifications, `failGate`, tickets, schedules and the other triggers of docs/06 are not built. D230 adds what was worth it.

**Tests.** `internal/automation` has the conditions, the order and each outcome. `internal/store/automation_test.go` uploads reports to the real pipeline on PostgreSQL: decide, simulate then enforce, the last word of a person, the override, the gate of a pull request, two tenants, and the API. The operator and `rampart apply` have a test each, the kind test applies a good policy and a misspelt one, and the screen is in `web/src/routes/policies/AutomationPolicies.test.tsx`.

## D229: no special source for a tool that writes a standard report, and no DefectDojo migration (2026-12-23)

**Context.** Phase 5 planned scheduled pulls from the APIs of SonarQube, Snyk, GitHub Code Scanning and GitLab, plugins for more sources, and SDKs. It also planned an API that answers like DefectDojo's, and a tool that moves its data.

**Decision.** The owner dropped both. A tool's report is uploaded from CI in a format Rampart reads, and Rampart keeps no code for one vendor's API:
- **Snyk** writes SARIF, and its own JSON has a parser.
- **GitHub Code Scanning** gives an analysis as SARIF 2.1.0 when `GET /repos/{owner}/{repo}/code-scanning/analyses/{analysis_id}` is asked for `application/sarif+json` (docs.github.com, REST API endpoints for code scanning).
- **GitLab** writes its security report schemas, which have a parser (D98).

- **SonarQube** documents the import of SARIF, and no export was found in its documentation. The owner asked for a parser instead of a source. `sonarqube` in the parsers repository (parsers #3, chart 0.3.0) reads the pages of its issues and hotspots searches. CI downloads and uploads them. That repository's README says how and lists the limits.

**Still true.** Generic JSON keeps reading the files of DefectDojo's Generic Findings Import.

## D230: an automation policy tells people, fails the gate and acts on a missed deadline (2026-12-23)

**Context.** The policies of D228 change findings. docs/06 also lists notifications, a gate, webhooks, tickets, schedules and more triggers.

**Decision.**
- `notify` writes one message for each policy and scan, not one for each finding. It names the five most severe and counts the rest. The message is always in Rampart. Named connectors send it whatever their routing says, because naming one is a choice. Without names, the routing decides, with the event `automation_policy`.
- A match that people are to be told about is marked in the transaction that records it. The message is written in the transaction that takes the mark. A crash therefore neither loses nor repeats it. What a run that never finished left behind for an hour is told about by the next run.
- A policy that names a connector the tenant does not have, or one that sends no messages, is refused with that reason and does none of its actions. An owner who is not a member is treated the same way (D228).
- `failGate` blocks a finding that is new in the build, whatever its severity. The reason is stored with the results of the run, so the gate reads it and decides nothing itself. It is judged each time the finding is new, also when the policy acted on it before, because it changes nothing on the finding. With a `setState` that decides the finding it is refused, since a decided finding does not fail the gate.
- `finding.reopened` is a fixed finding that a scan reports again. It is an update too, so a policy with `finding.updated` still sees it.
- `finding.sla_breached` runs in the sweep that marks missed deadlines. The mark, the timeline and what the policies do are one transaction. A sweep that fails is done again by the next one.

**Rejected.**
- `callWebhook`: `notify` to a webhook connector does it, with the signature, the retries and the address checks that exist (D69, D97).
- Tickets from a policy: the ticket rule has its own reservation and retries (D29, D70), and a second way to ask for one would bypass them.
- `schedule`, and running a new policy on every stored finding: one mistake in a condition would decide a whole inventory (D228).
- `gate.evaluated` and `ingest.completed` as triggers: they look at a list of findings, and a condition here looks at one. `failGate` and the single message for a scan cover what they were for.

**Fixed on the way.**
- The gate of a pull request counted a finding as new when it was decided and had disappeared from the baseline. After the merge the decision stands and the same finding is not new. The pull request now says the same.
- The mark of a missed deadline and its line in the timeline were two transactions, so a crash between them lost the line.
- `values-parsers-v1.yaml` and `values-parsers-v1-init.yaml` pinned the parser images of 2026-11-19, without the fixes since (D223, D226). They pin those of today.

**Known limits.**
- A finding that several policies block shows the first policy only.
- The message to a connector is queued after the transaction. A crash at that moment leaves it in Rampart and does not send it.
- The parser images are built for amd64 only.

**Tests.** `internal/automation/actions_test.go` has the refusals and each case of the two actions. `internal/store/automation_actions_test.go` runs them on PostgreSQL: one message for a scan, a connector that cannot send, what a failed run left, the gate of a branch and of a pull request, a reopened finding, a deadline that passes once, and a sweep that fails. `internal/connectors/delivery_queue_test.go` has the routing.

## D231: an exception accepts a risk for all that matches a condition, until a date (2026-12-23)

**Context.** docs/01 E7 and docs/04 plan an `Exception` resource. A risk acceptance (D39) names findings one by one, so a new finding of the same kind needs a new request. An automation policy (D228) decides by a condition, but its decision has no end, and it may not accept a risk.

**Decision.**
- An `Exception` has a condition, a justification, an owner and an end. The condition is the one of an automation policy, with the same fields and the same limit on its cost.
- It leads to a risk acceptance, the same row that a person's request makes. Approval, expiry, the paused deadline, the reminders before the end, proof files and the Workflow page are therefore the same code and not a second set of rules.
- It only accepts a risk. docs/04 planned `decision: not_affected` too. That says that the vulnerability cannot be used here, which does not stop being true on a date, and an automation policy already does it.
- It is namespaced only. Whoever runs the platform does not accept a risk in the name of a tenant.
- The owner counts as the one who asks. Nobody can say who applied a resource through GitOps, and the owner is the person who gains from it. They must be a member of the tenant and cannot approve it, however their e-mail is written.
- Deciding on it needs the maintainer role on the whole tenant. A maintainer of one application may decide on a person's request for the findings of that application, but an exception also takes findings that are still to come, in any application. For the same reason an exception that names no finding yet is not open to everyone.
- One limit, `maxFindings`, guards against a condition that says more than was meant. Above it at the start, nothing is accepted. It is 100 unless the resource says otherwise, as for a request of a person, and at most 1000, because one request has to stay something an approver can look at.
- A decision holds for what the exception says, known by a hash of the spec with its defaults. A changed spec is a new request. Findings that still match pass to the new acceptance in the same transaction, so that they do not come back to the queue when nothing has to be approved.
- A person has the last word. A finding that someone took out is not accepted again, and a revoked or rejected exception is not asked for again until it changes.
- A finding that no longer matches is released. The condition reads a finding as it was before it was accepted, or a condition on the state would release each finding it accepted.
- The scan accepts and releases in the transaction of the merge, before the automation policies, so a ticket is not asked for and no policy decides what is accepted. A loop does the rest every 30 seconds for changed resources, and compares all the findings every 15 minutes for what changes without a scan, such as the age of a finding.
- A scan holds the acceptance with a shared lock while it adds to it. Whoever revokes or ends it waits, and reads its findings again after that. Without this, a finding could stay accepted under an acceptance that had ended.

**Rejected.**
- A new decision table for exceptions: it would need its own approval, expiry, reminders and screen.
- Checking the condition when a finding is read: the state, the deadline and the gate would have to be computed in each query, and the timeline would not show who accepted what.
- A request for each finding that matches: an approver would click through the same reason many times.

**Search.** `acceptance:<id>` finds the findings that an acceptance names. Before, an approver saw only how many there were.

**Known limits.**
- An exception that is edited while it waits for approval is a new request, and the old one stays in the list as revoked.
- At the limit, which of the matching findings are accepted follows the order in which they came.

**Tests.** `internal/exception` has the refusals, the hash and the choice between exceptions. `internal/store/exceptions_test.go` runs on PostgreSQL: what is there and what comes, the gate of a pull request, approval and who may give it, rejection, what stands in the way, the limit, a change, a deletion, a person's decision, a finding that got worse, the end, other decisions, and a revocation during a scan. `internal/operator/exception_test.go` has each status. `hack/e2e/kind.sh` runs the resource, the operator and the server together.

## D232: a severity that moves alone changes the finding (2026-12-23)

**Context.** A scan changes a stored finding when the hash of its content differs: the title, the description, the severity in the words of the tool, the CVSS vector and the file (D13). A SARIF rule has its score in `security-severity`, which is none of these. When a tool raised the score of a rule from 3.0 to 9.5 and changed nothing else, the finding stayed low, with the old deadline. A test of D231 found it.

**Decision.** The merge also compares the severity. A severity that a person or a policy set stays (D59, D228), and so does every value when the source is set to keep them (`fieldMerge: keep`, D224).

**Rejected.** Adding the severity to the hash: each stored finding would then differ from its next report, and the first scan after an upgrade would write a change for every finding there is.

**Tests.** `TestRescan_ASeverityThatMovedAlone`: up, unchanged, down, and one that a person set.

## D233: the quotas of a tenant, `Tenant.spec.quotas` (2026-12-23)

docs/04 promised `quotas` on the `Tenant` resource and D79 wrote down the rule they would follow. The field was not read: every tenant had the platform's limits, so one busy tenant could only be held back by lowering the limit of all.

- **Two limits:** `maxIngestsPerHour` lowers `limits.ingestPerHour`, and `maxReportBytes` lowers `ingest.maxReportBytes`.
- **They only lower** (Ours; the rule of D79 and D224). A number above the platform's has no effect and is not an error, because the platform's limit may change later. The smallest of platform, tenant, scan source and token wins.
- **A `ReportIngest` counts too.** It hands over a report without an HTTP request, so the middleware never saw it and a tenant could pass its limit by writing resources. It is now held to the same counter, the platform's limit included. The run that starts is counted; a refusal is not, or the hour would look busier with every round of the loop.
- **Such a refusal is not final.** The status says `QuotaExceeded` with the reason, and the resource starts by itself when the next hour begins or the quota is raised. A report over the **platform's** size keeps its own reason, `ReportTooLarge`, and stays refused until the resource changes (D177).
- **A mistake keeps the previous limits.** Zero or a negative number is refused, by the CRD and again by the operator (`Ready=False`, `InvalidQuotas`). It never means "no limit".
- **When the quotas cannot be read, the platform's limits apply**, as when the counter cannot be reached (D73): a limit is there to share the platform, and must not stop reports from arriving.
- **On the screen.** `GET /api/v1/limits` (any member) and Administration, "Upload limits": how much of the hour is used, the largest report, and for each limit whether it is the tenant's or the platform's. They are changed in the files only.
- **Not built:** `quotas.retention` and `features`, which the example in docs/04 also showed. Retention gets its own resource (`RetentionPolicy`). The example shows only what is read.
- **Stored** in `tenant.quotas`, a column that has been there since the first migration, so there is no migration.
- **Tested:** the order of the limits (`TestTenantQuota_TheSmallestLimitWins`), sizes on both upload paths with nothing left behind (`TestTenantQuotas_TheSizeOfAReport`), the resource that starts later (`TestReportIngest_TheTenantsQuotas`), storage and roles (`TestTenantQuotas_OnPostgreSQL`), the API (`TestLimitsAPI`), the operator, `rampart apply` and the screen.

## D234: roles of a tenant's own, and permissions behind every role (2026-12-23)

**Context.** docs/01 (H3) plans custom roles, and D213 refused `custom:<name>` until they were built. Every check compared ranks ("maintainer or higher"), so an auditor who reads the audit log had to be an administrator.

**Decision.**
- **A check asks for a permission, not for a role.** There are 18, named `<what>.<act>` (docs/07 section 2). The five built-in roles are sets of them and allow what they allowed before. This is the model of [NIST RBAC](https://csrc.nist.gov/projects/role-based-access-control) and of Kubernetes, GitLab and Dependency-Track (Convention).
- **`CustomRole` is a resource of the tenant's namespace:** a built-in role it `extends`, and the `permissions` added to it. A binding names it `custom:<name>`, from an `AccessBinding` or from the Access screen.
- **It only adds** (Ours; the rule of D48). There is no list of what to take away, so what somebody holds is the sum of their bindings and no order has to be known.
- **Two permissions cannot be granted:** `read`, which every member has, and `administer`, which gives roles on the whole tenant. A role with it could make itself an administrator.
- **Nobody hands out more than they hold.** Whoever gives a role, replaces one or takes one away must hold everything in it, in that place. Before, managing access and being an owner were the same thing; now a role can have `access.manage` alone, and without this rule its holder would make themselves an owner. Kubernetes has the same rule for its roles (Convention).
- **A permission about the whole tenant gives nothing on one application.** The screen says so beside it.
- **A role that cannot be told gives nothing.** When the role is not there, or two namespaces of the tenant have one of that name, the binding gives nothing. Its status says why (`RoleNotFound`), and so does the Access screen.
- **Worked out at each request**, as in D213. An edit or a deletion holds at once, and a refused edit leaves the last valid role in force (D41).
- **`ClusterAccessBinding` takes built-in roles only:** the same name would be another role in each tenant.
- **A CI token is never widened** (D80), whatever a binding says.

**What changes for existing roles.**
- An upload is accepted from someone whose role on **one application** has `reports.upload`, for that application. The screen offered it and the server refused it, because the server looked at the role on the tenant only. The application is checked once it is known, so a repository that belongs to another application is refused, and a refused upload leaves nothing behind.
- `admin` on the whole tenant can be given in the Access screen. The API accepted it and the table refused it, so the answer was a 500.
- An owner of one application can no longer take a role away that is more than their own.

**On the screen.** Administration, "Roles": each role, what it adds to the one under it, where it comes from and what is wrong with it. Nothing is edited there. The Access form offers only the roles the caller may give in the chosen place. Every button in the application asks for the permission that the server will ask for; `GET /api/v1/me/access` names them for each place.

**Rejected.**
- *A list of verbs and resource types, as in Kubernetes.* It can say things no endpoint checks, and a role that says nothing looks like one that works.
- *Changing the built-in roles by a file.* A name would then mean something else in each tenant, and the documentation could not say what an owner is.
- *Reading per application.* It is a change to every list and not to the roles. It comes before v1.0 as its own step.

**After the update.** Migration 98 widens two checks of the database. During a rolling update a server of the old version gives nothing for a role `custom:<name>`.

**Tests.** `permission_test.go` and `custom_role_crd_test.go` (the resource offers what the server grants), `custom_roles_test.go` on PostgreSQL (by resource, by the API, two tenants, two roles of one name, giving more than one holds, uploads on both paths), `roles.test.tsx`, and the cluster test. `web/src/test/roles.json` is written by a Go test from the server's own list, so the tests of the screen cannot use a permission that does not exist.

## D235: the identity provider manages people and groups, SCIM 2.0 (2026-12-23)

**Context.** docs/01 (H4) and docs/14 section 6 plan SCIM. Until now somebody who left the company kept their session for up to a day and stayed a member for good, and a change of a group counted from the next sign-in only.

**Decision.**
- **`provisioning.scim.tokenSecretRef` on `IdentityProvider` and `ClusterIdentityProvider`**, and nothing else to set. The operator seals the token with the provider's other secrets (D198) and refuses one under 32 characters: whoever has it can let people in and lock them out.
- **The address names the tenant and the provider:** `/scim/v2/<tenant>/<provider>`. docs/14 had one address and one token for a tenant. A tenant can have two providers, and each has to see only what it sent: the standard makes the server answer "taken" for a user name that another one uses. An unknown tenant, an unknown provider, one without `scim` and a wrong token get the same answer.
- **Sent is not signed in.** What the provider sends is stored as it is and gives a membership at the first sign-in. So nobody has a role in a tenant because of an e-mail address that was never proven.
- **Switched off is out at once:** the sessions, the tokens of the device login, and the membership. A deleted person leaves a mark, because without it their next sign-in would be that of somebody new, and `jit` would let them in again.
- **A sign-in and a switch-off that cross** end with the person outside: the sign-in looks once more after it has made the session.
- **For a group that is pushed, what was pushed counts**, and the claim for the others. docs/14 said that a person who was sent has only pushed groups. Okta pushes only the groups an administrator picks, so the others would have been lost without a word.
- **What a `PUT` leaves out stays.** RFC 7644 section 3.5.1 leaves this to the server. The other choice would switch somebody on again with a request that does not speak of `active`.
- **Only `eq` and `and` in a filter.** Okta and Entra ID send nothing else. A filter that is not understood is refused: a provider that got everybody as the answer would take the first one for the person it looked for.
- **When it cannot be told whether somebody was switched off, they are not let in.**
- **Not built:** bulk requests, sorting, ETags, groups in groups, two valid tokens at once, and SCIM for the provider in the server's configuration file (`auth.oidc`), which has no resource. `ServiceProviderConfig` says so to the provider.

**The people, on the screen.** Administration, "People" and `GET /api/v1/people`: members, people who were sent and have not come, and people who were switched off, with role, groups and last sign-in. It is for those who give roles in some place or manage the integrations. The last sign-in is the one to this tenant (`tenant_member.last_sign_in_at`): the date on the person is that of all tenants and would tell one tenant about another. Nobody is edited there. The page "Identity providers" has the address to copy, and how many people and groups came.

**Tenant self-service** (docs/09) is closed with this. A tenant makes its roles, providers, bindings, policies, sources and exceptions in its own namespaces, and sees its limits and people. Creating a tenant stays with the platform: it decides which namespaces belong to whom (D20).

**Found on the way.**
- **Nobody could sign in with a tenant's own `IdentityProvider`.** The server read the providers without saying for which tenant, and row-level security then hides those of a tenant. Only a `ClusterIdentityProvider` and `auth.oidc` worked. The tests used the operator's database role, which sees everything, or the store in memory. They now use the server's role.
- The page of the identity providers listed cluster providers that are for other tenants only.

**Not verified.** Neither Okta nor Entra ID has been connected. The requests in the tests are those in their documentation. Entra's documentation asks new gallery applications for OAuth in place of a long-lived token; an application that a company adds by itself can use a token.

**Migration 99** adds three tables and one column. A server of the old version during the update does not read them, so it does not refuse somebody who is switched off in that minute; the new one ends their session when the provider says so.

**Tests.** `internal/scim`: the filter, `PATCH` and refusals, with fuzzing. `internal/store/scim_test.go` on PostgreSQL with a real sign-in: the requests of Okta and of Entra ID, switching off, somebody who was there before, groups in open sessions, two providers, two tenants, pages and each refusal. `internal/auth/scim_test.go`, the operator, `people_test.go`, `people.test.tsx`, and the cluster test.

## D236: reports that tools keep in the cluster are read by the server (2026-12-23)

**Context.** docs/01 (A7), docs/02 and D21 plan a `collector` target for the reports of the Trivy Operator and of policy engines. These tools write their results as Kubernetes resources, and until now somebody had to export and upload them.

**Decision.**
- **`ClusterScanSource`**, cluster-scoped, so that only a platform administrator makes one: it reads across namespaces (D20). It names API groups, resources and the parser of each. No tool is known in the code; the parsers `trivyoperator` and `policyreport` are in the parsers repository (chart 0.4.0).
- **Whose the reports are** is decided by the namespace: the tenant that owns it, always. Rules by label are only for namespaces that nobody owns. The status counts the reports that belong to nobody.
- **It looks at intervals and does not watch.** D21 planned a watch. A look lists the objects without their contents and compares their versions with a table, so it reads only what changed, a restart loses nothing, and a deletion that happened while the server was down is seen. A watch needs all of that as well, for the time it was not connected. The price is a delay of up to the interval, 5 minutes by default, for results of scans that run every few hours.
- **One upload for each workload and resource.** Two versions of an image in two namespaces are two workloads. As one asset by image name, the newer one would close what the older one still has. The track is the resource's name, so a report of settings does not close vulnerabilities.
- **The workload is the top of the owners.** The Trivy Operator writes about ReplicaSets, and each new version of a Deployment has another one. The server writes the workload's name into the report before the parser sees it, over whatever is there. Somebody who may write a report in one namespace can so not write about another.
- **A missing report fixes nothing.** Scanners delete reports when they expire. Findings close when a new report no longer has them, or when the workload is not in the cluster any more (`deleted_asset`, which existed and was never used). When the server may not read the kind, when a list fails, when the source is suspended, or when the cluster is another one than before (the UID of `kube-system`), nothing closes.
- **Fewer reports than before are believed after an hour.** A workload with three containers has three reports, which are written one after the other.
- **No share of closed findings holds back a deleted workload.** The guard (`maxClosePercent`) is against a report that is broken. Here the server has asked the cluster and got "not found". `closeOldFindings: false` is still respected.
- **The runs do not count with the tenant's uploads of an hour (D233).** Nobody chose their number. A look starts at most 200, and the rest wait for the next one, a minute later. The size limits of the tenant and of the source hold.
- **An upload cannot say that it comes from the cluster.** The field `cluster_report` is refused in the API and in a `ReportIngest`.
- **The permission is a value of the chart**, `collector`, off by default. It is a role that only reads. Secrets cannot be put in it, and ConfigMaps are not in the default: Kubernetes cannot allow seeing that one exists without its content.

**On the screen.** Ingestion, "From the cluster": each source, each resource, how many workloads and reports of this tenant were read, and why not when they were not. A tenant sees its own numbers. The totals of the cluster and the messages, which can name other tenants, are only in the status of the resource.

**Not built.**
- Other clusters through a kubeconfig, and a tenant's own `ScanSource` of type `kubernetes`. Upload from CI works for those.
- `Application.selectors.workloads`. The label `rampart.aspm.dev/application` on the workload or its namespace does it.
- A run whose parsing fails is not started again until the report changes.
- Deleting a `ClusterScanSource` leaves its findings open. Made again with the same names, it goes on where it was.

**Not verified.** No real Trivy Operator or Kyverno has been read. The cluster test uses the Trivy Operator's API and a report in its documented form.

**Found on the way.** Deleting a cluster-wide resource that moves no score, such as a parser, scored every application again. The network policy allowed the Kubernetes API only with the operator; the collector has it now too.

**Migration 100** adds two tables and widens one check. A server of the old version during the update does not read them.

**Tests.** `internal/collector` with a cluster in memory: owners, tenants, labels, what closes and what does not, the hour, the bound, each failure. `internal/collector/kube` against an HTTP server that answers as Kubernetes does. `internal/ingest/cluster_reports_test.go`, also with the published parser's module. The store on PostgreSQL with two tenants, and the whole way of a report there with the server's database roles (`cluster_reports_pipeline_test.go`). The operator, the API, `clusterSources.test.tsx`, `hack/helm-tests/collector.sh`, and the cluster test: a report about a ReplicaSet, the label, a report that goes, a workload that goes.

## D237: one issue from several tools, without merging the findings (2026-12-23)

**Context.** D24 groups the findings of different tools for display and leaves the merge for later. docs/05 planned one finding with the occurrences of all tools, the highest severity, and events to split it again. Two scanners of the same image double every count, deadline and ticket.

**Decision.**
- **Nothing is merged.** One finding stands for the group and the others are its duplicates, with a mark that a policy did it. A duplicate is already left out of counts, deadlines, tickets and the gate, so no other part had to learn a new thing. A merged finding would need an answer to which tool may close it, and a way back that recreates what was thrown away. Here each tool closes its own, and a policy that is switched off gives everything back.
- **A policy, off by default.** `DedupPolicy` for a tenant and `ClusterDedupPolicy` for those without one. It changes counts that people report, so nobody gets it by an update.
- **Packages by default, code when asked.** The same CVE in the same package is the same issue. The same CWE in the same function is so only most of the time: it needs the function's name, and one place from each tool.
- **A decision stands first**, also when its tool stopped reporting. Otherwise a second scanner would open again what a person had judged.
- **What somebody works on is never set aside**, and neither is what is more severe than the first: a plan made for a medium was not made for a critical. So a group can have two open findings for a while.
- **A person has the last word.** A duplicate that somebody opens again is marked `apart`, and no policy takes it back.
- **During the scan, in its transaction.** The gate of a build and the ticket of a critical finding are decided there; a later job would be too late for both. A lock for the asset and track is taken before any finding, so two tools that report at the same moment see each other's.
- **A sweep every 30 seconds** for what no scan sees: a policy that changed, and a first finding that a person closed.
- **What comes back asks for its ticket** when it is critical. The ticket of the first was about the one that is closed.

**On the screen.** A finding that was set aside says so, links to the one that stands for it, and says how to take it out. The Policies page shows which policy is used, what it compares, and how many findings are set aside.

**Not built.** `scope`, `families`, `normalizers` and CEL rules of docs/04. They change the key of every finding, need a job that moves them, and nobody asked for them. A policy that names one is refused.

**Found on the way.**
- When two identifiers of one flaw become one (D50), a finding with a decision wins over the older one. One that a policy set aside is not a decision, and is not taken for one.
- The link from a finding to the same issue of another tool opened the list, which said "not in the loaded list" when a filter hid it. It opens the page of the finding now.

**Migration 101** adds one column, two indexes and one table, and widens two checks. Its way back opens again what a policy set aside.

**Tests.** `internal/crosstool`: a table, and every combination of three findings, where the result needs no second change and nothing is hidden behind something less severe. `internal/store/crosstool_test.go` on PostgreSQL: the second tool, its own closing, the first one gone, severity, tickets, people's decisions, code, the policy on and off, the cluster's policy, aliases, and three tools at the same moment. The operator, `rampart apply`, the API, `DedupPolicies.test.tsx`, and the cluster test.

## D238: what runs in the cluster, and the commit it was built from (2026-12-23)

**Context.** docs/01 (B8) and docs/03 plan a graph from repository to image to workload, with stored edges. The question behind it is short: does this flaw run anywhere, and which commit is it that runs. The build side was there: verified provenance (D194), and uploads that name the digest of the image. What was missing is the running side.

**Decision.**
- **The pods say what runs**, not the templates of the workloads. A template names a tag, and a tag is moved. The status of a container has the digest that the node pulled. During an update a workload runs two versions, and both are shown.
- **`runningImages` of a `ClusterScanSource`, off by default**, with its own value in the chart. A list of pods is more than a list of reports: Kubernetes cannot give it without the environment variables that are written in the pod. The server keeps the names, the images and the owners.
- **The digest joins the two sides, and only the digest.** A tag that is the same proves nothing.
- **Signed first, said second.** A verified provenance is shown with its SLSA level. Without one, the newest upload that named the digest and a commit is shown as "said by the upload, not signed". Without either, the screen says that it is not known.
- **It is worked out when it is read.** Stored edges would have to be made again when provenance arrives late, when a build is sent twice, and when an application is deleted. One table holds what was seen; indexes on the digest find the rest. The table `asset_edge` of docs/12 stays unused.
- **Whose image it is.** The label `rampart.aspm.dev/application` on the workload or its namespace, or provenance for the digest that was sent to the application, or the image among the application's assets.
- **All of the list or nothing.** When the list of the pods fails half-way, or an owner cannot be asked, what was seen before stays: a part would look like workloads that are gone. A source that no longer asks for the pods forgets them.
- **Nothing is scored by it.** An image that is not seen may run in another cluster, so "not running" is not a reason to lower a risk. For the same reason a finding says where it runs, and says nothing when no place is known.

**On the screen.** The overview of an application has "Running in the cluster": workload, image, digest, pods, commit, and who says so. A finding has "Runs in", for an image, for a repository whose builds run, and for a workload. The tab "From the cluster" says whether the pods are read, and why not.

**Not built.**
- Signatures of images, and in-toto predicates other than SLSA provenance. An admission policy in the cluster checks them at the moment that counts, when the image starts, and its reports are read by D236.
- Labels and annotations inside the image, such as `org.opencontainers.image.revision`. Reading them needs access to every registry, and nobody signs them.
- Provenance of builders other than GitHub Actions (D194).

**Not verified.** That the digest a node reports is the one a provenance names has been checked against the documentation and in tests, not on a real build. For an image of several architectures a runtime could report the digest of one architecture while the provenance names the index. The build is then "not known", never a wrong one.

**Migration 102** adds one table and two indexes. A server of the old version does not read them.

**Tests.** `internal/collector/running_test.go`: owners, two versions, tags that moved, namespaces of nobody, each failure, switching off. The Kubernetes client against an HTTP server. `internal/store/running_image_test.go` on PostgreSQL with two tenants: each way to an application and to a finding, signed over said, the ways a repository is written, and a look from end to end. The API, `running.test.tsx`, `hack/helm-tests/collector.sh`, and the cluster test: a Deployment with its digest and application, forgotten when it is deleted.

## D239: a decision table in the SLA policy, for SSVC and CISA BOD 26-04 (2026-12-23)

**Context.** docs/01 (D6) plans the SSVC decision of a finding: Track, Track*, Attend, Act. docs/06 meant to work its inputs out from the CVSS vector. Two things were found when the sources were read:
- **CISA BOD 26-04** (10 June 2026) revoked BOD 19-02 and BOD 22-01, which the preset `cisa-bod` was made from (D63). The new directive has no days per severity. Its Table 1 gives a time from four answers: in the KEV catalogue, publicly exposed, automatable, and technical impact.
- CISA answers "automatable" and "technical impact" itself for each CVE, and Rampart stored those answers already (`vulnerability.ssvc`) without using them.

**Decision.**
- **A table in the `SLAPolicy`**, not a new kind and not a part of the `RiskPolicy`. The answer of both tables is "how soon", which is what an SLA policy is for. The score stays what it was.
- **The rows are CEL conditions**, over what a `RiskPolicy` already reads. No table is written in the code: both of CISA's are YAML in `deploy/presets`, and an organisation with a tree of its own writes it the same way.
- **The first row that holds counts**, so a table is read from the most urgent to the least.
- **A row has days, or no deadline, or neither.** CISA gives no days for Act and Attend. The policy does not make them up: the matrix says the deadline, and the decision is shown beside it.
- **Nothing is worked out from CVSS.** An answer that CISA has not given is empty, and the policy says what empty counts as. For both tables it is what the guidance of BOD 26-04 says: automatable "no", technical impact "total".
- **Mission and well-being** is read from the business criticality of the application: critical and high are high. This mapping is ours, and the YAML says so.
- **A condition that fails gives no decision**, and the matrix counts. To go on to the next row would answer with a less urgent one. The score of the finding names the error.
- **A finding can have no deadline.** BOD 26-04 has such a row. The KEV date still counts when `kevDueDate` is on, and a deadline that has passed is not taken back.
- **The finding keeps the name of its row**, so `decision:act` is a filter, `finding.decision` a condition of an `AutomationPolicy`, and a change of CISA's answer, of the exposure or of the policy moves it at the next re-score.
- **`cisa-bod` is removed.** A preset with the name of a directive that no longer holds is worse than none. Whoever applied it keeps their own copy.

**On the screen.** The Policies page shows the table above the matrix: the decision, its time, its reason and condition, and a link to its findings. A finding says its decision, why, and how long that gives.

**Not built.** The forensic triage that BOD 26-04 asks for is work outside Rampart; the decision says that it is due. A policy for one application, and business days, are missing as before (D41).

**Not verified.** That an auditor accepts these reports for the directive. The directive binds US federal agencies; for everyone else it is a good default.

**Migration 103** adds one column and one index. A server of the old version does not read them.

**Sources.** CISA BOD 26-04 and its implementation guidance; the tables as data from CERT/CC, `cisa_bod_26_04_1_0_0.csv` and `cisa_coordinator_2_0_3.csv`, kept in `internal/risk/testdata` with their licence.

**Tests.** Each preset is compared with every row of the published table, 16 and 36. `internal/risk`: refused tables, a condition that fails, deadlines. The reader of CISA's answers, `rampart apply`, the operator, the filter and the automation condition. `internal/store/decision_test.go` on PostgreSQL: the answer, the exposure, the catalogue and the policy change one after the other. `decision.test.tsx`.

## D240: remediation campaigns (2026-12-24)

**Context.** docs/01 (F7) plans campaigns: findings that are fixed together, with progress. Groups were there (D76, D90), with one ticket for all their findings. They had no end, no progress, and no way to be filled from the screen. GitHub's security campaigns were read as the model: a campaign is made from a filter, has a manager, a day and a contact link, holds at most 1000 alerts, shows open, in progress, fixed and dismissed for each repository, and is closed or opened again.

**Decision.**
- **A campaign is a group with a day.** A second kind of list, with the same members and the same ticket, would be one more thing to learn.
- **It keeps the findings it was made with.** A list that grows by itself has no end, and its progress would go down while people work. What matches later is added when somebody asks for it.
- **From a filter, only what is open.** What is closed already is not work to do, and would show progress that nobody made. At most 1000, as for a bulk change (D59).
- **Four numbers**: not started, in progress (under investigation, or known to affect us), fixed, dismissed (not affected, out of scope, or accepted). "Done" counts both of the last two, and the bar and the page show them apart.
- **A duplicate is as far as the finding that stands for it.** Otherwise a `DedupPolicy` (D237) could finish a campaign without a fix.
- **A finding that was deleted is told apart**, and is neither fixed nor left.
- **Late is a fact, "at risk" is a guess.** The screen says how many days are left and what is left. It gives no forecast.
- **Reminders** when it starts, within 7 days of its end, within 1 day, and when it is late: once each, in the app and through the notifiers, as the event `campaign`. Nobody is reminded of one that is closed or has nothing left. The message and the note that it was sent are one transaction.
- **Who may**: as for groups (D90). A campaign whose findings are all of one application belongs to it, and its maintainer may start it. One of several applications needs an administrator.
- **The contact link** is http, https or mailto, checked by the server and again by the screen, because others follow it.

**On the screen.** Findings are picked in the list, or all that match, and "Start a campaign" makes one. The tab "Groups and campaigns" shows how far each is and when it ends; its page has the progress, the applications and the findings by name. A finding says which campaigns it is part of. `group:<id>` is a filter.

**Found on the way.** The page of a group listed the ids of its findings. It has their titles and states now.

**Not built.** Drafts, templates, and a ticket for each application. A chart of the progress over time would need the state of each finding on each day.

**Migration 104** adds six columns and one index. A server of the old version does not read them.

**Sources.** GitHub's documentation (about, creating and managing, and tracking security campaigns) and its REST description (`campaign-summary`).

**Tests.** `internal/store/campaign_test.go` on PostgreSQL: progress as findings change, duplicates, deleted ones, applications, the filter, another tenant, who may start one, what is refused and leaves nothing behind, and each reminder by its day. `campaigns.test.tsx`.

## D241: security reports as a PDF, on a schedule and on request (2026-12-24)

> D284 replaced what the report says and how it looks. When it is made, who gets it and what is kept is still as written here.

**Context.** docs/01 plans a PDF export (G4) and scheduled reports by mail (G5). They are for people who do not open Rampart: a manager, an auditor, a customer. docs/08 left open how the PDF is made, and docs/11 planned a `/report-jobs` API. GitLab can export its security dashboard as a PDF, when somebody presses the button.

**Decision.**
- **A resource says when and to whom**: `ScheduledReport`, in the namespace of the tenant. It names a cron time in UTC, how many days it looks back, the applications, and the connectors that send it. Like the other settings it can be reviewed and kept in Git, and none of it is fixed in the code.
- **The PDF is written in Go**, with `go-pdf/fpdf` (MIT, no cgo). Headless Chromium would be a browser to run, to give memory to and to patch, and it does not fit in the distroless image. `maroto` adds a grid on top of the same kind of library, and the report needs its own drawing for the chart.
- **The fonts are in the program.** Text in Arabic is joined and put in order from right to left, because names of applications and findings may be in any language. The report's own words are in English.
- **What it says**: a summary in sentences, what is open by risk, how that moved, whether deadlines were kept, what is known to be exploited, what is past its deadline, the ten highest scores, each application, and the campaigns. It ends with how each number is counted. Each list has ten lines and says how many more there are, with a link.
- **The numbers are those of the screens.** The posture score is worked out by the same function as on the overview, and the share of deadlines kept over the same 90 days.
- **One report for what was missed.** After a stop of three months there is one, and not three: all of them would say what is true now. A new schedule, one whose times change, and one that was suspended count from that moment.
- **At most once a day.** `* 8 * * 1` is sixty reports on a Monday morning, and is refused.
- **An application that is not there stops the report.** It would be left out, and the reader would think that all is well with it. People are told in the app, and the Reports page says which one.
- **A connector that is not there does not stop it.** The others get it, and the page says who did not.
- **An email carries the file; the other notifiers carry a link.** Slack, Teams and webhooks take a message and not a file. Whoever follows the link signs in.
- **The queue holds the id and not the file.** The file is read when the mail goes out. A report that was deleted by then is not sent.
- **It is sent once.** The report is stored before it is sent, and only the replica that stored it sends it. A server that stops between the two leaves a report that is on the page and was not sent; the other order would send it twice.
- **The last 24 of each schedule are kept**, as they were sent: two years of a monthly one. A deleted resource leaves them.
- **One about now** is made within the request, from the Reports page, and is not kept. There is no job to ask about, so `/report-jobs` is dropped.
- **Who may**: any member may read them, as any member may read the findings they are made of.

**Two mistakes found on the way, both fixed.**
- **Mail to a server inside the network was always refused.** The health check of an email connector was given the platform's list of allowed addresses, and the sending was not: the connector was "connected" and no mail arrived.
- **`sla:breached` did not match the overview.** It left out findings under investigation, and it had those whose deadline is paused. The link in the report would have opened another list than the one it was counted from.

**Not built.** A report in Arabic. Recipients on the report itself: they are those of the connector. A bundle of evidence for an auditor. A layout of one's own.

**Migration 105** adds the tables `report` and `report_schedule`, and a kind of stored resource. A server of the old version reads neither.

**Not verified.** A real mail server: the test speaks SMTP with a small server of its own, which keeps the mail and takes it apart.

**Sources.** GitLab's documentation, "Security dashboard", section "Export as PDF". The README and licence of go-pdf/fpdf v0.12.0, and the README of maroto. RFC 5322 section 2.1.1 and RFC 2045 section 6.8 for the lines of a mail.

**Tests.** `internal/store/reports_test.go` on PostgreSQL: when it is made and when not, two replicas, a long stop, a suspended one, a deleted one, other times, what is kept, another tenant, a missing application, and each number for all the applications and for one. `internal/report`: the spec, the times, the text from right to left, and a whole report. `report_mail_test.go`: the mail with its file. The API server refuses a wrong resource on kind. `reports.test.tsx`.

## D242: AI assistants, over the Model Context Protocol (2026-12-24)

**Context.** docs/01 plans an MCP server (G8), docs/14 wanted its sign-in "against the same IdP", and D17 made it a Deployment of its own. People already ask an assistant about their code. With this it can answer "what must I fix first in checkout" from what Rampart knows, and set a finding to "not affected" when they tell it to. The specification of 2026-07-28 is the one that holds: it has no sessions and no handshake, and each request stands alone.

**Decision.**
- **Two ways in.** `rampart mcp` runs on a person's own machine, with their `rampart login`, and needs nothing on the server. `/mcp` on the server is for assistants that run elsewhere, and is off until `mcp.enabled` turns it on: what an assistant reads goes to the company that runs it, and that is for the owner of the data to decide.
- **Rampart gives the tokens itself.** An identity provider would have to register each assistant, few of them let a client register itself, and none can be asked for a token that is good for Rampart's address only. A tenant may also sign in with SAML or with the local administrator, where there is no OAuth server at all. So Rampart is a small OAuth 2.1 authorization server, for this and for nothing else: public clients, the authorization code, PKCE with S256. Whoever is signed in agrees, however they signed in.
- **A route of `query-api`, and not a Deployment.** The protocol keeps nothing between two requests, so any replica answers. Another Deployment would have to be trusted with everybody's rights to call the API.
- **Each tool is a call of the REST API as the person.** Roles, limits, checks and the audit log are those that are there, and there is no second set that could differ. The audit log has the person as the actor and "Assistant: <name>" as the program.
- **It reads. It changes only when the person ticked the box**, and then the state, the owner and a note of up to 50 findings: what somebody would do by hand in the list. It accepts no risk, deletes nothing and changes no setting.
- **The connection holds the person, not a role.** The role, the groups and the membership are looked up at each request. It ends with the membership.
- **Tokens of their own kind.** `rpm_` opens `/mcp` only, and `rpt_` or a session does not open it (RFC 8707). A page of another site is refused by its Origin. The token is never passed on: the call inside the process carries the person.
- **A second use ends it.** A code or an old refresh token that comes again means that two have it, so both lose. Within 30 seconds of a refresh it is taken for two requests of one client that met, and only refused.
- **30 days**, like the token of `rampart login`. Refreshing does not make it longer.
- **Nothing is stored at registration.** Anybody may register, so a table would be for anybody to fill. The id of a client is what it registered, sealed with a key made from the session key. Every replica can read it, and a new session key makes assistants connect again.
- **Only https, or http on the person's own machine, to come back to.** Another app can claim the same scheme (`myapp://`), and would get the code. The specification allows these two only.
- **The page says what is known.** The name is what the application calls itself, and the page says so. The address is checked, and is shown.
- **What scanners write is data.** Titles and paths come from code that may be hostile, and could tell an assistant what to do. The instructions of the server say so, and changing findings is a tool of its own that the assistant's program can ask about each time. That lowers the risk and does not remove it: the box that is not ticked is what does.
- **Requests count with those of the person**, so an assistant in a loop is slowed like a script.
- **The syntax of the search is told to the assistant**, and a test reads that text and parses each part of it.

**Not built.** Assistants that run in a web page of their own and call `/mcp` from it (that needs CORS). Resources and prompts of the protocol: tools do what is needed. A switch for each tenant. A choice of applications for one assistant: that comes with the limit on what a member may read, which is planned before v1.0.

**Migration 106** adds the table `assistant_grant`. A server of the old version does not read it.

**Not verified.** An assistant that people use. The tests connect with the client of the official Go SDK, which finds its way from the refusal to the token by itself.

**Sources.** Model Context Protocol, specification 2026-07-28: transports, authorization, security best practices. RFC 6749, 7009, 7591, 7636, 8252, 8707, 9207, 9728. `draft-ietf-oauth-client-id-metadata-document-00`. The Go SDK v1.9.1 and its licence.

**Tests.** `internal/store/assistant_test.go` on PostgreSQL: from the refusal to a changed finding, the page and its refusals, codes, tokens, roles that change, groups, SCIM, another tenant, the list. `internal/auth/oauth_test.go`: addresses, documents of clients, sealed ids. `internal/mcpserver`: each tool. `cmd/rampart/mcp_test.go` starts the command and speaks to it. The kind test connects an assistant, reads, and disconnects it. `hack/helm-tests/mcp.sh`. `assistants.test.tsx`.

## D243: Workers that follow the work (2026-12-24)

**Context.** The plan had one Deployment for each of eleven targets, scaled by KEDA with SQL of its own (docs/02 section 6, docs/15 section 9). The code has one queue in PostgreSQL and one kind of heavy work: reading a report. Every process ran every job, whatever its `-target` said, and the names `parser`, `enrich`, `policy`, `notify`, `sync` and `scheduler` were accepted and meant nothing. So a flood of reports slowed the pages down, and the only answer was more copies of everything.

**Decision.**
- **One new target, `worker`.** It runs the queued jobs and nothing else: no HTTP port, no operator, no periodic loops, no first administrator. `-target=all` is as before, and stays the default.
- **A target without `worker` adds jobs and runs none**, and says so in its log. The names that meant nothing are refused with the list of those that exist. This changes what `-target=query-api` does: it used to run jobs too.
- **Two Deployments, not eleven.** `workers.enabled` puts the jobs in `<release>-worker`. The servers keep the pages, the operator, the collector and the periodic loops, which run once in the installation whatever their number. More Deployments would each need their own settings, for work that takes seconds a day.
- **KEDA asks Rampart, and not PostgreSQL.** `GET /backlog` on the ops port gives the jobs that are due or running. The plan's SQL scaler needed a database role, a password in KEDA's hands and a way through the network to the database, and it would have tied the installation to the tables of River. Now KEDA may reach one port, and the ops port already had no sign-in: the answer is a few numbers for the whole installation and names no tenant.
- **What is due counts, whatever its state is called.** A retry whose time has come is moved to "available" by a worker. With no worker nobody moves it, so a count of "available" would leave it there for ever.
- **What runs counts too.** Otherwise the last worker would be taken away because it had just started the last job.
- **Two numbers.** Reports are heavy, and a worker reads `parallelReports` of them at once (5). Everything else is light, and one worker is enough for 40. The larger answer wins.
- **No answer is not zero.** When the count fails, `/backlog` answers 503 and KEDA keeps the workers there are, and at least one.
- **A worker that is taken away finishes what it has begun**, for up to five minutes. What is not done by then goes back to the queue with all its attempts. The same now holds for a server that stops, for ten seconds: until now each rollout cut a running report off at once, and that cost it an attempt.
- **`minReplicas` is 1.** Zero works and is tested. With it the first upload after a quiet time waits for a pod to start.
- **The servers can follow the load as well**, with `autoscaling.enabled`: a plain HorizontalPodAutoscaler by processor time, which needs no KEDA.
- **A worker has another name label.** The Service, the disruption budget and the Deployment of the server select by name and instance, and the selector of a Deployment cannot be changed afterwards. A worker under the same name would be sent requests.
- **A worker holds less.** It has no way to the Kubernetes API, and no secret of sign-in, feeds or the first administrator.

**What stays in the servers.** A report that is sent in one request (up to 32 MiB) is read while the sender waits, because the answer says what was found. `autoscaling.enabled` is for those. The workers read what is uploaded in two steps, what the collector finds, and what a `ReportIngest` names. The feed sync is a periodic loop and stays as well.

**Not built.** NATS, Valkey and a second store for reading (docs/09 lists them as optional). Nothing measured so far needs them: the queue is PostgreSQL's, limits and sessions work there with several replicas, and each of the three would be another service to install, back up and patch. They come back when a measurement asks for one.

**Database connections.** Each worker opens as many as a server. `max_connections` must allow for `maxReplicas` of them; `pool_max_conns` in the URL limits a pool.

**Sources.** KEDA 2.21: the `metrics-api` scaler, and the specification of `ScaledObject` with `fallback.behavior`. River v0.51.2, its source: `SoftStopTimeout`, a client without queues, and what a leader does. Kubernetes: pod termination, and HorizontalPodAutoscaler v2.

**Tests.** `internal/store/workers_test.go` on PostgreSQL: what counts, a job added here and run there, a stop in time and too late, reports at once, and two whole processes side by side. `internal/jobs/backlog_test.go`, `internal/telemetry/jobs_metric_test.go`, the configuration and the start. `hack/helm-tests/workers.sh`. `hack/e2e/scaling.sh` in a job of its own, with KEDA in a kind cluster and the network policies on: no worker, a report, three workers, no worker.

## D244: `RetentionPolicy`, `ClusterRetentionPolicy` and `HierarchyNode` (2026-12-25)

**Context.** Two kinds of docs/04 were left. The periods of D53 were one set for the whole platform, in the configuration. The tree of the organisation grew by itself from `spec.hierarchy` of applications (D54), so nobody could give a unit a name, or declare one before its first application. The API gave roll-ups for each unit, and no page showed them.

**Decision, retention.**
- **Each period by itself:** the tenant's, else the cluster's, else the configuration's. A policy that says one thing changes one thing. For the other policies one object replaces another as a whole (D62); here that would delete data because somebody left out a line.
- **What cannot be read deletes nothing.** A policy that fails to load, or holds a field this version does not know, stops the sweep of that tenant, and the page says so. The same holds for the months of the logs. Deleting is the one thing that cannot be done again.
- **A refused change leaves the last good one in force** (D41), and the page shows the refusal.
- **`eventsDays` and `auditDays` only for the cluster.** These logs are months that every tenant shares, dropped whole, and no role may delete a row of them (D46). A tenant that sets them is refused, and told where it is set. `rampart maintenance` reads the cluster policy itself.
- **The minimums of D53 hold in both**, in the definition and in the server.
- **A tenant may ask for less than the platform keeps.** The minimums protect what is evidence; who may write a `RetentionPolicy` in a namespace is a matter of Kubernetes RBAC.
- **`Ready` is `False` for a policy that is not in force** because another of the same level comes first. Somebody who asked for ten years must not read that all is well.
- **`retention.enabled: false` is the last word.** It is the switch to reach for when something is wrong.
- **The audit entry of a deletion names the resources** it followed.

**Decision, hierarchy.**
- **A resource takes over the node an application made**, so both ways lead to one tree.
- **A node does not move.** Its path is in the spec of applications, in access bindings and in saved filters. A new parent would leave the first two naming a path that is gone, and could give people access to applications they never had. The definition refuses the change, and so does the server, for `rampart apply`.
- **A node waits for its parent**, and looks again every half minute. The parent must be in the same namespace, as docs/04 has it.
- **Two resources for one path:** the first has it, the second says `PathTaken`.
- **Deleting keeps the node** and the applications under it (D49).
- **The Applications page groups by business unit**, as a tree. A unit opens its findings.

**Mistakes found on the way, and corrected.** The roll-ups and the filter `hierarchy:` compared paths with `LIKE`, where an underscore stands for any character: `data_platform` also counted what was under `dataxplatform`. The roll-ups asked the database twice for every unit and hid its errors as zeros; now it is one query, and an error is an error. On a narrow screen the table of applications hid the widths of two columns and not their cells.

**Migration 107** lets the two policy tables hold the new kind and adds three columns to `hierarchy_node`. The old version reads none of it.

**Tests.** `internal/store/retention_policy_test.go` on PostgreSQL: what the sweep removes under each level, a refused and an unreadable policy, the switch, the audit entry, the months of the logs, the API; a node before its parent, taken over, moved, taken, in another tenant, deleted. `internal/domain`, `internal/operator/retention_hierarchy_test.go`, `retention.test.tsx`, `units.test.tsx`, and the kind test.

## D245: `v1beta1` for the kinds that stood still (2026-12-25)

**Context.** docs/04 planned `v1beta1` "when the schema has been stable for two minor releases", with a conversion webhook and cert-manager, and `v1` at Rampart 1.0. All 45 kinds were `v1alpha1`. Nobody had checked which of them were stable.

**What the releases say.** `hack/crds-compat.py --all` compares the definitions with those of v0.2.1 and v0.3.0. Ten kinds only gained: `Tenant`, `Application`, the four risk and SLA policies, the two compliance frameworks, `Parser` and `IntegrationPackage`. `ScanSource`, `Connector`, the identity providers and the access bindings lost fields or got stricter since v0.3.26. `ClusterFeed` got stricter in v0.3.0. 28 kinds are in fewer than two minor releases, 21 of them in none.

**Decision.**
- **Ten kinds, not 45.** `v1beta1` is a promise, and a kind made last week cannot give it. Each of the others follows when the same command finds nothing.
- **Rampart 1.0 does not make every kind `v1`.** The version of a definition says how settled that kind is, not how old the product is. `v1` comes after two minor releases as `v1beta1`.
- **No conversion webhook.** Both versions have the same schema, and for that Kubernetes says to use the strategy `None`, in which the API server rewrites `apiVersion`. A webhook would do nothing, and while it is down no resource of Rampart could be read, by anybody. The first version whose fields differ needs one and brings it.
- **The promise is checked, not remembered.** CI refuses a change that takes away or tightens anything in a version that is not alpha: a field, a type, a value, a limit, a pattern, a rule, a new required field.
- **One schema is written once.** `hack/crds-bundle.py` copies `v1alpha1` into `v1beta1` for the kinds on its list, so the two cannot drift apart.
- **`v1alpha1` stays what is stored and what the operator reads.** Helm does not update definitions. An operator that asked for `v1beta1` would stop on every cluster where somebody upgraded the chart only. And once objects are stored as `v1beta1`, the definitions of the release before cannot be put back.
- **`v1alpha1` is not marked as deprecated yet.** The operator uses it, and people would be warned about something they cannot stop. The Kubernetes policy also wants a release that supports both first.

**Not checked by the script.** What the server itself refuses beyond the definition, and what a field means. Those stay a matter of review.

**Sources.** Kubernetes documentation: "Versions in CustomResourceDefinitions" (read from the website's repository on 2026-12-25). The Kubernetes deprecation policy, rule 4b (read the same day): the storage version "may not advance until after a release has been made that supports both the new version and the previous version". The same rule covers the preferred version. That half is not ours to choose: for a CustomResourceDefinition the API server puts the most stable version first, so `kubectl` shows `v1beta1` at once.

**Tests.** `internal/operator/versions_envtest_test.go` on a real API server: written in one version, read in both, seen by the operator, refused alike. `hack/crds_compat_test.py`. The kind test writes and reads both. The upgrade test reads as `v1beta1` what the last release stored, and rolls back.

## D246: the server counts the vulnerabilities, and a change of tenant leaves nothing behind (2026-12-25)

**Context.** The review of the web app, screen by screen against the real API, began. Two screens showed wrong data.

**The list of vulnerabilities.** The browser read the 200 open findings with the highest score and grouped them. With more findings than that, the counts of applications, assets and findings were too low, and vulnerabilities were missing, with no sign of it. Findings under investigation were left out. An EPSS that no feed had given was shown as "0.0%".

**Decision.** `GET /api/v1/vulnerabilities` counts in PostgreSQL over every active finding (open, under investigation, affected: the states the overview counts).
- It groups by the canonical id (D19), so a CVE and its GHSA are one row.
- It searches the id, the title of the feeds and the titles of the findings. It pages by score and id. The total is over all pages.
- An EPSS that nobody has given is absent, and the screen says "Not known". Below 0.1% it says "<0.1%". Zero is shown when a feed says zero.
- Severity and risk score are two columns. They stood as "HIGH (520.0)", as if the score measured the severity.

**The change of tenant.** The web app dropped the findings from its cache and nothing else. The screen that was open kept the other tenant's rows until something refreshed it, and other screens could show them for 30 seconds. The server never sent one tenant's data to another: the same person had read both. Now everything but the sign-in state is dropped at once and read again, and a page of one object goes back to its list, because its id belongs to the other tenant.

**Tests.** `internal/store/vulnerability_list_test.go` (250 findings of one vulnerability, two tenants, pages with equal scores, `%` and `_` in a search, refusals), `web/src/routes/vulnerabilities/vulnerabilities.test.tsx`, `web/src/app/tenantSwitch.test.tsx` (fails with the old code).

**Not measured.** The time of this query on millions of findings. It reads all active findings that name a vulnerability, for each page.

## D247: the whole tenant is drawn as an application is (2026-12-25)

**Context.** The owner asked for charts of the tenant and of the application like those of ArmorCode. ArmorCode names the parts of its default dashboard in public ([August 2023](https://www.armorcode.com/blog/security-at-the-speed-of-devops)): an overall risk score, the five riskiest applications, findings over time, due dates (late, and due in the next weeks), resolved within the SLA or not, late findings by application and by team. A [second page](https://www.armorcode.com/blog/6-essential-appsec-metrics-to-track-for-actionable-insights) (June 2024) adds the time to fix. The article has a picture of the dashboard; the product itself was not used. The application page had most of these. The overview had one line of open findings and a table of daily counts.

**Decision.** One set of charts, used by both pages (`web/src/features/risk/RiskCharts.tsx`), read from one calculation (`internal/store/risk_history.go`):

| Chart | Overview | Application |
|---|---|---|
| Posture score as a half circle, with what takes points off | was not shown | was not shown |
| Open findings by band, per day | new | was there |
| Arriving and fixed, per week | new | was there |
| When open findings are due: late, in 7 days, in 8 to 30 days, later, clock paused, no deadline | new | new |
| How long open findings have waited | new | was there |
| Posture score of each day | was a table | new |
| Resolved in time, late, still open past the deadline | was a sentence | was there |
| Time to fix | new | was there |
| Late findings by application and by team | new | does not apply |

- **The half circle** stands where ArmorCode has its dial of the overall risk score. The arc is the 1000 points of docs/06 section 2: the points that are left, and those lost to open findings, to missed deadlines and to applications that were not scanned. Every part is named with its number. The dial of ArmorCode says "Poor", "Fair" or "Good"; docs/06 has no such grades, so none are written here. The change is against the oldest daily count of the last 30 days. The server sends the lost points as `posture_loss`, from the same function that gives the score.
- `GET /api/v1/dashboards/charts?days=` answers for the tenant. `GET /applications/{id}/trend` gains `due`.
- "Late" has one meaning everywhere: open, past the deadline, and the clock not paused. The chart, the overdue list and `sla:breached` count the same findings. `sla:due:7d` also listed closed findings and paused ones; it no longer does.
- A team is the application's team, or the owner in its Backstage entity when the application names none (D193). Applications with neither are one row, "No team named".
- The days are added up from what arrived and what left, in one read of the findings. Before, each day of the period counted all findings again.
- A tenant with no finding in the period gets a sentence and not empty axes.

**Not built.** A dashboard that each person puts together, and the matrix of likelihood and impact: Rampart does not record a likelihood.

**Limits.** The nightly speed run reports the time of the charts and of the vulnerability list (D246) on 5 million findings; neither has a budget yet. A finding is counted in the band it has today, as before (D93), and the page says so. Days are UTC days.

**Tests.** `internal/store/risk_history_test.go` compares every day of the charts with a count of 300 findings one by one, and the numbers with what their links list. It also covers deadlines, teams, the period, and another tenant. `internal/risk` checks that the score and the lost points are always 1000. `web/src/routes/overview/overview.test.tsx` covers the page.

## D248: larger text and icons, and details only when a row is picked (2026-12-25)

**Decision.** Everything on the screen is one step larger, and a list keeps the whole width until somebody picks a row.

**Why.** The owner found the text and the icons small. The table text was 13 px and most icons 16 px. Making them larger left too little room for the lists: on a 1280 px window the pane that says "Select a finding" took a quarter to 40 percent of the width to say nothing, and the titles beside it were cut.

- Text sizes are now 13, 14, 15, 16, 18, 22 and 32 px, each 8/7 of what it was (rounded). Table rows are 15 px. Icons are 20 px, and 16 px inside a line. Widths, heights and the points where a list drops a column grew by the same ratio, so the layout is the one it was. Heights and gaps are in rem on a 16 px root, and follow the size a person sets in the browser.
- The details of a finding, a run, a risk acceptance, a held close, a group, a parser, an analyzer and a feed are one component, `SidePane`. It is there while a row is picked. A button and Escape close it, and the focus goes back to the row. Escape in a field or in an open dialog does not close it. This changes the "always docked" pane of docs/13; it is still beside the list and never over it.
- A list that gets narrow leaves out columns that the details repeat, and never the name. On a 390 px phone the name columns of Applications and of the Workflow lists had no width at all, and the filter field of Findings was 20 px wide.
- An address with an id that is not found says so, and not "Select a finding".
- The three lists of Workflow have the same tab names whichever is open. The third was "Finding Groups" on two of them and "Groups and campaigns" on the other.

**Limits.** The tracker containers page still opens with its first row picked. Long lists of vulnerabilities, groups and feeds still scroll sideways on a phone. There is no setting for the size in Rampart; the browser's zoom and font size do that.

**Tests.** `web/src/app/app.test.tsx` covers no pane at first, both ways to close, the focus, and Escape in a field and in a dialog; `parsers.test.tsx` covers the pane inside a page. `web/e2e/phone.spec.ts` opens every screen at phone width.

## D249: the web app shows what the server already had (2026-12-25)

**Context.** The owner asked whether something was built on the server and never shown. Every route and every answer was compared with the web app (`web/scripts/check-api-types.mjs --all` lists the fields that no screen names).

**Bugs found on the way.**
- **A connector's routing never worked in a cluster.** `spec.routing` (lowest severity, applications, events) was in the Go type and missing from the Connector CRD. The API server drops a field the CRD does not declare, without a word, so a connector told to send only critical findings sent all of them. The CRD has it now. The test of D190 compared only the block of each connector type; it now compares the whole spec, and a test on a real API server reads the field back.
- **The packages of an application could be incomplete.** `GET /applications/{id}/components` read the first 2000 packages of the whole tenant and then kept those of the application. The application is now part of the query, up to 5000 packages, with the real `total` and `truncated`.
- **A finding whose deadline is paused was shown as late**, and so were closed ones.
- **The dependency graph drew the first SBOM** of an application that has several, and did not say so.

**Decision.** What the screens show now:

| Where | What |
|---|---|
| Application, Ownership tab | team, on call, code owners, the entity in the software catalogue |
| Application, SBOM tab | each package with its newest version, licence and open vulnerabilities; details when one is picked |
| Application, graph | a choice of asset when there are several |
| Inventory | one asset: its findings, its SBOM and VEX files, and "Analyse now" |
| Ingestion, From storage | each `ReportIngest`: the run it became, or why it has none and whether it is tried again |
| Ingestion, a run | its application, the version of the tool, when it scanned, the VEX statements taken over |
| Notifiers | which messages each connector sends, and when it was last checked |
| Ticketing | the webhook address of a two-way tracker |
| A finding | a paused deadline, how often it was reopened, and the conditions of the risk policy that failed (D62) |

- `GET /api/v1/report-ingests` is new. A state that belongs to an earlier spec is not shown for the present one.
- **Who may analyse one asset:** whoever may refresh its application. Before, the application's own triager was refused on its asset. An asset without an application needs the role on the whole tenant.
- **Events in routing** are a fixed list in the CRD and in the server. A misspelt event matched nothing, so the connector was silent; it is refused now. `finding_created` takes the digest of a run with more than 20 new findings too: it is the same news in one message. Applications are named as the web app shows them; a message about no single application does not go to a connector that names some.

**Effect of the update.** A `Connector` that was applied with `spec.routing` has lost it in the cluster. Apply it again after the CRDs are updated; from then on it sends less.

**Limits.** An IntegrationPackage or Connector still has no page of its own. What stays out of the screens is internal: keys, hashes, tenant ids.

**Tests.** `internal/domain/connector_crd_test.go`, `internal/operator/envtest_test.go`, `internal/connectors/connectors_test.go` (each part of the routing), `internal/query/report_ingests_test.go`, `internal/query/analyzers_test.go`, `internal/store/inventory_test.go`, `internal/store/report_ingest_state_test.go`, and a test beside each screen.

## D250: icons on the headings and the tabs, and a larger top bar (2026-12-25)

**Decision.** The heading of every screen in the sidebar has the same icon, 32 px, in the colour the sidebar gives the current item. One component does it (`web/src/app/PageTitle.tsx`).

**Why.** The owner asked for all three: the icon of the sidebar inside the page and large, icons on the inner tabs, and a larger bar with the search. The headings had three sizes (18, 22 and 32 px), and Findings and Workflow had no heading at all, so a person who uses a screen reader had none to jump to. All are 22 px now.

- Every tab inside a screen has an icon beside its name, 16 px, in the accent colour while it is open. The component asks for one, so a new tab cannot be without. Two tabs of one row never have the same icon. Ingestion, Feeds and Workflow drew their tabs by hand in two other styles; all look the same now.
- The top bar is 64 px high instead of 50, its search field 40 px high and up to 640 px wide, and the logo, the bell and the name of the tenant grew with it. The bar was 44 px in a row of 50, which left an empty strip under it.
- The tabs of a finding have shorter names ("Evidence", "Risk score", "Raw JSON"), and the page of an application is as wide as the overview, so that the rows fit a 1280 px window.
- The page of one application, finding or vulnerability is headed by its own name, without the icon.
- The icon says nothing that the words do not, so it is hidden from screen readers.

**Tests.** `web/src/app/pageTitle.test.tsx` opens every screen of the sidebar: one heading, with the same drawing as its link, and tabs whose icons differ.

## D251: what waits for a decision is said outside the app too (2026-12-25)

**Context.** Two things wait for a person and nobody outside the app was told. A mass close that the guard holds (D22) made a notification in the app only, and its link opened the wrong tab. A risk acceptance that waits for approval (D39), also one that an `Exception` asks for (D231), made none at all: an approver found it only by opening Workflow.

**Decision.**

| Event | When | In the app, for | Through connectors |
|---|---|---|---|
| `close_held` | closing findings waits for a decision | everyone | yes, as high |
| `acceptance_requested` | a risk acceptance waits for approval | everyone | yes, with the highest severity of its findings |
| `acceptance_expired` | an acceptance ended | everyone | yes (before: the app only) |
| `acceptance_decided` | somebody else approved, rejected or revoked it | the person who asked | no |

- The first three are in `ConnectorEvents`, so `spec.routing.events` of a Connector may name them. A connector without `events` sends them from now on.
- A message carries the application's name when all of its findings are of one application, so routing by application works. One about several applications does not go to a connector that names some (D249).
- **One message per run** for held closes, however many scopes of it are held. It is sent after everything that can fail the run, so a retried run does not repeat it.
- A request that is approved at once, because the tenant asks for no approval, is not announced: nobody has to do anything.
- The answer goes to one person, so it is not sent to a channel. A token that asked has no list to read and is told nothing.
- Each link opens the acceptance or the held close itself. The warning that an acceptance ends soon does so too.
- The message goes out after the decision is stored. One that cannot be stored or sent is logged and undoes nothing.

**Limits.** Everyone in the tenant sees the first three in the app, not only those who may decide. A connector is a channel or an address list: Rampart does not write to the e-mail of one person.

**Tests.** `internal/ingest/held_close_announce_test.go`, `internal/ingest/announce_held_internal_test.go`, `internal/store/acceptance_announce_test.go` (on PostgreSQL: who sees what, a refused decision, an exception that is looked at twice), and `web/src/routes/notifiers/notifiers.test.tsx`, which fails when an event of the CRD has no words in the web app.

## D252: the page of a finding and the page of a vulnerability (2026-12-25)

**Context.** Both pages showed less than the pane beside the list, or showed it raw. The page of a finding repeated the pane in one long column and printed parts of the scanner's record as JSON. The page of a vulnerability showed the CVSS vector as a string that few people can read. A held close listed the findings by their ids, so nobody could decide on it without opening each one.

**Decision.**

| Page | Tabs |
|---|---|
| Finding | Summary, Evidence, Risk score, Vulnerability, Compliance, Timeline, Raw JSON |
| Vulnerability | Description, Severity, Applications, Links, Raw JSON |

- The pane and the page of a finding are made of the same parts (`web/src/features/finding-inspector/parts.tsx`), so the two cannot say different things about one finding.
- The open tab is in the address (`?tab=`), so a link opens the same one. A tab with nothing to show is left out: a secret in the code has no Vulnerability tab.
- A CVSS vector, 3.x or 4.0, is said in words, one metric a line, by the names the FIRST specifications use. The score is the one the source gives: Rampart does not calculate one. A vector that cannot be read is shown as it came.
- The timeline has words for every event the server writes. An event without words of its own is named by its type, not left out.
- "Read the feeds again" is shown only to those who may run an analysis.
- A held close says what happened ("trivy no longer reports 2 findings"), names the findings by title, and has two buttons that say what they do: "Close the findings" and "Keep them open". A decided one says who decided and when.
- The state of a finding is plain text in the list. Its coloured labels competed with the risk, the only thing colour stands for (docs/13).

**Corrected on the way.** A package URL in the scanner's evidence was taken for an e-mail address and became a `mailto:` link.

**Limits.** A held close shows its first five findings by title and the number of the others.

**Tests.** `web/src/routes/findings/findingDetail.test.tsx`, `web/src/routes/vulnerabilities/vulnerabilityDetail.test.tsx`, `web/src/lib/cvss.test.ts`, `web/src/features/acceptance/acceptance.test.tsx` (a held close, waiting and decided), and `web/e2e/finding-detail-page.spec.ts` in a browser, with the accessibility check.

## D253: what is mine, tables on a phone, and commands that work (2026-12-25)

**What is assigned to the reader.** The filter knew `owner:me` and `owner:none` since D59, and docs/13 planned "My work", but no screen offered either.

- The filters of the findings have an Owner group: Me, Nobody. They write into the filter bar like Risk and State do.
- The overview says how many open findings are the reader's and how many of them are late, each with a link to that list. The server counts them. A count that stopped early is shown with a plus, and one that failed is said to have failed, never shown as none.
- An owner is one person. The teams that CODEOWNERS names are shown on a finding and cannot be filtered by.

**Tables on a phone.** A wide table was cut, or had to be scrolled sideways. `Table stack` makes each row a block below 640 px: the first cell is its title, and every other value stands beside the heading of its column. The heading is read from the table, so the two cannot differ. Twenty-four tables use it. The roles of a table are written out, because a browser forgets them once the parts are laid out as blocks.

**Commands and resources to copy.** The Sources tab of an application showed, when the application had no source:

| Shown before | Why it could not work | Now |
|---|---|---|
| `curl` to `/api/v1/ingest` with `X-Rampart-*` headers | no such address, and nothing reads the headers | `rampart upload`, and `curl` to `/ingest/v1/reports` with the fields the command sends |
| a GitHub rule by `repository` | a federated rule needs the provider and the immutable ids (D22, D80) | `provider: github` with `repository_id` and `repository_owner_id` |
| `rampart upload` without a parser, on the empty lists | the parser is required (D130) | `--parser sarif` |

The address in the commands is the one the reader has open.

**Words.** Ticketing speaks of trackers, connections and tickets, not of containers, bindings and an outbox. Its details open when a tracker is picked, as on the other screens. The licences say their counts in a sentence instead of four boxes. A failed run says that nothing was read, not "0 new, 0 closed". A feed that was not tested says so. The baseline branch left the Sources tab: it is the application's, and it was repeated on every source.

**Tests.** `web/src/components/tableStack.test.tsx`, `web/src/routes/findings/ownerFacet.test.tsx`, `web/src/routes/overview/overview.test.tsx` (mine), and `web/src/routes/applications/application_sources.test.tsx` (what is copied).

## D254: a chart names an image that exists, and main never replaces a released chart (2026-12-25)

**Context.** Preparing v0.4.0 showed two faults of the release path, which no tag had gone through since D181.

- The chart's default image was `ghcr.io/rampart-aspm/rampart`. Nothing is published there. CI publishes `ghcr.io/taha2samy-3/rampart`, so an install with the defaults could not pull its image. The end-to-end tests load an image of their own and did not see it.
- Every push to main that touched the chart published it again under the number in `Chart.yaml`. After a release that would replace the released chart with another one of the same number. Its `appVersion` was the chart's number, for which there is no image.

**Decision.**

- The default is the repository that CI publishes to. If the project moves to an organisation, the default moves in the same change.
- A push to main publishes `<version>-main.<run>`, with the commit as `appVersion`: CI publishes the image of a commit under its SHA. A pre-release sorts below the release, and Helm installs one only when asked for by its number or with `--devel`.
- Only a tag publishes a plain number, for the chart and for the image.

- `hack/helm-tests/release.sh` runs in CI: it fails when the chart's image is not the repository CI publishes to, or when a tag differs from `version` or `appVersion` in `Chart.yaml`.

**Checked.** The registry was read without signing in: the image has the tags of v0.3.26, the old address has none, and the three charts this one depends on are there.

**Limits.** The image of a commit is published when the whole CI has passed, which is later than its chart.

## D255: what the first real installation showed (2026-12-25)

**Context.** v0.4.0 was installed over an older version on a cluster at a cloud provider. The feeds page said that CISA KEV failed with 403, and the server's log held an error that repeated.

**KEV.** `www.cisa.gov` answered 403 to the cluster. The same request, with the same client and name, got the file from another network, so the site refuses the network and not the request. Without this list no finding is known to be exploited, which changes scores and deadlines.

- The default address is now the file in `cisagov/kev-data` on GitHub, which CISA calls the mirror of its own data files. The two files were compared byte for byte and were equal. It answers a conditional request with 304, as the site does.
- The mirror follows the site: on 2026-12-23 by about two hours. That is less than the interval of the feeds, 6 hours.
- One default, not a second address tried in silence: what the ClusterFeed names is what is read. Whoever prefers the site sets `kev.url`.
- With `egress: deny` the new address is refused like the old one.

**A connector that could not be deleted.** A connector whose type is no longer accepted is not stored. Its deletion then failed with "connector not found", the finalizer stayed, and the resource with it. Nothing to remove now counts as removed. The other finalizers already did so.

**Log.** The libraries under controller-runtime had no logger: their messages were dropped, and a stack trace was printed that looked like a crash. They now log as the rest of the server does.

**Tests.** `TestParseFeedMirrorSpec_DenyRefusesPublicAddresses` (the new address), `TestDefaultKEVAddressIsOneEverywhere`, and `internal/operator/connector_delete_test.go`.

**Limits.** The 403 was seen from one provider. That the cluster reaches the new address is not proven until it runs there; the Metasploit feed already reads from the same host.

## D256: Trivy is an external analyzer, with Trivy inside it (2026-12-25)

**Context.** The owner asked for Trivy as an analyzer in Go: Rampart's contract on one side, Trivy run inside the container on the other, published on the organisation as the Sonatype analyzer is.

**Decision.** It has its own repository, `Rampart-Aspm/trivy-analyzer` (image `ghcr.io/rampart-aspm/analyzers/trivy`, chart `rampart-analyzer-trivy`). Nothing in Rampart names it: it is one more `ClusterExternalAnalyzer` or `ExternalAnalyzer`.

| Choice | Why |
|---|---|
| Trivy's own server runs in the container, and each SBOM is a `trivy sbom` against it. | The server downloads the database, replaces it when a new one is due and swaps it safely between scans. That code is Trivy's, so the analyzer has no database of its own to look after. |
| An address turns the inner Trivy off and uses a Trivy server that already runs. | Many clusters have one. Two databases of 2 GiB for the same answers are waste. |
| The answer is complete or it is an error. | Rampart closes what an analyzer no longer reports. A scan that fails, a server with no database, or a file of which Trivy read nothing is an error. |
| Names are translated, and what cannot be is counted. | Trivy answers nothing, without an error, for a distribution or a package namespace it does not know. Comparing it with Trivy's own scan of the same image found this for AlmaLinux, Oracle, Amazon and Mariner. |
| CI compares it with Trivy itself, on 20 real images. | The only proof that nothing is lost between an SBOM and Trivy. |

**Found on the way.** A package of a RHEL 8 module stream has the advisories of its stream. Syft writes the stream beside the package URL and Rampart keeps the package URL only, so neither the Trivy analyzer nor the built-in matcher can tell. The analyzer counts these packages and does not look them up. Rampart's own matcher does not look at modules yet: this is on the list.

**Not verified.** The analyzer called by a running Rampart in a cluster. The chart runs on kind in its own CI, and is called there as Rampart calls it.

## D257: an installation says what it is doing, and compares packages from the start (2026-12-25)

**Context.** The first real installation read an SBOM of 240 packages and showed no CVE. The page said "None open" for each package, which reads as "nothing is wrong". Three things were true at once, and no page said any of them: no analyzer was installed, the vulnerability database was not loaded, and the feeds had started with the wrong addresses. Now and then a page also said that an application was "not found", and the server's log had nothing about it.

### Packages

| Decision | Why |
|---|---|
| The built-in matcher is on by default (`sbomAnalyzer.enabled: true`). | An SBOM tool that compares nothing until somebody finds a setting is wrong by default. It uses the OSV data that the feeds load anyway. |
| "Are the packages checked?" is a table above the CVEs of an application: the list of packages, the database, and each comparison, with its state and time. | A CVE needs all three. The table shows which one is missing and links to where it is set. |
| A package says "Not compared", not "None open", when nothing compared it. | "None" is an answer, and there was none. |
| A comparison made before the database was loaded has the state `no_data`. | It ends well and finds nothing, which is not an answer either. |
| The sweep compares again when the OSV data is there for the first time. | Else the first SBOMs would wait for `analysis.maxAge`, 24 hours. |
| The counts of two analyzers are not added up. | Both may have found the same vulnerability. |

### Feeds

| Decision | Why |
|---|---|
| The first round waits for the ClusterFeed (`feeds.waitForResource`; the chart sets 2 minutes when it makes one). | The server started before the operator had stored the resource, read the default addresses, and was then busy with NVD. |
| The scheduler looks every 30 seconds whether the ClusterFeed changed, and syncs only the feeds that it changes. | A corrected address had no effect until the interval had passed. |
| A round is planned before it starts. The page shows what runs, since when, what waits and in which order, how long each took last, and between rounds the last one and the next. | The owner asked for it. "8 waiting" with no order and no time looks stuck. |
| NVD runs last. | Without an API key it is by far the slowest, and the others waited behind it. |
| A first failure is not a "last sync". Migration 108 clears the ones that were written. | A feed that had never worked said "synced today". |
| A feed that was still waiting when the server stopped goes back to what it was. | Nothing had happened to it, and it was shown as failed. |

### What the OSV feed did wrong, and the review of all feeds

On the same installation OSV failed after 45 minutes, and the page said "0 records". Making it try again would not have helped: the logic was wrong in several places.

| What was wrong | Now |
|---|---|
| *An advisory wrote the row of its CVE again, with the list of all its names (D215).* Wolfi's archive has 402,733 records, and up to about 3,800 are about one CVE, so the work grew with the square of that number. D215 was right about the name, and was tried only on distributions with few advisories for each CVE. | The row lists the first hundred names (`vulnerability_alias` has all) and is written only when an advisory has something new for it. Aliases and ranges are written as sets. |
| *The limit of 45 minutes counted from the start, for all ecosystems together.* It was set with NVD in mind, and NVD took 40 of the 45. | Each ecosystem is a step. `StepTimeout` counts from the last time something was read or written. The most for a step is 4 hours. |
| *The first ecosystem that failed ended the feed.* | The others are read. The error names what is missing, and the next round reads only that. |
| *What was loaded was not told.* | The page says which ecosystem is read, which of how many, and how many records. A feed that failed in part shows what it holds. |
| *NVD showed 36 records.* A later sync writes only what changed, and that number replaced the total. | The feed asks the NVD how many it holds, with one small request. |
| *A file that held nothing was "synced, 0 records".* For the exploitation sources it removed every row, and for NVD it stored a cursor, so the first full read never came. | It is a failure, and what the last good file said stays. |
| *A CVE that CISA takes off KEV stayed "exploited".* | The mark is taken off. A catalogue that lacks more than a tenth of what is known is taken for a cut one, and takes off none. |
| *EPSS wrote 434,000 rows every six hours,* although FIRST publishes once a day. | A row is written when its score, percentile or day changed. |
| *The alert for a stale feed did not see a feed that fails,* after a restart. | The time of the last good sync is reported whatever the state is now. |
| *A server that stopped during a sync asked for on the page* marked the waiting feeds as failed. | They go back to what they were, as in a scheduled round. |

**Measured** on 8,000 records of Wolfi for 503 CVEs, on one machine: the first read took 14.0 s and takes 7.8 s, the second took 25.9 s and takes 3.8 s. The write-ahead log went from 153 and 441 MB to 19 and 11 MB. The whole archive was not loaded.

**Left for later.** The ranges of an ecosystem that is taken off the list stay in the database. The first full read of the NVD starts again when the server restarts during it. Vulnrichment is downloaded whole each time.

### A database that does not answer

The two pools were fixed at 15 connections each, and PgBouncer in front of the database allowed fewer. Requests waited until they were given up. The handlers turned every error into 404.

- A request that the database did not answer is now 503 with `Retry-After`. The web app tries a 5xx again by itself, so a short failure is not seen. A 404 means that the thing is not there.
- `database.maxConns` (from 5) and `database.systemMaxConns` (from 12) set the pools. The second has a higher floor because a background job holds one connection for its lock while it works on another. docs/37 says how many connections the database must allow, and what PgBouncer needs.
- The log has a line for every 5xx, every failed statement, and every wait for a connection that ended without one, with the request's id. It never has the values of a statement.

**Limits.** An upgrade turns the matcher on where the setting was never made: it analyses every SBOM, 50 at a time, and opens findings, with their notifications and tickets. `sbomAnalyzer.enabled: false` keeps it off. Its resource is one for the whole cluster, so an upgrade stops where it was made by hand, and a second release in the cluster must leave it out (docs/38). The new order and the wait were tested on PostgreSQL and in the chart's rendering, not yet on the installation where the problem was seen.

## D258: coverage says what was tested, by which tool, and whether a zero is a result (2026-12-25)

**Context.** The radar of D101 showed how many findings each kind of testing left open. The owner asked it three other questions: was this side tested, by which tool, and what does a zero mean. It answered none of them well: a clean kind and the centre of the drawing are the same point, and the tools were only in the table under it. While the new drawing was designed, two zeros turned out to be false:
1. A scan by a tool of several kinds counted for all of them. One Trivy report of a repository's packages made secrets, infrastructure as code and images read as tested, with nothing open.
2. The vulnerabilities of an image are of the category `sca`. An image with 40 of them left "Container images" at zero.

**Decision.**

| Decision | Why |
|---|---|
| The radar is replaced by a shape with one side for each kind, in the table's order, with the table beside it. | The question is which kinds are tested. A side can be filled, outlined or empty; a distance from the centre cannot say "not tested". Five sides would put two kinds on one, and hide a gap. Eight would add supply chain, which few tools report. |
| A side has one of four states: open (the colour of its worst finding, and the count), clean (green, a check mark), not certain (an outline, a question mark), not tested (dashes). | Each has its own fill, mark and words, so colour is never the only sign. |
| Green (`--resolved`) means "tested and nothing open". | It was the colour of what is resolved already, and is not a risk colour. |
| The server says `unconfirmed` for a kind when something ran that can check it and nothing shows that it did. | None found is then not a clean result. |
| What shows it: the tool checks only this kind; the tool always checks it (Semgrep, ESLint and actionlint read code, Grype reads packages); the scanned asset is an image, for images; the tool found one of this kind here before; or one is open now. | These are what the stored data can prove. A Trivy report does not list which scanners were on. |
| Open packages of an image count on both rows, dependencies and container images. | A scan of the image found them. The page says so under the table. |
| A scan older than 30 days is hatched, and the table says "stale". | An old green side should not look like a new one. |
| Pointing at a side marks its row, and shows its tool and day in the middle; pointing at a row does the same. | The drawing and the table are one thing. A keyboard or a screen reader gets everything from the table and the sentence above it. |
| Tools have their usual names, each once (`web/src/lib/tools.ts`). | A clean run is recorded under its parser (`cluster:trivy`), so one tool stood there twice. |

**Also here: actionlint and ESLint.** Two parsers were added to the parsers repository (chart `rampart-parsers` 0.5.0), and the chart installs them. They read only what is about security: script injection, hardcoded credentials and unsafe commands in GitHub Actions workflows, and the security rules and plugins of ESLint. Style, types and bugs stay in the pipeline, where they stop the build. For Rampart both check `sast` and `secret`.

**Limits.** "Not certain" stays until a tool of that kind alone reports, or the tool finds something: a repository without secrets that only Trivy reads stays "not certain" for secrets. The Compliance page and `GET /api/v1/coverage` still take a scan by a tool of several kinds as evidence for all of them.

Code: `internal/query/scan_coverage.go`, `internal/compliance/compliance.go` (`Checks`), `internal/store/aggregates.go` (`OpenPackagesOnImages`), `web/src/routes/applications/ScanCoverage.tsx`.

## D259: a package that nothing could compare says so, and why (2026-12-25)

**Context.** OSV has 47 ecosystems and the feed reads the ones that are named, four by default. A package of any other ecosystem, such as one of Debian on an installation that does not load Debian, was listed with "None open". The analysis had completed (D257), so the page took its silence for an answer. Looking for the same mistake elsewhere found two more:
1. An ecosystem that was added later was used only when the analyses were a day old. D257 made them due when the first data arrived, not when more did.
2. The archive of one ecosystem can hold a few advisories of another: Wolfi's has some of Chainguard. Counting what is in the table would have called Chainguard loaded.

**Decision.**

| Decision | Why |
|---|---|
| The matcher itself says why it cannot compare a package (`matcher.GapOf`): `no_data` (its ecosystem, or its release of a distribution, is not loaded), `no_release`, `no_version`, `unsupported`. | The rules of what it can compare are in one place. A test holds the two together: a vulnerable package without a gap is found, and one with a gap is not. |
| `GET /api/v1/applications/{id}/components` has `not_compared` on such a package. The page says "Not compared" with the reason, counts them, and can show only these. The table on the CVEs tab has a row for them. | "None" is an answer, and there was none. |
| It is not said where an external analyzer completed or a scanner of packages reported on the asset, or where a vulnerability of the package is open. | They have their own databases, and what they compare is not known here. |
| An ecosystem counts as loaded when its own archive was read. With a custom feed of advisories, everything in the table counts. | What a custom feed brings cannot be told apart. |
| The feed notes when a round ended that read an ecosystem for the first time, and the sweep compares again what was compared before. | Else a package of the new ecosystem reads "none" for up to a day. Once a round, not once for each ecosystem. |
| The Feeds page names the ecosystems of OSV, and which are not loaded yet. | Nothing on the page said which they are. |

**Found and not changed: GitHub Actions.** OSV gives no package URL for them, and the matcher looks packages up by one, so loading `GitHub Actions` finds nothing. The page says so now ("a kind that cannot be compared"). To match them, the reference of a workflow has to be read as a version: `v4` is a tag that moves, and a commit says no version at all. Taking `v4` for 4.0.0 would report flaws that are fixed.

**Limits.**
- An external analyzer or a scanner that does not know a kind of package hides the gap: with Sonatype OSS Index alone, a Debian package still reads "None open".
- Between the load of a new ecosystem and the next comparison, a few minutes and longer where many SBOMs wait, its packages read "None open".
- With `rules.matchDirectOnly`, packages that are not direct dependencies are not compared, and the page does not say so.
- Changing the storage mode, or a release that changes how rows are written, reads every archive again, and every SBOM is compared again.

Code: `internal/analyzer/matcher/gap.go`, `internal/query/inventory.go` (`markNotCompared`), `internal/enrich/fetch.go` (`noteAddedEcosystems`), `internal/analysis/service.go` (`advisoriesSince`), `web/src/features/packages/NotCompared.tsx`.

## D260: a SonarQube search that reaches the limit of 10,000 results is not complete (2026-12-25)

**Context.** The SonarQube parser (D229) was written from the response examples in SonarQube's source, and had never read the answer of a real server. It was now run on the public projects of SonarQube Cloud. It read them well, with one serious mistake: a project with about 21,000 open issues says `total: 10000`, and gives 10,000. The parser took that for the whole answer. Of 201 security issues it saw 64, and Rampart would have closed the others as fixed. The source of SonarQube Server counts everything (`trackTotalHits`), so there the missing results were noticed.

**Decision.**

| Decision | Why |
|---|---|
| A search whose total is 10,000 or more is incomplete: the run ends with errors, what it found is stored, and nothing is closed. | Whether there are more cannot be known. A project with exactly 10,000 results is treated the same. |
| The commands in the README of the parsers ask for security only, in two searches: `impactSoftwareQualities=SECURITY` and `types=VULNERABILITY`. | The API cannot ask for either of the two in one search. In that project 36 vulnerabilities have no impact on security, and in another 278 issues with an impact on security are not of the type. Together they gave 201 findings, without reading the 21,000. |
| An issue that both searches find is one finding, and a result on two pages counts once. | Else a page read twice would hide one that is missing. |
| An issue of the type `VULNERABILITY` without an impact on security stays a finding, with the severity of its type. | SonarQube can be set to work by types, and the answer does not say which way is set. |
| The rules of GitHub Actions stay `sast`; those of `dockercompose` are `iac`. | actionlint's findings on the same files are `sast` (D258), and `docker` is `iac`. |

**Limits.** SonarQube sends no CWE numbers in these answers. No SonarQube Server was run: its behaviour is from its source. SonarQube Cloud gave no hotspots for the five projects that were tried; it has issues with the tag `former-hotspot`, which seems to be the reason. So the reading of hotspots is still checked against the examples only.

Code: `wasm/sonarqube` in the parsers repository (parsers #7), `internal/store/scan_coverage_test.go` (`TestSonarQube_EndToEnd_OnPostgreSQL`), `internal/testdata/reports/sonarqube/`.

## D261: everyone sees what works in the background (2026-12-25)

**Context.** Uploads, SBOM analyses and notifications go through a queue, and thirteen tasks repeat by themselves. Whether a report still waits, whether an analyzer fails, or whether the deadlines were worked out today was only in the server's log and in Prometheus, which a member does not have. The owner asked for a place that everyone sees.

**Decision.**

| Decision | Why |
|---|---|
| A page **Jobs** for every member, and an icon in the top bar of every screen with how many jobs run. | It is asked in passing ("is my report in yet?"), from wherever one is. |
| The queue and the schedule are two tabs. | One holds what somebody started, and it ends. The other is what Rampart does by itself, and it comes again. |
| The queue is read from River's tables, for one tenant, and nothing about it is stored a second time. | River's tables have no row-level security, so each query names the tenant. The names of the run and the application come from tables that have it. |
| A job shows its kind, tool, application, result and the error of its run or analysis. A notification shows no error. | The payload of a notification and the answer of its address can hold what not every member may read. The server's log has them. |
| A scheduled task has a record: `scheduled_task`, and its runs of one day in `scheduled_task_run`. | Before, nothing was written down when a task failed or did not run at all. |
| All tasks run through one package, `internal/schedule`. | There were nine copies of the same code around an advisory lock. The connection that holds the lock also writes the record, so no task needs a second one. |
| A task *runs* while its lock is held, and is *late* two minutes after it was due. | A server that is killed leaves no lock behind, so nothing says "running" for ever. |
| A failure for one tenant is shown to that tenant only. The page gives the reason as "the database did not answer in time" or "the server log has the reason". | One run works for every tenant, and an error can hold another tenant's name or an address. |
| Of a task that runs every five minutes or more often only the failures are kept one by one, with the time since when it has come round without a gap. | It would be 2,880 rows a day for one task, all the same. The page draws a band from that time, and never further back. |
| The row of the feeds takes its state and its next time from the feeds themselves. | Each feed has its own time (D257); six hours after the last round would be wrong. |
| A new report, analysis or change refreshes the page through the live stream; the open page also asks once a minute. | Notifications and scheduled tasks send nothing to the stream. |

**Found while building it.** The queue `advisory_refresh` has a worker, and nothing adds jobs to it: the refresh of an advisory happens within the request. It is not on the page. The worker is left for a later clean-up.

**Limits.**
- A job that ended is on the page for a day, and one that was given up for a week, because River deletes it then.
- What a member may see is not limited by application here, as it is nowhere yet. A read restriction has to cover this page too.
- A process without the system database role runs none of these tasks, and the schedule is empty. The page says so.
- With about 86,000 jobs in the table, a tenant's page took 0.12 to 0.17 seconds on a laptop.

**CI.** The test on a kind cluster is two jobs, `core` and `cluster-reports`: the second waits for the collector's intervals for 210 of its 530 seconds. The PostgreSQL tests are dealt to eight jobs, not five.

Code: `internal/schedule`, `internal/store/background_jobs.go`, `internal/query/jobs.go`, `web/src/features/jobs`, `web/src/routes/jobs`. Tests: `TestJobs_*` and `TestScheduled*` in `internal/store` and `internal/query`, `web/src/routes/jobs/jobs.test.tsx`, `web/e2e/background.spec.ts`, and "Everyone sees what works in the background" in `hack/e2e/kind.sh`.

## D262: the reference documents are complete, and CI keeps them so (2026-12-25)

**Context.** The decisions were written down as they were made, and three reference documents fell behind. docs/11 did not name 63 of the 132 paths of the API, and listed 33 routes of the first design that the server does not have. docs/12 stopped at migration 68 of 109. docs/04 did not have 12 kinds of resources.

**Decision.**

| Decision | Why |
|---|---|
| docs/11 has a table of every route, written by `hack/docs-index.py` from `openapi.json`. | A test already holds `openapi.json` against the server (D182), so the table cannot be wrong about what exists. |
| The routes that were designed and not built left the tables. A list at the end says what takes their place. | Somebody who reads the tables would call them. |
| docs/12 names each migration, and docs/04 each kind. These two are written by hand. | What a table is for is not in its DDL. |
| CI fails when a route, a migration or a kind is missing. | The gap came from nobody being told. |

**Limits.** The check sees that a thing is named, not that what is said about it is right. The first schema in docs/12 is still the design, with the notes at the top saying what changed.

## D263: a finding says that a newer version of its package exists (2026-12-26)

**Context.** The newest version of a package (D175) was shown only in the tables of packages. Somebody who opened a CVE of a package, or read the list of findings, did not see it. The owner asked for both.

**Decision.**

| Decision | Why |
|---|---|
| The list of findings has a column "Newest version": the newest version, and under it the version that has the fix. | They answer two questions: what is the smallest upgrade that fixes it, and what is the newest one. |
| The page of a finding, its pane, the window of a CVE in an application, and the page of a vulnerability say it too. The last one lists each installed version with its open findings. | What to upgrade is the first thing asked of a CVE. |
| When it is not known, the page says why: no registry is declared for the ecosystem, the last check failed, or the packages of a Linux distribution have no registry. | "Not known" alone reads like a fault. |
| The sweep also asks about the packages of open findings, not only about those of an SBOM. | A Trivy report without an SBOM names packages too. |
| Nothing is written on the finding. The versions are read with the page of findings, in one query. | A new version would otherwise rewrite every finding of the package. |
| The chart value `packageRegistries` declares the registries. It is empty by default. | The names of the packages go to the registry, so which one is asked stays the administrator's choice (D175). |

**Found while building it.** The filter `fix:true` read the column `finding.fix_available`, which nothing writes, so it never matched. It reads the fixed version of the report now, and the filters have "A fix is known".

**Limits.**
- Without a declared registry nothing is asked, and every package reads "Not known".
- The sweep reads all open findings of a tenant every ten minutes, without an index for it.
- A list with an open finding beside it hides the column; the pane says the version.

Code: `internal/query/package_versions.go`, `internal/store/package_latest.go`, `web/src/features/packages/NewestVersion.tsx`. Tests: `TestNewestVersionOnFindings`, `web/src/features/packages/newestVersion.test.tsx`, `web/e2e/ownership.spec.ts`, `hack/helm-tests/registries.sh`.

## D264: a finding has a team, from the CODEOWNERS file unless a person says otherwise (2026-12-26)

**Context.** D186 gives a finding the code owners of its path, and makes a person of that list its owner. A team in the file (`@acme/payments`) was only shown. The owner asked that the file gives a finding its team by default, and that a person can turn that off and choose the team in the web application.

**Decision.**

| Decision | Why |
|---|---|
| `finding.team` is a name, and `team_source` says where it comes from. Rampart keeps no list of teams and no accounts of GitHub. | Agreed before: Rampart knows a team by its name only. |
| The order: a person's choice for that finding; the first team the file names for the path; the team of the application. | The nearest statement wins, and an SCA finding of an image, which has no path in the repository, still gets a team. |
| The team in `@organisation/team` is its last part. A GitLab role (`@@maintainer`) is not a team. | A file names teams of its own organisation, and the other places say "payments". |
| Each application has a switch, "Assign the findings from the CODEOWNERS file", on by default. Off, the file sets neither a team nor an owner. What it had set is taken back; the list of code owners stays to read. | One switch with one meaning. Somebody who turns the file off does not expect it to go on naming people. |
| The team of the application can be chosen in the web application. It comes before the team of the Application resource and the owner in Backstage; empty gives the choice back to them. | The owner asked to assign it there. The page says "chosen here", so it is seen that it differs from the resource. |
| A maintainer changes the switch and the application's team. A triager gives a finding, or many at once, to a team. | The same roles as for the file and for the owner. |
| "No team" set by a person is a choice too, and stays. | As for the owner (D186). |
| `team:payments` and `team:none` filter, whatever the case. `GET /api/v1/teams` lists the names in use. | The menu suggests them; any other name is taken. |
| "Most late, by team" on the overview counts by the finding's team. | One application can have the work of several teams. |

**Two writers at once.** The file is applied after every scan and whenever something changes. One run at a time works on an application, and a finding that a person changed after it was read is read again and not written over. Before, a person's change in that moment was lost.

**Limits.**
- A finding stored before this version gets its team at the next scan of its application, or when the switch, the file or the team is changed.
- A person's choice for one finding cannot be given back to the file; the person can only name another team.
- "My team" is not a filter yet: it comes with the reading restriction per application.
- Automation policies do not read the team. They read `codeowners`.

Migration 110. Code: `internal/store/codeowners.go`, `internal/domain/codeowners.go`, `internal/query/ownership.go`, `web/src/routes/applications/ApplicationOwnershipSection.tsx`. Tests: `TestTeamOwnership*`, `TestCodeownersTeam`, `TestApplicationTeam`, `web/src/features/triage/team.test.tsx`, `web/e2e/ownership.spec.ts`.

## D265: the CI gate stays closed when it cannot read what a run found (2026-12-26)

**Context.** The gate answered "pass" when the results of a finished run could not be read from the database: it took that for "nothing new". It also sent the text of the database error to the pipeline when the runs could not be read.

**Decision.** Both cases fail the gate, with a reason that says what could not be read. The error is in the server's log only.

Code: `internal/query/gate.go`. Test: `TestGate_StaysClosedWhenResultsCannotBeRead`.

## D266: what the CI gate answered is kept, and everyone sees it (2026-12-26)

**Context.** `POST /api/v1/gate` told the pipeline whether a build may go on and kept nothing. Who wanted to know why a pull request was refused had to find the log of the pipeline, and nobody could see how often builds are refused, or that reports never arrive. The answer also named a finding by its key only: `title` was declared and never filled.

**Decision.**

| Decision | Why |
|---|---|
| Every final answer is a row of `gate_verdict`: the build, its applications and runs, what was expected, the threshold, the result, the counts, the reasons and the findings that block. | These are the questions that somebody asks about a refused build. |
| Five results: `passed`, `blocked`, `run_failed`, `not_read`, `timed_out`. When several are true, a finding that blocks comes first. | A finding is what a developer can act on. `not_read` is the case of D265: calling it a failed report would send somebody to look at a report that is good. |
| An answer that only says "still waiting" is not kept. | It is not a decision. A pipeline without `--wait` asks again and again. |
| The same answer about the same build moves the time of its row and counts. Another answer is another row. | A build that was refused and then passed shows both, and a pipeline that asks each minute does not fill the table. |
| At most 50 blocking findings are stored, the worst first, with the full count beside them. A difference past the fiftieth is still another answer. | A first scan can bring thousands. |
| A verdict that cannot be stored changes nothing for the pipeline; the server logs it. | The gate decides builds. Its history must not. |
| The title of what a run found is stored with the run's results. | A finding of a pull request is in no other table. |
| `GET /api/v1/gate-verdicts` is for every member; an ingest token may not read it. Verdicts go 90 days after the pipeline last asked. | As for held closes. A pipeline's token uploads and asks; it does not read (D80). |
| The web application has a tab **CI gate** on Ingestion, for all builds, and a tab **Builds** on each application. | One is for who runs the pipelines, the other for who works on the application. |
| A finding in the list is a link when the inventory has it now. | One of a pull request has no page until it is merged. |

**Also here.** A parser that is switched off in the chart no longer needs its image and SHA-256 when the modules are delivered. Before, `parsers.defaultParsers.eslint.enabled: false` still stopped Helm with "parsers.modules.eslint.sha256 is required".

**Limits.**
- A build of which no report arrived has no application, because the pipeline does not name one. It is on the Ingestion page only.
- What was found before this version has no title, and its key stands there.
- As everywhere now, a member sees the builds of the whole tenant. The read restriction for each application has to cover this too.

Migration 111. Code: `internal/domain/gate.go`, `internal/store/gate_verdict.go`, `internal/query/gate_verdicts.go`, `web/src/features/gate/GateVerdicts.tsx`. Tests: `TestGateVerdicts_*`, `TestGate_KeepsItsVerdict`, `web/src/features/gate/gate.test.tsx`, `web/e2e/gate.spec.ts`, `hack/helm-tests/parser-switch.sh`.

## D267: a failed job can be tried again, a scheduled task can run now, and people are told when work stops (2026-12-26)

**Context.** The Jobs page (D261) shows the background work, and nobody could act on it. A report that failed because its parser was missing had to be sent again by the pipeline. A notification that was not sent gave no reason. A task that failed every day, or a scanner that stopped, was seen only by somebody who opened the page.

**Decision: acting.**

| Decision | Why |
|---|---|
| `POST /api/v1/jobs/{id}/retry` for a job of the caller's tenant that failed for good. `can_retry` in the list says which. It needs `integrations.manage`, the permission that retries tickets. | It is the same act on another queue. |
| A report: the run goes back to `queued` and the job to the queue in one transaction. | A run that says "queued" with no job behind it would wait for ever. |
| Refused for a report that was removed, or whose bytes are not the declared ones. | Another attempt reads the same bytes. |
| An analysis is asked for again through its claim, under the 5-minute cooldown, and its old job stays as it ended. | The sweep may have queued the same analysis since. The claim is what keeps it single. The cooldown counts for this analyzer only: it guards that analyzer's quota. |
| `POST /api/v1/schedule/{id}/run` writes the request to `scheduled_task.requested_at`. Each loop looks every 15 seconds, and looks again when it holds the lock. | The server that answers may not be the one that runs the task (D243). The second look makes one request one run. |
| It needs `feeds.sync`, at most one start in 5 minutes. | A run works for every tenant, as a sync of the feeds does. |
| Not offered for a task that comes round within 5 minutes, nor for the feeds. | The first gains nothing. The Feeds page has a button for each feed. |

**Decision: why a notification was not sent.** The class is kept with the job: `refused`, `not_reachable`, `timed_out`, `credentials`, `not_allowed` (the address guard of D69) or `other`. The text of the error can hold an address or a secret, so it stays in the log.

**Decision: telling people.**

| Decision | Why |
|---|---|
| `task_failing` after three failures in a row, once, and `task_recovered` at the first good run after it. | One failure is often a database that restarts. A message for each run would be ignored. |
| Counted for each tenant. Tasks that begin to fail together are one message. | A task can fail for one tenant only. A slow database fails many tasks. |
| Not for the feeds. | Every round of theirs is a message already. |
| `source_silent` when a tool that reported on an application sends nothing for longer than `ingestionPolicy.maxSilenceDays`, once, until it reports again. A source that does not set it tells nobody. | How long is normal differs for each pipeline, so it is in the resource and not in the code. |
| A tool counts once one of its reports was read. After that any report counts, also a failed one or one of a pull request. | The question is whether the scanner still sends. |

All three are events that a connector may name in `spec.routing.events`.

**Limits.**
- A tool that reports on pull requests only, and no longer on the main branch, is not silent.
- A report that failed half-way and is tried again counts what its first attempt stored as known, so those findings are not announced as new.
- River removes a job that was given up after 7 days, and a cancelled one after a day. Then there is nothing to try again.

Migration 112. Code: `internal/store/job_control.go`, `internal/store/job_alerts.go`, `internal/schedule/schedule.go`, `internal/connectors/reason.go`, `internal/scoring/job_alerts.go`, `internal/query/job_control.go`, `web/src/features/jobs/AskButton.tsx`. Tests: `TestRetryJob_*`, `TestRunTask_OnPostgreSQL`, `TestTaskAlerts_OnPostgreSQL`, `TestSilentSources_OnPostgreSQL`, `TestSendReason*`, `web/src/routes/jobs/jobs.test.tsx`, `web/e2e/background.spec.ts`.

## D268: people see and end their sessions and tokens, and a person's token follows the person (2026-12-26)

**Context.** Nobody could see where they were signed in, or which API tokens were good, and nobody could end one. A token made by `rampart login` lasts 30 days and held only the name and the role of the day it was made. A person who lost a role, or left the tenant, kept both through the token; only SCIM ended it, by comparing names. `rampart logout` removed the file and left the token good. `api_token.last_used_at` was never written, and no expired session or token was ever deleted, although each CI run makes a token.

**Decision.**

| Decision | Why |
|---|---|
| `GET` and `DELETE` on `/api/v1/sessions` and `/api/v1/tokens`. An administrator has everybody's of the tenant; everyone else their own. | The same rule as for the assistants (D242). |
| Another person's session or token answers 404, not 403. | A refusal would say that the id exists. |
| No token, hash or part of one is sent. | `prefix` is the start of the hash, so it helps nobody to recognise a token. |
| `api_token.user_id` names the person of a token. It is refused once they are switched off or no longer a member. | A session behaves in the same way. |
| Such a token has the lower of two roles: the one it was made with, and the one the person has now. | Losing a role takes effect at once. A higher role needs a new `rampart login`, so an old token does not gain rights unseen. |
| A new password of the local administrator ends their tokens too. | It ended their sessions and assistants already. |
| `DELETE /api/v1/tokens/current`, which `rampart logout` calls. The file is removed whatever the server answers, and the command says when the token is still good. | The token works wherever it was copied to. |
| The token of a CI run is listed and an administrator can end it. It cannot end itself. | An ingest token uploads and asks the gate, and nothing else (D80). It lasts 15 minutes. |
| `last_used_at` is written at most every 5 minutes. | A busy pipeline does not write on every request. |
| Expired tokens go after a day. Expired sessions go at the next sweep, except the newest of each person. | The People page and SCIM read the provider and the groups of the last sign-in from it. |
| The screen asks before it revokes a token that is not tied to a person. | Nobody can make that one again with `rampart login`. |
| Each end is in the audit log with the person it was of. | The row is gone, so its id says nothing later. |

**Existing tokens.** Migration 113 gives a token that is good now to the one member with that e-mail. It leaves out a token of a scan source, the first administrator token, and an e-mail that two members have. Those stay as they were and are listed as "Not tied to a person".

**Not stored.** The address and the browser of a session. They are personal data, and storing them is the owner's decision.

**Limits.**
- The lists hold the 500 used last, with the total.
- A token that is not tied to a person ends only by its date or by an administrator.

**Also here.** CI ends the run of a pull request when a newer push arrives. The download of kube-apiserver for the operator tests is tried five times; one answer of 503 failed the job before.

Code: `internal/store/signin.go`, `internal/query/signin.go`, `internal/store/postgres.go` (`LookupTokenByHash`), `internal/store/housekeeping.go`, `cmd/rampart/status.go`, `web/src/routes/administration/SignInsSection.tsx`. Tests: `TestSessions_*`, `TestTokens_*`, `TestCLILogout`, `web/src/routes/administration/signins.test.tsx`.

## D269: analyzer findings populate `purl_base`, and migration 114 backfills earlier rows (2026-12-27)

**Context.** `internal/analyzer/matcher`, `internal/analysis` (`attach`), and `internal/ingest` (`stagedRecord`) omitted `PackageLocation.PurlBase`, and `UpsertFindings` did not write the indexed `finding.purl_base` column. Because `ListInventoryComponents` joins on `o.location->'package'->>'purl_base' = comp.purl_base`, both `SBOM → Packages` and `Licenses` displayed zero open CVEs on every package even when open findings existed.

**Decision.**
- Populate `PackageLocation.PurlBase` (via `normalize.CanonicalPURL`) in `matcher`, `analysis.attach`, and `ingest.stagedRecord`, and persist `finding.purl_base` in `UpsertFindings` (`COALESCE(EXCLUDED.purl_base, finding.purl_base)`).
- Migration `114` backfills existing `occurrence.location->'package'->>'purl_base'`, `finding.location->'package'->>'purl_base'`, and `finding.purl_base`. It first lifted `FORCE ROW LEVEL SECURITY` inside its transaction, which stopped every reader; since D271 it works tenant by tenant and locks no table.

## D270: `github`, `wolfi`, and `chainguard` package registries, commit SHA comparison, and hardening (2026-12-27)

**Context.** Users wanted outdated-version checks for pinned GitHub Actions (commit SHA hashes) and Wolfi/Chainguard APK packages without querying Alpine packages or exhausting GitHub API quotas.

**Decision.**
- Add `github`, `wolfi`, and `chainguard` to `domain.PackageRegistryEcosystems`, `registry.Ecosystems`, and both CRD trees (`v1alpha1` mirrored to Helm, bundled via `hack/crds-bundle.py`).
- Map `PurlTypes` to `apk/wolfi` and `apk/chainguard` so `pkg:apk/alpine/%` is never queried. `PackageOfPurl` parses normalized `arch` qualifiers (`arm64` → `aarch64`) when present, and `apkIndex` checks `sc.Err()` so partial indexes are never cached and negative-caches upstream fetch/parse failures (excluding context cancellations/deadlines) for `5m`. Note: because `StalePackages`/`UndatedVersions` currently key on qualifier-stripped `purl_base`, production APK index lookups default to `x86_64` until multi-arch schema keying is added.
- Store `package_latest.latest_commit` and `package_version_published.{resolved_tag, compare_status, behind_by, compared_against}` (migration `115`). Keep `compared_against` as `latest_version@latest_commit` so floating tags re-compare when their target commit moves. Always update `fetched_at`/`expires_at`/`error` on conflict in `SaveVersionsPublished` (preserving a known `published_at`) so rate-limit backoff persists across sweep rounds.
- Recognize secondary GitHub rate limits (`403` with `Retry-After`), single-flight and bound `ghTags` (with refcounted flight entries so eviction never breaks in-flight deduplication or leaks mutexes for failing repos), wait on the per-registry limiter between chained GitHub API calls in both `ResolveWith` and `ResolveGitHubRef`, and use consistent SemVer/prerelease tag matching in both `pickLatestGitHubTag` and `betterGitHubTag`.
- Preserve `latest_commit` on transient peel failure for the same `latest_version`, while clearing it if a new `latest_version` arrives without a SHA.
- In `ApplicationLicensesSection`, show `Not compared` when `vulnerabilities === 0 && not_compared` (matching `SBOM → Packages`), and label `compare_status === 'ahead'` honestly.

## D271: an analysis that was left behind recovers, and six faults of 0.4.4 to 0.4.8 are removed (2026-12-30)

**Context.** A review of #66 to #77 read the changes again, with the code around them. It found six faults that a user would meet.

**1. An analysis could stay "running" for ever.** #74 made the write of a result depend on the claim it was started with (D273). The first attempt of a job then could not write over a row that its own attempt before it had left as running, and a result written while the server was stopping used the cancelled context and was lost. The SBOM showed "running" and was never due again.

| Decision | Why |
|---|---|
| The claim's own time (`sbom_analysis.created_at`) goes with the job as `claimed_at`, and a write says which claim it belongs to. | A job that is tried again takes its own row over. A job whose claim somebody else replaced writes nothing. A status alone cannot tell the two apart. |
| A row that has been pending or running for an hour (`domain.AnalysisStaleAfter`) is due again. | A server that was killed writes nothing at all, so something else has to notice. The request for a new analysis and the removal of old SBOMs use the same hour. |
| The last write of an analysis, and its event, have 15 seconds of their own and are not cancelled with the job. | The server stops by cancelling its jobs. The result was already there. |
| A job from an older version has no `claimed_at`. Its later attempts take the row over. | An upgrade finds such jobs in the queue. |

**2. "Fixed in" could name a version of another release.** The fallback of #76 took the lowest fixed version of any range of the package. Debian 12 was shown the fix of Debian 11, and a branch that has no fix was shown the fix of another branch.

| Decision | Why |
|---|---|
| The fix comes from the ranges of the component's own release and source package, compared with the comparator of its ecosystem. It is the same rule as for a match. | A finding and its fix must not disagree about which range applies. |
| A range that the component is in and that has no end means no fix is shown. | The publisher says that this branch is not fixed. A number from elsewhere would send somebody to a version that does not help. |
| Findings in one row that do not agree on a fix show none. | One row stands for all of them. |

**3. A Lua parser could read files of the server.** The base library of the interpreter holds `dofile`, `loadfile`, `require` and `module`, which open files, and `load` and `loadstring`, which run code nobody reviewed.

| Decision | Why |
|---|---|
| A script gets a list of allowed functions. Everything else in the base library is removed. | With a list of forbidden ones, a function that a later version of the interpreter adds would be open. |
| `print` can be called and does nothing. | It wrote parts of the report to the server's log. |

**4. Migration 114 stopped the application while it ran.** It lifted row-level security with `ALTER TABLE`, which locks the table against every reader until the transaction ends, and the previous version still serves during an upgrade (D4). The Job had ten minutes, and a run that was cut off started from the beginning.

| Decision | Why |
|---|---|
| It works as each tenant in turn, 2000 rows at a time, with a commit after each. It locks no table. | Readers wait for nothing. |
| It looks only for rows that still need the value. | A run that was cut off goes on where it stopped. A database that has it already is not touched, because goose does not run it again. |
| The Job has an hour and ten tries. | Ten minutes is not enough for a large installation, and the first install waits for PostgreSQL by failing. |

**5. Anybody could stop `rampart login`.** #74 refused a new sign-in code once 1000 were waiting. A thousand requests without a sign-in stopped everybody for 15 minutes.

| Decision | Why |
|---|---|
| At 1000 the oldest code that nobody approved gives way to the new one. | The memory stays bounded, and nobody is refused. |
| One address may ask for one code a second, after a burst of 10. | It then needs longer to fill the table than a code lives (15 minutes), so it cannot push out somebody else's. |
| The chart has `server.trustedProxies`. | Without it every visitor behind an ingress has the ingress's address and shares its limit. The setting existed, and the chart did not offer it. |

**6. One feed made the others wait.** The five minutes between two syncs were counted for all feeds together, in the memory of one replica. After a sync of KEV nobody could sync OSV, and a failed sync had to be waited out too.

| Decision | Why |
|---|---|
| The wait belongs to the feed and is read from its newest sync in the database. | Every replica gives the same answer, and a scheduled sync counts. |
| A feed that failed may be asked for again after 30 seconds. | Whoever mended the cause should see it work. |
| A request for all leaves out the fresh feeds and names them. It answers 429 only when all are fresh. | The rest is still worth syncing. |

**Also here.** A matcher that is built without a comparison uses the ecosystem comparator, as D157 decided. The old default was left from before.

**Limits.**
- Codes for `rampart login` are in the memory of one replica. With several replicas the sign-in needs the same one to answer.
- Many addresses together can still push out codes. That needs a thousand new codes in the time that one person takes to sign in.
- A Lua script has no limit of memory or of steps. It comes from the owner of the cluster, never from a tenant (D273). Both limits are there since D278.
- A database that ran the old migration 114 keeps its result. Both write the same values.

Code: `internal/analysis/service.go`, `internal/store/analysis.go`, `internal/analyzer/matcher/fixed.go`, `internal/store/fixed_versions.go`, `internal/integrations/lua/parser.go`, `internal/store/migrations/00114_backfill_finding_purl_base.sql`, `internal/auth/device.go`, `internal/ratelimit/middleware.go`, `internal/query/feeds.go`. Tests: `internal/analysis/recovery_test.go`, `TestAnAnalysisLeftBehind_OnPostgreSQL`, `internal/analyzer/matcher/fixed_test.go`, `TestFixedVersions_OnPostgreSQL`, `TestVulnerabilityMatrix_FixOfTheOwnRelease`, `TestLuaScriptCannotReachTheHost`, `TestMigration114BackfillsWithoutStoppingReaders`, `TestDeviceCodes_AFloodDoesNotStopALogin`, `TestDeviceCodesAreAskedForSlowly`, `TestFeedSyncCooldownIsPerFeed`, `hack/helm-tests/migrate-and-proxies.sh`.

## D272: a chart of CVSS against EPSS on the vulnerabilities page (#66; written down 2026-12-30)

**Context.** The list showed a severity and a score. It did not show which of many "critical" vulnerabilities is likely to be exploited, or that one package brings most of them. This record and the three after it were written after the change; the reasons are those the change and its code give.

**Decision.**

| Decision | Why |
|---|---|
| One point is a vulnerability in a package with its installed and its fixed version. | The same CVE in two packages is two pieces of work. |
| Both scores are drawn, CVSS for the damage and EPSS for the likelihood. | They answer different questions, and a single number hides which one is high. |
| A pair without a score is counted and listed. It is not drawn at zero. | Zero would say "will not be exploited", and nobody said that. |
| Only findings with a vulnerability id are in it. | A secret or a code finding has no EPSS. |
| `GET /api/v1/vulnerabilities/matrix` sends 500 pairs, at most 2000, with the total. Exploited ones come first, then by EPSS and CVSS. | The browser draws every point. |

**Limits.** The bars of packages were counted from the pairs that were sent, and the text called the order "highest-risk". D276 corrects both.

Code: `internal/store/vulnerability_matrix.go`, `web/src/features/cve-matrix/`.

## D273: limits on what a tenant, a VEX file and an old job may do (#74; written down 2026-12-30)

| Decision | Why |
|---|---|
| A VEX statement without a date, or with one more than five minutes ahead, never overrides what a person decided. If the history of a finding cannot be read, the statement is left out. | "Newer wins" is only safe when the date can be believed. |
| A Tenant resource cannot claim a namespace of the system (`kube-system`, `cert-manager` and others) or the one Rampart runs in. `default` is allowed. | A tenant's namespace gets a role that reads its secrets. Small installations use `default`. |
| A parser of a tenant is a mapping only. Lua, WASM and native ones need a `ClusterParser`. The runtime `declarative` is gone; nothing read it. | A tenant brings data, not code (docs/34 F14). |
| The result of an analysis is written only by the job whose claim it is. | Two jobs for one SBOM could overwrite each other. D271 corrects how this was done. |
| Sign-in codes that wait are limited to 1000, and each of the device endpoints has its own limit per address. | They take memory before anybody has signed in. D271 changes what happens at the limit. |
| A code that was denied cannot be approved afterwards, and the other way round. | The first answer counts. |
| A sync of the feeds cannot be asked for again at once. | It is traffic to a public source and work on the findings of every tenant. D271 makes it a rule for each feed. |
| The limits of the migration Job are values of the chart. | One size does not fit every database. |
| Actions in the workflows are pinned to a commit. The SLSA generator keeps its tag. | A tag can be moved. The verification of the image asks for that tag by name. |

Code: `internal/ingest/processor.go`, `internal/query/vex.go`, `internal/domain/tenant_namespace.go`, `internal/ingest/package_parsers.go`, `internal/auth/device.go`, `internal/ratelimit/middleware.go`.

## D274: business units as a tree, and a summary on pointing (#75; written down 2026-12-30)

**Decision.** The view by business unit has a second form, a tree of cards that can be folded. Pointing at a unit or an application, or moving the focus to it, shows a short summary. The table stays the first form, because it sorts and holds more rows. The summary says "overdue" and no longer "SLA", because the number is of findings past their date.

**Limits.** The summary covered the last rows and did not close with Escape. D276 corrects both.

Code: `web/src/routes/applications/UnitsTree.tsx`, `SummaryCards.tsx`.

## D275: the ranges of the NVD are kept, for packages of known registries (#76; written down 2026-12-30)

**Context.** The NVD sends the affected versions of a CVE (`cve.affected`) while its own analysis is still waiting. Rampart threw them away, so a CVE that OSV has only as commits of a repository had no fixed version.

**Decision.**

| Decision | Why |
|---|---|
| These ranges are stored in `vulnerability_affected` with the source `nvd:<CVE>`, next to OSV's, and replaced each time the NVD sends the CVE again. | One place to look, and a range that was withdrawn does not stay. |
| Only when the vendor is the name of a known registry, such as `npm` or `maven`, and never for a distribution. | A product name of the NVD is not a package name. A distribution fixes a fault under its own version number. |
| A range without an end is left out. | It would match every version. |
| A finding whose scanner gave no fix shows one from these ranges when it is read. The finding is not changed. | Its content decides whether a report has something new. |
| The text is "No fix reported" and no longer "No fix is known". | Rampart knows only what was reported to it. |

The matcher reads the same table, so these ranges also find vulnerabilities, not only fixes.

**Limits.** A CVE that was stored before gets its ranges when the NVD changes it or somebody refreshes it.

Code: `internal/enrich/nvd_sync.go`, `internal/enrich/advisory_live.go`, `internal/store/fixed_versions.go`.

## D276: the CVSS against EPSS chart counts everything, and can be used without a mouse (2026-12-30)

**Context.** D272 left two limits, and the review of #66 and #75 found more of the same kind. The chart gets 500 pairs of a vulnerability and a package, and everything on the screen was counted from those: a package with 300 vulnerabilities could show 12. The points were sorted again whenever one was pointed at, so the keyboard lost its place, and up to 500 of them were each a stop of the Tab key.

**Decision.**

| Decision | Why |
|---|---|
| The server counts the packages, the pairs and the pairs without a score over all findings. Only the lists are cut. | A number on a screen must be of what it names. |
| `GET /api/v1/vulnerabilities/matrix` takes `package`, up to 50 times. The table of a chosen package, and the page of a vulnerability, ask by package. | The first 500 pairs of everything may hold few or none of that package. |
| A package is compared by its key: the purl without the version, or the name when there is no purl. | The page of a vulnerability also matched by name alone, so `requests` of PyPI met `requests` of npm. |
| The text says the order: known exploited, then EPSS, then CVSS. It stands above the table too. | "Highest-risk" was not true, and with the chart off nobody was told that the list was cut. |
| The plot is one stop of the Tab key. The arrow keys go along the axes, Home and End to the ends. The points keep their order, and what is highlighted is drawn once more on top. | It is the pattern of WAI-ARIA for one widget with many parts. An element that moves in the page loses the focus. |
| The box that describes a point has one height where the bars are below it. | It grew when a bar was pointed at, moved the bar away, and the click missed. A test in a browser found it. |
| A finger on the plot scrolls the page. | The plot took the gesture and did nothing with it. |
| The summary of an application or a unit goes to the top of the window when it would cover its own row, and Escape closes it. | WCAG 2.2, 1.4.13: what appears on pointing can be dismissed. |
| The summary says "Critical and high" and no longer "Exposure". | That is what the number counts. "Exposure" is the name of a setting: whether an application faces the internet. |

**Also here.**
- Changing tenant asks for `allowedTenants` of the identity provider, as signing in does. Before, a member of a second tenant could switch into it although the provider was not allowed there.
- A version of digits only, such as the date 20240131, is not taken for a commit of GitHub, unless it has 40 digits.
- The search of the review script follows no symbolic link of a pull request, and its own checkout keeps no credentials.

**Limits.**
- Two points at one place look like one. The arrow keys reach both.
- In a low window the summary can cover the right side of a row in the middle. It fits neither above nor below.
- The plot draws the pairs that were sent, 500 at most. The rest is in the table, package by package.

Code: `internal/store/vulnerability_matrix.go`, `internal/query/vulnerabilities.go`, `internal/auth/handlers.go`, `internal/registry/github.go`, `web/src/features/cve-matrix/`, `web/src/routes/applications/SummaryCards.tsx`. Tests: `TestVulnerabilityMatrix`, `TestVulnerabilityMatrix_PackagesCountVulnerabilities`, `TestServerProvider_SwitchNeedsAnAllowedTenant`, `hack/ai_review_test.py`, `CvssEpssMatrix.test.tsx`, `web/e2e/matrix.spec.ts`.

## D277: decisions from a VEX file, with a preview that says what the import does (2026-12-30)

**Context.** [docs/57](57-plan-visibility-and-control.md) had one gap left: a VEX file could be imported only with the CLI or the API. Before a screen could show a preview, the preview had to be true. It was not:

- The statements of a document were applied one after the other. A finding does not go from `not_affected` to `fixed`, so where an older statement said the first and a newer one the second, the newer one was refused and the older one stayed. The rule is that the later statement wins (docs/05 section 7).
- A dry run did not carry the result of one statement to the next. With two statements about one finding it said something else than the import, and counted the finding twice.
- Only the first 5000 findings of a statement were read. The rest was not decided, and nobody was told.

**Decision.**

| Decision | Why |
|---|---|
| The statement that counts is chosen for each finding first: the latest one. Then each finding is decided once. The VEX statements inside an SBOM follow the same rule. | An older statement cannot stand in the way of a newer one, and a preview and an import take the same path. |
| `matched` and `applied` count findings, each once. | A number on a screen must be of what it names. |
| All findings of a statement are read. | A decision that leaves some out has to say so, and there is no reason to leave any out. |
| The answer has `changes`: each finding with its package and its state before and after, 500 at most. `applied` is the number of all. A finding that could not be changed is named with its vulnerability and package. | "2 findings would change" does not tell a person whether that is right. |
| The SBOM tab has an Import VEX button for those who have `findings.triage` on the application. The file is checked as soon as it is chosen. Nothing changes before the second button, which says how many findings it changes. | The preview is not a step that can be skipped. |
| The browser keeps the bytes of the file that was checked, and sends those. | A file that changes on the disk between the two steps would be applied without a preview. |
| The import is for the application on the screen only. | It is what the preview shows. The CLI can still import for everything a person may triage. |
| After an import that stopped, the screen says that some findings may be changed, and that the file can be sent again. | The findings are decided one by one, not in one transaction. What is already as the file says is not changed again. |
| `rampart vex import --dry-run` lists the changes too. | The same question is asked there. |

**Limits.**
- Between the preview and the import somebody else can decide a finding. The result shows what was done, not what was said before.
- The reasons for a refusal come from the server in English.
- CSAF VEX is still not read.

Code: `internal/query/vex.go`, `internal/ingest/processor.go`, `internal/store/audit.go`, `web/src/features/vex/`. Tests: `internal/query/vex_import_test.go`, `TestProcessSBOM_VEX_OnlyTheLatestStatementCounts`, `TestVEX_ImportDecidesFindingsAndExportRoundTrips`, `VexImportDialog.test.tsx`, `web/e2e/vex.spec.ts`.

## D278: six small faults before the trial goes on (2026-12-31)

**Context.** They were on the list of small faults. Reading the code again showed that two of them were larger than the list said: the address of the ingress stood in the audit log for every change, not only for signing in, and an inner error could be shown in more than ten places, not one.

| Fault | Now | Why |
|---|---|---|
| The limit of password sign-ins, and the audit log, took the address of the peer. Behind an ingress that is the ingress, for everybody: ten wrong passwords of one person in a minute stopped all others. | The address comes from one place, `internal/clientip`, for the rate limits, the sign-in limit, SCIM and the audit log. It believes `X-Forwarded-For` only from `server.trustedProxies` (D84). | Three copies of the same question had two different answers. |
| Any member could delete a saved view of anybody. | The person who saved it can, and an administrator for one that everybody sees. One that somebody keeps for themselves is not found by others. The button follows the same rule. | A view that a team works with could disappear by one click. |
| Any member could ask the server to check a connector. | It needs `integrations.manage`. Others can still write the resource in the form and copy it. | The check looks the address up from the server's network, so the answer says which inner names exist. |
| The text of a database error was shown to the caller. | It goes to the log, with the request id. The caller reads what could not be done. A held close that was decided already is a conflict (409), and no longer a bad request. | Such a text can hold names and addresses of the database. |
| A Lua script had no limit. | It is stopped after `limits.timeoutSeconds` (five minutes when not set), without the time the server needs to save a finding. It is stopped when the memory grows by more than `limits.maxMemoryMB`; without that value, when the server uses 80 % of its own limit. `string.rep` makes at most 16 MiB. | A script runs inside the server. A mistake in one would take every job with it. |
| `risk.epss_score` was 0 for a finding whose EPSS nobody knows. | The field is left out. For the policies `vuln.epss` stays 0. | "Unknown" is not "0 %". The screens did not show it, but the API and an assistant did. |

**Also here.** The scripts of `hack/e2e` fetch charts through `retry` in `hack/e2e/lib.sh`. The upgrade test failed on `main` because GitHub answered one download with 502. A test itself is never tried again.

**Limits.**
- `server.trustedProxies` has to be set to the addresses of the ingress. Without it the address is still that of the ingress, because a header from an unknown peer can be forged. Rows that are in the audit log already are not changed.
- Go cannot tell whose memory is in use, so the memory of other jobs that run at the same time counts for the script too. The heap is looked at 40 times a second. One step of a script that takes very much at once can be faster than that.
- `limits.timeoutSeconds` of a WASM parser for reports is still not read. Its memory limit is.

Code: `internal/clientip/`, `internal/integrations/lua/limits.go`, `internal/query/{missing,groups_views,held_closes,connectors}.go`, `internal/auth/handlers.go`, `internal/risk/policy.go`, `hack/e2e/lib.sh`. Tests: `TestLocalLoginGoesByTheClientBehindAProxy`, `internal/query/small_faults_test.go`, `internal/integrations/lua/limits_test.go`, `TestUnknownEPSSIsNotZero`, `SavedViewsBar.test.tsx`.

## D279: a CVSS vector says what its codes mean (2026-12-31)

**Context.** The page of a finding showed `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` and nothing else. Only the Severity tab of a vulnerability had the words. NVD shows them in a box when the vector is pointed at, and the owner asked for the same.

| Decision | Why |
|---|---|
| A box beside the vector has the score with its rating, and each metric in words with its code. It opens by pointing, by keyboard focus and by a tap. The pointer can go into it, and Escape closes it. | Who reads the codes needs the words there, not on another page. These are the rules of WCAG 2.1, 1.4.13. |
| It is on the page of a finding, on the page of a vulnerability, and on the CVSS number in the table of packages. The Severity tab has the same lines. | One component, so the words are the same everywhere. |
| Version 3 also has the impact and the exploitability score. The browser computes them from the vector with the equations of the CVSS 3.1 specification (sections 7.1 and 7.4). Nothing is shown when a metric is missing or unknown. | NVD shows them, and the feeds do not store them. Version 4 has no such parts. |
| Metrics with the value `X` (Not Defined) are left out of the vector on the screen. Raw JSON still has all of it. | NVD writes 21 of them after a vector of version 4. The specification reads a metric that is left out as Not Defined. |
| The metrics of the threat (`E`, `RL`, `RC`) are in words too. Other codes are named under the list without words. | A code that is not explained must not look like it is not there. |
| A vector that only the scanner gave is shown, without a score. | It was hidden when the feeds had no score. When they had one, it stood beside a vector that it does not belong to. |

**Checked.** The two parts were computed for one page of the NVD API, 3437 published scores with 345 different vectors of version 3.0 and 3.1. All were the same as NVD's.

**Limits.**
- A vector of version 2 is shown as it is, without a box.
- The grouped list of vulnerabilities has the number only: its answer does not hold the vector.
- The words are ours where the names of the specification are long: "Confidentiality of other systems" is "Subsequent System Confidentiality Impact".

Code: `web/src/lib/cvss.ts`, `web/src/components/{CvssVector,HoverBox}.tsx`. Tests: `cvss.test.ts`, `CvssVector.test.tsx`, `vulnerability.test.tsx`, `web/e2e/cvss.spec.ts`.

## D280: the summary of an application or unit is attached to its name (2026-12-31)

**Context.** Pointing anywhere at a row of the Applications list opened a card in the lower corner of the window. It closed 0.12 seconds after the pointer left the row, and on the way to it the pointer crossed other rows, which put their own summary in it. So the links in the card could not be pressed. The owner reported it.

| Decision | Why |
|---|---|
| The box opens beside the name, after 0.4 seconds, and only from the name. | Pointing at a row is how a person reads a list. It must not open things. |
| The pointer can go from the name into the box and press a link there. A press in the box does not open the row. | A control that is shown must be in reach. |
| "Open application" is gone from it. "View open findings" stays. | The name beside it already opens the application. |
| In the tree of units, a unit that was clicked stays in the side panel until another one is clicked. Without a clicked one, the last unit pointed at stays. | The panel had the same fault: it went back to the hint, or to another unit, on the way to its link. |
| One component, `HoverBox`, makes this box and the one of D279. | One behaviour for opening, reaching and closing. |

**Limits.** The keyboard opens the box from the name but does not go into it. Everything in it can also be reached on the page of the application. On a touch screen a tap on the name opens the application, and no box.

Code: `web/src/components/HoverBox.tsx`, `web/src/routes/applications/{SummaryCards,ApplicationsRoute,UnitsTable,UnitsTree}.tsx`. Tests: `units.test.tsx`, `web/e2e/matrix.spec.ts`.

## D281: a ticket follows its finding (2026-12-31)

**Context.** The owner asked for a review of ticketing with a simulation. It showed that a ticket was opened and then forgotten: a fixed finding left its ticket open, a finding that came back got none, and one refused token gave every waiting ticket up for good. The plan for all of it is in [58](58-plan-ticketing.md). This is its first part, what happens from Rampart to the platform.

| Decision | Why |
|---|---|
| Each minute Rampart compares what a ticket should be with what it is, and does the one thing that makes them equal. What it should be is read from the findings and is not stored. | An event that is lost is lost for good. A comparison finds it in the next pass. |
| A ticket is closed when none of its findings is open, with a comment that says why. A duplicate keeps its ticket while the finding it repeats is open and has none. | One ticket can stand for several findings. |
| When a finding comes back, its ticket is opened again. Where the platform cannot do that, a new ticket names the old one. | Two tickets for one finding split its history. |
| A failure belongs to the tracker or to the ticket. After an answer that can mean both, the tracker is asked once more with its check. | The same status code means a wrong token on one platform and a missing ticket on another. |
| When it is the tracker, it is paused: tickets wait and lose no attempt, one message says why, and it is tried again after 5 minutes, then less often, up to an hour. New settings or a new secret try it at once. An administrator can too. | An expired token is repaired in one place. Before, each ticket had to be sent again by hand. |
| A tracker that answers its check and refuses to open tickets stays paused until a ticket is opened. | A token may be good for reading only. Else the pause would end and begin again every few minutes, with a message each time. |
| Before a second try, the ticket is looked up by its label. That also happens when its finding was closed in between. | The answer can be lost after the ticket was made. |
| Findings that are open when a tracker starts, or when `minBand` is lowered, get no ticket by themselves. | A connection to a tenant with 1500 findings must not open 1500 tickets. |
| Tickets that were left behind before this version are held. The Ticketing page says how many, and an administrator decides whether Rampart follows them. | The upgrade would close them all in the first minute. |
| `ticketing.minBand` is read. A finding counts by its severity or by its risk. | It was in the resource and nobody read it. |
| The title is one line of at most 255 characters. One that was cut stands in full in the description. | Jira and GitHub refuse longer ones, and the ticket was given up. |
| A ticket that is gone from the platform is called missing, and no other is opened by itself. | Somebody deleted it on purpose, or the token no longer sees it. |

The contract `TrackerService` gets `Reopen`, and `scope` and `retry_after_seconds` in its error. A container of before works as it did.

`rampart_ticket_outbox_depth` and `rampart_ticket_outbox_oldest_timestamp_seconds` are written now. The alert `RampartTicketOutboxStalled` reads them and could never fire. A tenant without a tracker is not counted.

**What changes with the upgrade.** A tenant whose tracker says `minBand: high` gets tickets for new high findings from now on. New tickets are closed by Rampart. Whoever does not want that has no switch for it yet.

**Limits.**
- Nothing came back with this change: a ticket that a person closed on the platform was still open for Rampart. D287 added that.
- No real Jira or GitHub was used. The containers are tested against answers written from the documentation.
- A YAML package with neither `check` nor `find` cannot be asked anything. There a refused token counts against the ticket that is being closed.
- A finding that was open before gets a ticket only through a group, until pull request 5.

Code: `internal/connectors/{ticketing,tickets,group_tickets,ticket_text}.go`, `internal/store/ticket_loop.go`, migration 116, `internal/domain/ticket_loop.go`, `web/src/routes/ticketing/TrackerStates.tsx`, `examples/*-tracker`. Tests: `internal/connectors/ticketsim`, `internal/store/ticket_loop_test.go`, `ticket_text_test.go`, `trackerStates.test.tsx`, the `loop_test.go` of the containers.

## D282: the container of a tracker brings its own screen (2026-12-31)

**Context.** The owner asked that the container that talks to Jira opens a screen inside Rampart, and that the platform is set up from there. Before, whoever wanted the tickets of a team in another project, or on somebody's name, had no way to say it. This is parts 3 and 4 of the plan in [58](58-plan-ticketing.md), built before part 2 because the owner asked for it first.

| Decision | Why |
|---|---|
| The container describes its screen and Rampart draws it. It sends no HTML and no JavaScript. | Its code would run with the session of whoever looks at it. Every platform looks the same this way, and a new one needs no change in the web app. |
| Only Rampart writes to its database. The container keeps nothing. | It can be replaced or run twice. |
| Four kinds can be mapped: person, team, application, severity. A container offers those that its platform has. | They decide who gets a ticket, where it goes and how urgent it looks. |
| Nobody types a key. Everything is chosen from what the platform has, asked live. | A key with a typing error is found when a ticket fails. |
| A person is taken without a choice only when the platform is certain. Several matches are used by nobody, and the screen says so. | A ticket on the wrong name shows a vulnerability to somebody who should not see it. |
| Jira hides most addresses. One account counts as certain when it is active, was the only answer to a search with the whole address, and does not show another address. | It is the most that Jira Cloud tells an ordinary token. |
| Teams, applications and severities are only suggested, also when the name is the same. | A project with the name of a team can belong to somebody else. |
| The project comes from the application, then the team, then the connection. | The nearest one counts, as with owners. |
| What the resource names (`spec.mappings`, `ticketing.projects`) counts first and is locked on the screen. | A value from Git that a screen could change would change back at the next sync. |
| "Nobody" and "none" can be chosen. That is not the same as no choice. | Else a person that was found by mistake could not be taken away. |
| When the platform refuses the person or the priority, the ticket is opened without it. | A person who left must not stop the tickets of their findings. |
| "Try it" shows the ticket of a real finding before one is opened. A test ticket is opened, marked as a test and closed again. | A wrong project is seen before the first real ticket. |
| A container can add pages of its own, with texts, facts, tables and buttons. A button can ask for values first, and can belong to a row. | The owner asked that a container can add features. Rampart draws the pages and reads no meaning into them, so a new feature of a platform needs a new container and nothing else. |
| Rampart takes from such a page only what it can draw. A form with a field it does not know is left out whole. | Half a form would send something else than the container expects. |
| The container checks the values of a button. Rampart limits their number and size. | Only the container knows what they mean. |
| A button without an answer in time says that it may have been done. Nothing is sent twice by itself. | Rampart cannot know what the platform did. |
| All of it needs `integrations.manage`. A choice, a test ticket and a button are written to the audit log, a button also when it failed. Of its values only the names are written. | It decides who reads about vulnerabilities outside Rampart. A value can hold anything. |

The Jira container adds two pages. "Projects" compares the form of a new ticket in each project with what Rampart sends, so a missing issue type or a field that must be filled in is seen before the first ticket. "Followers" lets somebody follow a ticket that Rampart opened.

This changes one thing of 2026-12-25: names of accounts on another platform can now be in the database of Rampart. It stores them for the container and reads no meaning into them.

**Limits.**
- Of the containers, Jira (only Cloud) and GitHub (D283) have a screen. A container without one works as before.
- No real Jira was used. The Jira container is tested against answers written from the documentation.
- A change counts for tickets that are opened after it. Tickets that exist keep their project, person and priority.
- The reasons a ticket is done and the fields of a finding are not mapped yet.
- A container cannot store a setting of its own. What it needs stands in `spec.config` of the resource.
- Pages belong to a tracker. A container cannot add a button to the page of a finding yet.

Code: `pkg/api/tracker/v1/tracker.proto`, `internal/connectors/tracker_screen.go`, `internal/query/tracker_screen.go`, `internal/store/tracker_mapping.go`, migration 117, `internal/domain/tracker_screen.go`, `internal/{domain,connectors}/tracker_page.go`, `examples/jira-tracker/{screen,pages}.go`, `web/src/routes/ticketing/{TrackerRoute,TrackerMappings,ChoiceDialog,TrackerTryOut,TrackerPage,ActionDialog}.tsx`. Tests: the `tracker_screen_test.go` of each package, `tracker_page_test.go`, `tracker_mapping_test.go`, `screen_test.go`, `pages_test.go`, `trackerScreen.test.tsx`.

## D283: the GitHub container has its own repository, and GitHub Actions on its screen (2026-12-31)

**Context.** The owner asked for the whole API of a container in the documentation, and for a complete container for GitHub, with GitHub Actions, that opens issues and controls them, in the organization. It is [Rampart-Aspm/github-tracker](https://github.com/Rampart-Aspm/github-tracker), built like the analyzers there: image, chart, tests. The guide is [59](59-tracker-container-guide.md).

| Decision | Why |
|---|---|
| `examples/github-tracker` is removed from this repository. | Two GitHub containers would drift apart. The old one also accepted a webhook without a signature when no secret was set, and followed a redirect in a way that closes nothing. |
| A ticket is named `owner/name#12`. A number alone is still read, for the repository of the connection. | Tickets go to more than one repository now. |
| The id by which a ticket is found again is a line in its text, not a label. | GitHub keeps one list of labels for a repository, and every ticket would add one. |
| It is looked for in the newest 100 issues first, then with the search. | GitHub's search knows a new issue later than its list. On the real GitHub the list needed 8 seconds, measured once; Rampart asks again after one minute at the soonest. |
| A public repository is refused unless `allowPublic: true`. An e-mail address is never written in one. | Everybody could read which vulnerabilities are open. |
| An account is certain when GitHub links a commit with the address to it, or when exactly one public profile shows the address. | GitHub links a commit only to an account that has proved the address. A login that looks like the address proves nothing. |
| `@name` in the text of a finding is broken with an invisible character. | GitHub would write to a stranger who has that name. |
| A GitHub App can sign in instead of a token. | It belongs to no person, and its tokens end after an hour. |
| Four pages: repositories, issues, workflow runs, workflows. Runs can be repeated and stopped, workflows started and switched off and on. | This is what the owner asked for, and it needed no change in Rampart beyond D282. |
| The ticket of a finding cannot be closed on the page of issues. One that was opened there by hand can. | Rampart closes it with its finding. Closed by hand, it would say that something is fixed which a scan still finds. |
| A button works only in the repositories of the connection, and only on issues with the label `rampart`. | The token can often do more than Rampart should. |

**Limits.**
- Its CI opens, closes and reopens a real issue in its own repository, and starts, stops and repeats a real workflow. It has not been called by a running Rampart yet.
- A GitHub App and GitHub Enterprise Server are tested against a stand-in only.
- What a person does on GitHub did not reach Rampart with this change. D287 added that.
- The charts of the two analyzers let `analyzer.scope: namespace` name another namespace than the one they are installed in. Rampart refuses that. With both the same it works. To be corrected in their repositories.

## D284: the security report says where its numbers come from (2026-12-31)

**Context.** The owner looked at the PDF of D241 and rejected it: words were cut off, tables broke when a text was long, there was one plain chart, and nothing said how a score is worked out, which tool or parser gave the data, or when it last ran. The owner also asked what standards such as ISO want in a report like this.

| Decision | Why |
|---|---|
| Nothing is cut. A row is as high as its longest text, a long word is broken where a person would break it, and the header of a table comes again on each page. Only a text that is a whole log ends early, and says so: a title after 400 characters, any other after 900. | A finding that cannot be read cannot be acted on. A row that is higher than a page cannot be drawn. |
| Seven parts, in the order in which people stop reading: summary, where the risk is, what comes first, each application, plan and accepted risks, how the numbers are made, what standards ask for. | A manager reads the first page, an engineer the fourth part, an auditor the last two. |
| Each finding shows its score as a bar and as a sum, such as `400 high severity + 100 on the internet = 500`. | "How is it counted" is answered where the number stands. |
| A sum that does not add up to the stored score is left out. | A score is worked out again when something becomes known. Until then a wrong sum would be worse than none. |
| The points and the deadlines are written from the policies in force, not from a text. | A tenant can change both. The report must not describe the policy that Rampart came with. |
| Each application has a table of its tools: version, what it looks for, the parser that read the report, the scan source, when it ran, how many times in the period, what it has open, and how old that is. A later report that could not be read is told there, with the reason. | An old scan or a broken one looks like a clean application otherwise. |
| When the upload does not say when the tool ran, the time of arrival is shown and called that. | It is the only time that is known, and it is not the same thing. |
| Each application has the polygon of its page (D258), with the same four states. | "Nothing open" and "not tested" must not look alike on paper either. |
| What belongs to the tenant is written once: the posture score and how it is made up are on the first page only. | The owner asked for it. A number that is repeated is a number that can differ. |
| Each application says where it stands against the frameworks that it has to answer to: controls met, at risk, not met and not known; why each broken one is broken; and what is missing to know the others. It is read with the rule of its page. | The owner asked for it. "Not known" is told apart from "met", as it is where an audit goes wrong. |
| **Which frameworks: the `complianceScope` of the Application decides** (D102). One with that scope is taken. When none was installed for a scope, the built-in one that it names is: `pci-dss` is `pci-dss-4.0.1-req6`, `iso-27001` is `iso27001-2022-a8`. A framework that somebody installed without a scope is for every application. An application that lists nothing gets all that are for everybody, and the report says that it does not say. | The owner pointed to it: the application already says what it wants. The built-in frameworks have no scope, so without the names an application that asks for `pci-dss` would get all nine or none. |
| A scope that no framework here has is named, in red. | Somebody believes that it is watched, and it is not. |
| Each application lists its assets that lack a test: those that nothing ever looked at first, then those that were not tested for all that they should be in the last 30 days. | A control can be met while an asset was never looked at. |
| The same problem in many places is one row with its places. | Sixteen rows of one lint rule hide the seventeenth finding. |
| A report has a reference, `SR-<day>-<end of its id>`, on each page and on the Reports page. It has lines for who reviewed and approved it. | A decision, a ticket or an auditor can point to it. |
| Standards are named with the clause and with what they ask. Words of a standard are quoted only where its publisher lets everybody read them. | See the limits. |

**Limits.**
- At most 100 applications are described and 1000 findings are listed, at least ten for each application. Each list says how many more there are. The others of the applications have their numbers.
- **The text of ISO/IEC 27001 was not read.** ISO sells it. Clauses 7.5 and 9.1 and Annex A 8.8 are named and described in our words, and the report says so. PCI DSS and the law of the EU could not be read from the publisher either, and are not in it.
- **What an asset should be tested for is ours**: code for its own faults, its packages and secrets; an image for its packages; an address by a test from outside; a cloud resource for its settings; an SBOM for its packages. Any other asset needs some scan. No standard gives such a list.
- Of a framework the first 15 broken controls are listed, of an application the first 20 assets. The others are counted.
- The page of an application still shows every framework that reads it. Only the report leaves out the ones that the application did not ask for.
- **The version of a tool was never stored**, although the table of runs had a column for it. It is stored now, from `scanner_version` of the findings. Of [the parsers](https://github.com/Rampart-Aspm/parsers) only SARIF, Semgrep, GitLab and Trivy Operator give it, and only in a finding: a report without findings has no version, nor has one that names its version after the results. (D286 changed this.)
- No standard that was read gives a layout for such a report. The order, the charts and the review lines are ours.
- A day in the chart is counted with the band that a finding has now, as on the overview.
- The report is in English. Names in other languages are written as they are.

No migration. `Report` in the API has a new field, `reference`.

Code: `internal/report/{pages,charts,table,method,points,tools,frameworks,pdf}.go`, `internal/store/{reports,report_details,compliance}.go`, `internal/query/report_frameworks.go`, `internal/compliance/scope.go`, `internal/workflow/reports.go`, `internal/scoring/scoring.go` (`Breakdowns`), `internal/compliance/coverage.go` (moved from the API, so that the report and the page of an application count alike). Tests: `internal/report/report_test.go` reads the finished PDF and fails when a text is cut, leaves the page or lies on another; `internal/store/report_details_test.go` and `compliance_deadlines_test.go` on PostgreSQL, which compare the report with the pages; `internal/query/report_frameworks_test.go`; `internal/compliance/scope_test.go`; `internal/workflow/reports_test.go`.

**Sources.** NIST SP 800-115 section 8.2, NIST SP 800-53 revision 5 control RA-5, NIST SP 800-40 revision 4 (metrics), FIRST CVSS v4.0 User Guide.

## D285: a parser that hangs does not stop the server, and a server that stops does not lose the report (2026-12-31)

**Context.** `limits.timeoutSeconds` of a WASM parser was accepted and not read (D278). Reading the code for it showed three faults that are worse.

| Fault | What it did |
|---|---|
| A parser in a loop that never ends was not stopped by anything. | Go cannot collect its garbage while such a loop runs, so **the whole server stood still**, not only this report. Tried with a module of a few bytes: the process never came back. After a restart the queue gave the report to the next server. |
| A server that was told to stop while it read a report took the broken reading for a broken report. | The job was given up for good, and the run stayed "merging" for ever. **Each update of Rampart could lose the reports that were being read.** |
| `limits.maxMemoryMB` above 4096 made the runtime panic. A module that writes to its stderr without end filled the memory of the server. | One mistake in a resource stopped every job. |

| Decision | Why |
|---|---|
| A parser is stopped where it calls the server: when it reads, writes or asks for the time. | It costs nothing. Every parser that is only slow, or that writes without end, does so. |
| Only a report whose reading **ended with its server** is read with the check of the runtime, which looks at every turn of every loop. | The check makes a parser about five times slower: 855 KB of SARIF took 1.1 seconds without it and 5.3 to 6.7 with it, on one machine. All reports would pay for a fault that almost none has. |
| So a hanging parser can stop a server once. The second reading ends with an error of the report, and the queue goes on. | Before, it stopped each server that got the job. |
| An attempt that fails puts the run back to "queued". | A run that is still "parsing" or "merging" when it is taken up has lost its server. That is how the two are told apart. |
| A server that is told to stop never makes an error of the report. The attempt counts, and another server reads it. | It says nothing about the report. |
| The end of a run is recorded also when the time of the job is over, or when the client of a direct upload went away. | The run stayed open for ever. |
| `limits.timeoutSeconds` counts the time in which the server waits for the parser, not the time to save what it found. Without it the limit is the job's, 30 minutes. In a careful reading it is five times as long. | As for a Lua script (D278). A limit of our own would refuse large reports that are read today. |
| Without `limits.maxMemoryMB` a parser gets 1024 MB, and never more than 4095. | As the readers of SBOMs. |

**Also here.**
- A feed that a plugin pushes said "synced", with no records, before the plugin had ever called. It says "not synced yet" until its first file is there. This also puts right the feeds that said it already.
- The field for the file in the upload dialog could not be reached with the keyboard.

**Limits.**
- The first reading of a parser that hangs still stops its server, until Kubernetes restarts it. The other jobs of that server start again. Only a parser in a process of its own would avoid that.
- A large report whose server was lost for another reason is read slowly once, and fails when that takes more than 30 minutes.
- A report that is sent directly, and not through the queue, has no second reading.
- The readers of SBOMs always run with the check, so they are slower than they could be. That is not changed here.

Code: `internal/integrations/wasm/{limits,parser}.go`, `internal/integrations/careful.go`, `internal/ingest/processor.go`. Tests: `internal/integrations/wasm/{limits,clock}_test.go`, with modules that are made byte by byte, `internal/ingest/interrupted_test.go`, `internal/store/feed_push_test.go` and `ingestion.test.tsx`.

**Source.** The source of wazero v1.12.0: `RuntimeConfig.WithCloseOnContextDone`, and `internal/engine/wazevo/frontend/lower.go`, where each loop calls the check.

## D286: a report says which version of the tool made it, and a Lua parser can say all that a WASM parser can (2026-12-31)

**Context.** The report of D284 has a column for the version of each tool, and it was mostly empty: a parser could give the version only in a finding, so a report without findings had none, nor had one that writes the version after the results. While the parsers were changed for that (parsers #8), four of them turned out to lose the place of every finding. That was found in November (docs/34 F9) and never fixed.

| Fault | What it did |
|---|---|
| The host of the Lua parsers read `file` and `url`, but not `location`, in which Bandit, Nuclei, ZAP and Generic JSON gave the place. It also dropped the version, the name of the rule, the CVSS vector and what the tool calls the severity, without a word. | The place is a part of what tells findings apart. **One rule in ten files was one finding**, and it was closed only when the last of the ten was gone. |
| A severity that Rampart does not know became "medium". | A guess that looked like the word of the tool. |
| A table that holds itself, given to `emit` or `json.encode`, was followed without end. | Go cannot catch a stack that is full: **one mistake in a script stopped the server.** |

| Decision | Why |
|---|---|
| `ParseContext.Scanner` gets the version next to the name of the tool, and a module writes `{"__scanner": "grype", "version": "0.80.0"}`. | The line is written at the end, when the parser has seen all, and also when there are no findings. An older server ignores the field, and an older module does not write it, so either can be upgraded first. |
| A run has a version only when one tool, with one version, is named by the findings and by that line together. | A run has room for one. As in D284. |
| The host of the Lua parsers reads the table as a WASM parser's line is read: the same fields, by the same names, from the same type. | Two lists of fields drifted apart once. A test fails when the contract gains a field that a script cannot give. |
| The flat names stay. What `location` says comes first. | Scripts that exist use them. |
| A field of the wrong kind is an error of that record, and the finding is not taken. The error names the field and never the value. | A finding with a wrong place is another finding. With an error the report closes nothing (D13). A report can hold secrets. |
| A number is taken as text where text is asked for, and `"CWE-89"` as 89. | Reports write ids of rules as numbers, and that is no mistake of a script. |
| An unknown severity is "unknown". Only when nothing is said it is "medium", as for a WASM parser. | See above. |
| A script can name the tool: `scanner(family, version)`. | A Lua parser whose report was clean could not say whose findings are gone. |
| **The four parsers are WASM modules now**, from the Go parsers that Rampart had before them. No default parser is a script. | They keep what the scripts lost, they run in a memory of their own, and there is one kind of parser to test. Lua stays for parsers that somebody writes for themselves. |

**On upgrade.**
- **Findings of Bandit, Nuclei, ZAP and Generic JSON are new**, one for each place, and the old ones close with the next report. Decisions on the old ones do not pass over: one of them stood for many places, and nobody can say for which it was meant. The same is true for a Lua parser of your own that gives `location`.
- The four need their module images. `values-parsers-v1.yaml` and `values-parsers-v1-init.yaml` have them. With a table of your own, add them or switch the four parsers off.
- A script that gave a field the wrong kind lost that field silently. Now the run shows an error.

**Limits.**
- actionlint, Bandit, ESLint, Gitleaks, kube-bench, Nuclei, policy reports, Snyk, SonarQube and TruffleHog do not write their version in the report, so it is not known.
- No report that was made for this by a running tool was read. The parsers were tested with published examples and with the formats in the source of the tools.

No migration.

Code: `internal/domain/contract.go`, `internal/integrations/wasm/parser.go`, `internal/integrations/lua/{finding,parser}.go`, `internal/ingest/processor.go`, `deploy/helm/rampart/values*.yaml`, `.github/parser-modules.env`. Tests: `internal/integrations/lua/finding_test.go`, `internal/integrations/wasm/parser_test.go`, `internal/ingest/named_scanner_test.go`. The four old scripts were run on the reports of the parsers repository before and after: no finding had a place before, and all that the reports give have one now.

## D287: what people do to a ticket comes back (2026-12-31)

**Context.** After D281 a ticket followed its finding, and nothing came back: a ticket that somebody closed in Jira or GitHub stayed closed there and open for Rampart. This is part 2 of the plan in [58](58-plan-ticketing.md). The older webhook handler answered only for a `Connector`, believed what the message said, and no container of a `TicketTracker` could reach it.

| Decision | Why |
|---|---|
| Rampart **reads** its tickets: open ones every 15 minutes, closed ones once a day for 90 days, with the call `PollStates`. | It works on every platform, also where no webhook can reach Rampart, and a change that was missed is found the next time. |
| A webhook only says which ticket to read now. What it says about the ticket is not used. | A message that is repeated, late, lost or out of order does no harm. Nothing has to be remembered about messages that came before. |
| One address for every platform, `/hooks/tracker/{id}`, shown on the Ticketing page and by the API. The container checks the signature. Without a secret every message is refused. | The id says which tenant it is, as in D78. Only the container knows how its platform signs. |
| The page says when the last message came, and why the last one was refused. | Whoever sets a webhook up sees at once whether it works. |
| **A ticket never decides about a finding.** A scan does, or a person in Rampart (D27). | Closing a card does not repair anything. |
| Closed as done: Rampart waits for the next complete scan of a branch that counts. When it no longer reports the finding, both are closed. When it still does, the ticket is opened again with a comment. | The scan is the proof. |
| After it was opened again twice, Rampart stops and tells the team. | Two sides that undo each other for ever help nobody. |
| Closed as "won't do": an acceptance of the risk is asked for, for 90 days or for as long as the tenant allows. When it is refused or ends, the ticket is opened again with the reason. | It is the same request a person makes, so the approval of the tenant holds. |
| Closed as "false positive" or "not affected": a person is asked to look. | Only a person can say so, and has to give a reason in Rampart. |
| Opened again by a person although the finding is closed: left open, and the team is told once. | Somebody knows something that the scan does not. |
| A ticket counts as deleted when it is not found twice, an hour apart. No new one is opened. When it is there again, it is followed again. | One wrong answer of a platform must not lose a ticket. |
| A ticket that moved is found by the platform's own id, and its new key and address are kept. | A key changes when a ticket goes to another project. |
| Who has the ticket is shown by name, and does not change the owner of the finding. | The name of an account proves nothing about a person in Rampart. |
| The reasons are six words, and the container translates its platform's into them. A reason it does not know is `other`, for which a scan decides. | Rampart knows no platform. An unknown word must not ask for an acceptance. |
| With many tickets each is read less often, so that all together are at most 1800 readings an hour. | GitHub allows 5000 calls an hour and needs one for each ticket. |
| A container that has no `PollStates` works as before, and the page says that nothing comes back from it. | Containers of before must not break. |

**What was found on the way**, by the random runs of `internal/connectors/ticketsim` and by the tests, and is corrected: an old ticket that was closed today was not read again; an accepted risk whose finding was opened again left the ticket stuck; a reading could forget a new ticket whose answer was lost; after a changed reason, a scan from before the change sent the ticket back; a tracker with a reading and without a check never gave up a ticket that it refuses.

**What changes with the upgrade.**
- The addresses `/hooks/jira/{id}` and `/hooks/github/{id}` are gone. They belonged to trackers inside Rampart that no longer exist. Take the new address from the Ticketing page, or from `status.webhookURL` of a `Connector`.
- The first pass reads every ticket once. A ticket that a person closed before the upgrade is found then, and the rules above begin for it.
- A container has to be new enough to give the reason. An older one says only that a ticket is closed: then a scan decides.

**Limits.**
- With no webhook a change is seen after up to 15 minutes, and later with more than 450 open tickets.
- Comments are not copied. A comment that a person writes on the platform does not reach Rampart.
- A finding whose scanner no longer runs is never proved repaired. Its ticket stays closed there, and the finding stays open.
- The rules are the same for all tenants. There is no switch for them yet.
- The table `webhook_delivery` has no writer any more. It is left, because a migration here only adds (D124).
- It was tested with a simulated platform and with PostgreSQL in CI. A running Rampart has not read a real Jira or GitHub yet: part 7 of the plan.

Code: `pkg/api/tracker/v1/tracker.proto`, `internal/domain/ticket_reading.go`, `internal/connectors/{ticket_readings,tracker_webhook,grpc_tracker}.go`, `internal/store/ticket_readings.go`, migration 118, `web/src/routes/ticketing/{TicketsQueueView,TrackerBindingsView}.tsx`. Tests: `internal/connectors/ticketsim/people_test.go`, `tracker_reading_test.go`, `tracker_webhook_test.go`, `internal/store/ticket_readings_test.go`, `ticket_reading_test.go`, `trackerStates.test.tsx`.

## D288: the Jira container has its own repository, and CI looks for known vulnerabilities (2026-12-31)

**Context.** The owner asked for two ticketing containers in two repositories. GitHub was the first (D283). Jira was still an example in this repository: it knew only Jira Cloud, checked the wrong webhook header, and had never met a real Jira. The new one is [Rampart-Aspm/jira-tracker](https://github.com/Rampart-Aspm/jira-tracker).

| Decision | Why |
|---|---|
| `examples/jira-tracker` is removed. `examples/external-tracker` stays, as the smallest container that works. | Two Jira containers would drift apart, and the old one was wrong in places. |
| One container for Jira Cloud and Jira Data Center. | Most of it is the same. What differs is the version of the API, the form of long texts, and how people and tokens are named. |
| Its CI starts a real Jira Data Center, 10.3 and 11.3, with the licence for tests that Atlassian publishes. | The documentation did not say what a real one does. A project made without a template has no field for labels, a token that ended is answered like a stranger, and two backslashes in a text become a new line. |
| Why a ticket is done is read from the resolution, and from the status where that says more. A name that leaves a doubt is `other`. The connection can name its own words (`closeReasons`). | Many workflows give every closed ticket the resolution "Done". A wrong guess would ask for an acceptance that nobody meant. |
| CI runs `govulncheck` in a job of its own. It fails only for a vulnerability that the program reaches. | A library with a known fault that is never called is no reason to stop a change. An advisory that is published today can stop a change that has nothing to do with it: then the update comes first. |
| `golang.org/x/net` 0.64, `go-jose` 4.1.6 and `cel-go` 0.30 are in this change. | The first run of the check found six known vulnerabilities that Rampart reaches. Five let somebody use up the processor or end the program: with a sign-in token, a key set, or a web answer. One is about private fields in the conditions of policies. |
| Go is 1.26.12. | The version before had known vulnerabilities in the standard library that both containers reached. |
| The images of the two examples are built with Go 1.26, as the server is. | They asked for 1.24, and `go.mod` needs a newer one, so neither image could be built, and no check built them. Now CI builds and starts both. |

**Limits.**
- Opening a ticket in Jira **Cloud** was never tried: it needs an account there. The calls follow Atlassian's description, and what a public site tells a stranger was asked.
- A running Rampart has not called either container yet: part 7 of [58](58-plan-ticketing.md).
- No release of either container exists yet.

No migration.

## D289: a new token is read again, and what the first run with both containers showed (2026-12-31)

**Context.** The owner asked to try the ticketing on their machine. There, Rampart ran for the first time with the real programs of both containers, with PostgreSQL and a Kubernetes API, and without Docker. GitHub, Jira Cloud and Jira Data Center were the stand-ins of the containers' own tests. What worked: a ticket is opened for a new finding and for no older one, it is closed when a scan no longer finds the fault, and it is opened again when the fault comes back or when a scan still finds what a person called done. A ticket that a person closed as not planned became an acceptance of the risk. A webhook with a wrong signature was refused.

**What was wrong.** A token was replaced in its Secret, and Rampart went on with the old one. The operator copies a Secret when it reconciles the resource that names it. A new value changes the Secret and not the resource, so nothing happened until the resource changed or the server started again. The page asked for a new token, and giving one did not help. `TicketTracker`, `ScanSource` and `PackageRegistry` had this fault. `Connector` and the identity providers did not: they are reconciled every 15 minutes.

| Decision | Why |
|---|---|
| A `TicketTracker` is reconciled every minute. | Its tickets wait while the token is an old one, and somebody who gives a new one looks whether it works. It reads one Secret for each name and calls nobody. |
| A `ScanSource` and a `PackageRegistry` are reconciled every 15 minutes, as `Connector` is. | The same reason, and nobody waits in front of a page. |
| Secrets are not watched. | The operator may read a Secret by its name in the namespaces of tenants, and may not list them (D1). Watching needs the right to list. |
| Saving a `TicketTracker` that did not change writes nothing. | Otherwise its row would change every minute. |

**Limits.**
- After a new token it takes up to two minutes: one for the operator, one for the next pass of the tickets.
- A report that is uploaded in the first minute after a tracker was connected counts as older than the tracker, so its findings get no ticket by themselves. The page says how many there are.
- GitHub and Jira were stand-ins here. The containers are tested on the real GitHub and on a real Jira Data Center in their own repositories, without Rampart. Jira Cloud was never tried for real.

No migration.

## D290: the page of a finding shows its ticket (2026-12-31)

**Context.** In the same run a finding had a ticket in Jira, and its page did not say so. Only the timeline named it. Somebody who looks at a finding wants to know who works on it, and had to search the list of all tickets.

| Decision | Why |
|---|---|
| `GET /api/v1/findings/{id}/tickets` gives the tickets of a finding, the newest first, and the one that is still to be opened. | The list of all tickets ends at 200 and is not about one finding. |
| The page and the side pane show the key as a link, the connection, what Rampart made of it, and how it stands in the tracker, in the words of the list of tickets. | One text for one thing: both draw it with the same code. |
| A finding without a ticket shows nothing. | Most findings get none, by the rule of the connection. A line on each of them would say nothing new. |
| A ticket that could not be opened is shown with its error, and a link to the list, where an administrator tries it again. | The person who waits for it sees why. |

The pictures of the run showed four small faults, which are corrected too: the number of a GitHub issue was cut off in the list of tickets, a connection that is switched off said "Ready", a ticket that somebody closed was called "Open" beside Rampart's answer to it, and an accepted finding gave its reason twice, once with the id of the acceptance.

**Limits.** A ticket for a whole group that is still to be opened is not shown at its findings. It is there once it is opened.

No migration.

## D291: a person asks for a ticket (2026-12-31)

**Context.** The policy of a tracker says which findings get a ticket, and a new tracker opens none for what was open before (D281). So there were findings that somebody wanted a ticket for and could not get one, except through a group. This is the first half of part 5 of [58](58-plan-ticketing.md).

| Decision | Why |
|---|---|
| `POST /api/v1/tickets` asks for the tickets of findings, by id or by a filter. The page of a finding has a button, and so has the bar of selected findings. | One finding and many are the same operation, for the web app and for a program. |
| It needs the right to decide on the finding, in its application. | Who may close a finding may say that somebody has to work on it. An administrator is not needed. |
| It is put in the outbox that the policy uses. | The pause of a tracker, the limit per hour, the search after a lost answer and one ticket for the same issue hold for it too. |
| The request is remembered with who asked, on the reservation and on the timeline. A policy that wants fewer tickets, or another tracker that starts, does not drop it. | The policy drops what the policy asked for. A person decided this one. |
| Any open finding can get a ticket, also a small one. One that has a ticket, waits for one, or is not open is left out, and the answer counts them. | A second ticket for the same finding helps nobody, and one for a fixed finding would be closed at once. |
| A ticket that failed is asked for again with the same button. One that is missing on the platform does not count as a ticket. | Only a person has a ticket opened again that somebody deleted (D287), and this is the person. |
| At most 200 at once. | A tracker that gets a thousand tickets in an hour is read by nobody. |
| Without a tracker the answer is 409, and the buttons are not there. | A request that nobody will ever answer must not be taken. |
| The page of a finding says why it has none when it is older than the tracker, to those who can ask for one. | It is the first question, and the answer is not a fault. |

**Limits.**
- The ticket is opened in the next pass of the tickets, within a minute, not while the person waits.
- Findings of a filter are counted when the request comes. One that appears later is not in it.

No migration.

## D292: work on a ticket from Rampart (2026-12-31)

**Context.** The second half of part 5 of [58](58-plan-ticketing.md). A team often has a ticket for a fault before Rampart knows it, and Rampart opened a second one. To comment on a ticket or to give it to somebody one had to leave Rampart.

| Decision | Why |
|---|---|
| A ticket that is on the platform is linked with its key, its number or its address, to one finding or to many. The container reads the text (`FindTicket`). | Only the container knows what an address of its platform looks like. An address is what people have in their hands. |
| The container finds only tickets of the projects that the connection uses. | The token often reaches more. Whoever may decide on one finding must not be able to close any ticket of the company through Rampart. |
| A linked ticket is followed like one that Rampart opened: closed when all of its findings are fixed, opened again when one comes back. A comment on it says so and names the findings. | Two kinds of tickets would need two sets of rules. The people on the platform must know why it closes one day. |
| The link is kept when that comment cannot be written, and the answer says why it could not. | The link is what was asked for. |
| A ticket that is closed there is not linked to an open finding. | Rampart would open it again at once, and nobody asked for that. |
| A finding that has a ticket, waits for one, or is not open is left out and counted, as in D291. When none is left, nothing is stored. | The same question has the same answer. |
| Two people who link one finding at the same moment come one after the other, for one tenant. | The rule "one ticket for a finding" is about two tables, so no unique index can hold it. |
| Unlinking takes the finding off. No other ticket is opened by itself while it stays open. A ticket without findings is left as it is on the platform, and is not followed any more. | Somebody decided that the ticket is not about this. Closing it would say that something was fixed. |
| A comment is written under the name of the member, or the part of the address before the `@`. The address is not sent. | The token belongs to one account, so the platform shows the same author for everybody. A GitHub issue can be public. |
| Assigning takes the e-mail of a member, and the container finds the account by the rule of D282: only when it is certain. It does not change the owner of the finding. | The owner says who decides here, the assignee who works there. They are often two people. |
| "Nobody" is a button of its own, and a request without an `email` is refused. | An empty field is more often a mistake than a decision. |
| All four need the right to decide on the finding. For a comment or an assignment one finding of the ticket is enough. | A ticket of several applications belongs to each of them. |
| Each is on the timeline of the findings, with who did it. | It is where people look for what happened. |
| A container without `FindTicket` or `Assign` keeps working, and Rampart does not offer what it cannot do. `PollStates` is not used in place of `FindTicket`. | `PollStates` reads every ticket that the token reaches, so it would find those of other projects. |

**Found on the way.** The server puts its reason in the `title` of a problem, and the web app showed it only where nobody gave the message a title of its own. So "nobody with this address is a member" was lost in several forms, and general words stood there instead. The message shows the reason everywhere now.

**Limits.**
- A tracker that is a YAML package can comment. It cannot find a ticket or assign one, as its requests have no such operation.
- A comment is sent once and waits in no queue. When the platform does not answer in time, the text says to look before it is sent again.
- Comments that people write on the platform are not copied to Rampart, as section 12 of 58 says.
- When a finding that was unlinked is fixed and comes back later, the policy asks for a ticket again.
- What a tracker can do is read once a minute, so a new version of a container is offered up to a minute late.
- A change that was already sent to the platform when somebody takes the last finding off is not taken back there. In Rampart the ticket stays "kept".

**Corrected in review (2027-01-01).**

| What | Why |
|---|---|
| A ticket that was moved is looked for again under its new key, in the projects of the connection. | `PollStates` follows a ticket anywhere, so a moved one could be linked in a project that the connection does not use. |
| The container is told the projects of the ticketing policy and `defaultProject` too. | Rampart opens tickets there, and a ticket from there was refused. |
| A container that cannot say whether a ticket is open links none. | A closed one was stored as open. |
| The loop reads a ticket again right before it changes it, and never writes over "kept". | A pass takes up many at once. A person could take the last finding off meanwhile. |
| Linking and unlinking in one tenant wait for each other. | The last two findings taken off at the same moment left an empty ticket that the loop closed. |
| A finding that was closed after it was unlinked may ask again, by its timeline and not only by what the loop saw. | One that was fixed and came back within a minute got no ticket. |
| A finding that waits for the ticket of its group cannot be linked to another one. | It got both. |
| The right to work on a ticket is read after the body of the request. | It was read from findings that could have been taken off by then. |
| A comment without an answer in time says so for each way in which a container tells it, and a container without comments is named as such. | Both looked like a broken tracker, and a second try could write the comment twice. |
| "Link a ticket" and "Assign" are shown only for a tracker that can do it. The loop reads that from the `capabilities` of the container (migration 119). The server still refuses what it cannot do. | People filled in a form that could not succeed. The containers of Jira and GitHub name both already. |
| "Nobody" is always offered, and a ticket that is gone can be unlinked. | Rampart may not know yet who has a ticket. Unlinking needs no platform. |

Migration 119 adds two columns to `tracker_state`.

## D293: one test for every tracker container (2026-12-31)

**Context.** Part 6 of [58](58-plan-ticketing.md). The rules for a container were a list in [59](59-tracker-container-guide.md) that its author had to read. The containers for GitHub and Jira each tested them in their own way, and the example in this repository broke some of them.

| Decision | Why |
|---|---|
| The rules that hold on every platform are a program, `hack/tracker-check`. It speaks only the contract. | A rule that a program checks is kept. It needs nothing of the platform but the settings and the token that Rampart would send. |
| It has three steps: without a platform, signed in without changing anything, and with one ticket from open to closed. | A container can be tried before there is an account, and nobody gets a ticket without asking for it. |
| A call that is not there is named with what is missing because of it. It is no fault. | The contract lets a container leave calls out. |
| What Rampart would leave out of a screen without a word is a fault here. The limits are in one place, `internal/domain`, for both. | The author sees a button that is missing and cannot know why. |
| It presses only buttons that must be refused: one that does not exist, and rows that do not exist. It presses none at all without `-write`. | What a button does is not known here, and it can be anything. A container that is wrong may do it. |
| `find_ticket`, `poll` and `assign` are in `capabilities` exactly when the calls are there. | Rampart offers a person what is named (D292). A name that is missing hides what works. |
| It goes on after a fault, except when the sign-in does not work. No secret is in what it prints. | One run tells everything. The output stands in the public log of a CI. |
| It runs from a checkout of Rampart, and is not copied into the containers. | A copy grows old. Both containers are compared with the main branch already. |
| Jira and GitHub are the two containers that are kept. The one for GitLab, which 58 planned, is dropped. | Decision of the owner. Somebody who needs another platform has the guide, the example and this test. |

**Found on the way.** The example container took any token and an empty webhook secret, expected its token under a name that Rampart does not send, and could not say how its tickets are. It passes the test now.

**Corrected in review.**

| Was | Is |
|---|---|
| A run without `-write` pressed buttons, and the button "that is not there" had a fixed name that a page could really have. | No button is pressed without `-write`, and the name is compared with those of the page. |
| Secrets were taken out of the problem only, and only those of 8 characters or more. | They are taken out of everything that is printed, short ones and keys of many lines too. A short one accuses nobody, because it may be a part of any word. |
| Every address was spoken to without TLS. | Only this machine is. Every other address needs a certificate that is trusted, or the one of `-ca`. |
| The ticket stayed open after an address that was no link, an interrupt, a lost answer to `CreateIssue`, or a last `Close` that did nothing. | It is closed in all four, and read again. Where that does not work, the test says which ticket to close by hand. |
| `category: done` without `closed` was a fault, and a missing ticket passed as open again. | A state is read as Rampart reads it: `missing`, then `category`, then `closed`. |
| Without `Check`, nothing proved that the sign-in works. | `FindIssueByLabel` for a label that no ticket has proves it. |
| Facts, columns and cells had no limit of length; calls that a person waits for had 30 seconds. | They have the limits of Rampart: 400 characters, and `domain.TrackerScreenTimeout`, 25 seconds. |
| The example took a comment, a close and a reopen from anybody, made a ticket by closing it, linked tickets of any project, and its files did not hold the token that it wants. | It signs in for each call, answers 404, keeps to its projects, and its manifest has the Secret and the `TicketTracker`. |

**Limits.** It cannot see whether a `@name` calls a stranger, whether a public project is refused, or whether an account that was found is the right one. The containers test that themselves.

No migration.

## D294: the findings of the whole-code review, and what an upgrade to them needs (2027-01-01)

**Context.** The whole code was reviewed in 43 parts (#94 to #136). #137 fixes what was found. This records what was decided on the way, and what was corrected in the fixes themselves.

| Decision | Why |
|---|---|
| The approval of an e-mail domain is bound to what the provider trusts: issuer, client, SAML metadata. | A tenant could have a domain approved and then point the provider at another issuer. |
| An approval from before that lets nobody in until it is given again. `rampart admin approve-domain --list` names them with what each provider trusts, and a new `rampart apply` keeps them on that list. | Nobody knows which settings were looked at then. Binding the old approval to the settings of today would approve them unseen. |
| With the operator, an old approval in `status.domains` is taken over when the resource has not changed since it was reconciled. | The approval is then about these settings. |
| The secrets of a `TicketTracker` are stored with its namespace. The old key is read only while the new one is missing, and only when one tracker of the tenant has the name. | Two trackers of one name shared a secret. An old key that two could own is used for neither. |
| A provider that a platform admin configured (`auth.oidc`, `ClusterIdentityProvider`) may have a private address: the host that is configured, and `connectors.ssrfAllowlist`. A tenant's `IdentityProvider` reaches public addresses only. | The provider of a company often stands in its own network, and the admin who writes the configuration may open it. A tenant may not make the server call addresses inside the network. |
| A parser says why it could not read a record with a `code`: `wrong_shape`, `missing_field`, `unsupported`, `incomplete`, `scan_failed`. The server shows its own sentence for it. Where the record is, is shown when it has the form of a place: `record 3`, a path, or a Kubernetes object. | The words of a parser may quote the report, and a report can hold secrets. |
| D285 stays: a report is read at full speed, and carefully only when its first reading did not end. | The careful reading is five times slower. |
| The runtime of a parser is closed after the module has ended. | Closing it first frees the memory that the module still uses. The race detector found it. |
| The claim on the ticket of a group ends with a failure, and by itself after 5 minutes. | It never ended, so a ticket whose first try failed was never opened. |
| A score is not written over a finding that changed meanwhile. The page is read and scored again, up to three times. | The due dates of a changed SLA policy are computed once. A finding that was left out kept the old one. |
| The link of a control always holds the applications that were counted. When they do not fit in 4096 bytes, there is no link. `query_exact` is about `query`, and the new `queries_exact` about `queries`. | A link without them lists findings that the count leaves out. |
| Who sends a request is looked up before it is counted. Somebody known counts against their own limit only, and the limit of the address is for everybody else. The two are kept in tables of their own. | A whole company can come from one address, and one machine in it that sends bad credentials must not stop the others. The lookup is one read by an index, as before. |
| A full table of limits gives back the room of every caller whose limit has filled up again. | It never gave any back: after 20,000 callers a new one was refused until the next restart. |
| A deleted report is deleted in every version. A store that answers "not implemented" to the list of versions gets a plain delete; a refused list is an error. | Not every S3-compatible store has versions. Where the list is refused there may be versions, and the report would stay in them. |
| The delete markers of a report go after all its versions, and "not implemented" counts only as the answer to the first page of the list. | A marker is what hides the older versions. Without it a failure halfway made a deleted report readable again. |
| The codes of a parser live in `internal/integrations/wasm`, not in `contract.go`. | The parser repositories hold a copy of `contract.go`, and CI compares them (D223). |
| Of a changed OSV archive, the records are written that changed and those that the database does not hold. | An advisory can come in late with an older date. Writing the whole archive for that replaces hundreds of thousands of rows at every round. |
| `advisory_receipt` names the advisories without a package that a feed has written. | They have no row in `vulnerability_affected`, and that their id is known says nothing: another advisory may list it as an alias. |
| A feed that fails is tried again at the next check, also after a change of the `ClusterFeed`. | Otherwise everything that the change touched is downloaded again every 30 seconds while one feed fails. |
| The CI gate does not pass a build when records of its report could not be read, or when it cannot tell which scanner a newer run is of. It still names the findings that block. | The records that were not read may hold what the gate looks for, and an older run must not answer for a newer one. |
| With `wait: true` the gate looks again at what it could not read, until the time is up. | One failed read of the database stopped a build although the pipeline was ready to wait. |
| A policy or an application that changes while the findings are scored is scored again: only the flags that were there before the scoring are taken away. | The change that came meanwhile lost its flag, and the old scores and due dates stayed. |
| The warning of a deadline or of an acceptance that ends is written in the same transaction as its marker, as that of an attestation is (D123). | A warning whose message failed was marked as given and never came. |
| An external analyzer with an `endpoint` is called with TLS unless `tls.insecure: true` is written. A `service` stays without TLS when nothing is written. | An endpoint is outside the cluster, and the list of packages of an application went there in clear text. Inside the cluster most analyzers speak plain gRPC, and they would stop working. |
| `tls.caSecretRef` and `auth.secretRef` of analyzers and trackers stay in the CRDs, and the API server refuses them with the reason. | Without the fields in the schema they are dropped without a word, and the connection is not the one that was asked for (D143, D152). |
| The bundled PostgreSQL disconnects at once when it restarts (`smartShutdownTimeout: 0`). | Rampart keeps its connections open, so a restart always waited the whole 180 seconds, and no new connection was let in meanwhile. CloudNativePG 1.31 has 0 as its default, but a cluster that an earlier version created still holds 180. |
| The NetworkPolicy of the bundled object store is not opened by itself for a restore in another namespace. The runbook says to name that namespace. | The chart cannot know where somebody restores to. CI restores that way, and found it. |
| The web application keeps the permissions it has read while a later read fails. | One failed answer replaced the page that somebody was working on. |

**Before the upgrade.**

1. Run `rampart admin approve-domain --list --tenant <slug>` of the new version against the database, and approve again what it names with `--provider` and `--domain`. The version that is running ignores what is added, so nobody is locked out.
2. A tenant's `IdentityProvider` with a private address has to become a `ClusterIdentityProvider` with `allowedTenants`.
3. Requests to identity providers no longer go through `HTTPS_PROXY`. The server needs a direct way to them. The same holds for the vulnerability feeds.
4. With an object store of your own, the access key also needs `s3:ListBucketVersions` and `s3:DeleteObjectVersion`. Without them old reports are not deleted.
5. The bundled object store has a NetworkPolicy now. When reports are uploaded from outside the cluster (`objectStorage.externalEndpoint`), name the ingress controller in `seaweedfs.networkPolicy.extraIngressPeers`. Name there also the namespace in which you restore a backup that lies in this store.
6. `/metrics`, `/healthz`, `/readyz` and `/backlog` moved from the Service `<release>` to `<release>-ops`, same port. The ServiceMonitor and the KEDA triggers of the chart follow; a scrape job of your own has to be changed.
7. With `feeds.defaultMirror.egress: deny`, a feed that is switched on with a public address stops the installation. Give it the address of a mirror, or switch it off.
8. The bundled PostgreSQL goes from 16.4 to 16.15, so its instances restart one after the other. With one instance the database is away meanwhile, and a server that starts then is started again until it is back.
9. A build whose report has records that Rampart cannot read passed the gate until now and is stopped after the upgrade. The page of the run lists those records.
10. An external analyzer with an `endpoint` that speaks plain gRPC needs `tls.insecure: true`.
11. `rampart upload` and `rampart sbom upload` end with an error when a newer scan was already applied, so an older build that finishes late fails at this step.
12. `rampart apply` reads `RAMPART_DATABASE_SYSTEM_URL` or `--db-url` only, no longer `RAMPART_DATABASE_URL` or `DATABASE_URL`. Without a database it needs `--dry-run`.
13. A federation without `provider` has to give its `repositoryClaim` a fixed value in `boundClaims`.
14. A webhook connector with a header whose name speaks of a credential (`X-Api-Key`, `Authorization` and the like) is refused: use `secretRef`. A tracker connector with `direction: bidirectional` needs `twoWaySync: true`, and one with `direction: outbound` must not have it.
15. A configuration file that cannot be read, and a switch such as `RAMPART_MCP_ENABLED` that is neither true nor false (`yes`, `on`), stop the start. They were ignored until now.

**Limits.** The parsers do not write a `code` yet, so their errors read "unreadable record reported by parser" until they do.

Migrations 120, 121 and 122.
