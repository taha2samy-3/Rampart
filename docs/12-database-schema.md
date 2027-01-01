# 12 — Database schema (PostgreSQL 16+)

Sketch of the v1 schema. Final DDL lives in `internal/store/migrations` (goose). Types are abbreviated; every tenant table has RLS enabled.

> **Deltas required by [16-implementation-decisions.md](16-implementation-decisions.md).** The sketch below predates the review. Apply these changes when writing the first migration:
>
> | Change | Decision |
> |---|---|
> | IDs generated in Go; remove `default uuidv7()` | D5 |
> | RLS predicate uses `nullif(current_setting('app.tenant_id', true), '')::uuid`; four database roles | D4 |
> | `app_user` becomes global `(issuer, subject)`; add `tenant_member`, `session`, `identity_provider`, `local_admin`, `secret_material` | D1, D3, D8 |
> | `asset.application_id` nullable; add `asset_version`; image key is `registry/repository` | D10 |
> | `occurrence` is no longer time-partitioned: unique `(tenant_id, finding_id, scan_source_id, occurrence_key)`, columns `first_seen`, `last_seen`, `last_ingest_run_id`, `seen_count`, `present`, `asset_id`, `track`, `asset_version`; large `raw` in object storage | D12, D28 |
> | Drop `finding_source` | D12 |
> | `occurrence_staging` renamed `ingest_staging`; deleted per run, never truncated; no RLS | D13 |
> | `finding` gains `track`, `detection`, `previous_state`, `content_hash`, `weak_fingerprint`, `correlation_key` (non-unique, display only), `kev`, `epss_bucket`, `fix_available`, `hierarchy_path`, `environment_kind`; loses `verified`, `source_count` | D11, D18, D24, D28 |
> | `finding.cross_tool` (`aside`, `apart`), `dedup_state`: what a `DedupPolicy` set aside, and with which policy a tenant was last looked at | D237 |
> | `running_image`: which workload runs which image, as the last look of a `ClusterScanSource` saw it. `asset_edge` below is written by nothing | D238 |
> | `finding.decision`: the name of the row of the SLA policy's decision table that holds | D239 |
> | `finding_group` gains `due_on`, `contact`, `query`, `closed_at`, `closed_by` and `announced`: a group with a day is a campaign | D240 |
> | `report`: the PDFs that were made on a schedule. `report_schedule`: since when each `ScheduledReport` counts | D241 |
> | `assistant_grant`: what a person lets an AI assistant do, with the hashes of its code and tokens | D242 |
> | `hierarchy_node` gains `managed_by`, `resource_namespace` and `resource_name`: the `HierarchyNode` that declares it | D244 |
> | Add `ingest_run_scope`, `ingest_run_result` (ephemeral runs), `finding_key_alias`; `ingest_run.crd_uid` unique; `ingest_run.linked_run_id` | D2, D10, D11, D23 |
> | Add tenant-scoped `rule_local`, `vulnerability_local`, `vulnerability_alias_local`; global tables written only by feed sync | D19 |
> | Config tables keyed by `(tenant_id, kind, namespace, name)` | D21 |
> | Add `action_ledger`, `tenant_queue_limit` | D25 |
> | `api_token.scan_source_id` optional | D17 |
> | All secondary indexes start with `tenant_id`; published filter and sort matrix decides the index set | D28 |
> | `finding.asset_id` and `finding.application_id` lose their foreign keys | D36 |
> | `ingest_run.holds_secrets`, `ingest_run.report_purged_at`; retention indexes (migration 16) | D53 |
> | `application.compensating_controls`; ingest-made applications are `managed_by = none` (17) | D55 |
> | `application.selectors`, `application.rescore_needed` (18) | D56 |
> | `finding.lineage_key` (19) | D57 |
> | `finding.owner` (20) | D59 |
> | `risk_acceptance_proof`, insert-only for the application role (21) | D60 |
> | `cluster_policy` (global, no row-level security) and `policy_object` kind `risk` (22) | D62, D63 |
> | `hierarchy_node`, `application.hierarchy_node_id` and `hierarchy_path` (23) | D62 |
> | `access_binding` scoped to a hierarchy path or the whole tenant, `subject_kind`, `idp` (24) | D48, D64 |
> | `identity_provider` with row-level security, visible to every tenant when cluster-wide (25) | D64 |
> | `connector` with row-level security, written by the system role only (26) | D69 |
> | `action_ledger` reservations as the ticket outbox (27) | D70 A6 |
> | `ticket`, `ticket_finding` (many to many) and `webhook_delivery` (shared delivery cache); replaces `ticket_link` above (28) | D70 B1, B8 |
> | `held_close` (29) | D71 |
> | `source_trust`, global `federation_jti` (30); one trust rule per source and issuer (34) | D72 |
> | `quota_usage`; `api_token.rate_limit`, `quota` (31) | D73 |
> | `dtrack_sync`, `dtrack_project`; Dependency-Track-specific instead of the generic `upstream_project` and `upstream_cursor` below, a departure recorded in docs/23 DT6 (32) | D74 |
> | `finding_group`, `finding_group_member` (without the `application_id`, `group_by` and key below; docs/23 C8), `saved_view` (33) | D76 |
> | Policy `webhook_lookup` on `connector`: one row by id for inbound webhooks (35) | D78 |
> | `cluster_policy.kind` admits `feeds` for `ClusterFeedMirror` (36) | D86 |
> | `vulnerability_exploitation` (source, exploited, maturity none/poc/weaponized), written by the system role, each source replaces its rows (37) | D88 |
> | `finding_group.application_id` (null = tenant-wide, admin only) and the group's ticket reservation (`ticket_status`, `ticket_attempts`, `ticket_next_at`, `ticket_error`, `ticket_requested_by`, `ticket_id`); index `finding (tenant_id, application_id, correlation_key)` for one ticket per correlation group. `group_by` and the key are still not stored: groups are made by hand (38) | D90 |
> | `live_event` (topic ingests/findings/operations, application, `xact`), written by statement triggers on `finding`, `ingest_run`, `held_close`, `risk_acceptance`, `notification`, `finding_group`; one row per (tenant, topic, application) per transaction; pruned after an hour (39) | D91 |
> | `scan_source.connector`, `dtrack_spec`, `schedule_seconds`, `last_portfolio_sync_at`, `last_portfolio_error`; policy `webhook_lookup` on `scan_source`; `dtrack_decision` (DT's analysis per finding, `applied`) (40) | D92 |
> | `integration_package` (tenant, name, kind, runtime, version, spec, error) (41) | D94 |
> | `feed_push` (feed, body, sha256, records), global; written by the application role, loaded by the system role (42) | D94 |
> | `application.compliance_scope` (43) | D102 |
> | `compliance_attestation`, `compliance_reading` and framework evidence (44) | D102 |
> | `sbom.track`: one SBOM per asset and track (45) | D114 |
> | Attestation `owner` and the reminders sent (46); `attestation_ticket` outbox (47); the application role may retry one (48) | D123, D124, D126 |
> | `cluster_policy` and `policy_object` kind `parser` (49) | D127 |
> | `vulnerability_affected` (one row per affected interval of an advisory), nullable `vulnerability_alias.source` (50) | docs/35 D4, D143 |
> | `application.type`, `repository`, `branch`, `environment` (51) | D140 |
> | Kinds `external_analyzer`, `sbom_analyzer`; `analyzer_event` with row-level security (52) | D143, D144 |
> | `sbom_analysis`, one row per SBOM and analyzer: claim and state (53); `last_manual_at` (62) | D143, D153 |
> | `live_event` topic `analysis`, triggers on `sbom_analysis` and `feed_state` (54); `operations` also from `ticket`, `action_ledger`, `tracker_event` (63) | D91, D152 |
> | `application.attributes` JSONB with a GIN index (55) | docs/36 |
> | `scan_source.application_id`, `categories`, `auth_type`, `token_hash` (never written), `bound_claims`; `source_trust.bound_claims` (56); the application key `ON DELETE SET NULL` (60) | docs/48, D154 |
> | Kind `external_tracker`; `tracker_event` with row-level security (57) | D152 |
> | Data: secret evidence removed from `occurrence.raw` and `normalized` (58); stored parser ids `builtin:`/`lua:`/`wasm:` become `cluster:` (59) | D149, D154 |
> | `source_trust.repository_claim`, `ref_claim` (61) | D151 |
> | Contract: `dtrack_sync`, `dtrack_project`, `dtrack_decision`, the `scan_source` pull columns (`connector`, `dtrack_spec`, `schedule_seconds`, `last_portfolio_*`) and the `webhook_lookup` policy on `scan_source` are dropped (64) | D129, D156 |
> | Contract: `asset_version` (never read or written) is dropped (65); the SBOMs of a track replace it. No index was added for component history: it reads the existing keys and `idx_sbom_comp_tenant_purl` | D159 |
> | `sbom_component.license_expression` (valid SPDX expression or null) and `license_ids` (SPDX ids named), beside the raw `licenses` (66) | D158 |
> | Kind `license_group` in `cluster_policy` and `policy_object` (67) | D158 |
> | `sbom_component.cpe`, `supplier`, `authors` (text[]), `publisher`, `copyright`, `component_type`, `external_refs` (JSONB), all nullable; `tenant.internal_packages` (text[], default empty), written by the system role (68) | D160 |
> | `ticket_tracker`, the `TicketTracker` resources of a tenant (69) | docs/49, D152 |
> | `application.type` admits `machine`; kinds `package_registry` and `component_policy`; `tenant_snapshot`, one row for each day, tenant and application (70) | D175, D201, D202, D207 |
> | Kind `ReportIngest`; `application.team`, `on_call`, `labels` (71) | D176, D177 |
> | `saml_assertion_seen`, global: an assertion is accepted once (72) | D172 |
> | `application.release_tags`; `application_release`, one row for each release (73) | D173 |
> | `package_latest`: the newest version of a package, as the tenant's registries say it; `package_metadata` of 70, which nothing used, is dropped (74) | D175 |
> | `report_ingest_state`: what the server last did with a `ReportIngest` (75) | D177 |
> | `application_codeowners`; `finding.codeowners`, `owner_source` (76) | D186 |
> | `notification.recipient`: one member, or null for everybody (77) | D188 |
> | The runtime roles lose their rights on the partitions of `finding_event` and `audit_event`: only the parents have row-level security (78) | D191 |
> | `application_catalog_entity`: the Backstage entity of an application (79) | D193 |
> | `build_provenance`: provenance that was verified; `application.provenance_signers` (80) | D194 |
> | Indexes of `rule:` and `cve:` (81), again after row-level security kept one from being used (89), and those a page of findings is read from (90) | D197, D218, D219 |
> | `identity_provider.sealed_secrets` (82) | D198 |
> | `session.idp_id`, `idp_name`, `idp_subject`, `idp_session`, `idp_token` for logout from either side (83); `idp_groups` (88); `idle_timeout_seconds` (94) | D199, D213, D227 |
> | `sbom_analysis` also for component policies, with `input_digest` (84) | D202 |
> | `vulnerability.description_source`, `cvss_source`, `cwes_source` (85) | D203 |
> | `spdx_license`, global (86) | D204 |
> | `application.hostname` for a machine (87) | D207 |
> | Kinds `AccessBinding` and `ClusterAccessBinding` (88) | D213 |
> | `tenant_snapshot.components_direct`, `components_vulnerable`, `license_groups`; null on days counted before (91) | D221 |
> | `package_version_published`: when each installed version was published (92) | D222 |
> | `vulnerability_affected.cves`: which CVEs of an advisory concern a release (93) | D216 |
> | Kinds of the automation policies; `automation_match`: what a policy did, or would have done, to a finding (95); `notify_batch`, and `gate_policy` and `gate_reason` on `ingest_run_result` (96) | D228, D230 |
> | Kind `Exception`; `exception_state`; `risk_acceptance.exception_ref` (97) | D231 |
> | Kind `CustomRole`; `access_binding.role` admits `custom:<name>` (98) | D234 |
> | `scim_user`, `scim_group`, `scim_group_member`; `tenant_member.last_sign_in_at` (99) | D235 |
> | Kind `ClusterScanSource`; `cluster_report_state` for each workload and resource, `cluster_scan_source_status` (100) | D236 |
> | Kinds of the dedup policies; `finding.cross_tool`; `dedup_state` (101) | D237 |
> | `running_image`: which workload runs which image, replaced at every look (102) | D238 |
> | `finding.decision`: the row of the SLA policy's decision table that holds (103) | D239 |
> | `finding_group.due_on`, `contact`, `query`, `closed_at`, `closed_by`, `announced`: a group with a date is a campaign (104) | D240 |
> | Kind `ScheduledReport`; `report_schedule`, `report` (105) | D241 |
> | `assistant_grant`: what a person lets an AI assistant do, with hashes of its secrets (106) | D242 |
> | Kinds of the retention policies and `HierarchyNode`; `hierarchy_node.managed_by`, `resource_namespace`, `resource_name` (107) | D244 |
> | `feed_state.queue_position`, `started_at`, `finished_at`, `duration_ms`, `progress`, `first_sync` (108) | D257 |
> | `scheduled_task`, one row for each task that repeats by itself, and `scheduled_task_run`, its runs of the last day; both are the platform's, written by the system role (109) | D261 |
> | `finding.team`, `team_source`; `application.codeowners_assigns`, `assigned_team`, `ownership_by`, `ownership_at` (110) | D264 |
> | `gate_verdict`: what the CI gate answered for a build, deleted 90 days after the pipeline last asked; `ingest_run_result.title` (111) | D266 |
> | `scheduled_task.requested_at`; `scheduled_task_streak`, the failures in a row of a task for each tenant; `source_silence`, the tools that stopped and that the tenant was told about (112) | D267 |
> | `api_token.user_id`, the person of a token made by `rampart login`; `api_token.last_used_at` is written, at most every five minutes (113) | D268 |
> | Backfill `location.package.purl_base` in `occurrence` and `finding`, and populate `finding.purl_base` from `location.package.purl` (114) | D269 |
> | `package_latest.latest_commit`; `package_version_published.resolved_tag`, `compare_status`, `behind_by`, `compared_against` for GitHub Action commit SHA resolution (115) | D270 |
> | `tracker_state`: how each tracker of a tenant does, and which one opens tickets; `ticket.sync_for`, `sync_attempts`, `sync_next_at`, `sync_error`, `sync_told`, `sync_called`, `sync_given_up`, `held`: what Rampart is trying to do to a ticket; `action_ledger.called_at`, `finding_group.ticket_called_at` (116) | D281 |
> | `tracker_mapping`: what on a platform stands for a person, a team, an application or a severity, as it was chosen on the screen of a tracker (117) | D282 |
> | `ticket`: how it was seen on the platform the last time (`seen`, `seen_status`, `seen_reason`, `seen_by`, `assignee`, `platform_id`), when it is read again (`read_due`), and what Rampart answered to a person who closed it (`done_at`, `answer`, `sent_back`). `tracker_state`: the last reading and the last webhook. The policy `webhook_lookup` on `ticket_tracker` shows the one row that a webhook names. `webhook_delivery` (28) has no writer any more (118) | D287 |
> | `tracker_state`: what a person can do with the tickets of a tracker from Rampart, `can_find` and `can_assign`, as its container says (119) | D292 |
> | `finding`, `occurrence`: recursive JSONB secret-key scrub run with `NO FORCE ROW LEVEL SECURITY` / `FORCE ROW LEVEL SECURITY` around both tables (120) | D294 (H07, H08) |
> | `ingest_run_result`: deduplicate and add unique index `(tenant_id, ingest_run_id, finding_key)` for idempotent per-batch upserts (121) | D294 (H16) |
> | `advisory_receipt`: the advisories without a package that a feed has written (122) | D294 |
>
> From schema version 6 on, each decision in 16 names its migration; `internal/store/migrations` is the DDL.

## Conventions

- `id uuid primary key default uuidv7()` (extension or app-generated).
- `tenant_id uuid not null` leads every unique index and most secondary indexes.
- RLS: `create policy tenant_isolation on <t> using (tenant_id = current_setting('app.tenant_id')::uuid)` with `force row level security`. The application role owns no tables.
- `jsonb` for typed-by-category payloads (`location`, `attributes`, `risk_factors`); queried fields are promoted to columns.
- Enums are `text` with `check` constraints so adding a value is a cheap migration.
- Partitioned tables: `occurrence`, `finding_event`, `audit_event`, `trend_daily` by month (range on time).
- No foreign keys from partitioned high-volume tables to each other across partitions except `finding_id`; integrity is enforced by the merge job.

## Global (not tenant-scoped, read-only to tenants)

```sql
vulnerability (
  id text primary key,                 -- canonical: CVE-…, else GHSA-…, else OSV id
  aliases text[] not null default '{}',
  summary text, description text,
  cwes int[] not null default '{}',
  cvss jsonb not null default '[]',    -- [{version, vector, score, source}]
  cvss_best_score numeric(3,1), cvss_best_vector text,
  epss_score real, epss_percentile real, epss_date date,
  kev_date_added date, kev_due_date date, kev_ransomware boolean,
  ssvc jsonb, exploit_maturity text,
  published timestamptz, modified timestamptz,
  affected jsonb, fixed_versions jsonb, references jsonb,
  source_payloads jsonb, updated_at timestamptz not null
);
create index on vulnerability using gin (aliases);

vulnerability_alias (alias text primary key, vulnerability_id text not null);   -- alias graph lookups

weakness (id int primary key, name text, abstraction text, parents int[], top25_rank int, description text);

taxonomy (id text primary key, name text, version text, kind text);
taxon (taxonomy_id text, id text, name text, parent_id text, primary key (taxonomy_id, id));
taxon_mapping (taxonomy_id text, taxon_id text, key_type text, key text,        -- key_type: cwe | rule | control
               primary key (taxonomy_id, taxon_id, key_type, key));

rule (scanner_family text, rule_id text, name text, description text, help_uri text,
      default_severity text, cwes int[], category text, tags text[], primary key (scanner_family, rule_id));

feed_state (feed text primary key, cursor text, last_sync timestamptz, records bigint, status text, error text);
```

## Tenancy, identity, access

```sql
tenant (id, slug text unique, display_name text, k8s_namespace text, settings jsonb, quotas jsonb, created_at);

app_user (id, tenant_id, subject text, email text, display_name text, status text, last_login timestamptz,
          unique (tenant_id, subject));
team (id, tenant_id, name text, external_id text, unique (tenant_id, name));
team_member (tenant_id, team_id, user_id, primary key (team_id, user_id));

role_binding (id, tenant_id, principal_type text, principal_id uuid, role text,
              scope_type text, scope_id uuid,           -- tenant | hierarchy_node | application
              managed_by text, crd_ref jsonb);
api_token (id, tenant_id, prefix text, hash bytea, principal_type text, principal_id uuid,
           scopes text[], expires_at, last_used_at, created_by, revoked_at);

audit_event (id, tenant_id, at timestamptz, actor jsonb, action text, resource_type text, resource_id text,
             before jsonb, after jsonb, ip inet, user_agent text, request_id text)
  partition by range (at);                               -- insert-only grants
```

## Inventory

```sql
hierarchy_node (id, tenant_id, parent_id, name text, path ltree, tags text[], metadata jsonb,
                unique (tenant_id, path));
create index on hierarchy_node using gist (path);

application (id, tenant_id, hierarchy_node_id, slug text, name text, description text,
             business_criticality text, internet_facing boolean, data_classification text[],
             compliance_scope text[], compensating_controls text[], lifecycle text,
             owners jsonb, tags text[], managed_by text, crd_ref jsonb, version int,
             unique (tenant_id, slug));
service     (id, tenant_id, application_id, name text, kind text, owners jsonb, tags text[],
             unique (tenant_id, application_id, name));
environment (id, tenant_id, application_id, name text, kind text, internet_facing boolean, tags text[],
             unique (tenant_id, application_id, name));

asset (id, tenant_id, application_id, service_id, environment_id,
       type text, key text, display_name text, attributes jsonb, owners jsonb, tags text[],
       active boolean not null default true, first_seen timestamptz, last_seen timestamptz,
       external_refs jsonb,                               -- e.g. {"dtrack": {"connector": …, "project_uuid": …}}
       unique (tenant_id, type, key));
create index on asset (tenant_id, application_id);
create index on asset using gin (external_refs jsonb_path_ops);

asset_edge (tenant_id, from_id uuid, to_id uuid, relation text, attributes jsonb, verified boolean,
            primary key (tenant_id, from_id, to_id, relation));

sbom (id, tenant_id, asset_id, ingest_run_id, format text, spec_version text, serial text,
      object_ref text, component_count int, created_at);
sbom_component (tenant_id, sbom_id, purl text, purl_base text, name text, version text,
                licenses text[], scope text, direct boolean, hashes jsonb,
                primary key (tenant_id, sbom_id, purl));
create index on sbom_component (tenant_id, purl_base);
```

## Sources, connectors, ingestion

```sql
scan_source (id, tenant_id, name text, type text, scanner_family text, default_application_id,
             mapping jsonb, ingestion_policy jsonb, schedule text, connector_id, config jsonb,
             status jsonb, crd_ref jsonb, unique (tenant_id, name));

connector (id, tenant_id, name text, type text, config jsonb, credentials_ref jsonb,
           status jsonb, crd_ref jsonb, unique (tenant_id, name));

upload (id, tenant_id, scan_source_id, idempotency_key text, object_ref text, sha256 text,
        size_bytes bigint, format_hint text, context jsonb, options jsonb, status text, created_at,
        unique (tenant_id, idempotency_key));

ingest_run (id, tenant_id, upload_id, scan_source_id, application_id, asset_id,
            scanner_family text, scanner_version text, format text, context jsonb,
            scan_started timestamptz, scan_finished timestamptz,
            status text, stats jsonb, error text, raw_object_ref text, crd_ref jsonb,
            started_at, finished_at);
create index on ingest_run (tenant_id, asset_id, scanner_family, finished_at desc);

occurrence_staging (ingest_run_id uuid, seq int, tenant_id uuid, finding_key bytea, correlation_key bytea,
                    payload jsonb)                        -- unlogged; truncated per run
```

## Findings

```sql
finding (
  id uuid primary key, tenant_id uuid not null,
  finding_key bytea not null, finding_key_version smallint not null default 1,
  correlation_key bytea,
  category text not null, scanner_family text not null, rule_id text,
  title text not null, description text,
  vulnerability_id text, cwes int[] not null default '{}', taxa text[] not null default '{}',
  application_id uuid not null, service_id uuid, environment_id uuid, asset_id uuid not null,
  location jsonb not null,
  purl_base text, file_path text,                         -- promoted from location for filtering
  tool_severity text, severity text not null, severity_override_reason text,
  cvss_score numeric(3,1), cvss_vector text,
  risk_score int not null default 0, risk_band text not null default 'low', risk_factors jsonb,
  reachability text,
  state text not null default 'open', resolution text,
  justification text, justification_detail text, impact_statement text, action_statement text,
  verified boolean not null default false,
  first_seen timestamptz not null, last_seen timestamptz not null, resolved_at timestamptz,
  reopened_count int not null default 0,
  sla_policy_id uuid, sla_start timestamptz, sla_due timestamptz, sla_breached_at timestamptz, sla_paused_at timestamptz,
  owner_user_id uuid, owner_team_id uuid, tags text[] not null default '{}',
  duplicate_of_id uuid, risk_acceptance_id uuid,
  occurrence_count int not null default 0, source_count smallint not null default 1, ticket_count smallint not null default 0,
  search tsvector,
  created_at timestamptz not null, updated_at timestamptz not null, version int not null default 1,
  unique (tenant_id, finding_key)
);
create index finding_explorer on finding (tenant_id, state, risk_score desc, id);
create index finding_app      on finding (tenant_id, application_id, state, risk_band);
create index finding_asset    on finding (tenant_id, asset_id, scanner_family, state);
create index finding_vuln     on finding (tenant_id, vulnerability_id) where vulnerability_id is not null;
create index finding_corr     on finding (tenant_id, correlation_key) where correlation_key is not null;
create index finding_sla      on finding (tenant_id, sla_due) where state in ('open','under_investigation','affected');
create index finding_purl     on finding (tenant_id, purl_base) where purl_base is not null;
create index finding_tags     on finding using gin (tags);
create index finding_taxa     on finding using gin (taxa);
create index finding_search   on finding using gin (search);

occurrence (
  id uuid, tenant_id uuid not null, finding_id uuid not null, ingest_run_id uuid not null, scan_source_id uuid,
  scanner_family text, scanner_name text, scanner_version text,
  tool_record_id text, tool_fingerprints jsonb,
  tool_severity text, cvss_vectors jsonb, location jsonb,
  normalized jsonb, raw jsonb,
  seen_at timestamptz not null,
  primary key (seen_at, id)
) partition by range (seen_at);
create index on occurrence (tenant_id, finding_id, seen_at desc);
create index on occurrence (tenant_id, scan_source_id, tool_record_id);     -- Dependency-Track matrix lookups for write-back

finding_source (tenant_id, finding_id, scan_source_id, scanner_family text,
                first_seen, last_seen, last_ingest_run_id, present boolean,
                primary key (tenant_id, finding_id, scan_source_id));      -- drives reimport-close without scanning occurrences

finding_event (id, tenant_id, finding_id, at timestamptz, actor jsonb, type text, "from" jsonb, "to" jsonb, note text)
  partition by range (at);

finding_note (id, tenant_id, finding_id, author_id, body text, attachments jsonb, created_at, edited_at);

finding_group (id, tenant_id, application_id, name text, group_by text, key text, unique (tenant_id, application_id, group_by, key));
finding_group_member (tenant_id, group_id, finding_id, primary key (group_id, finding_id));

risk_acceptance (id, tenant_id, name text, scope jsonb, decision text, justification text, impact_statement text,
                 owner_id, requester_id, approver_id, status text, proof jsonb,
                 expires_at timestamptz, on_expiry text, restart_sla_on_expiry boolean,
                 managed_by text, crd_ref jsonb, created_at, decided_at);

ticket_link (id, tenant_id, finding_id, group_id, connector_id, external_key text, external_url text,
             external_status text, last_synced timestamptz, sync_state jsonb,
             unique (tenant_id, connector_id, external_key));
```

`finding_source` is the key to cheap reimport-close: a run marks `present=true` for keys it saw and `present=false` for the rest of its `(asset, source)` scope. A finding closes when no source still reports it.

## Policies (mirrored from CRDs)

```sql
policy_object (id, tenant_id, kind text,                 -- dedup | risk | sla | automation | retention | exception
               name text, namespace text, cluster_scoped boolean, spec jsonb, compiled_ok boolean, compile_error text,
               generation bigint, crd_uid text, updated_at, unique (tenant_id, kind, name));
policy_evaluation (tenant_id, policy_id, day date, evaluations bigint, matches bigint, errors bigint,
                   primary key (tenant_id, policy_id, day));
policy_simulation (id, tenant_id, policy_id, finding_id, at, would_apply jsonb);
```

## Upstream sync state (Dependency-Track and other API pulls)

```sql
upstream_project (
  tenant_id, scan_source_id, external_id text,           -- DT project UUID
  name text, version text, parent_external_id text, tags text[], classifier text, active boolean,
  properties jsonb, asset_id uuid, application_id uuid, mapping_rule text,   -- null application = unmapped
  last_bom_import timestamptz, last_synced timestamptz, last_sync_status text, last_error text,
  missed_discoveries smallint not null default 0,
  primary key (tenant_id, scan_source_id, external_id));
create index on upstream_project (tenant_id, scan_source_id) where application_id is null;

upstream_cursor (tenant_id, scan_source_id, kind text, cursor text, updated_at, primary key (tenant_id, scan_source_id, kind));

upstream_push (id, tenant_id, scan_source_id, finding_id, kind text,        -- analysis | vex | bom
               payload jsonb, event_id uuid, status text, attempts int, last_error text, created_at, done_at);

engagement_alias (tenant_id, alias bigint, application_id, scan_source_id, primary key (tenant_id, alias));  -- DefectDojo shim
```

## Read models (maintained by the `policy` target)

```sql
application_summary (tenant_id, application_id, open_critical int, open_high int, open_medium int, open_low int, open_info int,
                     risk_score int, exposure_count int, sla_breached int, mttr_days jsonb, coverage jsonb,
                     last_ingest timestamptz, updated_at, primary key (tenant_id, application_id));
hierarchy_rollup (tenant_id, hierarchy_node_id, … same counters …, posture_score int, primary key (tenant_id, hierarchy_node_id));
trend_daily (tenant_id, day date, scope_type text, scope_id uuid, band text,
             opened int, closed int, reactivated int, open_total int, breached int,
             primary key (tenant_id, day, scope_type, scope_id, band)) partition by range (day);
control_status (tenant_id, application_id, taxonomy_id text, taxon_id text, open_findings int, passed_checks int, last_evaluated,
                primary key (tenant_id, application_id, taxonomy_id, taxon_id));
```

## Jobs

River's own tables (`river_job`, `river_queue`, `river_leader`) live in the schema `river`. They have no row-level security: a query for a tenant names it, `args @> {"tenant_id": …}`. The kinds of jobs are `parse` (a report), `analyze_sbom` and `notify_delivery`. A job that ended is kept for a day, one that was given up for a week. What repeats by itself is not a job of River: it is a loop under an advisory lock, one replica at a time, recorded in `scheduled_task` (D261).

## Sizing notes

- 5M findings × ~1.2 kB ≈ 6 GB heap plus ~5 GB indexes. Fits a single CNPG instance comfortably.
- Occurrences dominate: one per finding per run. With 20 runs per day on 1 000 assets, expect ~10–50 M rows per month; monthly partitions and 180-day retention bound it. `raw` is the heavy column; it may be nulled after `rawReportsDays` while keeping `normalized`.
- Hot path writes: `finding` upsert (HOT updates kept possible by not indexing `last_seen`/`updated_at`), `finding_source` upsert, `occurrence` COPY.
- Autovacuum tuned per table (`finding`: scale factor 0.02); fillfactor 85 on `finding`.
