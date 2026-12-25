# 11 — API design

OpenAPI 3.1, generated from Go types (huma). Three route families, served by different targets so the write path and read path stay separate.

| Prefix | Target | Audience | Auth |
|---|---|---|---|
| `/ingest/v1` | `ingest-gateway` | CI, scanners, CLI | ingest token, CI OIDC federation, k8s ServiceAccount |
| `/hooks` | `ingest-gateway` | Jira, GitHub, Dependency-Track | per-hook secret or signature |
| `/compat/defectdojo/api/v2` (shim, after v1.0) | `ingest-gateway` | legacy pipelines, DT's DefectDojo integration | `Authorization: Token` |
| `/auth` | `query-api` | browsers, CLI device login | session cookie, PKCE |
| `/api/v1` | `query-api` | UI, CLI, MCP, automation | OIDC session or API token |
| `/mcp` | `query-api` | AI assistants, when `mcp.enabled` is on (D242) | a token given for this address only |
| `/oauth`, `/.well-known/oauth-*` | `query-api` | AI assistants that ask to be connected (D242) | the session of the person who agrees; PKCE |
| `/scim/v2/{tenant}/{idp}` | `query-api` | IdP | the token of that provider (built, D235; [14-sso-and-identity.md](14-sso-and-identity.md) §6) |
| `/healthz`, `/readyz`, `/metrics`, `/backlog` | every target, on the ops port | platform; `/backlog` is the number of jobs, for an autoscaler (D243) | none / network policy |

## Conventions

- Ingest paths carry the tenant: `/ingest/v1/t/{tenant}/…` (shown below without the prefix for brevity). For `/api/v1` the tenant is the session's or token's active tenant; platform admins may pass `X-Rampart-Tenant`.
- Session endpoints: `GET /auth/login`, `GET /auth/oidc/{idp}/callback`, `GET /auth/session`, `POST /auth/logout`, `POST /auth/tenant` (switch), `POST /auth/device/code`, `POST /auth/device/token`.
- IDs are UUIDv7 strings. Times are RFC 3339 UTC.
- Lists use cursor pagination: `?limit=100&cursor=<opaque>`; response `{items, nextCursor, total?}`. `total` only when `?count=true` because counting 5M rows is not free.
- Filtering uses one grammar everywhere (EBNF and field list in [16-implementation-decisions.md](16-implementation-decisions.md) D16): `?q=` with a small expression language (`severity:critical,high state:open app:payments-api cve:CVE-2024-* kev:true sla:breached age:>30d`). The same grammar backs saved views and CLI.
- Sorting: `?sort=-risk_score,first_seen`.
- Mutations accept `If-Match: <version>` for optimistic locking and `Idempotency-Key` on POST.
- Errors follow RFC 9457 problem details: `{type, title, status, detail, instance, errors[]}`.
- Rate limit headers: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`; `429` with `Retry-After`.
- Bulk endpoints accept either explicit `ids[]` or a `q` filter, return a `bulkOperationId`, and run as a job when more than 1 000 rows match.
- Long exports return `202` with an operation resource; the result is a signed object-storage URL.

## Ingestion (`/ingest/v1`)

| Method and path | Purpose |
|---|---|
| `POST /uploads` | Create an upload. Body: `{source, format?, scanner?, filename?, sizeBytes, context{repository, branch, commit, imageDigest, environment, buildId, pipelineUrl, tags[]}}`. `scanner` names the tool when the report does not (D226). What a report may close is the source's `ingestionPolicy`, not the request's (D224). Returns `{uploadId, putUrl, putHeaders, expiresAt}` |
| `POST /uploads/{id}/complete` | Body `{sha256}`. Enqueues parsing. Returns `{ingestRunId, statusUrl}` |
| `POST /reports` | One-shot multipart upload for files up to 32 MB. Same fields as above plus `file` |
| `GET /runs/{id}` | Status and stats of an ingest run |
| `GET /runs`, `GET /runs/{id}` (on `/api/v1`, query API) | For the UI: runs newest first with a signed cursor (`limit`, `cursor`; answers `{items, next_cursor}`), and one run. Each is the run plus `scanners` (the tools in its report) and `ephemeral` (from an untracked ref, D10) |
| `POST /sbom` | Convenience alias of `/reports` that forces SBOM handling and DT forwarding rules |
| `POST /vex` | Upload OpenVEX or CycloneDX VEX; `?application=`, `?dryRun=true` (built, D47; CSAF not built) |

## Hooks (`/hooks`)

| Path | Verification | Effect |
|---|---|---|
| `POST /hooks/dependency-track/{sourceId}` | `Authorization: Bearer <secret>` (D23; the secret is never in the path), optional CIDR allow-list | Debounced project sync. Payload is not trusted. Not mounted yet (docs/23 K5) |
| `POST /hooks/jira/{connectorId}` | `X-Hub-Signature` with the connector's webhook secret (D70) | Ticket status sync; a resolution becomes a request (D27). `connectorId` is the connector row id; the tenant comes from the row (D78) |
| `POST /hooks/github/{connectorId}` | `X-Hub-Signature-256` | Issue sync (D78). Code scanning alert events are not built |
| `POST /hooks/gitlab/{connectorId}` | `X-Gitlab-Token` | Issue sync |
| `POST /hooks/generic/{sourceId}` | HMAC `X-Rampart-Signature` | Generic JSON findings push. Not built: upload the file with `--format generic` (D98) |

## Read and triage (`/api/v1`)

**Findings**

| Method and path | Purpose |
|---|---|
| `GET /findings` | Explorer. Filters via `q`; `fields=` to trim columns; `groupBy=rule\|cve\|component\|application\|owner` returns aggregates |
| `GET /findings/{id}` | Detail with risk factor breakdown, taxa, SLA, tickets, and `also_reported_by`: the other findings of the same correlation group (`[{id, scanner, rule_id, state}]`, at most 50; D24). A finding that a `DedupPolicy` set aside has `cross_tool: aside` and `duplicate_of_id` (D237). `risk.decision` is the row of the SLA policy's decision table that holds, with its reason and time (D239) |
| `GET /dedup-policies` | The dedup policies, which one is used (`decides`), and how many findings are set aside (D237) |
| `GET /findings/{id}/occurrences` | Per-tool evidence, newest first |
| `GET /findings/{id}/events` | Timeline, oldest first |
| `PATCH /findings/{id}` | Needs `triager`. Change `state` (+ `justification`, required for `not_affected`; `impactStatement`; `duplicateOf` for `duplicate`), `severity` (+ `severityReason`, required), `tags` (replace) or `addTags` / `removeTags`, `owner` (a member's e-mail, `""` clears; D59), add a `note`. `If-Match: "<version>"` or `version` in the body; 409 `conflict-version` when stale (D38). `verified` was removed (D18) |
| `POST /findings/{id}/notes` | Add note; supports mentions and attachments |
| `POST /findings/bulk` | `{ids[] \| q, patch{...}}` (exactly one of ids and q). Answers `{matched, updated, unchanged, failed[]}`; at most 1 000 findings, no `bulkOperationId` yet (D38) |
| `POST /findings/{id}/merge` / `/split` | Manual duplicate handling |
| `GET /findings/export` | `format=csv\|json\|sarif\|ocsf` |

**Inventory**

| Method and path | Purpose |
|---|---|
| `GET/POST /applications`, `GET/PATCH/DELETE /applications/{id}` | Applications. Those created from CRDs are read-only here and show `managedBy: crd` |
| `GET /applications/{id}/summary` | Counts, risk, SLA adherence, coverage |
| `GET /applications/{id}/sbom?format=cyclonedx\|spdx` | Merged SBOM |
| `GET /applications/{id}/vex?format=openvex\|cyclonedx` | Current triage as VEX (built, D47; csaf not built) |
| `GET /hierarchy`, `GET /hierarchy/{id}/rollup` | Business-unit tree and roll-ups |
| `GET /applications/{id}/running`, `GET /findings/{id}/running` | The images that run in the cluster, each with its workload and the build it comes from (`build.verified`: signed, or only said by an upload). `configured: false`: nothing reads the pods. At most 500, then `more` (D238) |
| `GET /assets`, `GET /assets/{id}` | Assets |
| `GET /components?purl=` | "Where is this package used" across the tenant |
| `GET /coverage` | Assets without recent scans per category |

**Vulnerability intelligence**

| Method and path | Purpose |
|---|---|
| `GET /vulnerabilities` | The vulnerabilities of the open findings, the highest score first, counted over all of them; `q`, `kev`, `limit`, `cursor` (D246) |
| `GET /vulnerabilities/{id}` | Canonical record with aliases, CVSS, EPSS, KEV, SSVC, references |
| `GET /vulnerabilities/{id}/impact` | Applications and assets affected in this tenant |
| `GET /taxonomies`, `GET /taxonomies/{id}/status` | Frameworks and per-control status; `?application=`, `?format=csv` (built, D52) |

**Workflow**

| Method and path | Purpose |
|---|---|
| `GET/POST /risk-acceptances`, `POST /risk-acceptances/{id}/approve\|reject\|revoke` | Risk acceptance workflow. `exception_ref` names the `Exception` one comes from; deciding on it needs the maintainer role on the tenant (D231) |
| `GET /exceptions` | The exceptions of the tenant with what became of each: its status, how many findings it holds, and what stands in the way (D231) |
| `GET/POST /risk-acceptances/{id}/proofs`, `GET /risk-acceptances/{id}/proofs/{proof}` | Proof files: multipart `file` (PDF, PNG, JPEG, text, Markdown, .eml; ≤ 10 MiB; ≤ 10); download as an attachment, audited (built, D60) |
| `GET/POST /groups`, `POST /groups/{id}/ticket` | Finding groups and one ticket per group. With `due_on` a group is a campaign; its findings are named by `finding_ids`, or by `q` for all open ones that match, at most 1000. `GET /groups?finding=` lists the groups of one finding (D240) |
| `GET/PATCH/DELETE /groups/{id}`, `POST/DELETE /groups/{id}/members` | One group with its progress, by application too; change its name, day, owner or contact link, close it or open it again; add findings (by id, or by `q`) and take them out (D240) |
| `POST /findings/{id}/tickets` | Create or link a ticket through a connector |
| `GET /sla/summary`, `GET /sla/breaches` | Adherence and breach lists |
| `GET /automation-policies`, `GET /automation-policies/matches?policy=` | The automation policies with how many findings each changed or would change, and those findings (D228) |
| `GET /ingests`, `GET /ingests/{id}` | Ingest history |
| `GET /integrations`, `GET /integrations/{id}` | Catalogue of installed integrations: kind, runtime, version, support level, config schema, required secrets and egress, conformance result |
| `POST /integrations/{id}/enable`, `/disable` | Tenant admin enables an installed integration for the tenant |
| `POST /integrations/validate` | Dry-run a mapping or declarative definition against an uploaded sample; returns the canonical output and record errors |
| `GET /sources`, `GET /connectors` | Status of sources and connectors, including DT sync state and unmapped projects (`GET /connectors` built, D82) |
| `GET /connectors/catalogue`, `POST /connectors/validate` | Connector types with schemas and examples; a dry run of a `Connector` resource. Connectors are created only as resources; there is no write route (D82) |
| `POST /sources/{id}/sync` | Trigger a pull now |
| `GET /sources/{id}/unmapped`, `POST /sources/{id}/map` | Dependency-Track projects without an application; assign one |

**Reporting**

| Method and path | Purpose |
|---|---|
| `GET /dashboards/overview` | Posture score, open by band, trend, MTTR, SLA (built as `GET /overview` and `GET /trends`, D43) |
| `GET /dashboards/charts?days=90` | The charts of the tenant: open by band per day, new and fixed, ages, deadlines, time to fix, late findings by application and team (D247) |
| `GET /metrics/trend?metric=open\|new\|closed\|mttr&interval=day` | Time series from read models |
| `GET /retention` | How long each kind of data of the tenant is kept, and whether the configuration, a `ClusterRetentionPolicy` or a `RetentionPolicy` says so (D244) |
| `GET /reports` | The schedules (`ScheduledReport`), when each comes next, and the reports that were made (D241) |
| `GET /reports/{id}/pdf` | A report as it was sent |
| `GET /reports/pdf?days=&application=` | A report about now, for 7 to 180 days, about one application or all of them. It is not kept. This takes the place of the planned `/report-jobs`: the file is made within the request |
| `POST /gate` | Body `{source, context{commit\|imageDigest}, expect[], wait?, timeoutSeconds?, failOn?}`. Returns `{pass, reasons[], summary{new, fixed, existing}, blocking[], runs[]}`; fails closed; `failOn` defaults to `critical` (D37). A finding that an automation policy blocks is in `blocking[]` with `policy` and `reason` (D230). "New" is relative to the baseline track. Not built: `byBand`, `url`, `sarif` |
| `GET /assistants`, `DELETE /assistants/{id}` | The AI assistants that are connected, and an end to one (D242). An administrator has everybody's, others their own |
| `GET /stream` | Server-Sent Events, filtered by the caller's scope and coalesced |
| `GET /operations/{id}` | Progress of bulk actions and exports |
| `GET /ui-config` | Public UI configuration |
| `GET /saved-views`, `POST /saved-views` | Saved explorer filters |

**Administration**

| Method and path | Purpose |
|---|---|
| `GET /me`, `GET /me/permissions` | Current principal and effective scopes |
| `GET/POST/DELETE /tokens` | API tokens. Secret shown once |
| `GET/POST /teams`, `GET/POST /bindings` | Teams and role bindings not managed by CRDs |
| `GET /notifications`, `POST /notifications/read` | In-app notifications of the caller; mark all read (built, D45) |
| `GET/POST /access-bindings`, `DELETE /access-bindings/{id}`, `GET /me/access` | Roles on applications, parts of the hierarchy and the whole tenant (built, D48). `me/access` names what the caller may do in each place, permission by permission |
| `GET /people` | Who is in the tenant: members, people an identity provider sent who have not signed in, and those it switched off. `?q=`, `?limit=`, `?cursor=`. For those with `access.manage` in some place, or `integrations.manage` (built, D235) |
| `GET /identity-providers` | The providers this tenant can sign in with, without secrets; for one with SCIM, its address and what it sent. Needs `integrations.manage` |
| `GET /roles` | The built-in roles, the tenant's `CustomRole`s with what is wrong with them, and every permission with what it allows (built, D234) |
| `GET /report-ingests` | The `ReportIngest` resources of the tenant. `state` is `started` (with `run_id` and `run_status`), `waiting` (tried again), `refused` (not until the resource changes) or `pending`; `reason` and `message` say why (built, D249) |
| `GET /applications/{id}/components` | The packages of one application, up to 5000, with the real `total` and `truncated` (built, D249) |
| `POST /assets/{id}/analyze` | Sends the newest SBOM of one asset to every analyzer; `analysis.run` on its application is enough (built, D249) |
| `GET /runs/{id}/report` | The raw report as the scanner wrote it; `reports.download`; audited (built, D51) |
| `GET /audit` | Audit events with cursor; `format=csv\|ndjson` exports (built, D46) |
| `GET /settings`, `PATCH /settings` | Tenant settings |
| `GET /openapi.json` | Contract |

## Events (outbound webhooks and NATS)

Envelope follows CloudEvents 1.0: `{specversion, id, source, type, time, subject, tenant, data}`. Signed the Standard Webhooks way (D100): `webhook-id` (the message id, the same on a retry), `webhook-timestamp`, and `webhook-signature: v1,<base64 HMAC-SHA256 of id.timestamp.body>`.

Types: `rampart.finding.created`, `.updated`, `.state_changed`, `.reactivated`, `.closed`, `.sla_breaching`, `.sla_breached`, `rampart.risk_acceptance.requested`, `.approved`, `.expiring`, `.expired`, `rampart.ingest.completed`, `.failed`, `rampart.gate.evaluated`, `rampart.connector.degraded`, `rampart.source.sync_completed`.

## CLI (`rampart`)

```
rampart login --server https://rampart.example.com
rampart upload report.sarif --parser sarif --source github-actions --branch main --commit $SHA
rampart sbom upload bom.json --parser cyclonedx --source github-actions   # fills the inventory; creates no findings
rampart upload report.json --detect                                       # the server chooses the parser from the content (D130)
rampart gate --source github-actions --commit $SHA --wait --timeout 300
rampart findings list -q 'severity:critical state:open app:payments-api' -o table|json
rampart findings set-state <id> not_affected --justification vulnerable_code_not_in_execute_path
rampart vex export --app payments-api --format openvex > payments.vex.json
rampart sources sync dtrack-portfolio
rampart integration init --kind parser --runtime mapping     # scaffold with fixture and golden file
rampart integration test ./pip-audit                        # conformance kit
rampart integration pack ./pip-audit && rampart integration push ghcr.io/acme/rampart-pip-audit:1.0.0
rampart feeds snapshot | import        # air-gapped
rampart migrate | version
```

Exit codes for CI: `0` pass, `1` gate failed, `2` usage error, `3` server or timeout error.

## Versioning

- `/api/v1` is stable from 1.0. Additive changes only within v1. Breaking changes ship as `/api/v2` with one minor release of overlap.
- Fields and endpoints are deprecated with `Deprecation` and `Sunset` headers.
- The DefectDojo shim under `/compat/defectdojo/` is a compatibility surface, documented as best-effort and not part of the versioning promise.
