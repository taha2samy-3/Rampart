# 11 — API design

The contract is `GET /api/v1/openapi.json`: its routes are held against the server by a test, and its answers are written from the Go types (D182, D209). Route families are served by different targets, so the write path and the read path stay separate. [Every route of `/api/v1`](#every-route-of-apiv1) is listed at the end; the tables before it explain the ones that need more than a line.

| Prefix | Target | Audience | Auth |
|---|---|---|---|
| `/ingest/v1` | `ingest-gateway` | CI, scanners, CLI | ingest token, CI OIDC federation, k8s ServiceAccount |
| `/hooks` | `ingest-gateway` | Jira, GitHub | per-hook secret or signature |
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
| `POST /vex` | Upload OpenVEX or CycloneDX VEX; `?application=`, `?dryRun=true` (built, D47; CSAF not built). The answer lists the findings that change, 500 at most, and the reason for each finding or statement that is not used (D277) |

## Hooks (`/hooks`)

| Path | Verification | Effect |
|---|---|---|
| `POST /hooks/tracker/{id}` | The container of the tracker checks the signature with the secret of `webhookSecretRef`. Without a secret: refused | The ticket that the message names is read again at once. Nothing else in the message is used (D287). `id` is the row of the `TicketTracker` or `Connector`; the tenant comes from the row (D78). `202` when it was taken, `401` for a wrong signature, `403` when `twoWaySync` is off, `404` for an unknown id, `413` above 1 MiB, `429` above `limits.webhookPerMinute` |

## Read and triage (`/api/v1`)

**Findings**

| Method and path | Purpose |
|---|---|
| `GET /findings` | Explorer. Filters via `q`; `fields=` to trim columns; `groupBy=rule\|cve\|component\|application\|owner` returns aggregates |
| `GET /findings/{id}` | Detail with risk factor breakdown, taxa, SLA, tickets, and `also_reported_by`: the other findings of the same correlation group (`[{id, scanner, rule_id, state}]`, at most 50; D24). A finding that a `DedupPolicy` set aside has `cross_tool: aside` and `duplicate_of_id` (D237). `risk.decision` is the row of the SLA policy's decision table that holds, with its reason and time (D239) |
| `GET /dedup-policies` | The dedup policies, which one is used (`decides`), and how many findings are set aside (D237) |
| `GET /findings/{id}/events` | Timeline, oldest first |
| `PATCH /findings/{id}` | Needs `triager`. Change `state` (+ `justification`, required for `not_affected`; `impactStatement`; `duplicateOf` for `duplicate`), `severity` (+ `severityReason`, required), `tags` (replace) or `addTags` / `removeTags`, `owner` (a member's e-mail, `""` clears; D59), add a `note`. `If-Match: "<version>"` or `version` in the body; 409 `conflict-version` when stale (D38). `verified` was removed (D18) |
| `POST /findings/bulk` | `{ids[] \| q, patch{...}}` (exactly one of ids and q). Answers `{matched, updated, unchanged, failed[]}`; at most 1 000 findings, no `bulkOperationId` yet (D38) |
| `GET /findings/export` | `format=csv\|json\|sarif\|ocsf` |

**Inventory**

| Method and path | Purpose |
|---|---|
| `GET /applications`, `PATCH /applications/{id}` | Applications. They are created by `Application` resources; those are read-only here and show `managedBy: crd` |
| `GET /applications/{id}/summary` | Counts, risk, SLA adherence, coverage |
| `GET /applications/{id}/sbom?format=cyclonedx\|spdx` | Merged SBOM |
| `GET /applications/{id}/vex?format=openvex\|cyclonedx` | Current triage as VEX (built, D47; csaf not built) |
| `GET /hierarchy` | The units of the organisation with their totals |
| `GET /applications/{id}/running`, `GET /findings/{id}/running` | The images that run in the cluster, each with its workload and the build it comes from (`build.verified`: signed, or only said by an upload). `configured: false`: nothing reads the pods. At most 500, then `more` (D238) |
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
| `GET /automation-policies`, `GET /automation-policies/matches?policy=` | The automation policies with how many findings each changed or would change, and those findings (D228) |
| `GET /connectors/catalogue`, `POST /connectors/validate` | Connector types with schemas and examples; a dry run of a `Connector` resource, which needs `integrations.manage` (D278). Connectors are created only as resources; there is no write route (D82) |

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
| `GET /jobs` | What works in the background: the queue of the tenant (what runs, how much waits, what ended last) and the tasks that Rampart repeats by itself, with how their last run went (D261) |
| `GET /stream` | Server-Sent Events, filtered by the caller's scope and coalesced |
| `GET /ui-config` | Public UI configuration |

**Administration**

| Method and path | Purpose |
|---|---|
| `GET /me`, `GET /me/permissions` | Current principal and effective scopes |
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

## Every route of `/api/v1`

This table is written by `hack/docs-index.py` from `internal/query/openapi.json`; do not edit it. CI fails when it is old.

<!-- routes: written by hack/docs-index.py -->
| Route | What it does |
|---|---|
| `GET /access-bindings` | List RBAC access bindings |
| `POST /access-bindings` | Create access binding (tenant, hierarchy, or application scope) |
| `DELETE /access-bindings/{id}` | Delete access binding |
| `GET /analyzers` | Lists the analyzers of every kind: the services Rampart calls and the matcher inside the server, the cluster's and this tenant's own, each with the last thing that happened to it |
| `POST /analyzers/analyze` | Asks one analyzer to analyse the newest SBOM of every application, as a person asks for it after adding or changing an analyzer |
| `GET /analyzers/events` | Lists what happened to one analyzer for this tenant, newest first |
| `POST /analyzers/test` | Tests one analyzer and keeps the answer as an event, whatever it was: an external analyzer is called for its health and its metadata (no component is sent, nothing is changed); the matcher inside the |
| `GET /applications` | List applications with aggregate statistics |
| `PATCH /applications/{id}` | Change what the score knows about an application (409 when an Application resource manages it) |
| `GET /applications/{id}/catalog-info` | The application's Backstage entity, read from the catalog-info.yaml its CI sent, and the team Rampart shows (viewer) (D193) |
| `PUT /applications/{id}/catalog-info` | CI sends the repository's catalog-info.yaml; the entity's owner becomes the team when the Application resource names none (maintainer) (D193) |
| `GET /applications/{id}/changes` | For one application and a range of days: which findings (CVEs) appeared, which were closed and how, which came back, and which were open at the end, with the counts of the range before it to compare |
| `GET /applications/{id}/codeowners` | The application's CODEOWNERS file and how Rampart reads it (viewer); an empty one when there is none |
| `PUT /applications/{id}/codeowners` | CI sends the default branch's CODEOWNERS file (maintainer); Rampart stores it and applies it to the application's findings at once, and after every scan |
| `GET /applications/{id}/compliance` | What the application meets today: every framework that reads it, with its controls |
| `GET /applications/{id}/components` | The packages of the latest SBOM of the application's assets, with their open vulnerabilities |
| `GET /applications/{id}/components/history` | When a package was first and last seen in the application's SBOMs, and its versions over time |
| `GET /applications/{id}/freshness` | When the application's data was last synchronised and analysed, read only |
| `GET /applications/{id}/ownership` | Who assigns the application's findings: its CODEOWNERS file (the default) or a person, and the team chosen for it (viewer) |
| `PATCH /applications/{id}/ownership` | Turn the assignment from the CODEOWNERS file on or off, or choose the team of the application (maintainer); applied to its findings at once. An owner or a team a person gave to one finding stays |
| `GET /applications/{id}/provenance` | The application's verified SLSA build provenance, newest signature first, and whether this server can verify more (viewer) (D194) |
| `PUT /applications/{id}/provenance` | CI sends the Sigstore bundle of an artifact's SLSA v1.0 provenance; Rampart verifies it against its roots of trust and keeps it with the level they give (maintainer) (D194) |
| `GET /applications/{id}/provenance/{pid}/bundle` | The bundle as it was verified, to verify again (gh attestation verify --bundle) (viewer) (D194) |
| `POST /applications/{id}/refresh-vulnerabilities` | Re-evaluates vulnerabilities on the application's newest SBOMs across active analyzers (docs/39 Slices A-D) |
| `GET /applications/{id}/releases` | The tags of the application's repository that matched spec.releases.tags, the latest first, each with the SBOM to compare with sboms/diff |
| `GET /applications/{id}/running` | The images of an application that run in the cluster, by workload, each with the commit and the build it comes from (D238) |
| `GET /applications/{id}/sbom` | One SBOM merging the latest SBOM of every asset of the application, as CycloneDX or SPDX |
| `GET /applications/{id}/sbom/graph` | The dependency graph of the application's latest SBOM |
| `GET /applications/{id}/sbom/path` | The dependency paths from the application to one package |
| `GET /applications/{id}/sboms` | The SBOMs of the application, newest first, on one track or on all of them |
| `GET /applications/{id}/sboms/diff` | What was added, removed, or changed in version or licence between two SBOMs of the application, by purl_base |
| `GET /applications/{id}/sources` | All live ScanSources bound to the specified Application (D140) |
| `GET /applications/{id}/summary` | Application detail summary, posture, and risk breakdown |
| `GET /applications/{id}/trend` | The application's open findings per day and band, their ages and their deadlines, for the charts of the application page |
| `GET /applications/{id}/vex` | The current VEX decisions on the application's vulnerabilities |
| `POST /assets/{id}/analyze` | Asks every analyzer that is on to analyse the newest SBOM of one asset (of each of its tracks): "analyse again" on one application |
| `GET /assets/{id}/sbom` | The latest SBOM of an asset, as CycloneDX or SPDX |
| `GET /assets/{id}/sbom/graph` | The dependency graph of the asset's latest SBOM |
| `GET /assets/{id}/sbom/path` | The dependency paths from the asset to one package |
| `GET /assets/{id}/vex` | The current VEX decisions on the asset's vulnerabilities |
| `GET /assistants` | The assistants that are connected: your own, or everybody's for an administrator |
| `DELETE /assistants/{id}` | Disconnect an assistant; its tokens are good for nothing from then on |
| `POST /attestation-tickets/{id}/retry` | Put a renewal ticket that gave up back in the outbox |
| `GET /audit` | Audit log entries with actor and action filters |
| `GET /automation-policies` | List the automation policies in force for the tenant, with what each did so far (D228) |
| `GET /automation-policies/matches` | The findings that one automation policy matched, newest first (D228) |
| `GET /cluster-sources` | List the sources of reports that are read in the cluster (ClusterScanSource): whether reading works, and what it gave the workloads of the tenant (D236) |
| `GET /component-policies` | List configured component policies |
| `GET /connectors` | The tenant's connectors and their state |
| `GET /connectors/catalogue` | The types this build supports, with the schema generated from the Go config structs and an example the server accepts (D82) |
| `POST /connectors/validate` | Validate a Connector resource given in YAML or JSON |
| `GET /coverage` | Each application's scan coverage over the last N days: which of SAST, SCA, secret and container scans ran, read as the compliance page reads them (B6), with team and on-call (B4) |
| `GET /dashboards/charts` | The charts of the whole tenant: open findings per day and band, new and fixed, ages, deadlines, time to fix, and the applications and teams with late findings |
| `GET /dashboards/overview` | Tenant overview dashboard metrics and posture score |
| `GET /dedup-policies` | List the dedup policies of the tenant and of the cluster, which one is used, and how many findings are set aside because another tool reports the same issue (D237) |
| `GET /exceptions` | List the exceptions of the tenant: the risks accepted for every finding a condition matches, until a date, with what became of each (D231) |
| `GET /feeds` | The vulnerability feeds and their sync state |
| `POST /feeds/sync` | Start a sync of the vulnerability feeds (administrator) |
| `GET /feeds/test-connection` | Test that the server reaches the feed sources (platform administrator) |
| `POST /feeds/test-connection` | Test that the server reaches the feed sources (platform administrator) |
| `POST /feeds/{name}` | A feed plugin posts the vulnerability database it fetched |
| `GET /findings` | List findings with filter grammar, sorting, and pagination |
| `POST /findings/bulk` | Bulk triage findings by IDs or filter query |
| `GET /findings/export` | Streams query findings in CSV, JSON or OCSF formats (docs/21 §6.3) |
| `GET /findings/{id}` | Get finding by ID |
| `PATCH /findings/{id}` | Triage finding (state, justification, severity, note, owner) |
| `GET /findings/{id}/events` | Finding audit and state transition timeline |
| `GET /findings/{id}/running` | Where the image of a finding runs, or what was built from its repository (D238) |
| `GET /findings/{id}/tickets` | The tickets of a finding, and the one that is still to be opened (D290) |
| `POST /gate` | CI gate evaluation against uploaded scanner runs |
| `GET /gate-verdicts` | What the CI gate answered for each build, the one asked last first |
| `GET /groups` | The finding groups and the campaigns of the tenant, each with its progress |
| `POST /groups` | Create group |
| `DELETE /groups/{id}` | Delete group |
| `GET /groups/{id}` | One finding group with its findings and its progress |
| `PATCH /groups/{id}` | Changes the details of a group, and closes it or opens it again (D240) |
| `DELETE /groups/{id}/members` | Remove group members |
| `POST /groups/{id}/members` | Add group members |
| `POST /groups/{id}/ticket` | Reserves one ticket for the whole group (doc 11, docs/23 C8) |
| `GET /held-closes` | Lists the mass-closes held for review (D22, Section 3.2) |
| `POST /held-closes/{id}/confirm` | Confirms a held close, closing those findings that are still open and absent (D22, Section 3.2) |
| `POST /held-closes/{id}/discard` | Discards a held close without closing any findings (D22, Section 3.2) |
| `GET /hierarchy` | Hierarchy tree nodes and roll-up scores |
| `GET /identity-providers` | List configured OIDC and SAML identity providers |
| `GET /integration-packages` | The tools installed in the tenant as data, what they may reach, what they need, which connectors use them, and the error of one that does not validate |
| `GET /inventory` | The scanned targets of the tenant with their open findings |
| `GET /inventory/components` | The packages of the latest SBOM of every asset |
| `POST /inventory/components/scan` | Not implemented: answers 501 and names the analyze routes to use instead |
| `GET /jobs` | What works in the background: the queue of the tenant, and the tasks that run on a schedule |
| `POST /jobs/{id}/retry` | Try a job that failed for good again: a report, an analysis or a notification (administrator) |
| `GET /license-groups` | The ClusterLicenseGroups and the tenant's LicenseGroups, with the version of the SPDX licence list their ids are checked against |
| `GET /licenses` | The SPDX licence list as the spdxLicenses feed read it: what the OSI and the FSF say of each licence. Empty when the feed is off or has not run |
| `GET /limits` | The limits on what the tenant may upload, whose each limit is, and how much of this hour's uploads is used (D233) |
| `GET /me` | The signed-in caller: identity, tenant and role |
| `GET /me/access` | Current authenticated user role and scoped application permissions |
| `GET /me/permissions` | What the caller may do in the current tenant |
| `GET /me/tenants` | The tenants the caller belongs to |
| `GET /metrics/trend` | Open findings per day for the tenant |
| `GET /notifications` | List in-app notifications and unread count |
| `POST /notifications/read` | Mark all in-app notifications as read |
| `GET /openapi.json` | OpenAPI specification document |
| `GET /parsers` | The parsers installed for the cluster and the parser packages this tenant installed (docs/19 §2, §4, docs/13 §9, D98) |
| `GET /people` | The people of the tenant: its members, whoever an identity provider sent that has not signed in, and whoever it switched off (D235). For those who give roles somewhere, or manage the integrations |
| `GET /registries` | List configured package registries |
| `GET /report-ingests` | List the reports asked for from object storage (ReportIngest): the run each became, or why it has none (D177, D249) |
| `GET /reports` | List the scheduled reports of the tenant with when each comes next, and the reports that are kept (D241) |
| `GET /reports/pdf` | Make a security report about now, as a PDF; it is not kept (D241) |
| `GET /reports/{id}/pdf` | A report that was made on its schedule, as it was sent (D241) |
| `GET /retention` | How long the data of the tenant is kept, and whose word it is (D244) |
| `GET /risk-acceptances` | List risk acceptances |
| `POST /risk-acceptances` | Request or create risk acceptance |
| `GET /risk-acceptances/{id}` | Get risk acceptance details |
| `POST /risk-acceptances/{id}/approve` | Approve pending risk acceptance |
| `GET /risk-acceptances/{id}/proofs` | List proof attachments for risk acceptance |
| `POST /risk-acceptances/{id}/proofs` | Upload proof attachment |
| `GET /risk-acceptances/{id}/proofs/{proof}` | The file, always as a download, with the type the server determined, never rendered in the page; every download is in the audit log, like a raw report (D51) |
| `POST /risk-acceptances/{id}/reject` | Reject pending risk acceptance |
| `POST /risk-acceptances/{id}/revoke` | Revoke approved risk acceptance early |
| `GET /roles` | The roles a binding can name, built-in and custom, and every permission with what it allows (D234) |
| `GET /runs` | List scanner ingest runs |
| `GET /runs/{id}` | Get ingest run details |
| `GET /runs/{id}/report` | Download raw scanner report |
| `POST /schedule/{id}/run` | Run a scheduled task now, for every tenant (administrator); at most once in five minutes |
| `GET /scoring` | The risk and SLA policies in force, and the environments and application types an application may declare |
| `GET /sessions` | The browser sessions that are open: your own, or everybody's for an administrator (D268) |
| `DELETE /sessions/{id}` | End a session: its browser is signed out at the next request |
| `GET /settings` | The tenant's workflow settings |
| `PATCH /settings` | Change the tenant's workflow settings (administrator) |
| `GET /snapshots` | List historical posture snapshots |
| `GET /stream` | Live updates as Server-Sent Events (the live_event table) |
| `GET /taxonomies` | List compliance frameworks and taxonomies (OWASP, CWE, PCI, ISO, NIST) |
| `POST /taxonomies/{id}/controls/{control}/attestations` | Records a person's reading of a manual control (D102) |
| `GET /taxonomies/{id}/history` | The days a reading was kept, newest first |
| `GET /taxonomies/{id}/logo` | The mark the framework's resource names, read once by the server and served from here, so the page's security policy stays closed to other hosts and the viewer's address is not sent to a third party |
| `GET /taxonomies/{id}/status` | Status and compliance coverage for a specific taxonomy |
| `GET /teams` | The names of teams on findings and applications, those with the most open findings first (viewer) |
| `GET /ticket-trackers` | Returns TicketTracker bindings for the caller's tenant, and how each tracker does |
| `POST /ticket-trackers/held` | Follow the tickets that were left behind before Rampart followed them, or leave them as they are (administrator) |
| `POST /ticket-trackers/retry` | Try a paused tracker and its failed tickets again in the next pass (administrator) |
| `GET /ticket-trackers/{name}/lookup` | What can be chosen on the platform for one kind of mapping, asked live (administrator) |
| `PUT /ticket-trackers/{name}/mappings` | Choose the counterpart of a value of Rampart on the platform, choose none with an empty target, or take the choice back with null (administrator) |
| `GET /ticket-trackers/{name}/pages/{page}` | A page that only this container has, as it describes it now (administrator) |
| `POST /ticket-trackers/{name}/pages/{page}/actions/{action}` | Do what a button of such a page says; it is written to the audit log (administrator) |
| `POST /ticket-trackers/{name}/preview` | The ticket of a finding as the platform would get it; nothing is opened (administrator) |
| `GET /ticket-trackers/{name}/screen` | The screen that the container of a tracker describes, with what was chosen on it (administrator) |
| `POST /ticket-trackers/{name}/suggestions` | What the platform has for up to 25 values of Rampart; changes nothing (administrator) |
| `POST /ticket-trackers/{name}/test-ticket` | Open a ticket marked as a test for a finding, and close it (administrator) |
| `GET /tickets` | Returns opened tickets and pending/failed outbox entries |
| `POST /tickets` | Ask for the tickets of findings, by id or by a filter, whatever the policy of the tracker says about them (D291) |
| `POST /tickets/link` | Link a ticket that is on the platform to findings, by id or by a filter. Rampart follows it from then on (D292) |
| `POST /tickets/{id}/assign` | Give a ticket to a member on its platform, or to nobody. The owner of the finding stays (D292) |
| `POST /tickets/{id}/comment` | Write a comment on a ticket, with the name of the caller under it (D292) |
| `POST /tickets/{id}/retry` | Put a failed ticket outbox entry back to reserved (administrator) |
| `POST /tickets/{id}/unlink` | Take a finding off its ticket. No other one is opened for it by itself (D292) |
| `GET /tokens` | The API tokens that are good now: your own, or everybody's for an administrator (D268). Never the token or its hash |
| `DELETE /tokens/current` | End the token that makes this request; `rampart logout` calls it |
| `DELETE /tokens/{id}` | End a token: it is refused from the next request on |
| `GET /trackers` | Cluster and tenant external tracker containers visible to the caller's tenant |
| `GET /trackers/events` | What happened to one tracker container |
| `POST /trackers/test` | Probe a tracker's health and metadata without secrets (administrator) |
| `GET /ui-config` | Public UI configuration: the sign-in methods offered |
| `POST /uploads` | Create presigned upload URL for security scanner reports |
| `POST /uploads/direct` | Direct multipart file upload of security report from Web UI |
| `POST /uploads/{id}/complete` | Complete presigned upload with SHA-256 validation |
| `POST /vex` | OpenVEX or CycloneDX VEX decides findings |
| `GET /views` | The saved views of the findings: the caller's own, and those shared with the tenant |
| `POST /views` | Saves a view of the findings: a name and a filter |
| `DELETE /views/{id}` | Deletes a saved view |
| `GET /vulnerabilities` | The vulnerabilities of the tenant's open findings, the highest score first. The counts are over all open findings, not over a page |
| `GET /vulnerabilities/matrix` | CVSS × EPSS scatter plot points and per-package vulnerability roll-ups for active CVE findings |
| `GET /vulnerabilities/{id}` | What the feeds know of an id, whatever parser reported it: the description, CVSS, EPSS, KEV, CWE, references and aliases |
| `GET /vulnerabilities/{id}/impact` | Lists the applications and assets of this tenant that have the vulnerability, by the id or any alias of it (a GHSA finding counts for its CVE), most affected first |
| `POST /vulnerabilities/{id}/refresh` | Fetches a vulnerability live from the upstream advisory sources (OSV, then NVD) and stores it (docs/44, docs/51 step 1.5) |
| `GET /openapi.json` | OpenAPI specification document |
<!-- /routes -->

Sign-in (`/auth`), uploads (`/ingest/v1`), `/scim`, `/oauth`, `/mcp` and the ops port are not in it: see the tables above, [14-sso-and-identity.md](14-sso-and-identity.md) and D242.

## Designed and not built

The first design had these. They are not in the server, and what takes their place is named.

| Designed | Instead |
|---|---|
| `/tokens` | CI signs in with the token of its platform (OIDC federation, D72, D151). There is no token API (D82) |
| `/teams`, `/bindings` | `/access-bindings`, and the resources `AccessBinding` and `ClusterAccessBinding` (D213) |
| `/integrations` with enable, disable and validate | `/integration-packages`, `/parsers` and `/connectors/validate`; what is installed is a resource |
| `/sources` with sync and map | `/applications/{id}/sources`. Nothing is pulled from another platform's API (D129, D229) |
| `/ingests` | `/runs` |
| `/saved-views` | `/views` |
| `/sla/summary`, `/sla/breaches` | `/dashboards/overview`, and `sla:` in the filter of the findings |
| `/assets`, `/components` | `/inventory`, `/inventory/components` |
| `/findings/{id}/occurrences`, `/notes`, `/tickets`, `/merge` | The finding itself has its evidence; a note is part of `PATCH /findings/{id}`; tickets come from the policy of the tracker (D152), or are asked for with `POST /tickets` (D291); findings of several tools are grouped by a `DedupPolicy` (D237) |
| `/operations/{id}` | A bulk change answers at once, for up to 1,000 findings (D38) |
| `/hooks/gitlab`, `/hooks/generic`, `/hooks/dependency-track` | GitLab's tracker is a container (D152); findings are uploaded as files (D98); Dependency-Track is not connected (D129) |
| `/compat/defectdojo` | Dropped (D229) |
