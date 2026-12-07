# 55. What is left until v1.0 (end of Phase 4)

Status: checked 2026-12-05 against the code on `main` (5cee78c, after #1 and #2 merged; updated to `f7346cd` after #3, #4 and #5 merged), not only against the documents. Each row says what was found in the tree. Where a document said otherwise, the code wins and the document is listed under section 9.

Sources: the roadmap [09](09-roadmap.md) (Phase 4 and the v1.0 line), the feature list [01](01-features.md) (every P1 row is a v1.0 exit condition), the ticketing plan [49](49-containerized-ticketing-architecture.md), the execution plan [35](35-execution-plan.md), the fix progress [52](52-fix-progress-2026-11-26.md) and the parity plan [54](54-plan-dependency-track-parity.md).

**Dropped from Phase 4:** the Arabic locale. The UI stays in English (D165).

## 1. In one table

| Area | Left | Section |
|---|---|---|
| Open pull requests | none (#1–#5 merged) | 2 |
| Ticketing | `TicketTracker` CRD, retry from the queue, Jira and GitHub as containers, built-in trackers removed | 3 |
| Dependency-Track parity | W2, W3, W5, W8; W1's switch to `ecosystem` | 4 |
| Before Phase 4 | owner decisions Q2, Q3, Q5, Q6 answered (D166–D169); AB2, AB5, AB6; feeds D7 to D9; matcher corpus E1; generated API client; UI pass | 5 |
| P1 features (v1.0 exit) | of 20: 3 not built, 8 in part, 9 done | 6 |
| Phase 4 itself | HA, backup and PITR, air-gapped bundle, SAML, SDK part 2, performance, fuzzing, security review, cross-version upgrade, docs site and CRD reference | 7 |

## 2. Open pull requests

Merged one at a time, each rebased on `main` after the one before it, CI green first (all five PostgreSQL shards and kind).

| PR | What | State on 2026-12-05 |
|---|---|---|
| #3 | W4: component history, SBOM diff, SBOM retention, `asset_version` dropped (D159). Migration renumbered 00065 to follow the merge order | merged |
| #4 | W6: licence groups, the first new CRD of the plan (D158). Migrations renumbered 00066 and 00067, schema 67 | merged |
| #5 | W7: component identity and internal packages (D160), plus `Rampart-Aspm/sbom-parsers` reader contract v2 pinned in `.github/parser-modules.env`. Migration renumbered 00068, schema 68 | merged |

## 3. Ticketing (docs/49): built in part

| Slice | Built | Left |
|---|---|---|
| 1. Contract and gRPC client | `pkg/api/tracker/v1/tracker.proto`, `internal/tracker/client` | — |
| 2. Core adapter | `GrpcTracker` (`internal/connectors/grpc_tracker.go`), fatal error mapping, one cached connection per tracker (D152) | — |
| 3. CRDs, migration, operator | `ClusterExternalTracker`, `ExternalTracker`, migration 00057, TLS by default, own-namespace Service only (D152) | **`TicketTracker` CRD and `ticket_tracker` table not built.** Today a tenant binds a container through a `Connector` of type `externalTracker`, so the per-binding policy of docs/49 (`onCritical`, `minBand`, `projects`, `maxPerHour`, `twoWaySync`) has no home of its own |
| 4. APIs and webhooks | `GET /api/v1/trackers`, `/trackers/events`, `POST /trackers/test`, `GET /api/v1/tickets`; inbound webhooks handed to the container | **No retry for a failed ticket.** The only retry route is `POST /api/v1/attestation-tickets/{id}/retry`; finding and group tickets have none |
| 5. `/ticketing` page | three tabs (containers, bindings, queue), live through the stream (migration 00063) | the queue's **Retry** action (needs slice 4's route) |
| 6. Containers and removal | `examples/external-tracker/` | **Not started.** `JiraTracker` and `GitHubTracker` are still in the core (`internal/connectors/trackers.go`); no Jira or GitHub container, no Helm chart for them, no parity tests, so the built-in code cannot be removed yet |

## 4. Dependency-Track parity (docs/54)

| Workstream | State |
|---|---|
| W1 version comparison per ecosystem | merged (#2), default `shadow`, metric `rampart_matcher_version_comparisons_total`. **Left:** read the shadow reports, then switch the default to `ecosystem` in the next release; remove `version.go` one release later |
| W2 package metadata (`ClusterPackageRegistry`, `PackageRegistry`) | not started |
| W3 outdated packages (latest version, distance, age) | not started (needs W2) |
| W4 component history and SBOM retention | merged (#3). **Left:** a load test on a large tenant |
| W5 component policy (`ComponentPolicy`, `ClusterComponentPolicy`) | not started |
| W6 licence groups | merged (#4). **Left after it:** the `spdxLicenses` source in `ClusterFeed` (OSI and FSF flags, newer ids; today ids are checked against the SPDX list 3.29.0 embedded in go-spdx), and the example groups in the rampart-policies chart |
| W7 component identity and internal packages | merged (#5). **Left after it:** `component.internal` in CEL (W5), and applying the internal-package filter in W2 when registries exist |
| W8 snapshots and trends | not started |
| W9 | see docs/54 |

## 5. Left before Phase 4

### 5.1 Owner decisions (docs/52 section 9) — all answered

| # | Question | Decision |
|---|---|---|
| Q2 | May a CI token change triage through VEX? | No (D166): skipped and counted in `stats.vex_skipped`; approval requests deferred post-v1.0 |
| Q3 | Run the data migrations 00058 and 00059 on a dev database first? | Yes (D167): upgrade dev first to time the pre-upgrade hook against `occurrence`, and take a manual backup before production (until H13) |
| Q5 | Wire or delete the docs/44 sweeper (and `ClusterAdvisorySource`)? | Deleted (D168): CRD, sweeper, and Feeds "Advisory Sources" tab removed; Refresh now honours `ClusterFeed` `egress: deny` (409) |
| Q6 | Keep the `NO-BUILTIN` badge? | Removed (D169), along with the `themeClasses.test.ts` exemption |

Q1 (ScanSource) is answered (D156). Q4 (live fetch on page view) is answered no (D152).

### 5.2 Engineering

| Item | State | Source |
|---|---|---|
| AB2: resolution by repository and branch | not started | docs/35 |
| AB5: UI for repository and branch on applications | not started (needs AB2) | docs/35 |
| AB6: `type: machine` (host source, parser, asset resolution, page) | not started | docs/35 |
| D7: new feed sources (GHSA REST if kept, JVN, VulnCheck) | open | docs/35 |
| D8: NOTICE file and per-feed licence attribution | open | docs/35 |
| D9: source precedence for description, CVSS, CWE | open | docs/35 |
| E1: matcher corpus (15 to 20 real SBOMs) compared with Grype, Trivy and osv-scanner | not started; it is also the evidence W1's switch needs | docs/35 |
| Parser modules: one shared module for the domain types and the fingerprint, with a golden test in each parser repository | open (docs/34 F32) | docs/35 |
| 1.2: a CI token's VEX as requests a triager approves | deferred post-v1.0 (D166) | docs/51 |
| 1.5: `ClusterAdvisorySource` and the sweeper | done (D168): deleted, and Refresh honours `ClusterFeed` `egress: deny` | docs/51 |
| Generated API client (G6) | **in part.** The OpenAPI document is served (`internal/query/openapi.go`, a static file) and `web/src/api/schema.d.ts` was generated from it once, but the UI calls go through hand-written types (`web/src/api/types.ts`), there is no `openapi-fetch` client, and CI neither regenerates the file nor checks that it matches the server | docs/01 G6, docs/13 |
| UI pass over the changes of W1 to W7 (shadow report in the analyzer history, ScanSource types, licence groups, history and diff, identity) with screenshots from the Playwright job | not started; after the open PRs | owner |

## 6. P1 features: every one is a v1.0 exit condition

| Row | Feature | State | Evidence or what is missing |
|---|---|---|---|
| A3 | `ReportIngest` CRD (ingest an object already in storage) | **not built** | no CRD in `deploy/crds`, no code; only described in D2 |
| A9 | SPDX 2.3 SBOM | done | `sbom-spdx` reader |
| A10 | Generic JSON findings | done | D98 |
| A11 | Declarative parser mappings | done | `IntegrationPackage` `runtime: mapping` (D98) |
| A18 | WASM parser plugins as signed OCI artifacts | in part | modules run by digest through an image volume or an init container (D145); the parser repositories sign what they publish; Rampart does not verify a signature when it loads a module |
| B4 | Ownership: teams, owners, on-call; CODEOWNERS, Backstage, labels | in part | owners on findings (D59) and CODEOWNERS (`internal/domain/codeowners.go`, D76); no teams, on-call, Backstage or labels |
| B6 | Coverage: assets lacking SAST, SCA, secrets or container scans in the last N days | in part | per application (`internal/query/scan_coverage.go`); no tenant-wide view of the assets that lack a kind of scan |
| B7 | SBOM inventory with dependency graph and licences | done | D131 to D133, docs/40 |
| C7 | Finding groups for bulk ticketing | done | D90 |
| C8 | Notes, attachments, mentions, history | in part | notes and timeline (D38); attachments only as proof files on risk acceptance (D60); no mentions |
| D4 | CVSS v2, v3.1, v4: parse, validate, compute | **not built** | vectors are stored as given (D54); no parser or calculator in the code |
| F1 | Jira connector, two-way | done in the core | D70; moves to a container with ticketing slice 6 (section 3) |
| F3 | Notifications: Slack, Teams, email, signed webhooks, in-app | done | D69, D45 |
| F4 | `Connector` CRD with Secrets | done | D69 |
| F8 | Unified contracts with a registry; forms from config schemas | in part | the tracker contract returned as gRPC (D152); the catalogue dialog reads `config_schema`; the source contract was removed (D96) |
| F9 | Declarative trackers and notifiers | in part | declarative notifiers built (D94); declarative trackers not built (moved by D98) |
| G3 | Compliance views (OWASP, CWE Top 25, ASVS, PCI, ISO, SSDF, CIS, SLSA) | in part | OWASP 2021 and 2025, CWE Top 25, PCI DSS, ISO 27001, NIST SSDF built, and frameworks as resources (`ComplianceFramework`); no ASVS, CIS or SLSA content found |
| H6 | Rate limiting and per-token quotas | done | D73 |
| H12 | Air-gapped install: OCI bundle, feed mirror, no egress by default | in part | feed mirror configuration (`internal/domain/feed_mirror.go`) and the chart's NetworkPolicy exist; no OCI bundle of charts and images; "no egress by default" not verified |
| H13 | Backups and PITR via CNPG; disaster recovery runbook | **not built** | the chart creates a CNPG `Cluster` with `instances`, but configures no backup, no WAL archive and no restore, and there is no runbook |

Totals, of 20: done 9 (A9, A10, A11, B7, C7, F1 in the core, F3, F4, H6); in part 8 (A18, B4, B6, C8, F8, F9, G3, H12); not built 3 (A3, D4, H13).

## 7. Phase 4 itself (docs/09)

| Item | State | Note |
|---|---|---|
| Simple-scalable mode, high availability | not started | the chart defaults to `replicaCount: 1`; no PodDisruptionBudget; CNPG `instances` is a value |
| Backup, point-in-time recovery, tested disaster-recovery runbook | not started | same as H13 |
| Air-gapped install: OCI bundle, `ClusterFeedMirror`, egress deny | in part | same as H12 |
| SAML and the identity-provider screens | in part | the `saml` type and its configuration are in `internal/domain/identity_provider.go` and migration 00025; there is no SAML login flow and no IdP screens |
| Integration SDK part 2: declarative trackers and sources, WASM parser plugins, signed OCI packages, `rampart integration` CLI, public catalogue and its page | in part | WASM parsers built; the rest not started |
| Query SLO on the 5M-finding dataset | not started | |
| Parser fuzzing | in part | three fuzz targets (proof names, the filter grammar, federation tokens); none on the parsers, which run as WASM modules and are tested in their own repositories |
| External security review | not started | |
| Upgrade and rollback tests across one minor version | in part | kind runs `helm upgrade` and `helm rollback` of the same chart (sessions and passwords survive); not from the previous release's image and schema |
| ~~Arabic locale~~ | dropped | D165 |
| Documentation site; CRD reference | not started | |

**Exit criteria (docs/09):** v1.0 tagged; every P1 row done (section 6); signed images with an SBOM and provenance (**already in CI**: keyless cosign signature, SBOM attestation and SLSA provenance on `main`); no open critical or high findings in our own tenant (not checked).

## 8. Proposed order

1. ~~Merge #3, #4 and #5, one at a time.~~ (done)
2. Finish ticketing: the retry route and button, then the `TicketTracker` CRD, then slice 6 (Jira and GitHub containers with parity tests, then remove the built-in trackers).
3. G6: generate the client in CI and fail on drift.
4. The rest of docs/54 (W2, W3, W5, W8) and E1, which W1's switch needs.
5. The UI pass, with screenshots from the Playwright job.
6. The P1 rows not built (A3, D4, H13), then the ones in part.
7. Phase 4: what CI can prove first (upgrade from the previous release, parser fuzzing in the parser repositories, the 5M dataset), then HA and backup, air-gapped, SAML, SDK part 2, the documentation site.

## 9. Documents that say otherwise

- docs/09 "Left for the MVP" lists G6 as left without saying that the OpenAPI document and a generated types file exist (section 5.2).
- docs/09 Phase 4 listed the Arabic locale; removed (D165).
- `web/README.md` says `/api/v1/openapi.json` does not exist yet; it does.

## 10. Not verified here

- The P1 rows marked done: checked by reading the code and its decision, not by running them for this document (their tests run in CI).
- "No egress by default" (H12) and the NetworkPolicy's rules.
- Findings in our own tenant (exit criterion).
