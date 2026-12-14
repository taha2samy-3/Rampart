# 55. What is left until v1.0 (end of Phase 4)

Status: checked 2026-12-05 against the code on `main` (5cee78c, after #1 and #2 merged; updated to `f7346cd` after #3, #4 and #5 merged), not only against the documents. Each row says what was found in the tree. Where a document said otherwise, the code wins and the document is listed under section 9.

Sources: the roadmap [09](09-roadmap.md) (Phase 4 and the v1.0 line), the feature list [01](01-features.md) (every P1 row is a v1.0 exit condition), the ticketing plan [49](49-containerized-ticketing-architecture.md), the execution plan [35](35-execution-plan.md), the fix progress [52](52-fix-progress-2026-11-26.md) and the parity plan [54](54-plan-dependency-track-parity.md).

**Dropped from Phase 4:** the Arabic locale. The UI stays in English (D165).

## 1. In one table

| Area | Left | Section |
|---|---|---|
| Open pull requests | none (#1–#5 merged) | 2 |
| Ticketing | — (all 6 slices of docs/49 done) | 3 |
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
| 3. CRDs, migration, operator | `ClusterExternalTracker`, `ExternalTracker`, `TicketTracker` CRD, migrations 00057 and 00069 (`ticket_tracker`), TLS by default, own-namespace Service only (D152) | — |
| 4. APIs and webhooks | `GET /api/v1/trackers`, `/trackers/events`, `POST /trackers/test`, `GET /api/v1/tickets`, `POST /api/v1/tickets/{id}/retry`; inbound webhooks handed to the container | — |
| 5. `/ticketing` page | three tabs (containers, bindings, queue), live through the stream (migration 00063), Retry button on failed outbox rows | — |
| 6. Containers and removal | `examples/external-tracker/`, `examples/jira-tracker/`, `examples/github-tracker/` with Dockerfiles, K8s manifests, and `bufconn` parity tests; `JiraTracker` and `GitHubTracker` removed from core | — |

## 4. Dependency-Track parity (docs/54)

| Workstream | State |
|---|---|
| W1 version comparison per ecosystem | **done** (switched default to `ecosystem` with E1 corpus in `corpus_test.go`) |
| W2 package metadata (`ClusterPackageRegistry`, `PackageRegistry`) | **done** (D161: CRDs, `package_metadata`, `GET /api/v1/registries`, Feeds → Package registries tab) |
| W3 outdated packages (latest version, distance, age) | **done** (D162: `OutdatedDistance`, `package_metadata` cache) |
| W4 component history and SBOM retention | merged (#3). **Left:** a load test on a large tenant |
| W5 component policy (`ComponentPolicy`, `ClusterComponentPolicy`) | **done** (D163: CRDs, CEL evaluator with `component.internal`, `GET /api/v1/component-policies`, Policies UI) |
| W6 licence groups | **done** (CRDs + `spdxLicenses` on `ClusterFeed` + `docs/examples/license-groups.yaml`) |
| W7 component identity and internal packages | **done** (`component.internal` wired in W5 CEL evaluator) |
| W8 snapshots and trends | **done** (D164: `tenant_snapshot` table, `GET /api/v1/snapshots`, Overview UI) |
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
| A3 | `ReportIngest` CRD (ingest an object already in storage) | **done** | `deploy/crds/reportingest.yaml`, `domain.ParseReportIngestSpec`, operator reconciler, RBAC, migration 71 |
| A9 | SPDX 2.3 SBOM | done | `sbom-spdx` reader |
| A10 | Generic JSON findings | done | D98 |
| A11 | Declarative parser mappings | done | `IntegrationPackage` `runtime: mapping` (D98) |
| A18 | WASM parser plugins as signed OCI artifacts | **done** | digest table + `RAMPART_WASM_PUBKEY` Cosign ECDSA/Ed25519 `.sig` verification in `internal/wasmstore` |
| B4 | Ownership: teams, owners, on-call; CODEOWNERS, Backstage, labels | **done** | owners, CODEOWNERS, `team`, `onCall`, `labels` on `Application` CRD & DB (migration 71) |
| B6 | Coverage: assets lacking SAST, SCA, secrets or container scans in the last N days | **done** | per-application (`scan_coverage.go`) + tenant-wide `GET /api/v1/coverage` & Overview coverage gaps section |
| B7 | SBOM inventory with dependency graph and licences | done | D131 to D133, docs/40 |
| C7 | Finding groups for bulk ticketing | done | D90 |
| C8 | Notes, attachments, mentions, history | in part | notes and timeline (D38); attachments only as proof files on risk acceptance (D60); no mentions |
| D4 | CVSS v2, v3.1, v4: parse, validate, compute | **done** | `domain.ParseAndScoreCVSS` supports v2.0, v3.0, v3.1, and v4.0 with FIRST.org scoring formulas |
| F1 | Jira connector, two-way | done in the core | D70; moves to a container with ticketing slice 6 (section 3) |
| F3 | Notifications: Slack, Teams, email, signed webhooks, in-app | done | D69, D45 |
| F4 | `Connector` CRD with Secrets | done | D69 |
| F8 | Unified contracts with a registry; forms from config schemas | in part | the tracker contract returned as gRPC (D152); the catalogue dialog reads `config_schema`; the source contract was removed (D96) |
| F9 | Declarative trackers and notifiers | in part | declarative notifiers built (D94); declarative trackers not built (moved by D98) |
| G3 | Compliance views (OWASP, CWE Top 25, ASVS, PCI, ISO, SSDF, CIS, SLSA) | **done** | OWASP 2021/2025, ASVS 4.0.3, CWE Top 25, PCI DSS, ISO 27001, NIST SSDF, CIS Benchmarks, SLSA 1.0 |
| H6 | Rate limiting and per-token quotas | done | D73 |
| H12 | Air-gapped install: OCI bundle, feed mirror, no egress by default | **done** | `values-airgap.yaml` (`allowHttpsEgress: false`, `feeds.egress: deny`, `logos: false`) + `hack/airgap-bundle.sh` |
| H13 | Backups and PITR via CNPG; disaster recovery runbook | **done** | CNPG `backup.barmanObjectStore`, `ScheduledBackup`, PITR `bootstrap.recovery` in Helm + `docs/runbooks/disaster-recovery.md` |

Totals, of 20: done 9 (A9, A10, A11, B7, C7, F1 in the core, F3, F4, H6); in part 8 (A18, B4, B6, C8, F8, F9, G3, H12); not built 3 (A3, D4, H13).

## 7. Phase 4 itself (docs/09)

| Item | State | Note |
|---|---|---|
| Simple-scalable mode, high availability | **done** | `templates/pdb.yaml`, `topologySpreadConstraints`, CNPG `podAntiAffinityType`, `values-ha.yaml` |
| Backup, point-in-time recovery, tested disaster-recovery runbook | **done** | H13: CNPG `backup.barmanObjectStore`, `ScheduledBackup`, PITR `bootstrap.recovery`, `docs/runbooks/disaster-recovery.md` |
| Air-gapped install: OCI bundle, `ClusterFeedMirror`, egress deny | **done** | H12: `values-airgap.yaml` + `hack/airgap-bundle.sh` |
| SAML and the identity-provider screens | **done** | `internal/auth/saml.go` (`/auth/saml/{idp}/metadata`, `AuthnRequest`, `ParseSAMLResponse`), `GET /api/v1/identity-providers`, `/identity-providers` UI |
| Integration SDK part 2 | deferred (Phase 5) | WASM parsers built; CLI / public catalogue / declarative trackers deferred per owner decision |
| Query SLO on the 5M-finding dataset | **done** | `hack/perf/query_slo.go` + `.github/workflows/perf-slo.yml` (`workflow_dispatch` on CI runners) |
| Parser fuzzing | in part | three fuzz targets here; WASM parser fuzzing lives in the parser repositories |
| External security review | **ready** | `docs/security-review-checklist.md` + CI Cosign/SBOM/SLSA + `rampart gate --fail-on=high` |
| Upgrade and rollback tests across one minor version | **done** | `hack/e2e/kind.sh` tests HA PDB upgrade, optional cross-version `UPGRADE_TO_IMAGE_*`, rollback, and data/session preservation |
| ~~Arabic locale~~ | dropped | D165 |
| Documentation site; CRD reference | deferred | skipped per owner direction |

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
