# 55. What is left until v1.0 (end of Phase 4)

Status: checked 2026-12-05 against the code on `main` (5cee78c, after #1 and #2 merged; updated to `f7346cd` after #3, #4 and #5 merged), not only against the documents. **Re-checked 2026-12-22 against `3da7585` (after #11, #12 and #14): several rows those PRs marked done do not run. The states below are corrected; the evidence for each is in [docs/56](56-audit-2026-12-22.md), and the rule for "done" is D170.** Each row says what was found in the tree. Where a document said otherwise, the code wins and the document is listed under section 9.

Sources: the roadmap [09](09-roadmap.md) (Phase 4 and the v1.0 line), the feature list [01](01-features.md) (every P1 row is a v1.0 exit condition), the ticketing plan [49](49-containerized-ticketing-architecture.md), the execution plan [35](35-execution-plan.md), the fix progress [52](52-fix-progress-2026-11-26.md) and the parity plan [54](54-plan-dependency-track-parity.md).

**Dropped from Phase 4:** the Arabic locale. The UI stays in English (D165).

## 1. In one table

| Area | Left | Section |
|---|---|---|
| Open pull requests | none (#1–#5 merged) | 2 |
| Ticketing | the plan of [58](58-plan-ticketing.md), pull requests 2 to 7 | 3 |
| Dependency-Track parity | W1, W3, W5 and W8 are done (D216, D222, D202, D221); W2 lacks a few extras; releases and tags are modelled (D173) | 4 |
| Before Phase 4 | UI pass (E1 is done, D216; G6 is done, D209) | 5 |
| P1 features (v1.0 exit) | of 20: all done (H13 on 2026-12-23, when its drill passed in CI) | 6 |
| Phase 4 itself | none of the 8 non-deferred items is done in full; SAML works SP-initiated (D172), with Single Logout and encryption (D199) | 7 |

## 2. Open pull requests

Merged one at a time, each rebased on `main` after the one before it, CI green first (all five PostgreSQL shards and kind).

| PR | What | State on 2026-12-05 |
|---|---|---|
| #3 | W4: component history, SBOM diff, SBOM retention, `asset_version` dropped (D159). Migration renumbered 00065 to follow the merge order | merged |
| #4 | W6: licence groups, the first new CRD of the plan (D158). Migrations renumbered 00066 and 00067, schema 67 | merged |
| #5 | W7: component identity and internal packages (D160), plus `Rampart-Aspm/sbom-parsers` reader contract v2 pinned in `.github/parser-modules.env`. Migration renumbered 00068, schema 68 | merged |

## 3. Ticketing: built in part

The slices of [49](49-containerized-ticketing-architecture.md) below are there, and were called done too early: a ticket was opened, and nothing happened to it afterwards. The review of 2026-12-31 and the plan are in [58](58-plan-ticketing.md). Its first pull request (D281) closes tickets, opens them again and pauses a tracker that refuses. What a person changes on the platform still does not reach Rampart, and no real account was used.

| Slice | Built | Left |
|---|---|---|
| 1. Contract and gRPC client | `pkg/api/tracker/v1/tracker.proto`, `internal/tracker/client` | — |
| 2. Core adapter | `GrpcTracker` (`internal/connectors/grpc_tracker.go`), fatal error mapping, one cached connection per tracker (D152) | — |
| 3. CRDs, migration, operator | `ClusterExternalTracker`, `ExternalTracker`, `TicketTracker` CRD, migrations 00057 and 00069 (`ticket_tracker`), TLS by default, own-namespace Service only (D152) | — |
| 4. APIs and webhooks | `GET /api/v1/trackers`, `/trackers/events`, `POST /trackers/test`, `GET /api/v1/tickets`, `POST /api/v1/tickets/{id}/retry`; inbound webhooks handed to the container | — |
| 5. `/ticketing` page | three tabs (containers, bindings, queue), live through the stream (migration 00063), Retry button on failed outbox rows | — |
| 6. Containers and removal | `examples/external-tracker/`, `examples/jira-tracker/` with Dockerfiles, K8s manifests, and `bufconn` parity tests; `JiraTracker` and `GitHubTracker` removed from core. GitHub is a container in its own repository, `Rampart-Aspm/github-tracker` (D283) | — |

## 4. Dependency-Track parity (docs/54)

| Workstream | State |
|---|---|
| W1 version comparison per ecosystem | in part: the comparators are built and the default is `ecosystem`; real SBOMs are compared with Grype, Trivy and osv-scanner (D216). No shadow release ran |
| W2 package metadata (`ClusterPackageRegistry`, `PackageRegistry`) | done for the latest version (D175): 7 ecosystems asked in-process, private registries with Secrets, internal packages kept off public registries, per-tenant `package_latest` with RLS. **Left:** Check now, integrity hashes, 6 more ecosystems, a run against a real private registry |
| W3 outdated packages (latest version, distance, age) | done (D175, D222): the latest version, how far behind, and the age of the installed version, in the inventory API and UI |
| W4 component history and SBOM retention | merged (#3). **Left:** a load test on a large tenant |
| W5 component policy (`ComponentPolicy`, `ClusterComponentPolicy`) | done (D202, D222): evaluated on upload, on a change of the policy, the licence groups or the internal packages, and daily; a match is a finding |
| W6 licence groups | done, with the SPDX licence list as a feed (D158, D204) |
| W7 component identity and internal packages | done (D160); `component.internal` is read by component policies (D202) |
| W8 snapshots and trends | done (D201, D221): the counts of each day, also direct, vulnerable and per licence group, and the chart on the application page |
| W9 | see docs/54 |
| Releases and tags (new, 2026-12-22) | done (D173, shown by D205) |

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
| AB2: resolution by repository and branch | done, with releases and tags (D173): an application of type repo claims its branch and its `releases.tags`; tested through the gateway on the in-memory store, the SQL in CI | docs/35 |
| AB5: UI for repository and branch on applications | done (D205); an application is still edited in its resource, not in the UI | docs/35 |
| AB6: `type: machine` (host source, parser, asset resolution, page) | done (D207): an upload names a `hostname`; not tried with a report from a real host scan | docs/35 |
| D7: new feed sources (GHSA REST if kept, JVN, VulnCheck) | closed (D203): GitHub's advisories come through OSV, JVN is not built, VulnCheck KEV exists (D88); the `ghsa` and `jvn` keys are removed | docs/35 |
| D8: NOTICE file and per-feed licence attribution | done (#11: `NOTICE`, feed attribution in `internal/query/feeds.go`) | docs/35 |
| D9: source precedence for description, CVSS, CWE | done (D203): each field records its source, and the order decides | docs/35 |
| E1: matcher corpus (15 to 20 real SBOMs) compared with Grype, Trivy and osv-scanner | done (D216) | docs/35 |
| Parser modules: the code that the parsers share with the server | done (D223): five files, compared in CI. The other copies, the fingerprint among them, had no user and are deleted | docs/35 |
| 1.2: a CI token's VEX as requests a triager approves | deferred post-v1.0 (D166) | docs/51 |
| 1.5: `ClusterAdvisorySource` and the sweeper | done (D168): deleted, and Refresh honours `ClusterFeed` `egress: deny` | docs/51 |
| Generated API client (G6) | **done (D209).** Every registered `/api/v1` operation is in `openapi.json` (D182). Its response schemas are written from the Go types the handlers send, the TypeScript types from the document, and CI fails when either is stale or when a screen reads what the API does not send. Request schemas are still written by hand. | docs/01 G6, docs/13 |
| UI pass over the changes of W1 to W7 (shadow report in the analyzer history, ScanSource types, licence groups, history and diff, identity) with screenshots from the Playwright job | not started; after the open PRs | owner |

## 6. P1 features: every one is a v1.0 exit condition

| Row | Feature | State | Evidence or what is missing |
|---|---|---|---|
| A3 | `ReportIngest` CRD (ingest an object already in storage) | done (D177) | the server makes the run a presigned upload would, once per spec, within the tenant's prefix; the status follows the run. **Left:** TTL clean-up of finished resources, a cluster run |
| A9 | SPDX 2.3 SBOM | done | `sbom-spdx` reader |
| A10 | Generic JSON findings | done | D98 |
| A11 | Declarative parser mappings | done | `IntegrationPackage` `runtime: mapping` (D98) |
| A18 | WASM parser plugins as signed OCI artifacts | done | The 16 module images are cosign keyless-signed by their repositories' CI. CI verifies the signature of every digest the chart pins, with the exact signing identity, and the server checks each `parser.wasm` against its pinned SHA-256 (D185). Admission-time verification in the cluster is the operator's choice. |
| B4 | Ownership: teams, owners, on-call; CODEOWNERS, Backstage, labels | done | team, on-call and labels are stored and shown (D176). CODEOWNERS: CI sends the file, it is matched with GitHub's rules and applied to findings on every send and scan; a person's owner is never replaced (D186). Backstage: CI sends `catalog-info.yaml`, parsed with Backstage's reference rules; the chosen entity's owner is the team where the resource names none, shown as such (D193) |
| B6 | Coverage: assets lacking SAST, SCA, secrets or container scans in the last N days | done | per application and `GET /api/v1/coverage`, with team and on-call (D176); the tenant view reads scans as compliance does and says when it cannot (D187) |
| B7 | SBOM inventory with dependency graph and licences | done | D131 to D133, docs/40 |
| C7 | Finding groups for bulk ticketing | done | D90 |
| C8 | Notes, attachments, mentions, history | done | notes and timeline (D38); attachments as proof files on risk acceptance (D60); a note mentions a member as `@<e-mail>`, who alone is notified in-app (D188) |
| D4 | CVSS v2, v3.1, v4: parse, validate, compute | done | v4.0 is FIRST's method, checked on every base vector (D171); the OSV sync and the live lookup score vector-only vulnerabilities with it (D174) |
| F1 | Jira connector, two-way | done | D70; a container since ticketing slice 6 (#10, section 3) |
| F3 | Notifications: Slack, Teams, email, signed webhooks, in-app | done | D69, D45 |
| F4 | `Connector` CRD with Secrets | done | D69 |
| F8 | Unified contracts with a registry; forms from config schemas | done (D190) | built-in, gRPC (D152) and declarative (D189) trackers are `domain.Tracker`, built-in and declarative notifiers `connectors.Notifier`; each kind has its registry endpoint; the catalogue dialog draws a form from `config_schema` (enums from the tag `Validate` checks) and a plugin's form from its package's `configSchema`, the output tied to the dry run by a shared fixture. The `Source` contract moves to Phase 5 with the first pull source (D96, D190) |
| F9 | Declarative trackers and notifiers | done | declarative notifiers (D94) and declarative trackers (D189): create, find, comment, close and check as data, through the same outbox as every tracker; status sync stays with gRPC trackers (D152) |
| G3 | Compliance views (OWASP, CWE Top 25, ASVS, PCI, ISO, SSDF, CIS, SLSA) | done | ASVS 4.0.3 has all 14 chapters from OWASP's file (D171). CIS Kubernetes 2.0 from kube-bench's checks: each tested check matched to its kube-bench finding, the 28 manual ones attested, a clean scan counts as evidence (D192). SLSA Build track v1.2 from provenance CI sends, verified with sigstore-go against configured roots of trust; the level comes from the roots, never from the provenance (D194) |
| H6 | Rate limiting and per-token quotas | done | D73 |
| H12 | Air-gapped install: OCI bundle, feed mirror, no egress by default | done | the bundle lists the rendered chart's pinned images and is built in CI (D181). The saved images keep their digests through `mirror.sh` to a registry (tested in CI). The profile denies feed egress, and its NetworkPolicy opens nothing to the internet. CI installs it on kind, where the operator reaches the API and the pod cannot reach the internet (D196) |
| H13 | Backups and PITR via CNPG; disaster recovery runbook | done (D183) | Backups through the Barman Cloud plugin; the runbook's drill (backup, PITR to a time, checks) runs in CI on kind, with render tests. It passed on 2026-12-23 (run 51286136194). |

**Rows that this table left out (found 2026-12-23).** docs/01 has 13 more rows with a P1 part next to a P0 or P2 one: A6, A8, A16, C3, D3, F2, F10, G1, G2, G4, H2, H9, H11. They were searched for in the code, not tried.
- A8: reading CSAF VEX is **not built**. The export answers that it is not, and no reader accepts it.
- A16 no longer applies: the integration with Dependency-Track was removed (D129, D156), and its work is done inside Rampart.
- F10: the command line of the SDK and the public catalogue are in Phase 5 by the owner's decision (section 7).
- The others have code. Each is to be checked in the review of the decisions.

Totals, of 20 (corrected 2026-12-23, after D196): done 19 (A3, A9, A10, A11, A18, B4, B6, B7, C7, C8, D4, F1, F3, F4, F8, F9, G3, H6, H12); in part 1 (H13); not working 0.

## 7. Phase 4 itself (docs/09)

| Item | State | Note |
|---|---|---|
| Simple-scalable mode, high availability | done (D178, D217) | `ha.yml` runs `values-ha.yaml` on three nodes in three zones: a node is drained, and the node of the database primary is lost. The bundled object store has one replica, so production uses an S3 service |
| Backup, point-in-time recovery, tested disaster-recovery runbook | done | the drill passed in CI (D183, H13) |
| Air-gapped install: OCI bundle, `ClusterFeedMirror`, egress deny | done | H12, D196 |
| SAML and the identity-provider screens | in part | SP-initiated sign-in works with a verified, signed assertion, a replay record and an ACS handler (D172); Single Logout, encrypted assertions and signed requests (D199); Secrets read and sealed (D198); not built: IdP-initiated sign-in; not tried with a real IdP |
| Integration SDK part 2 | deferred (Phase 5) | WASM parsers built; CLI / public catalogue / declarative trackers deferred per owner decision |
| Query SLO on the 5M-finding dataset | done | measured through the API as `rampart_app` (D219): the searches that the screens offer meet the budget. Free text and two orders that only the API has take seconds and carry no promise |
| Parser fuzzing | in part | 11 fuzz targets on untrusted inputs run in CI, each checking a property (D184); WASM parser fuzzing lives in the parser repositories |
| External security review | in part | the checklist exists, every box unchecked; the SAML lines now match D172 |
| Upgrade and rollback tests across one minor version | done (D179) | CI job `upgrade` installs the last `v*` tag, upgrades to the commit, checks data and schema, rolls back and checks the old operator still reconciles |
| ~~Arabic locale~~ | dropped | D165 |
| Documentation site; CRD reference | deferred | skipped per owner direction |

**Exit criteria (docs/09):** v1.0 tagged; every P1 row done (section 6); signed images with an SBOM and provenance (**already in CI**: keyless cosign signature, SBOM attestation and SLSA provenance on `main`); no open critical or high findings in our own tenant (not checked).

## 8. Proposed order

Replaced on 2026-12-22 by [docs/56 §8](56-audit-2026-12-22.md): correct the documents; close the unsafe items (SAML, `machine`, CVSS v4, invented compliance controls); releases and tags with AB2 after the owner decides; B4 and A3; Dependency-Track W2, W3, W5, W8 and the feed readers; then the Phase 4 evidence (SLO, upgrade from a tag, backup drill, three replicas), G6 and E1.

## 9. Documents that say otherwise

- docs/09 "Left for the MVP" lists G6 as left without saying that the OpenAPI document and a generated types file exist (section 5.2).
- docs/09 Phase 4 listed the Arabic locale; removed (D165).
- `web/README.md` says `/api/v1/openapi.json` does not exist yet; it does.
- docs/35 says AB2 is not started, and PR #11's title says done; the code agrees with docs/35.
- ~~`deploy/helm/rampart/values.yaml` says to keep one replica (no leader election), while `values-ha.yaml` runs three.~~ Corrected by D178; the kind e2e runs three replicas.

## 10. Not verified here

- The P1 rows marked done: checked by reading the code and its decision, not by running them for this document (their tests run in CI).
- ~~"No egress by default" (H12) and the NetworkPolicy's rules.~~ Run on kind in CI (D196); other CNIs and managed control planes are not tested.
- Findings in our own tenant (exit criterion).
