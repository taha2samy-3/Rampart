# 53. Dependency-Track gap analysis: what DT does for components that Rampart does not

Date: 2026-12-04. Status: analysis only; nothing in this file is built or decided. Decisions that follow from it belong in [docs/16](16-implementation-decisions.md).

Rampart replaced Dependency-Track (D129) and matches SBOMs with its own analyzers (D142 to D144, [docs/38](38-analyzers.md)). docs/38 compares the analysis *lifecycle* with DT. This file compares the rest: the component inventory, package and version tracking over time, metrics history, policy, licences and exports. It compares code with code.

## 0. Sources and labels

DT statements carry one of three labels:

- **[src]**: read in DT's source at the stated path, on 2026-12-04.
- **[docs]**: read in DT's official documentation.
- **[nv]**: not verified. Inferred or remembered, so it has to be checked before anyone relies on it.

Paths:

- `dt:` is `github.com/DependencyTrack/dependency-track`, branch `master` (the v4 line), under `src/main/java/org/dependencytrack/`.
- `hy:` is `github.com/DependencyTrack/hyades-apiserver`, branch `main` (the next generation, v5).

Rampart paths are relative to the repository root.

Priority:

- **P1**: needed for v1.0 parity with what users had with DT.
- **P2**: worth having.
- **Skip**: not to be built, with the reason.

## 1. Component inventory and identity

| Aspect | Dependency-Track | Rampart | State |
|---|---|---|---|
| Where components live | One `Component` row per component per project, current state only (`dt:model/Component.java`) [src] | One `sbom_component` row per component **per SBOM document**. Every SBOM upload is kept (`internal/store/migrations/00001_initial_schema.sql`, tables `sbom` and `sbom_component`; no `DELETE FROM sbom` anywhere in `internal/`) | built (different model) |
| Identity fields | `purl`, `purlCoordinates`, `cpe`, `swidTagId`, `group/name/version`, hashes, `bomRef` (`dt:model/Component.java`; `dt:model/ComponentIdentity.java`) [src] | `purl`, `purl_base`, `ref` (bom-ref or SPDXID), `name`, `version`, `hashes` JSONB (`internal/domain/entities.go:154`) | partly: no CPE, no SWID |
| Descriptive fields | `supplier`, `authors`, `publisher`, `description`, `copyright`, `filename`, `classifier` (APPLICATION, LIBRARY, CONTAINER, OPERATING_SYSTEM, FIRMWARE, MACHINE_LEARNING_MODEL and others, `dt:model/Classifier.java`), `externalReferences`, `properties`, `notes` [src] | None of them is stored. The inventory derives a "type" from the purl type (`internal/store/inventory.go:33`) | missing |
| Internal component flag | `Component.internal`, plus the `IS_INTERNAL` policy subject (`dt:model/PolicyCondition.java`) [src] | none | missing |
| Direct vs transitive | `Project.directDependencies` and `Component.directDependencies` hold JSON adjacency (`dt:model/Project.java`, `Component.java`) [src] | `sbom_component.direct` and `sbom.dependencies` JSONB | built |
| Dependency graph and paths | `dt:resources/v1/DependencyGraphResource.java` [src] | `GET /api/v1/{applications,assets}/{id}/sbom/graph` and `/sbom/path` (`internal/graph/graph.go`, `internal/query/api.go`) | built |
| Component hierarchy (parent/children inside one BOM) | `Component.parent` and `children` [src] | Flattened. Nesting survives only through the dependency edges | partly |
| Portfolio "where used" | Component search across projects (`dt:resources/v1/ComponentResource.java`) [src] | `GET /api/v1/inventory/components?q=` over the latest SBOM of every asset (`internal/query/inventory.go`). Per vulnerability, affected applications and assets are counted in the browser (`web/src/routes/vulnerabilities/VulnerabilitiesRoute.tsx:72-89`) | partly: no search by hash or version range, and the vulnerability count is computed client-side |
| Evidence and occurrence of a component (file, line, symbol) | `hy:apiserver/.../model/ComponentOccurrence.java` (location, line, offset, symbol) [src]. Not in v4 [src, absent from the `dt:` tree] | None for components. The `occurrence` table is for findings | missing (P2) |
| Services (SaaSBOM) | `dt:model/ServiceComponent.java` (provider, endpoints, `crossesTrustBoundary`, data classification) [src] | none | missing |

CPE: Rampart refuses on purpose to match on the CPE of a component (`internal/sbom/findings.go:18`: "it names a product, not a package"). That is a sound reason not to *match* on it. It is no reason to drop it from the inventory: auditors and policy conditions (DT `CPE` subject) still use it.

**Gaps.**
- (P1) Store `cpe`, `supplier`, `authors`/`publisher`, `copyright`, the CycloneDX component `type`, and external references (VCS, website, advisories) on `sbom_component`. The SBOM parser contract (`internal/domain/sbom_parser.go`) has to carry them. Supplier and type are what a customer asks for first in an SBOM review, and NTIA's minimum elements need the supplier.
- (P2) An "internal component" marker, set by namespace pattern on the tenant. It would also stop analyzers being asked about private packages.
- (P2) Component occurrence, which is a hyades feature, not v4.
- (Skip for v1.0) Services/SaaSBOM. No Rampart parser emits services today, and the DT model is broad.

## 2. Package and version tracking over time

This is the area the owner asked about, and the biggest gap.

| Aspect | Dependency-Track | Rampart | State |
|---|---|---|---|
| Latest version of a package | `RepositoryMetaComponent` (`repositoryType`, `namespace`, `name`, `latestVersion`, `published`, `lastCheck`), keyed by package, not by component (`dt:model/RepositoryMetaComponent.java`) [src] | nothing. No `latest_version` or `outdated` anywhere in `internal/`, `web/src` or the migrations | **missing** |
| Who fills it | `RepositoryMetaAnalyzerTask` with one meta analyzer per ecosystem: Cargo, Composer, Cpan, Gem, GitHub, GoModules, Hackage, Hex, Maven, Nixpkgs, Npm, NuGet, PyPI (`dt:tasks/repositories/*MetaAnalyzer.java`) [src]. A package checked within `cacheValidityPeriod` is skipped (`RepositoryMetaAnalyzerTask.java:270-274`) [src] | none | **missing** |
| v5 form | `PackageMetadata(purl, latestVersion, latestVersionPublishedAt, resolvedAt, resolvedFrom, resolvedBy)`, purl without version (`hy:apiserver/.../model/PackageMetadata.java`), resolved by `ResolvePackageMetadataWorkflow` and one resolver per ecosystem (`hy:package-metadata/resolution/...`) [src] | none | missing |
| Outdated component in the UI | Latest version shown next to the component; outdated is flagged [nv: UI not read; the data is in `Component.repositoryMeta`, src] | none | missing |
| Version distance | `dt:util/VersionDistance.java`, `dt:policy/VersionDistancePolicyEvaluator.java` (current version against `latestVersion`, for example "more than 1 major behind") [src] | none | missing |
| Component age | `dt:policy/ComponentAgePolicyEvaluator.java` compares the `published` date of the `RepositoryMetaComponent` with an ISO-8601 period [src]. Whether `published` is the date of the installed version or of the latest one is [nv]. hyades names its field `latestVersionPublishedAt`, which suggests the latest | none | missing |
| Integrity (hash against the registry) | v4: the docs page `docs/_docs/analysis-types/integrity-verification.md` says "Work in progress" [docs]. v5: the registry's artifact hashes are returned beside the component hashes, and the comparison is left to clients and computed on demand, never stored (`hy:docs/adr/028-hash-verification-computed-not-materialized.md`) [src] | `sbom_component.hashes` is stored and never compared | missing, and not in DT v4 either |
| First seen / last seen of a component | No timestamp on `Component` (`dt:model/Component.java`) [src]. `DependencyMetrics.firstOccurrence`/`lastOccurrence` are metric snapshot times, not component times [src]. A new BOM **deletes** the components it no longer lists, together with their analyses and comments (`dt:tasks/BomUploadProcessingTask.java` around lines 400-476 and 801-808) [src] | Every SBOM is kept, so first and last seen can be *derived* from `sbom.created_at` across documents, but no query or API does it. `asset_version` (00001, with `first_seen`/`last_seen`) is defined and never written: no Go file mentions it | partly (the data is there, the feature is not) |
| Component change between uploads (added, removed, upgraded) | No diff endpoint among `dt:resources/v1/*Resource.java` [src]. DT cannot diff anyway, because it drops the old components | No endpoint, although both documents are stored | missing (P1). Rampart can do what DT cannot |

**Gaps.**
1. (P1) **Package metadata resolution.** A table keyed by `purl_base`: `latest_version`, `latest_published_at`, `resolved_at`, `resolved_from`, `last_error`. Build it the hyades way (per package, not per component, with a validity period so registries are not hammered) as a River job on the `analysis` queue, with the single-flight and cooldown rules of docs/38 and the repository guidelines (section 4). Before anything is resolved, the UI must say "Not checked yet" (the repository guidelines (section 1)). This one table makes the next three possible.
2. (P1) **Outdated flag and version distance** on the SBOM and Packages tab and in the inventory.
3. (P1) **Component history per application and track.** List the SBOMs of a track and diff two of them (added, removed, version changed, licence changed), and give first seen and last seen per `purl_base`. The raw data is there. The cost is a query and an index on `sbom_component (tenant_id, purl_base, sbom_id)`, which exists as `idx_sbom_comp_tenant_purl`.
4. (P2) **Integrity.** Store the artifact hashes from the registry in the same resolution and compare them on read, as ADR 028 of hyades does.
5. (P2) **SBOM retention.** Keeping every SBOM forever is what makes item 3 possible. D53 notes that SBOM retention is not built (docs/16 line 781), so the table grows without a bound. Decide a retention that keeps at least N per track.
6. Decide what to do with `asset_version`: use it for item 3 or drop it.

## 3. Project versions, latest flag and metrics history

| Aspect | Dependency-Track | Rampart | State |
|---|---|---|---|
| Versions of a project | One `Project` per name and version, `parent`/`children`, `GET /v1/project/latest/{name}`, `isLatest` (v4.12, `dt:model/Project.java:323-325`), `active` (`:318`) [src] | An application is one branch (D140). Each SBOM carries a `track` (D114, `00045_sbom_track.sql`), and the newest SBOM of each application and track is the current one (docs/38 section 2). The `lifecycle` column is on `application` | built (different model, no per-release object) |
| Release versions (1.2.0, 1.3.0) of one branch | Separate projects, comparable side by side [src] | Not modelled. The commit and image digest of an upload are in `UploadContext` (`internal/domain/entities.go:169-176`); `asset_version` is unused | partly (P2) |
| BOM upload record | `Bom` (`imported`, `bomFormat`, `specVersion`, `bomVersion`, `serialNumber`) per upload, while the components are replaced (`dt:model/Bom.java`) [src]; `Project.lastBomImport`, `lastBomImportFormat`, `lastVulnerabilityAnalysis` [src] | `sbom` row per upload (format, spec version, serial, component count, ingest run), plus `sbom_analysis` per analyzer (00053) | built (keeps more than DT) |
| Metrics snapshots | `ProjectMetrics`, `PortfolioMetrics`, `DependencyMetrics`: severity counts, vulnerable components, components, suppressed, findings audited/unaudited, policy violations by type and state, `inheritedRiskScore`, `firstOccurrence`/`lastOccurrence` [src]. A new row is written only when a counter changed, otherwise `lastOccurrence` moves (`dt:tasks/metrics/ComponentMetricsUpdateTask.java:157-159`) [src] | No snapshot table. `GET /api/v1/applications/{id}/trend` (7 to 180 days) and `/metrics/trend` are computed from finding history on read (`internal/query/overview.go:165-236`). `/applications/{id}/changes` gives new, closed and reopened counts for up to 366 days (`internal/query/app_changes.go`). Only compliance has snapshots (`compliance_snapshot`, 00044) | partly |
| Metrics API | `/v1/metrics/portfolio/since/{date}`, `/project/{uuid}/since/{date}`, `/component/{uuid}/since/{date}`, `/days/{n}`, `/refresh` (`dt:resources/v1/MetricsResource.java`) [src] | Finding trends only. No component count over time, no "vulnerable components" over time, no per-component metrics | partly |
| Project collections | `ProjectCollectionLogic` NONE, AGGREGATE_DIRECT_CHILDREN, AGGREGATE_DIRECT_CHILDREN_WITH_TAG (`dt:model/ProjectCollectionLogic.java`) [src] | Hierarchy nodes (00023), groups and views (00033) aggregate findings | built |

**Gaps.**
- (P1) A daily snapshot of **component counts per application and track**: total, direct, vulnerable, outdated (once section 2 exists), copyleft. Finding trends can be rebuilt from `finding_event`, but component counts cannot be rebuilt cheaply once the SBOMs are retained (section 2, item 5). Use DT's write-only-on-change rule.
- (P2) Release objects within a branch (tag or version label on an SBOM), for "what did 1.3.0 ship". Today `serial`, commit and digest are the only handles.

## 4. Vulnerability side

| Aspect | Dependency-Track | Rampart | State |
|---|---|---|---|
| Analyzers | INTERNAL, OSSINDEX, NPM_AUDIT, VULNDB, SNYK, TRIVY (`dt:tasks/scanners/AnalyzerIdentity.java`, `*AnalysisTask.java`) [src] | The built-in OSV matcher (`internal/analyzer/matcher`), plus any gRPC service (`pkg/api/analyzer/v1`). Sonatype OSS Index runs as its own repository (D142) | built for OSV and OSS Index. Snyk, VulnDB and Trivy are possible through the contract and not written (P2) |
| Mirrors | NVD (`dt:tasks/NistApiMirrorTask.java`, `NistMirrorTask.java`), GitHub Advisories (`GitHubAdvisoryMirrorTask.java`), OSV (`event/OsvMirrorEvent.java`), EPSS (`EpssMirrorTask.java`) [src] | OSV, NVD, KEV and EPSS feeds (`deploy/crds/clusterfeed.yaml`, `internal/domain/feed_mirror.go`). GHSA arrives through OSV | built |
| CPE matching against NVD | `InternalAnalysisTask` matches CPE and purl against `VulnerableSoftware` (`dt:tasks/scanners/InternalAnalysisTask.java:116-118`) [src] | Refused on purpose (`internal/sbom/findings.go:18`) | **Skip**: CPE matching is the main source of DT false positives [nv as a measured claim]. OS packages are covered by OSV distro data |
| **Version comparison** | Per ecosystem: `AbstractVulnerableSoftwareAnalysisTask` uses `io.github.nscuro.versatile` (`Vers`, `KnownVersioningSchemes`) [src]. `dt:util/ComponentVersion.java` handles deb epochs and ubuntu suffixes (lines 85-90) [src] | One comparator for every ecosystem (`internal/analyzer/matcher/version.go:10-67`): it strips `v`, splits on `-` and `.`, and `strconv.ParseInt` failures count as 0. `ECOSYSTEM` ranges use it too (`matcher.go:37-48`) | **partly; correctness gap (P1)** |
| Aliases | `VulnerabilityAlias` (internal, CVE, GHSA, Sonatype, OSV, Snyk, GSD, VulnDB ids) [src] | `vulnerability.aliases` plus `vulnerability_alias`, `vulnerability_alias_local` (00001); VEX matches in both directions (D19, D47) | built |
| EPSS, CWE, KEV | `Vulnerability.epssScore`, `epssPercentile`, `cwes`, `owaspRR*` [src]. The v4 `Vulnerability` model has no KEV field [src: absent from field list] | `epss_score/percentile/date`, `cwes`, `kev_*`, `ssvc`, `exploit_maturity` (00001), used in scoring CEL (`internal/risk/policy.go:112`) | built (more than DT) |
| Analysis states | AnalysisState EXPLOITABLE, IN_TRIAGE, FALSE_POSITIVE, NOT_AFFECTED, RESOLVED; 9 CycloneDX justifications; vendor response; `suppressed` (`dt:model/Analysis.java`, `AnalysisJustification.java`) [src] | Eight finding states (`internal/domain/enums.go:76-83`) with OpenVEX justification (00006); risk acceptance with expiry and proof (00007, 00021) | built. Vendor response (`will_not_fix`, `update`, `workaround_available`) has no field: partly (P2) |
| Audit trail of decisions | `AnalysisComment` rows, with automatic comments "Analysis: X → Y", "Suppressed" (`dt:util/AnalysisCommentUtil.java:34-63`) [src] | `finding_event` (actor, type, from, to, note; partitioned, 00001) and the append-only `audit_event` (D46) | built |
| VEX | Import of CycloneDX VEX (`dt:parser/cyclonedx/CycloneDXVexImporter.java`). Export variants INVENTORY, INVENTORY_WITH_VULNERABILITIES, VDR, VEX (`CycloneDXExporter.java:46-50`) [src] | Import of OpenVEX and CycloneDX VEX; export of OpenVEX and CycloneDX 1.6 (`internal/vex/vex.go`, `export.go:101-189`, D47) | built. No CycloneDX VDR or inventory-with-vulnerabilities export (P2) |
| SARIF export of findings | `GET /v1/finding/project/{uuid}` with `Accept: application/sarif+json` (`dt:resources/v1/FindingResource.java:90-133`) [src] | Findings export is json, csv and ocsf only; sarif is refused (`internal/query/exports.go:26-29`) | missing (P2) |
| Notifications | Groups: NEW_VULNERABILITY, NEW_VULNERABLE_DEPENDENCY, NEW_VULNERABILITIES_SUMMARY (scheduled), PROJECT_AUDIT_CHANGE, BOM_CONSUMED/PROCESSED/PROCESSING_FAILED/VALIDATION_FAILED, VEX_CONSUMED/PROCESSED, POLICY_VIOLATION, NEW_POLICY_VIOLATIONS_SUMMARY, PROJECT_CREATED, ANALYZER, DATASOURCE_MIRRORING, REPOSITORY and others (`dt:notification/NotificationGroup.java:26-53`). Publishers: Slack, Teams, Mattermost, Webex, Jira, email, webhook, console (`dt:notification/publisher/`) [src] | In-app (D45) for SLA, acceptance, `analyzer_error` and ticket kinds. Slack, Teams, webhook, Jira and email connectors with routing rules by severity and event and with digests (`internal/connectors/router.go:153-555`, D25). Events sent out: `finding_created`, `digest` and the in-app kinds | partly: no BOM processed or failed, no new vulnerable dependency, no audit change, no scheduled per-application summary (P2) |

**The version comparator** is the most serious finding of this file. These are traced by reading the code, not by running it:
- `1:2.30-1` against `2.31`: `ParseInt("1:2")` fails and counts as 0, so the deb epoch is lost and the order is wrong.
- `1.0.0.RELEASE`, `2.0.0.Final` (Maven): `RELEASE` counts as 0. Qualifier order (`alpha < beta < rc < "" < sp`) is not applied.
- `1.0.0rc1` (PEP 440, with no hyphen): `0rc1` counts as 0, so `1.0.0rc1 == 1.0.0`.
- Pre-releases are compared as plain strings (`rc10 < rc9`).

A wrong order hides vulnerabilities (false negatives) or invents them. DT relies on a library of per-scheme comparators for exactly this. (P1) Rampart needs per-ecosystem comparators (semver, Maven, PEP 440, deb, rpm, apk, Go, NuGet, RubyGems), chosen from the purl type of the OSV range, with a test table per scheme. Until then, an unparseable version should be reported as "could not compare", not matched as 0.

## 5. Policy engine

| Aspect | Dependency-Track | Rampart | State |
|---|---|---|---|
| Policy object | `Policy` with operator ALL or ANY and `violationState` INFO, WARN or FAIL, scoped to projects or tags (`dt:model/Policy.java`) [src] | `RiskPolicy` (CEL over `finding`, `vuln`, `app` for scoring; `internal/risk/policy.go:210-212`, `deploy/crds/riskpolicy.yaml`), `SLAPolicy` (`policy_object`, kind `sla` only, 00009), and a CI gate on severity (`internal/query/gate.go`) | partly: Rampart policies act on findings only |
| Conditions | Subjects AGE, COORDINATES, CPE, LICENSE, LICENSE_GROUP, PACKAGE_URL, SEVERITY, SWID_TAGID, VERSION, IS_INTERNAL, COMPONENT_HASH, CWE, VULNERABILITY_ID, VERSION_DISTANCE, EPSS. Operators IS, IS_NOT, MATCHES, NO_MATCH, numeric comparisons, CONTAINS_ALL/ANY (`dt:model/PolicyCondition.java:61-95`), one evaluator each in `dt:policy/` [src] | Severity, KEV, EPSS, CWE and app context are reachable in CEL for *scoring*. No condition can read a component: licence, coordinates, purl, version, age, distance, hash | **missing** for component conditions |
| Violations as objects | `PolicyViolation` with its own triage (`dt:resources/v1/ViolationAnalysisResource.java`, notification `ViolationAnalysisDecisionChange`) [src] | none | missing |
| Lost by D129 | docs/10 section 4 imported DT LICENSE violations as category `license` and OPERATIONAL ones as `supplychain` ("outdated component, banned coordinates") | Since D129 nothing produces them | regression |

**Gaps.**
- (P1) A **component policy**. One CRD (for example `ComponentPolicy` / `ClusterComponentPolicy`) whose CEL condition reads `component` (purl, purl type, name, version, licences, direct, scope, hashes, and later latest version, age and distance), producing findings of category `license` or `supplychain` that reuse triage, SLA, VEX, tickets and the gate. This beats a second violation model and gives back what D129 removed. Any default rules belong in the separate rampart-policies chart, off by default.
- (P2) Coordinates deny-lists (banned packages) as a ready example of that policy.

## 6. Licences

| Aspect | Dependency-Track | Rampart | State |
|---|---|---|---|
| Licence on a component | `license`, `licenseExpression`, `licenseUrl`, and `resolvedLicense` linked to a `License` (`dt:model/Component.java`) [src] | `sbom_component.licenses TEXT[]`: strings as the parser gave them, with no resolution to SPDX ids and no expression parse | partly |
| Licence catalogue | `License` (SPDX `licenseId`, `osiApproved`, `fsfLibre`, `deprecatedLicenseId`, `customLicense`, text) (`dt:model/License.java`); SPDX list parser `dt:parser/spdx/json/SpdxLicenseDetailParser.java` [src] | none on the server | missing |
| Licence groups | `LicenseGroup`, defaults imported by `dt:persistence/defaults/DefaultLicenseGroupImporter.java`, policy subject LICENSE_GROUP [src] | A permissive/copyleft/unknown classification **hard-coded in the browser** (`web/src/lib/license.ts`, used by `ApplicationLicensesSection.tsx` and `ApplicationSBOMSection.tsx`). An expression such as `MIT OR GPL-3.0-or-later` is classified by string prefix | partly, and in the wrong layer |
| Licence policy | LICENSE and LICENSE_GROUP conditions (section 5) [src] | none | missing |

**Gaps.**
- (P1) Normalise licences on ingest to SPDX ids and expressions (keep the raw string), and move the classification to the server as data. Licence groups should be configurable, not a browser constant: today the classification cannot be audited, changed per tenant or used by a gate, which is close to the "no invented values" rule of the repository guidelines (section 1).
- (P1) Licence conditions through the component policy of section 5.
- (P2) The SPDX licence list as a feed with OSI and FSF flags.

## 7. Other notable areas

| Aspect | Dependency-Track | Rampart | State / priority |
|---|---|---|---|
| SBOM export | CycloneDX JSON or XML, variants inventory or with vulnerabilities (`dt:resources/v1/BomResource.java:125-183`) [src] | CycloneDX 1.6 and SPDX JSON, merged per application (`internal/sbomexport/sbomexport.go:106-173`, D95) | built. XML: skip (JSON is enough for every consumer seen) |
| Access control | `Project.accessTeams` with portfolio ACL (`dt:resources/v1/AccessControlResource.java`) [src] | Tenants with row-level security, AccessBinding scopes (00013, 00024), groups (00033) | built (stronger) |
| Tags and classifiers | `Tag` on projects, policies and notification rules; project `classifier` (`dt:model/Tag.java`, `ProjectResource.java` `/tag/{tag}`, `/classifier/{classifier}`) [src] | `application.tags`, `type` (D140), selectors (00018), dynamic attributes (00055) | built |
| Badges | `dt:resources/v1/BadgeResource.java` (SVG per project) [src] | none | P2 |
| Project clone | `/v1/project/clone` [src] | Applications are GitOps resources | skip (not needed) |
| CVSS/OWASP calculator | `dt:resources/v1/CalculatorResource.java` [src] | none | skip (tools exist elsewhere) |
| Re-analysis on schedule | Covered in docs/38 | Covered in docs/38 | built |

## 8. Where Rampart is ahead

These are not gaps. They are listed so that no one "fixes" them toward DT:

- Every SBOM document is kept. DT deletes the components a new BOM omits, together with their analysis comments (`dt:tasks/BomUploadProcessingTask.java:400-476, 801-808`) [src].
- Per-track SBOMs (D114).
- A mass close is held for confirmation, and a failed analyzer call is kept apart from an empty answer (docs/38 section 2).
- KEV, SSVC and exploit maturity on the vulnerability.
- Risk acceptance with expiry and proof.
- Tenant isolation by row-level security.
- Tickets and trackers.

## 9. Top gaps, in the order to build them

1. **Per-ecosystem version comparison in the matcher** (section 4). This is a correctness problem in what Rampart already claims to do. Fix it before adding features.
2. **Package metadata resolution** (latest version, published date, last check, per `purl_base`, with a validity period and an honest "Not checked yet") (section 2).
3. **Outdated flag and version distance** in the packages tab and the inventory, built on item 2.
4. **Component history**: SBOM list per track, diff of two SBOMs, first and last seen per package, plus an SBOM retention that keeps it bounded (section 2).
5. **Component policy CRD** (CEL over `component`), producing `license` and `supplychain` findings. It gives back what D129 removed (section 5).
6. **Server-side licence normalisation and configurable licence groups**, replacing `web/src/lib/license.ts` (section 6).
7. **Richer component identity**: CPE, supplier, author, type, external references (section 1).
8. **Daily component-count snapshots per application and track** (section 3).
9. Then P2: integrity hashes, SARIF export, CycloneDX VDR export, BOM and new-vulnerable-dependency notifications, vendor response, badges, extra external analyzers.

## 10. What was not verified

- **The DT UI.** No DT screen was opened. Statements about what the UI shows (the outdated flag, the latest version column) are inferred from the model and marked [nv].
- **Whether `RepositoryMetaComponent.published` is the date of the installed version or of the latest one.** Only the field and the evaluator were read. The hyades name `latestVersionPublishedAt` suggests the latest.
- **DT behaviour that was not traced end to end.** Only file and field lists and the quoted lines were read: notification routing details, the scope of policies by project or tag, and the internal behaviour of the `versatile` library.
- **DT v4 has no component "first seen" field.** This is concluded from the field list of `Component.java`. hyades was not searched for one.
- **The claim that CPE matching is DT's main source of false positives.** It is common knowledge, not measured here.
- **The Rampart version-comparator cases in section 4.** They were traced by reading `version.go`. No test was run, because nothing was built or executed on this machine for this analysis. A table test in CI should confirm them before the fix.
- **The rampart-policies chart.** Its contents (licence and compliance defaults) were not read. Some licence classification may already exist there.
- **Documentation coverage.** Only the DT integrity-verification page was read on the docs site. The other DT statements are from source.
