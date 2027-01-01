<p align="left">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/logo-dark.svg">
    <img src="docs/images/logo.svg" alt="Rampart" width="300">
  </picture>
</p>

# Rampart — cloud-native ASPM in Go

**One place for everything your security scanners find, ranked by real risk, with an owner and a deadline.**

Rampart is an Application Security Posture Management (ASPM) platform that runs in your own Kubernetes cluster:

- **Collects** the reports of your scanners (code, dependencies, containers, secrets, infrastructure, cloud) and the SBOM of every application, from CI, the API or the cluster itself.
- **Merges** what several scans and tools report about the same problem, and matches packages to newly published vulnerabilities without a new scan.
- **Ranks** by what matters: severity, known exploitation (CISA KEV), likelihood of exploitation (EPSS), and how important and exposed the application is.
- **Follows up**: owners, deadlines, exceptions with an end date, tickets, notifications, and a gate that can stop a release.
- **Reports**: posture over time, compliance frameworks and PDF reports.

It is one Go binary with its own operator, PostgreSQL and S3-compatible storage. Its policies, scanners and access rules are Kubernetes resources, so they live in Git with everything else.

Status: **0.4 is a trial version, not 1.0.** The five phases of the [roadmap](docs/09-roadmap.md) are built and tested in CI on a throwaway cluster. Known limits before 1.0:

- Every member of a tenant can read every application of that tenant. Roles limit what a member may change, not yet what they may see.
- Sign-in with a real Okta or Entra ID, tickets in a real Jira or GitHub, and a real mail server have not been tried: CI uses stand-ins for them.

## Quick start (Docker Compose)

```bash
cd deploy/compose
./init.sh                       # random secrets into .env, demo users into dex/config.yaml
docker compose up -d --build    # PostgreSQL, object store, Dex, Rampart (UI included)
```

Open http://localhost:8080. `init.sh` prints the accounts: two demo users in Dex (single sign-on) and the first administrator inside Rampart. Details in [deploy/compose/README.md](deploy/compose/README.md).

## Install on Kubernetes

The chart's own database needs the [CloudNativePG](https://cloudnative-pg.io) operator in the cluster first (or set `database.cnpg.enabled=false` and give your own PostgreSQL). The parsers are separate images, and a values file inside the chart delivers them: without it, most uploads are refused.

```sh
helm pull oci://ghcr.io/taha2samy-3/charts/rampart --version 0.5.0 --untar
helm install rampart ./rampart --namespace rampart-system --create-namespace \
  -f rampart/values-parsers-v1-init.yaml
```

`values-parsers-v1-init.yaml` works on any supported cluster. `values-parsers-v1.yaml` mounts the parsers as image volumes instead, which needs Kubernetes 1.35 and containerd 2.1 or newer. For a small trial add `--set database.cnpg.instances=1` and smaller disks (`database.cnpg.storage.size`, `seaweedfs.persistence.size`). The notes printed at the end say where the first administrator's password is. Every value is in [docs/37](docs/37-helm-values.md).

**The CRDs.** Every CustomResourceDefinition is a file in [deploy/crds](deploy/crds) (one per kind), and all of them are in one file, [deploy/rampart-crds.yaml](deploy/rampart-crds.yaml), written by `hack/crds-bundle.py` and checked in CI:

```sh
kubectl apply --server-side -f https://raw.githubusercontent.com/taha2samy-3/Rampart/main/deploy/rampart-crds.yaml
```

The Helm chart carries the same files in its `crds/` folder, and Helm installs that folder on the first install only: it never updates it on an upgrade. So before an upgrade apply the same file of the version you go to: put its tag, for example `v0.5.0`, in place of `main` in the address. What each resource means is in [docs/04-crds.md](docs/04-crds.md).

## How people sign in

- **Single sign-on (OIDC)** is the way for everyone: Okta, Entra ID, Keycloak, Dex and the rest ([doc 14](docs/14-sso-and-identity.md)). Roles come from bindings in the configuration, never straight from the provider.
- **The first administrator**, like Argo CD's initial admin, exists so that you can sign in before any identity provider does. Its password is generated, never logged, and the account switches itself off when single sign-on is configured unless you keep it on. Regular users with passwords are deliberately not stored in Rampart: password policy and MFA belong to the identity provider (use Dex with static passwords for a small installation).
- **API tokens** for automation and CI.

![System context](docs/images/system-context.svg)

## Architecture at a glance

![Architecture overview](docs/images/architecture-overview.svg)

- **Write path**: `ingest-gateway` receives reports; `worker` runs everything after that as jobs: parsing, fingerprints and merging, package matching and vulnerability intelligence, scores and deadlines, messages and tickets.
- **Read path**: `query-api` serves the API and SSO sessions, `web-ui` is a static single-page application.
- **Control plane**: CRDs hold configuration; the `operator` reconciles them into the database. Findings never live in etcd.
- **State**: PostgreSQL (also the job queue) and S3-compatible object storage.

## Documentation

Start with 00 and 02, then use 16 for anything precise. Document 16 is normative and wins on conflict.

| Doc | What it answers |
|---|---|
| [00 Vision and scope](docs/00-vision-and-scope.md) | What we build, what we leave out, what we learned from DefectDojo |
| [01 Features](docs/01-features.md) | Feature catalogue with priorities tied to the roadmap |
| [02 Architecture](docs/02-architecture.md) | Targets, write and read paths, deployment modes, package layout |
| [03 Domain model](docs/03-domain-model.md) | Entities, finding lifecycle, policies, identity |
| [04 CRDs](docs/04-crds.md) | Every custom resource with examples and operator behaviour |
| [05 Ingestion and dedup](docs/05-ingestion-and-dedup.md) | Formats, parser contract, normalization, fingerprints, reimport, VEX |
| [06 Risk and SLA](docs/06-risk-and-sla.md) | Score formula, deadlines, policy engine, risk acceptance |
| [07 Enterprise](docs/07-enterprise.md) | Multi-tenancy, access, audit, data protection, operations |
| [08 Tech stack](docs/08-tech-stack.md) | Library choices and repository layout |
| [09 Roadmap](docs/09-roadmap.md) | Phases, exit criteria, way of working, open decisions |
| [10 Dependency-Track](docs/10-dependency-track-integration.md) | History: the integration was removed (D129, D156) and its job is built in |
| [11 API design](docs/11-api-design.md) | Route families, conventions, endpoints, events, CLI |
| [12 Database schema](docs/12-database-schema.md) | PostgreSQL sketch and the changes required by the review |
| [13 Frontend](docs/13-frontend.md) | Stack, structure, how it talks to the backend, visual direction |
| [14 SSO and identity](docs/14-sso-and-identity.md) | OIDC, SAML, SCIM, CI federation, tokens |
| [15 Cloud-native tour](docs/15-cloud-native.md) | Kubernetes objects, networking, scaling, observability, recovery |
| [16 Implementation decisions](docs/16-implementation-decisions.md) | **Normative.** Precise rules that close the review findings |
| [17 Design review](docs/17-design-review.md) | What two independent reviews found, what was fixed, what is still open |
| [18 Brand](docs/18-brand.md) | Logo, colour, type, voice |
| [19 Integration SDK](docs/19-integration-sdk.md) | How to add parsers, API sources, trackers and notifiers without changing the core |
| [20 Phase 3 plan](docs/20-phase-3-plan.md) | Milestones 3.0 to 3.6, vendor facts verified, reviews of the first code |
| [21 Phase 3 remaining](docs/21-phase-3-remaining.md) | The work list for Phase 3 and its status |
| [22 Phase 3 finalization](docs/22-phase-3-finalization-plan.md) | The UI and API left to close Phase 3 |
| [23 Phase 3 design review](docs/23-phase-3-design-review.md) | Decisions to change, Dependency-Track checked against its sources, connectors as plugins |
| [24 Business value](docs/24-business-value.md) | The problem, the market, how value is measured, how to talk about it |
| [28 QA report](docs/28-qa-report-2026-11-17.md) | End-to-end test on the dev cluster: 17 bugs fixed with tests, open items, design decisions evaluated |
| [29 Parsers as resources](docs/29-plan-parsers-as-crds.md) | Plan: every parser a `Parser` resource shipped by default, with no change of output or speed |
| [30 Native SBOM matching](docs/30-plan-native-sbom-matching.md) | Plan: an SBOM upload becomes findings inside Rampart, and Dependency-Track goes |
| [34 Review and fix plan](docs/34-review-and-fix-plan.md) | Review of the uncommitted work (docs 29 to 33): what is wrong, with evidence, and how to fix it |
| [35 Execution plan](docs/35-execution-plan.md) | Ordered phases for what docs 29 to 33 describe and is not built yet; frontend last |
| [37 Helm values](docs/37-helm-values.md) | Every values file of an installation (the chart, its three dependencies, the GitOps overlays) and what each key does |
| [38 Analyzers](docs/38-analyzers.md) | How an SBOM is analysed (on upload, on request, on a schedule), the two kinds of analyzer, the Analyzers tab, what was checked and what was not |
| [39 Application freshness](docs/39-application-freshness.md) | A plan: when an application was last checked against the feeds and the analyzers, a real "check again" button, and many people at once; the old (Dependency-Track) and new systems side by side |
| [40 UI fixes: licences and packages](docs/40-ui-fixes-licenses-and-packages.md) | The invisible licence words (text and background in one colour), the cut-off packages table, the colours, with the code to change and a test that guards them |
| [41 "The framework could not be evaluated"](docs/41-compliance-framework-could-not-be-evaluated.md) | Why the Compliance page says it (a scope refusal worded as a failure), reproduced on the dev cluster, and the fixes |
| [59 Writing a tracker container](docs/59-tracker-container-guide.md) | The whole API of a container for a ticket platform: every call and field, pages and buttons of its own, limits, errors, installing, the REST routes, what to test |
| [61 The review of the whole code](docs/61-whole-code-review.md) | What was reviewed, what was found and corrected, what went wrong in the corrections, what an upgrade needs and what is left |
| [ADRs](docs/adr/) | Six architecture decision records |
| [Research](docs/research/) | DefectDojo, the ASPM market, standards, Kubernetes-native patterns |

## Diagrams

| | |
|---|---|
| [Ingestion pipeline](docs/images/ingestion-pipeline.svg) | [CRDs and control plane](docs/images/crd-control-plane.svg) |
| [Risk score](docs/images/risk-score.svg) | [Finding lifecycle](docs/images/finding-lifecycle.svg) |
| [Deployment modes](docs/images/deployment-modes.svg) | [SSO login flow](docs/images/sso-flow.svg) |
| [Frontend layout](docs/images/frontend-layout.svg) | [Domain model](docs/images/domain-model.svg) |
| [Held close](docs/images/held-close.svg) | [Integration tiers](docs/images/integration-tiers.svg) |
| [Connector lifecycle](docs/images/connector-lifecycle.svg) | [CI federation](docs/images/ci-federation.svg) |

## Six decisions in one paragraph

CRDs hold configuration and summaries, PostgreSQL holds findings (ADR 0001). PostgreSQL through River is the job queue, NATS is optional (ADR 0002). SARIF and CycloneDX are first-class inputs and OpenVEX is the triage vocabulary (ADR 0003). One binary with `-target` selects ingestion, workers, API, UI or operator, so receiving reports and showing them never share a process in production (ADR 0004). Tenancy is `tenant_id` with row-level security, mapped to the namespaces a tenant owns (ADR 0005). Dependency-Track was to be the SCA system of record (ADR 0006); that one is superseded, and Rampart matches packages itself (D142 to D144).
