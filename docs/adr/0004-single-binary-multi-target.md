# ADR 0004 — One binary, many targets (Loki/Mimir deployment model); write path and read path are separate targets

Status: accepted · Date: 2026-11-10

## Context
The user requires component separation (the part that receives reports is not the part that displays them) and a cloud-native design that runs on Kubernetes, while an evaluation install must stay simple. Grafana Loki/Mimir compile all components into one binary and select with `-target`, allowing monolithic, simple-scalable and microservices modes from the same image.

## Decision
- Single Go binary `rampart` and single image. Targets, as built (D243): `ingest-gateway`, `query-api`, `web-ui`, `operator`, `collector`, `worker`, and `all`. The first plan had `parser`, `enrich`, `policy`, `notify`, `sync`, `scheduler` and `mcp` too: their work is the jobs of `worker`, the periodic loops of the servers, and routes of `query-api`.
- Hard boundaries in code: `ingest`/`parsers` packages are never imported by `query`; `query-api` serves UI queries and commands and never parses reports; `ingest-gateway` never serves UI data; only `operator` imports `controller-runtime`.
- Helm installs one Deployment, or two with `workers.enabled` (D243). There is no `mode`.
- State lives in Postgres and object storage, so switching modes requires no data migration.

## Consequences
- One artifact to build, sign, scan, mirror and support.
- Workers scale and are restricted apart from the servers.
- Slightly larger image than per-service builds; acceptable (static Go binary, distroless).
