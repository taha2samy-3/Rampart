# 57. Plan: what the server does and the UI does not show or control

Status: planned 2026-12-25, finished 2026-12-30. The gate that passed when it could not read a run is D265. The four pull requests are D266, D267, D268 and D277.

How the list was made: every route of `openapi.json`, every table and every notification kind was compared with the web app, after the Jobs page (D261).

| # | Gap | Today | Pull request |
|---|---|---|---|
| 1 | CI gate verdicts | `POST /api/v1/gate` answers the pipeline and keeps nothing. `ingest_run_result.gate_policy` is stored and not shown | 1 |
| 2 | Acting on a job | The Jobs page only shows | 2 |
| 3 | A scheduled task that keeps failing | Seen only by opening the page | 2 |
| 4 | Why a notification was not sent | Only in the server's log | 2 |
| 5 | A scanner that stopped sending | The application page calls the scan old. Nobody is told | 2 |
| 6 | Open sessions | No route lists or ends them | 3 |
| 7 | API tokens | `rampart login` makes one for 30 days. No route lists or revokes them, and `api_token.last_used_at` is never written | 3 |
| 8 | VEX import | CLI and API only | 4 |

## Pull request 1: CI gate verdicts (done, D266)

Built as planned, with a fifth outcome, `not_read`, for what D265 refuses.

**A defect to fix first (done, D265).** `gateRun` in `internal/query/gate.go` ignores an error of `ListRunResults`. The run then counts as one with nothing new, so the gate can pass while its findings could not be read. It must fail closed (D26). The error text of the database is also sent to the caller; it belongs in the log.

**Server**
- Table `gate_verdict` (tenant RLS): source, commit, image digest, branch, applications, runs, what was expected, `fail_on`, outcome, counts, reasons, and the blocking findings. The list of findings is bounded, and the full count is kept beside it.
- Outcomes: `passed`, `blocked`, `run_failed`, `timed_out`. An answer that only says "still waiting" is not a verdict and is not kept.
- The same build asked again with the same result updates the time of the row. A different result is a new row, so a build that was refused and then passed shows both.
- A verdict that cannot be stored does not change the answer to the pipeline. It is logged.
- `GET /api/v1/gate-verdicts`, filtered by application and outcome, with pages. An ingest token cannot read it (D80).
- Housekeeping deletes verdicts after 90 days, as it does for held closes.
- Findings in the answer get their title, which is declared today and always empty.

**Web**
- A Builds tab on the application, and a CI gate tab on the Ingestion page for all applications.
- A refused build says why in words, and links to its runs and to the policy that refused it.

**Tests**: each outcome; the read failure that must refuse; a build asked twice; two tenants; the ingest token refused; the limit of the list; the browser on a desktop and a phone.

## Pull request 2: jobs, control and alerts (done, D267)

Built as planned, with a sixth reason, `not_allowed`, for an address that Rampart may not call.

**Server**
- `POST /api/v1/jobs/{id}/retry` for a job that ended in failure. Only the caller's tenant and only the three job kinds of the Jobs page. An analysis goes through its claim, so it cannot run twice.
- `POST /api/v1/schedule/{id}/run`. A scheduled task works for every tenant in one run, so the request is recorded in the database, the replica that holds the lock takes it, and there are at least five minutes between two requests.
- Both need the administrator role and are written to the audit log.
- The reason of a failed notification is stored as a class (refused, not reachable, timed out, wrong credentials, other). The text of the error can hold an address or a secret, so it stays in the log.
- Notification kinds `task_failing` (three failures in a row, once) and `task_recovered`.
- Notification kind `source_silent`: a tool that reported on an application and stopped. How long is allowed is set in a resource, not in code, and there is no notice when it is not set.

**Decided while building**: `ScanSource` holds the allowed silence, in `ingestionPolicy.maxSilenceDays`. A `ClusterScanSource` takes the same policy.

**Tests**: roles, another tenant's job, a job that runs or already succeeded, the five minutes, two replicas, one notice for a series of failures, no secret in the reason.

## Pull request 3: sessions and tokens (done, D268)

**Server**
- A member lists and ends their own sessions and tokens. An administrator does so for everyone in the tenant.
- The list never holds a token or its hash: only the name, the role, and the times. The stored prefix is one of the hash, so it is not sent.
- `last_used_at` of a token is written at most once in a few minutes, so that a busy pipeline does not write on every request.
- The current session is marked. The screen offers no End for it: that is the sign-out of the top bar.
- Every ending is in the audit log.

**Not planned**: the address and the browser of a session. They are personal data that Rampart does not store today, and storing them is the owner's decision.

**Tests**: a member cannot see or end another's; an ended token is refused at the next request; tokens of CI federation; two tenants.

## Pull request 4: VEX import from the application (done, D277)

Built as planned. The server was not as ready as this page said: a preview could differ from the import, and an older statement could win over a newer one. D277 has the details.

- An Import VEX button beside the downloads, for those who may triage.
- The first step shows what would change: applied, unmatched and rejected statements, with the reason. The second step applies it.
- Limits and refusals (16 MiB, not a VEX document) are said in words.

**Tests**: preview changes nothing, apply, a file that is not VEX, a file that is too large, a member without the right.

## The same for each

- The decision and its reason go in [docs/16](16-implementation-decisions.md). The routes, tables and screens go in docs/11, 12 and 13, which CI checks (D262).
- Policies stay YAML resources. Nothing here edits one from the UI.
- These routes show the whole tenant to every member, as all others do now. The read restriction for each application has to include them.
