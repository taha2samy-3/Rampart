# 61. The review of the whole code, and what came of it

At the end of December 2026 and on 1 January 2027 the whole code of Rampart was reviewed, not only what a pull request changes. This is the record of that work. The other documents describe how Rampart works; this one says what was found, what was corrected, and what is left.

The corrections are in [#137](https://github.com/taha2samy-3/Rampart/pull/137), made for version 0.6.0. The reason for each decision is in [16](16-implementation-decisions.md), D294, which comes with #137.

## 1. How it was done

A review tool (Qodo) reads only what a pull request changes. So the code was cut into 43 parts, and each part was opened as a pull request that adds it to an empty branch. CI did not run for them. They were never meant to be merged, and all 43 are closed.

| Part of the code | Pull requests |
|---|---|
| Sign-in, sessions, tokens, SCIM | #94, #95 |
| The API | #96, #98, #99, #100 |
| The database | #97, #101 to #104 |
| Reading reports | #105 to #107 |
| Tickets | #108, #109 |
| The operator | #110 to #112 |
| Matching packages, feeds, registries | #113 to #115 |
| The domain types and their rules | #116 to #118 |
| Policies, scoring, reports | #119 to #122 |
| The web application | #123 to #131 |
| Helm chart, CRDs, Compose, CI | #132 to #134 |
| Scripts and tools | #135, #136 |

By the count in the description of #137, the review named 613 things.

| Critical | High | Medium | Low |
|---|---|---|---|
| 0 | 58 | 346 | 209 |

All corrections went into one pull request. It was then reviewed again after each push, and read once more in full by hand, until no finding was open.

## 2. What was corrected

The main points. The full list is in the description of #137.

**Who may do what**

- The approval of an e-mail domain is bound to what the provider trusts. A tenant could have a domain approved and then point its provider at another issuer.
- A tenant's own sign-in provider reaches public addresses only.
- A token that is bound to one scan source cannot ask the gate about another.
- Requests with unknown credentials do not use up the limit of the people behind the same address.

**Secrets and deleted data**

- Secrets in a scanner's report are removed from more places, also from what is already stored (migration 120).
- A deleted report is deleted in every version that the object store keeps. Its delete markers go last, so a failure halfway does not bring it back.
- What a parser says about a record it cannot read is replaced by a sentence of Rampart.

**Right answers**

- The gate does not pass a build when records could not be read, and an older run does not answer for a newer one.
- A policy that changes while findings are scored no longer leaves old scores and due dates.
- An advisory that comes late with an older date is no longer missed.
- A warning about a deadline is marked as given only together with its message.
- The links of the compliance page list exactly the findings that were counted.

**Staying up**

- The table of limits never gave room back: after 20,000 callers a new one was refused until the next restart.
- A parser's runtime is closed after the module has ended. Closing it first freed memory that was still in use.
- A restart of the bundled database waited 180 seconds for connections that never end.

**The chart**

- The bundled object store has a NetworkPolicy, and its internal ports are closed.
- `/metrics` and the health pages have a Service of their own, which is never exposed with the application.
- A chart is published only when its image exists, and never over an older one.

## 3. What was wrong in the corrections

A correction can bring a fault of its own. These were found by CI, by the repeated review or by reading, and corrected before the merge.

| What happened | How it was found | What was done |
|---|---|---|
| A file that the parser repositories hold a copy of was changed only here. | CI compares the copies | The file is as it was, and the new codes live elsewhere. |
| A test counted one of its own findings wrong: the first one it makes is already fixed. | PostgreSQL tests | It makes one more. The code was right. |
| The limit of an address was counted before the caller was known, so bad requests could stop good ones. | The repeated review | The caller is looked up first. |
| The new PostgreSQL image restarts the database in the upgrade, and the server was restarted five or six times meanwhile. | The upgrade drill | The database no longer waits before it stops. The drill waits for it, and then nothing may restart. |
| The new NetworkPolicy stopped a restore into another namespace. | The restore drill | The [runbook](runbooks/disaster-recovery.md) says which value to set. |
| `tls.caSecretRef` and `auth.secretRef` were taken out of the CRDs, so they were dropped without a word. | Reading | They are back, and refused with the reason. |

## 4. How it is checked

- Each correction of the repeated review has a test. For those of the last round, the correction was taken out to see that the test fails. This was not done for the ones that need a database.
- CI runs the unit tests with the race detector, the tests on PostgreSQL, the operator against a real API server, the web application, the chart, and on throwaway clusters: installing, upgrading from 0.5.0 and going back, backup and restore, three replicas, and scaling.

## 5. What an upgrade needs

Version 0.6.0 is stricter than 0.5.0. Fifteen points are under "Before the upgrade" in [16](16-implementation-decisions.md), D294. These stop something when they are missed:

1. Apply the CRDs of the version first.
2. Approve the e-mail domains of tenants once more: `rampart admin approve-domain --list --tenant <slug>`.
3. Give the server a direct way to sign-in providers and feeds. They no longer go through `HTTPS_PROXY`.
4. An external analyzer with an `endpoint` that speaks plain gRPC needs `tls.insecure: true`.
5. With an object store of your own, allow `s3:ListBucketVersions` and `s3:DeleteObjectVersion`.

## 6. What is left

Seen in the review, and left for later with a reason in the description of #137:

- The budget of tickets is counted in each replica, not in the database.
- `v1beta1` of the CRDs is not made narrower, since objects that are stored today could become invalid. The server checks these limits instead.
- Old weak fingerprints and old keys of workloads are not rewritten.
- The audit of retention is not in the same transaction as the deletion.

Smaller points that were seen while reading:

- The parsers do not write their reason codes yet, so a record they cannot read says "unreadable record reported by parser".
- Some texts of the web application are written in the code and not in the file of texts.
- `rampart logout` keeps the credentials when the server cannot be reached.

Not tried for real: Jira Cloud, GitHub Enterprise Server, signing in to GitHub as a GitHub App, and this version on a company's cluster.
