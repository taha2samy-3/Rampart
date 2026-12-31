# 58. Plan: tickets that follow the finding, on any platform

Status: planned 2026-12-31. Built: parts 1 and 2 of section 11 (D281, D287), and of parts 3 and 4 what section 11 lists (D282), with containers for GitHub and Jira in repositories of their own (D283). The rest is not. It replaces the "done" of ticketing in [docs/55](55-remaining-to-v1.md): the contract, the containers and the page of [docs/49](49-containerized-ticketing-architecture.md) were there, but a ticket was only opened. Nothing happened to it afterwards.

## 1. What was wrong before

All nine are corrected: 1 to 8 by D281, D282 and D287, 9 in the new container. Read in the code, and run against a Jira made from Atlassian's documentation, with the container that was in `examples/jira-tracker` then (D288). No real Jira account was used.

| # | Fault | Where |
|---|---|---|
| 1 | A fixed finding does not close its ticket. `CloseTicketsForFinding` is called only for a ticket that is not opened yet | `internal/connectors/tickets.go` |
| 2 | A finding that comes back gets no ticket, and the old one stays closed | `ReserveAction` keeps one row for ever |
| 3 | Nothing comes back from the platform. There is no route `/hooks/externalTracker/{id}`, a `TicketTracker` has no address to call, `PollStates` is never called | `internal/targets/runner.go`, `internal/store/connector.go` |
| 4 | One refused token fails every waiting ticket for good. Each has to be sent again by hand | `giveUpOrRetryTicket` |
| 5 | A title of more than 255 letters, or of two lines, never gets a ticket | no limit in the contract |
| 6 | `ticketing.minBand` is read by nobody. Only critical findings get a ticket | `workflow.RequestTicket` |
| 7 | The owner and the team of the finding are not sent | `IssuePayload` |
| 8 | The page of a finding does not show its ticket, and the alert for waiting tickets can never fire: nobody writes its metric | `web/src/routes/findings`, `internal/telemetry/metrics.go` |
| 9 | The Jira container reads `X-Hub-Signature-256` where Jira sends `X-Hub-Signature`, gives the status as the resolution, and calls `/rest/api/3`, which Data Center does not have | `examples/jira-tracker/server.go` |

## 2. The idea: compare, do not remember events

Today Rampart acts once, when something happens. A lost answer or a call that fails is lost for good.

The new loop asks two questions about each ticket, again and again: **what should it be**, and **what is it**. When the two differ, it does the one thing that makes them equal. A webhook only says "read this ticket again". So a platform without webhooks works too, only slower, and a lost or repeated call does no harm.

```
finding ──> should the ticket be open? ──┐
                                         ├─ differ ──> open, close, reopen, or ask a person
platform ─> is it open? (read back) ─────┘
```

Rampart knows three things about a ticket: open or done, why it is done (`fixed`, `wont_do`, `false_positive`, `not_affected`, `duplicate`, `other`), and who has it. The names of statuses, workflows and accounts stay in the container.

## 3. Who decides what

| Finding in Rampart | Ticket | What happens |
|---|---|---|
| open, in the band of the policy | none | Opened, with the owner when the platform knows them |
| fixed, accepted or not affected | open | A comment, then closed. A ticket of several findings waits for the last one |
| came back, or its acceptance ended | done, by Rampart | Reopened. Where the platform cannot, a new ticket that names the old one |
| open | done, by a person: fixed | Nothing until the next complete scan. Still there: reopened with a comment. After two times Rampart stops and tells the team |
| open | done, by a person: "won't do" | An acceptance is requested. It follows the tenant's approval. A ticket never decides (D27) |
| open | done, by a person: "false positive" | A person is asked to look |
| any | deleted | Said on the finding and on the Ticketing page. Not made again by itself |

A finding is fixed when a scan no longer sees it, not when somebody drags a card. DefectDojo takes the word of the ticket and marks the finding mitigated; here D27 stands.

## 4. When a call fails

| Answer | It belongs to | What happens |
|---|---|---|
| 401, 403, project not found | the tracker | The tracker is paused and one notification says why. The tickets wait and lose no attempt. It is tried again by itself, and at once when the secret changes |
| 429, 5xx, no answer | the moment | Tried again later, after `Retry-After` when it is given. Before a second try the ticket is looked up by its label |
| 400, 422 | this ticket | Given up, with the text of the platform on the page. The title is cut to one line of the length the container states, so this gets rare |

How it is told apart, as built: the status code alone does not say whose fault a failure is, because a platform can answer 401, 404 or 500 for one ticket as for all. So the tracker is asked once more, with its check, or with a look-up where it has none. When that works, the ticket is to blame. Two answers need no question: 400 and 422 are about the ticket, and a container may say `scope`.

A token can be good for reading and not for opening tickets. Then the check passes and every ticket is refused. Such a tracker stays paused until a ticket is really opened, whatever its check says.

## 5. How any platform is connected

| Way | For | What it takes |
|---|---|---|
| A container that speaks `TrackerService` (gRPC) | Jira, GitHub, GitLab, Azure DevOps, and what needs logic | One container per platform |
| An `IntegrationPackage` of kind `tracker` (D189) | An in-house tool with a plain REST API | YAML only, no code |

Both give the same operations. A container says in `GetMetadata` which ones it has, and Rampart asks for no other:

| Operation | Needed | Without it |
|---|---|---|
| create, find by label | yes | |
| read the state of tickets | for everything after opening | The ticket is opened and closed, and the page says that changes there are not seen |
| close | no | A comment says that the finding is fixed |
| reopen | no | A new ticket |
| assign by e-mail | no | A ticket without a person |
| webhook | no | Read every ten minutes |

Changes to the contract only add: `assignee_email`, `team`, `destination` and `due_date` on the issue; `Reopen`, `FindTicket` and `Assign`; `category`, `reason` and `assignee_email` in the state; `max_title` and the operations in the metadata; the answer of create says whether the person was found. A container of today keeps working. The secrets of the tenant are sent with a webhook too, because a container has to read the ticket.

**The person.** Rampart sends an e-mail and the container finds the account (agreed 2026-12-25). It assigns only when it is certain.

| Platform | By e-mail |
|---|---|
| Jira Cloud | Search with the whole address. The address is hidden by default, and then the whole address is what still finds it. Needs "Browse users and groups" |
| Jira Data Center | `/rest/api/2/user/search?username=`, which also matches the address |
| GitLab | The public address only. All addresses with an administrator's token |
| GitHub | The public address only, so few people |
| Azure DevOps | `identities?searchFilter=General&filterValue=` |
| Linear | A filter on the user's address |

One answer with the same address, or exactly one account whose address is hidden and whose name holds no `@`: assigned. Anything else: no person, and the ticket says who the owner is. Where addresses differ, the mapping of section 6 names the account.

## 6. The container describes its screen, Rampart draws it

The owner's idea of 2026-12-31: a container that is connected brings its own screen into Rampart, everything about the platform is done from there, and only Rampart writes to the database.

**The container sends a description, not a page.** Its own HTML or JavaScript inside Rampart would run with the session of whoever looks at it, and would look like another product. Airbyte does it with a description: a connector answers `spec` with a JSON Schema and the UI draws the form, and `check` tests it. Grafana runs the code of plugins and built a sandbox to keep it apart; that sandbox is deprecated and will be removed in 13.4. Rampart draws forms from a schema already (D190).

| The container answers | Rampart draws |
|---|---|
| `Describe`: the settings as a JSON Schema, the kinds of mapping, the actions | The tabs, forms, tables and buttons of this platform |
| `Lookup(kind, search)`: projects, issue types, fields, statuses, priorities, people, groups | Lists to choose from, live from the platform, so nobody types a key |
| `Preview(finding)`: the ticket as it would be made | "This is what Jira would get", before anything is switched on |
| `Show(page)`: texts, facts and tables that only this platform has | A tab of its own |
| `Act(page, action, row, values)`: an action that only this platform has | A button with a small form |

### The mappings

| From Rampart | To the platform | When nothing is chosen |
|---|---|---|
| person (e-mail) | account | Searched by e-mail, taken only when certain |
| team | project, group or component | The project of the application |
| application | project | The default project |
| severity | priority | The platform's own default |
| reason a ticket is done | statuses and resolutions of the platform | By the category: to do, in progress, done |
| field of the finding | field of the ticket | Not sent |

The screen suggests what it finds itself and marks the rest "not mapped". A person confirms or corrects.

### The operations

| For the tracker | For a ticket | For a person who sets it up |
|---|---|---|
| check, pause, resume | create, comment, close, reopen, assign | try with a test ticket, which is closed again |
| read the states now | link one that exists, unlink | preview |
| tell what it can do | read again, open on the platform | see the last calls and their answers |

### Who keeps what

| What | Where | Why |
|---|---|---|
| The address of the platform, the secrets, which findings get a ticket | The `TicketTracker` resource | As everywhere in Rampart. A token never goes through the browser |
| The mappings | The resource, or the screen into Rampart's database (`tracker_mapping`). What the resource names is shown locked | As with the team of an application (D264) |
| What a ticket should be and was seen as | Rampart's database | |
| Nothing | The container | It can be replaced or run twice |

This changes one thing agreed on 2026-12-25: a list of account names can now be in Rampart's database. Rampart stores it for the container and does not read a meaning into it. The value is what the container gave in `Lookup`.

Rights: changing a mapping and pausing need `integrations.manage`; closing, linking and assigning need the right to decide on the finding. Every change is in the audit log. What a container sends is shown as text, never as HTML, and its links only when they are `https`.

```yaml
spec:
  trackerRef: {scope: cluster, name: jira}
  credentialsSecretRef: {name: jira-token}
  ticketing:
    onCritical: true
    minBand: high              # read from now on
    maxPerHour: 50
    assignOwner: true          # new
    reopenAfterScan: true      # new
  mappings:                    # new, and optional: the screen can hold them
    teams: {payments: PAY}
    people: {omar@example.com: 5b10ac8d82e05b22cc7d4ef5}
  config:
    url: https://example.atlassian.net
```

The Ticketing page also says for each tracker whether it works, is paused and why, or was never checked; the address for the webhook; when it was last read. For each ticket: what it should be, what it is, who has it and what comes next.

## 7. The simulation

A model of the loop of section 2 and of today's code, on six kinds of platform, with 400 random runs each of 12 findings. In every run tokens end, the platform goes down, 5 % of the calls fail, 5 % of the created tickets lose their answer, 30 % of the webhooks are lost, and people close and reopen tickets by hand. At the end everything works again for a while, and then finding and ticket are compared.

| Of 4800 findings | Today | Planned |
|---|---|---|
| Finding closed, ticket still open | 1684 | 0 |
| Finding open, no open ticket, nobody told | 764 | 0 |
| Two open tickets | 0 | 0 |

The figures are of the platforms that can reopen. For one that can neither reopen nor call back they are 804 and 1130 today, and 0 planned.

Each rule was taken out once, to see that the simulation notices. Without reading back: 601 and 191 wrong. Without the pause of a refused token: 1662 and 711. Without the look-up by label: 34 findings with two tickets. The first version of the plan itself was wrong for 4 findings: the answer of a create was lost, the finding was fixed before the second try, and the ticket stayed open. The look-up now happens in that case too.

The real code runs in the same way now (`internal/connectors/ticketsim`): 500 random runs on each of four kinds of platform in the unit tests, and two on each with the queries of PostgreSQL in CI. It found three faults in the first version of the code. A tracker without a check gave every ticket up on a refused token. A replacement whose answer was lost stayed open when its finding was fixed in between. A reservation was dropped when the look-up for it failed. All three are fixed.

It is a model. It shows that the rules hold together, not that a platform behaves as its documentation says.

## 8. The screens

```
Ticketing
┌ Platforms ─────────────────────────────────────────────────────────────┐
│ Jira        working       read 2 min ago   41 open  3 waiting   [Open] │
│ GitHub      paused        the token was refused            [Try again] │
│ + Connect a platform                                                   │
└────────────────────────────────────────────────────────────────────────┘

Jira                                          [Check now] [Pause] [Read now]
 Overview │ Mapping │ Tickets │ Try it │ Calls │ Resource
┌ Mapping ───────────────────────────────────────────────────────────────┐
│ Teams     payments      → PAY  Payments          from the resource, locked │
│           identity      → choose a project ▾                 not mapped │
│ People    omar@…        → Omar A.                found by e-mail        │
│           sara@…        → choose a person ▾      two accounts match     │
│ Severity  critical      → Highest ▾              suggested              │
│ Done      Won't Do      → an acceptance is asked for ▾                  │
└────────────────────────────────────────────────────────────────────────┘

A finding, right column
┌ Ticket ────────────────────────────────────────┐
│ PAY-214   In progress   Omar A.                │
│ Seen 2 min ago. It closes when a scan no longer │
│ reports this finding.                          │
│ [Comment] [Assign] [Unlink]                    │
└────────────────────────────────────────────────┘
```

| Screen | Shows | Does |
|---|---|---|
| Platforms | State, reason, last read, open and waiting tickets | Connect, check, pause, resume |
| Platform, overview | What it can and cannot do, webhook address and when it was last called, end of the token when the platform tells it | Check, read now |
| Mapping | The six mappings, where each value comes from, what is missing | Choose, take the suggestion, clear |
| Tickets | Wanted, seen, person, next step, error. Filters: waiting, failed, disagree, no person | Try again, close, reopen, unlink, also for many |
| Try it | The ticket of a chosen finding as it would be; how many tickets the policy would open now | Send a test ticket |
| Calls | The last calls: operation, answer, time taken. No secrets and no text of findings | |
| Finding, group, attestation | Its tickets | Open one, link one, comment, assign |
| Findings list | A column and the filters `ticket:none`, `ticket:open`, `ticket:failed` | Open tickets for the selection |
| Application, overview | Open tickets, and findings of the policy without one | |

A picture of every screen is shown to the owner before it is built, for desktop, dark and phone.

## 9. Everything it has to handle

**Must** is needed before ticketing is called finished. **Soon** comes right after. **Later** waits for somebody to ask.

### Opening

| | Case | Answer |
|---|---|---|
| Must | The policy is switched on with 1500 open findings | Nothing is opened for what was there before, unless a person asks for it. The screen says how many that would be |
| Must | `minBand` is lowered | The same: from now on |
| Must | A person wants a ticket for a finding the policy leaves out | A button |
| Must | The ticket exists already | Link it by its key. The container checks that it is there |
| Must | Two servers or two passes at once | One lease per tracker, and the label is looked up before a second try |
| Must | A public repository on GitHub or GitLab | The container says that the project is public. Rampart sends nothing until `allowPublic: true` is set: a ticket would publish the weakness |
| Must | A found secret | The value is never in a ticket, only where it is |
| Must | A platform asks for a field we do not know | The container names it, and the screen asks for its value in the mapping |
| Soon | Ten findings that one upgrade fixes | `groupBy: package` or `vulnerability`: one ticket, with a list that stays current |
| Soon | The text of the ticket | A template in the resource, with the preview beside it |
| Soon | `content: link` | Only the title and the link go out, for companies whose tracker is read by many |

### Living

| | Case | Answer |
|---|---|---|
| Must | The severity, the due date or the owner changes | The ticket is updated, once per pass, and only the fields Rampart wrote and nobody changed since |
| Must | The ticket moved to another project, so its key changed | Found by the platform's own id, which is kept beside the key |
| Must | Merged findings, or a finding moved to another application | The ticket goes along |
| Must | A finding is deleted by the retention | Its ticket is closed first |
| Must | The person left the company | The ticket stays. The screen shows it as without a person |
| Soon | The due date has passed | One comment, and the priority of the mapping |
| Later | Comments of both sides | Not copied (section 12) |

### Closing

| | Case | Answer |
|---|---|---|
| Must | A scan was half, or failed | Closes nothing. The rule is that of the findings (D13) |
| Must | Very many findings close at once | Held like the findings themselves (D22): the tickets wait for the same person |
| Must | The way to "done" asks for a field, for example a resolution | The container reads which, fills in what the mapping has, else it says what is missing |
| Must | There is no direct way to "done" | The container says so. Rampart comments and shows it as "close it there" |
| Must | A person and Rampart act at the same moment | The next reading shows the truth, and the rules of section 3 decide |

### Running

| | Case | Answer |
|---|---|---|
| Must | The first start after the upgrade | Old tickets of fixed findings would all be closed at once. Rampart shows the number and waits for a person to say yes. New ones follow the loop from the start |
| Must | The platform is down for a day | The tickets wait. One notification at the start, one when it is over |
| Must | The limits of the platform | `maxPerHour` counts opened tickets; all calls together keep to the pace the container asks for, and to `Retry-After` |
| Must | The webhook stopped | Seen because readings find changes nobody called about. Said on the screen |
| Must | A webhook with a wrong signature, or a flood of them | Refused before anything is read. One reading per ticket and minute at most |
| Must | The container is older or newer than Rampart | It says its operations. What is missing is left out, what is unknown is ignored |
| Must | The tracker is deleted, or changed for another | Its tickets are kept and no longer followed. The screen asks whether to start anew on the other |
| Must | Metrics and the alert | `rampart_ticket_outbox_depth` and the age of the oldest are written; today nobody writes them, so the alert can never fire |
| Must | Who did it | Each action is on the timeline of the finding, and those of people in the audit log |
| Soon | Import of a mapping | From a CSV file: e-mail, account |
| Later | Two trackers for one tenant | By team or application |

### Safety

- The container never gets a session, a cookie or another tenant's secret. It gets the secrets of one tenant with one call, over TLS.
- `Lookup` and `Act` pass through Rampart: the right is checked, the call is limited and has a deadline.
- Names, texts and links of the container are shown as text. A link is `https` and belongs to the platform's own address.
- The text of a finding comes from a scanner, and a scanner reads code that anybody can write. In a ticket it is quoted, so that it cannot name people (`@everyone`), run a command of a bot or load a picture.
- A tenant's own container can only be a Service in the tenant's own namespace (D152).

## 10. What is built

### Contract, additions only

| Message | New |
|---|---|
| `GetMetadata` | `operations`, `max_title`, `calls_per_minute`, `description` of the screen: settings, mappings, actions |
| `Check` | Problem in words, what to do about it, end of the token, `public` |
| `Lookup` | `kind`, `search`, `parent` to `items {id, name, hint, exact}` |
| `Preview` | The issue to title, body, fields, person and the reason when there is none |
| `CreateIssue` | `owner_email`, `team` and `mapped` (built); `due_date`; answers `platform_id`, `assigned`, `assign_note` |
| `UpdateIssue`, `Reopen`, `Assign` | New |
| `Close` | `reason` as one of the six; answers `not_possible` with the reason |
| `PollStates` | By key or `platform_id`: `category` (todo, doing, done), `reason`, `changed_by_us`, `assignee_name`, `missing`, `updated_at` |
| `ParseWebhook` | Gets the secrets; answers only which tickets to read |
| `Show`, `Act` | A page of the container's own and its buttons (built) |

### Tables

| Table | Holds |
|---|---|
| `ticket` | New: `platform_id`, `wanted`, `seen`, `seen_reason`, `seen_at`, `assignee`, `next_at`, `attempts`, `error`, `reopened`, `missing` |
| `tracker_state` | One row per tracker: paused and why, last check, last reading, last webhook, what it can do |
| `tracker_mapping` | Tracker, kind, value here, value there with its name, who chose it and when |
| `tracker_call` | The last calls, for seven days |

All with row level security, and each migration only adds (D124).

### Routes

`GET /trackers/{name}`, `POST …/check`, `…/pause`, `…/resume`, `…/read`, `GET …/lookup`, `POST …/preview`, `…/test-ticket`, `GET` and `PUT …/mappings`, `GET …/calls`; `POST /tickets`, `POST /tickets/{id}/close`, `/reopen`, `/assign`, `/comment`, `/link`, `/unlink`, `/retry`; `POST /hooks/tracker/{id}`. The assistant reads tickets and mappings, and writes with a grant that may write. Events go through the live stream.

### Rights

| Who | May |
|---|---|
| Everybody who sees the finding | See its ticket |
| Who may decide on the finding | Open, link, comment, assign, close, reopen |
| `integrations.manage` | Check, pause, mapping, test ticket, calls |

When reading is limited to a member's own applications, the tickets follow the finding.

## 11. Order of work

The owner asked for the screen first, so 3 and 4 are built before 2. What of them is built is in D282 of [16](16-implementation-decisions.md):

| Built | Left, and where |
|---|---|
| `Describe`, `Lookup`, `Preview`, the table `tracker_mapping`, the owner and the team in the issue, `Show` and `Act` for pages that only one container has | Buttons of a container on a finding or a ticket, with 5 |
| Mapping of people, teams, applications and severities | Reasons a ticket is done: the container translates them, by its own settings (D287). Choosing them on the screen, with 5. Fields of the finding, with 5 |
| The page of one tracker with Mapping and Try it, for Jira | Tickets and Calls, with 5. An overview, with 6. The webhook is on the page of connections (D287). The table of platforms, with 6 |
| The guide for writers ([59](59-tracker-container-guide.md)), and the GitHub container with its screen, in [its own repository](https://github.com/Rampart-Aspm/github-tracker), tried on the real GitHub (D283) | A test that any container can run, with 6 |

| Pull request | Holds | Done when |
|---|---|---|
| 1. The loop (built, D281) | Close, reopen, several findings, pause, title, `minBand`, the held first start, metrics | The random runs of section 7 pass against the real code and PostgreSQL in CI |
| 2. The way back (built, D287) | Readings, webhook, the rules for people, Jira Cloud and Data Center, GitHub | A ticket closed on the platform reaches the finding, by webhook and without one |
| 3. The contract of the screen | `Describe`, `Lookup`, `Preview`, `Act`, `tracker_mapping`, owner and team | Every case of the person and every mapping has a test |
| 4. The screens | Section 8, after the pictures are agreed | Jira is set up without a key typed. Browser tests, dark, phone, keyboard |
| 5. Tickets where people work (built, D291 and D292) | Finding, list, group, application: open, link, comment, assign, for many too | The same operations work from the finding, the list and the API |
| 6. Any platform (the test is built, D293) | A test any container can run. The YAML package gets the same operations. A GitLab container was planned and is dropped: Jira and GitHub are the two that are kept | Both containers pass the same test in their CI |
| 7. Real accounts | A free Jira Cloud site, and Rampart itself with a GitHub repository | What differs from the documentation is corrected |

"Soon" comes after 5, `groupBy` first. Each pull request is useful alone, brings its tests and its decision in docs/16, and is merged only after the owner's word. Ticketing is called finished after 7.

### Tests

| Kind | What |
|---|---|
| Rules | The table of section 3 as a table of tests, and random runs that must always end equal |
| Faults | Each answer of section 4, a lost answer, a token that ends in the middle, two servers |
| Platforms | A stand-in for each, made from its documentation: hidden addresses, required fields, moved tickets, limits |
| Containers | One test for all, which also runs against somebody else's container |
| Safety | Wrong signature, another tenant's ticket, HTML and `@everyone` in a title, a public repository, a secret in a finding |
| Upgrade | From the last release with old tickets: nothing closes without a yes |
| Screens | Rights, empty, loading, failed, not possible, phone, dark |

## 12. Left out

- One tenant with two trackers at once. The loop closes a ticket on the tracker that opened it, so nothing stands in the way later.
- Copying comments between the two sides.
- From an account to an e-mail on Jira Cloud. Atlassian hides the address; it takes an organization administrator's key or an approved app. Until then a new assignee on Jira is shown by name and does not change the owner.
- Changing a workflow, a project or a field on the platform. Rampart works with what is there.
- ServiceNow was not looked at.

## Sources

Atlassian REST v3 and Data Center 11 descriptions, profile visibility and webhooks pages; GitLab users and webhooks pages; GitHub search and assignees pages; Airbyte protocol and connector specification; Grafana frontend sandbox; Azure DevOps identities; Linear's schema; `dojo/jira/helper.py` and `dojo/jira/views.py` of DefectDojo (status category as the sign of a closed ticket, fields a transition asks for). Read 2026-12-31.
