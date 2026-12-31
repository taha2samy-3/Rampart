# 59. How to write a tracker container: the whole API and what it can do

This is for whoever writes a container that connects Rampart to a ticket platform, and for whoever wants to know what such a container can do. It describes what is built. The reasons are in
D281, D282 and D287 of [16](16-implementation-decisions.md), the plan for the rest in [58](58-plan-ticketing.md), and the older design in [49](49-containerized-ticketing-architecture.md).

The contract is one file: [`pkg/api/tracker/v1/tracker.proto`](../pkg/api/tracker/v1/tracker.proto). When this guide and that file disagree, the file is right.

| Container | Where | What it shows |
|---|---|---|
| GitHub | [Rampart-Aspm/github-tracker](https://github.com/Rampart-Aspm/github-tracker) | A complete one, in a repository of its own, with an image, a chart and a test on the real GitHub. **Copy this one.** |
| Jira, Cloud and Data Center | [Rampart-Aspm/jira-tracker](https://github.com/Rampart-Aspm/jira-tracker) | Two kinds of one platform in one container, and a test on a real Jira Data Center that its CI starts |
| In memory | `examples/external-tracker` | The smallest one that works, without a screen. It takes one token only, `example-token`, which its `k8s-manifest.yaml` holds |

## 1. Who does what

| | Rampart | The container |
|---|---|---|
| The database | Reads and writes it, alone | Has no access. It stores nothing |
| When a ticket is opened, closed, opened again | Decides | Does it when it is told |
| Trying again, limits per hour, waiting | Does all of it | Says what went wrong, and how long the platform wants to be left alone |
| Who may do what, and the audit log | Checks and writes | Knows nothing about the user |
| The platform: its addresses, fields, errors, accounts | Knows nothing | Knows all of it |
| The screen | Draws it | Describes it, as data and never as HTML |

A container is called with everything it needs in each call: the settings, the secrets, and the ticket. So one container serves many tenants, and more than one copy of it can run.

## 2. What a container can do

| It can | With | Without it |
|---|---|---|
| Say that it is alive, and what it is | `HealthCheck`, `GetMetadata` | It is shown as not ready |
| Say whether the settings and the token are right | `Check` | Rampart looks for a ticket that does not exist instead |
| Open a ticket | `CreateIssue` | It is no tracker |
| Find a ticket again after a lost answer | `FindIssueByLabel` | A second ticket can be opened |
| Write a comment on a ticket | `Comment` | The ticket is closed or opened again without a word |
| Close a ticket | `Close` | Tickets stay open |
| Open a closed ticket again | `Reopen` | A new ticket is opened that names the old one |
| Say what has a counterpart on the platform: people, teams, applications, severities | `Describe` | It has no screen |
| List what can be chosen, live | `Lookup` | |
| Show a ticket before it is opened | `Preview` | |
| **Add pages of its own to Rampart**, with texts, facts and tables | `Show` | |
| **Add buttons of its own**, with a question or a form | `Act` | |
| Say how tickets are now, why one is closed, and who has it | `PollStates` | **Nothing comes back.** What people do on the platform is not seen, and the page says so |
| Find a ticket that somebody opened there, from what a person typed or pasted | `FindTicket` | Rampart offers no "Link a ticket". It needs `PollStates` too: Rampart links only a ticket that it knows to be open |
| Give a ticket to a person after it was opened | `Assign` | Rampart offers no "Assign" |
| Say that a ticket has changed, at once | `ParseWebhook` | It is seen at the next reading, after up to 15 minutes |

A container that does not have a call answers `UNIMPLEMENTED`. In Go, embed `UnimplementedTrackerServiceServer` and that is done for you. A container that was written before the screen keeps
working.

It **cannot** send HTML or JavaScript, read findings, change the state of a finding, or write to Rampart's database.

## 3. What comes with every call: `TargetContext`

| Field | Holds |
|---|---|
| `config_json` | `spec.config` of the `TicketTracker`, as JSON. Only the container knows what is in it. When it is empty and `defaultProject` is set, it is `{"defaultProject": …}` |
| `secrets` | `credentials` (from `credentialsSecretRef`), `webhook` (from `webhookSecretRef`), and one for each name under `spec.secrets` |
| `binding_name` | The name of the `TicketTracker` |
| `tenant_slug`, `public_url` | Which tenant asks, and the address of Rampart |
| `account_id`, `accepted_fields` | What `Check` answered, where it was kept |

Check `config_json` in every call, and answer in words for the person who wrote it: `spec.config.repository is required, as owner/name`.

Never log a secret, and never put one in an error: Rampart shows errors to people.

## 4. The calls

### `HealthCheck`, `GetMetadata`

`HealthCheck` answers `SERVING`. It must not ask the platform: it is about the container. Register the standard gRPC health service too, for the probes of Kubernetes.

`GetMetadata` gives `provider`, `display_name`, `version`, `description`, `capabilities`, `config_schema_json` (a JSON Schema of `spec.config`), `declared_secrets` and `example_yaml`. They are
shown on the Ticketing page.

Rampart also reads `capabilities` once a minute, to offer only what your container can do. **Name `find_ticket` and `poll` for "Link a ticket", and `assign` for "Assign".** Without its name an operation that you have is not offered. The
other names are shown and change nothing: `create_issue`, `find_by_label`, `comment`, `close`, `reopen`, `two_way_webhook`, `screen`, `pages`.

### `Check`

Signs in and looks whether tickets could be opened. Answer `ok: true`, or an `error`. `account_id` is the account behind the token: Rampart leaves out what this account did itself when the
platform reports it. Rampart also calls it when a ticket failed, to learn whether it is the ticket's fault or the connection's, so it must be cheap and must not be kept from an earlier answer.

### `CreateIssue`

| Field of `issue` | Holds |
|---|---|
| `title`, `description` | The title is one line. The description is a text from a scanner: treat it as untrusted |
| `severity`, `risk_score`, `risk_band` | |
| `vulnerability_id`, `notice`, `rule_id`, `scanner_family`, `location_path`, `purl` | What is known. Empty when it is not |
| `app_name`, `team`, `owner_email` | |
| `finding_url` | The page in Rampart |
| `kind` | `finding`, `group` or `attestation` |
| `occurrence_count` | |
| `project` | `ticketing.projects`, `ticketing.project` or `defaultProject` |
| `custom_fields` | Of an older `Connector` only |
| `idempotency_label` | See section 5 |
| `mapped` | What was chosen on the platform, by kind: the id that `Lookup` gave |

`mapped` has three cases:

| `mapped["person"]` | Means |
|---|---|
| is not there | Nobody decided. The container may look for the account itself, and take it **only when it is certain** |
| is there and empty | Somebody chose nobody. Assign nobody |
| has a value | Use it |

The place of a ticket is the first of: `mapped["application"]`, `mapped["team"]`, `project`, the container's own default.

Answer `ticket_id` and `ticket_url`. `ticket_id` comes back in every later call as `ticket_ref`, so it must be enough to find the ticket alone: `SEC-104`, or `owner/name#12` and not `12`.

A ticket without its assignee is better than no ticket. When the platform refuses only the assignee or the priority, leave it out and name the owner in the text.

### `Comment`, `Close`, `Reopen`

They get `ticket_ref`. `Close` has a `reason` in words. Closing a ticket that is closed already must be a success.

A comment is not only what Rampart says: a member can write one (D292), of up to 5,000 characters, and their name stands under it. When Rampart begins to follow a ticket, the comment names the
findings, and a scanner wrote their titles. Treat the whole text as text of a stranger.

### `FindTicket`

A person links a ticket that is there to a finding (D292). `text` is what they typed or pasted, `places` the projects that findings can go to, as in `FindIssueByLabel`.

| Answer | When |
|---|---|
| `found`, `ticket_id`, `ticket_url`, `title` | One ticket is certain. `ticket_id` is written exactly as `CreateIssue` writes it |
| `found: false` | There is none, or this token may not see it. Do not say which of the two |
| `found: false` with a `reason` | The person can do something about it: an address of another site, a project that this connection does not use |
| `error` | The platform did not answer, or the token ended. This is never `found: false` |

**Find only what this connection works with.** Without that check anybody who may decide on one finding can make Rampart close and comment on every ticket that the token reaches. Read the address yourself
and take the key out of it; never call the address that was pasted.

`places` holds every project that Rampart sends tickets to: those chosen on the screen, those of the ticketing policy and `defaultProject`. When `PollStates` says that the ticket was moved, Rampart asks again
with its new key, and links it only when you find that one too.

### `Assign`

| Field | |
|---|---|
| `email` | A member of Rampart. Empty: take the ticket from whoever has it |
| `account` | What was chosen for this person on the screen. It counts before the address |

The rule is that of `CreateIssue`: only an account that is certain. Answer `assigned: false` with a `reason` for anything else, and leave the ticket as it is. Some platforms answer with success and assign
nobody: look at who has it afterwards. `assignee_name` is who has it now.

### `Describe`

| Field | |
|---|---|
| `mappings` | Up to four, of kind `person`, `team`, `application`, `severity`. Another kind is left out. `title` is what it is on the platform (`Project`), `help` is one sentence, `when_empty` says what happens to a ticket when nothing is chosen. `automatic`: what `Lookup` marks as `exact` is taken without anybody choosing it |
| `place` | Where tickets go, in words |
| `preview` | `Preview` works |
| `pages` | Pages of the container's own (section 6) |

It must not ask the platform: the screen must open when the platform is down.

### `Lookup`

| Field | |
|---|---|
| `kind` | A kind of mapping, or what a field of an action names in `lookup_kind` |
| `search` | What a person typed. Empty: the first ones |
| `for_value` | The value in Rampart that a counterpart is looked for, as an e-mail address |
| `limit` | How many are wanted |

Each item has the `id` that the platform wants back, a `name`, a `hint` that tells two with one name apart, and `exact`. **`exact` means certain, not likely.** For a person, a certain account gets
tickets without anybody looking. A name that resembles an address is not certain. Set `more` when there are more than were sent.

### `Preview`

Gets the same `issue` as `CreateIssue` and opens nothing. `fields` say where each value comes from (`because`), and `notes` what a person should know. Use one function for both calls, or the
preview will one day show something else than what is sent.

### `PollStates`

This is how everything that people do on the platform reaches Rampart (D287). It is called every 15 minutes for open tickets, once a day for closed ones, and at once for a ticket that a webhook
named. Up to 60 tickets come in one call. `platform_ids` holds the platform's own id of each ticket, where an earlier answer gave one.

One answer for each ticket:

| Field | |
|---|---|
| `ticket_ref` | As it was asked for |
| `closed`, `category` | `category` is `todo`, `doing` or `done`. Without it `closed` decides |
| `reason` | Why it is done, in one of six words. See below |
| `external_status`, `resolution` | The platform's own words, for people |
| `assignee_name`, `closed_by_name` | Names that are shown. They are given no rights |
| `platform_id` | The id that stays when the ticket moves to another project |
| `current_ref`, `ticket_url` | Its key and address now, when they changed |
| `missing` | It is not there. **Only when the platform says so.** A call that fails is an error, and a token that ended must not make tickets look deleted |

| `reason` | What Rampart does while the finding is open |
|---|---|
| `fixed`, `duplicate`, `other`, or nothing | Waits for the next complete scan. When it still finds the fault, the ticket is opened again, two times at most |
| `wont_do` | Asks for an acceptance of the risk |
| `false_positive`, `not_affected` | Asks a person to look |

Be sure before you say one of the last three. A word you do not know is `other`: an acceptance that nobody meant is worse than a scan that decides. Let whoever installs the container name the words
of their own workflow in `spec.config`.

Leave a ticket out when you could not read it. When the call fails on the way, give the ones you have **and** the `error`.

### `ParseWebhook`

Gets the `headers` (names in small letters), the `body` as it came, and `webhook_secret`. Check the signature first: `verified: false` with a `reject_reason` when it is wrong, **and when there is
no secret**. The reason is shown on the Ticketing page, so say what is wrong and nothing secret.

`external_ref` is the ticket, written exactly as `ticket_id` was. Rampart reads that ticket with `PollStates` and uses nothing else of the answer. Leave it empty for a message that is about no ticket.
The other fields (`event_action`, `actor_id`, `resolution`, `comment`, `delivery_id`) are there for programs of your own.

The platform sends to `/hooks/tracker/{id}`. The whole address is on the Ticketing page, under Connections.

## 5. One ticket, once

Rampart writes down that it is about to call before it calls. When the answer is lost, it asks `FindIssueByLabel` with the same `label` before it opens another ticket.

- Keep `idempotency_label` on the ticket, where the platform finds it at once. Many platforms know a new ticket only some seconds later, their search later still, so read the newest tickets first. Rampart asks again after one minute at the soonest.
- The ticket can be in any project that was chosen. They are in `places`.
- An answer that did not come is an **error**, never `found: false`. A false "no" opens a second ticket.
- A label for each ticket fills the platform's list of labels where labels are shared, as on GitHub. A line in the text does the same job there.

The label has letters, digits and `-`, and at most 50 characters today: `rampart-f-` and 32 characters for a finding, `rampart-test-` and a UUID for a test.

## 6. A page of the container's own

This is how a container adds a feature that Rampart does not know. Neither Rampart nor its web app is changed for it.

1. `Describe` names the page: `id`, `title`, and a `help` of one sentence. It becomes a tab.
2. `Show` answers with **blocks**. A block holds a text, facts, a table, or more than one of them.
3. `Show` also names the **buttons**. One with `on_row` belongs to the rows that name it in `actions`.
4. `Act` gets the page, the button, the row and the values, and answers with one sentence and a link. The page is read again after it.

```go
func (s *server) Show(ctx context.Context, req *trackerv1.ShowRequest) (*trackerv1.ShowResponse, error) {
	return &trackerv1.ShowResponse{
		Blocks: []*trackerv1.PageBlock{{Table: &trackerv1.PageTable{
			Columns: []string{"Run", "Result"},
			Rows: []*trackerv1.PageRow{{Id: "12", Actions: []string{"rerun"}, Cells: []*trackerv1.PageCell{
				{Text: "CI #12", Link: "https://ci.example.com/12"}, {Text: "Failed", Tone: "bad"}}}},
			Empty: "Nothing has run yet.",
		}}},
		Actions: []*trackerv1.PageAction{{Id: "rerun", Title: "Run again", OnRow: true, Confirm: "Run every job again?"}},
	}, nil
}

func (s *server) Act(ctx context.Context, req *trackerv1.ActRequest) (*trackerv1.ActResponse, error) {
	if req.GetAction() != "rerun" || !s.isOurs(req.GetRow()) {
		return &trackerv1.ActResponse{Error: &trackerv1.TrackerCallError{HttpStatus: 400, Fatal: true, Message: "this run is not ours"}}, nil
	}
	return &trackerv1.ActResponse{Message: "The run starts again."}, nil
}
```

**A button** has a `title` that says what it does, a `help`, a `confirm` that is asked first, and `fields` that are a small form:

| `kind` of a field | Is | Sends |
|---|---|---|
| `text`, `long_text`, `number` | An input | The text |
| `yes_no` | A box to tick | `true` or `false` |
| `choice` | One of `choices` | Its id |
| `lookup` | Searched with `Lookup`, kind `lookup_kind` | The id that `Lookup` gave |

`required` and `value` (what stands in it at first) work for each. A cell has a `tone`: `good`, `warning`, `bad` or nothing.

**Check everything in `Act` again.** What comes from a browser may be old, or not come from your page. Touch only what belongs to Rampart: the projects in `places` and your own default, and tickets
that Rampart opened. Rampart checks who may press a button, limits the size, and writes each press to the audit log, with the names of the values and not the values.

### Limits

| | At most | What happens to more |
|---|---|---|
| Ids of pages, buttons, fields, kinds of lookup | 40: small letters, digits, `-`, `_` | It is left out |
| Pages | 8 | Cut |
| Blocks on a page, facts in a block | 20, 40 | Cut |
| Columns, rows | 10, 200 | Cut, and the page says that there are more rows |
| Buttons of a page | 20 | Cut |
| Fields of a button | 20 | The button is left out. So is one with a field that Rampart cannot draw |
| A title, help, fact or cell | 400 characters, one line | Cut |
| A text of a block | 4,000 characters, lines are kept | Cut |
| Items of a `Lookup` | 100, each id up to 320 | Cut |
| Text of a preview | 20,000 characters, 60 fields, 60 notes | Cut |
| Values sent to `Act` | 40, each 4,000 characters | Refused |
| A row's id | 320 | Refused when its button is pressed |
| A link | `http` or `https` | It is shown without the link |
| Time for a screen, a page or a button | 25 seconds, whatever `timeoutSeconds` says | An error. For a button it says that it may have been done |

## 7. Errors

Do not answer with a gRPC error for something the platform said. Answer normally, with `error` set:

| Field | |
|---|---|
| `http_status` | The platform's |
| `message` | For a person: what was refused and why. No secret, no HTML page |
| `scope` | `tracker`: every ticket would fail in the same way. `ticket`: only this one. Empty: you do not know |
| `retry_after_seconds` | How long the platform asked to wait |
| `fatal` | Trying again cannot help. It counts only when `http_status` is empty |

What Rampart does with it:

| Answer | What happens |
|---|---|
| 429, or `retry_after_seconds` | The whole tracker waits that long, at most a day. No ticket loses a try |
| `scope: tracker` | The tracker is paused, and a person is told. It is tried again after 5 minutes, then less and less often, at least every hour. No ticket loses a try. A change of the settings or the secret tries it at once |
| `scope: ticket`, 400, 422 | This ticket failed. With 400, 401, 403, 404 or 422 it is given up |
| No scope | Rampart calls `Check`. When that works, it is the ticket's fault |
| 5xx, or no answer | The ticket is tried again later, up to 8 times, the wait doubling up to 6 hours. When `Check` fails too, the tracker waits and no ticket loses a try |

Where each team or application has its own project, a project that is refused is about its own tickets: say `ticket`. A refused token is always `tracker`.

## 8. Installing one

```yaml
apiVersion: rampart.aspm.dev/v1alpha1
kind: ClusterExternalTracker          # for every tenant. ExternalTracker: for one, in its namespace
metadata:
  name: github
spec:
  protocol: grpc                      # http is refused
  service: {name: github-tracker, namespace: tools, port: 50051}
  timeoutSeconds: 30                  # at most 300
  tls: {insecure: true}               # the service speaks plain gRPC. Left out, Rampart uses TLS
---
apiVersion: rampart.aspm.dev/v1alpha1
kind: TicketTracker
metadata:
  name: tickets
  namespace: acme
spec:
  trackerRef: {scope: cluster, name: github}
  config:                             # the container's own settings
    repository: acme/security
  credentialsSecretRef: {name: github, key: token}
  secrets:                            # more secrets, by the name the container knows
    privateKey: {name: github-app, key: private-key.pem}
  ticketing:
    onCritical: true
    minBand: high
    projects: {shop: acme/shop}       # an application to a place. It counts before the screen
  mappings:                           # these count before the screen too, and are locked there
    people: {robin@example.com: robin}
    teams: {payments: acme/payments}
    severities: {critical: "severity: critical"}
```

- **TLS is the default for a tracker**, because the token goes through this connection. A service without TLS needs `insecure: true`, and should then stay inside the cluster behind a network
  policy. A private certificate authority (`caSecretRef`) and `auth.secretRef` are refused: they are not built.
- An `ExternalTracker` may name only a Service in its **own namespace**. Only a `ClusterExternalTracker` may use `endpoint`.
- Rampart reads the Secret again every minute. After a new token the tickets go on within two minutes, without a restart (D289).
- A message may have 64 MiB.

## 9. The same from outside: the REST API

The web app uses these. All of them need the permission `integrations.manage`. The full description is in the OpenAPI file that the server gives (`internal/query/openapi.json`).

| Call | Does | Body |
|---|---|---|
| `GET /api/v1/ticket-trackers` | The trackers of the tenant, and how each does | |
| `POST /api/v1/ticket-trackers/retry` | Tries a paused tracker now | `{"connector": "tickets"}` |
| `GET /api/v1/ticket-trackers/{name}/screen` | What the container describes, with Rampart's values and what was chosen. `supported: false`: it has no screen | |
| `GET /api/v1/ticket-trackers/{name}/lookup?kind=&search=` | What can be chosen, live | |
| `POST /api/v1/ticket-trackers/{name}/suggestions` | What fits up to 25 values. It changes nothing; it is a POST because addresses do not belong in a log | `{"kind": "person", "values": ["robin@example.com"]}` |
| `PUT /api/v1/ticket-trackers/{name}/mappings` | Stores a choice. `target: ""` chooses nobody, `target: null` takes the decision back. 409: the resource names it | `{"kind", "source", "target", "target_name"}` |
| `POST /api/v1/ticket-trackers/{name}/preview` | The ticket of a finding, without opening it | `{"finding_id"}` |
| `POST /api/v1/ticket-trackers/{name}/test-ticket` | Opens a ticket that says it is a test, and closes it | `{"finding_id"}` |
| `GET /api/v1/ticket-trackers/{name}/pages/{page}` | A page of the container's own | |
| `POST /api/v1/ticket-trackers/{name}/pages/{page}/actions/{action}` | Presses a button | `{"row", "values": {"name": "value"}}` |

| Status | Means |
|---|---|
| 404 | No tracker of this tenant has this name |
| 501 | The container does not have this call |
| 502 | The platform or the container refused. The text says why |
| 504 | No answer in time. After a button: look before you press it again |

A choice, a test ticket and a button are written to the audit log.

## 10. Before you publish one

**Run the common test first (D293).** It talks to a container as Rampart does, and looks at what is there afterwards. From a checkout of Rampart:

```sh
go run ./hack/tracker-check -addr 127.0.0.1:50051
go run ./hack/tracker-check -addr 127.0.0.1:50051 -config config.json -secret credentials=token.txt -write
```

The first line needs no platform: it looks at the health, the metadata, empty settings, and messages that nobody signed. With `-config`, which is `spec.config` as JSON, it signs in, also with a wrong token, and
draws the screen and every page. It changes nothing without `-write`. With it, it presses buttons that have to be refused, opens one ticket, finds it, reads it, comments, assigns nobody, closes it, opens it again and closes it. A call that the container does not have is named and is no
fault. `-places` gives the projects of teams, and `-help` the rest. An interrupt closes the ticket first; a second one ends the test at once. The containers for GitHub and Jira run it in their CI on the real platforms.

The secrets travel to the container, so only an address of this machine is spoken to without TLS. For a container somewhere else, give the certificate that signed its own with `-ca ca.pem`, or leave it out
when the certificate is one that this machine trusts. A container in a cluster without TLS is reached with `kubectl port-forward`.

It does not know your platform, so the list below is still yours. Test it against a stand-in for the platform that keeps tickets, and look at what is there afterwards rather than at what was sent. These went wrong in real containers:

- [ ] A lost answer, then `FindIssueByLabel` a minute later: one ticket and not two. Try it on the real platform: a stand-in knows a ticket at once.
- [ ] A platform that does not answer `FindIssueByLabel`: an error, not `found: false`.
- [ ] 401, 403, 404, 429 with and without a time, 500, and no answer: the right `scope` and wait.
- [ ] A redirect. Go turns a redirected `PATCH` into a `GET`: a success that closes nothing. The token must not follow to another host.
- [ ] An address with no account, two accounts, or a hidden one: nobody is assigned by a guess.
- [ ] `@name` in a scanner's text: on some platforms it writes to a stranger.
- [ ] A title of 300 characters, a description of 100,000, control characters.
- [ ] A project that others can read: vulnerabilities do not belong in public.
- [ ] `Act` with a row, a project or a ticket that is not yours: refused, and nothing is sent.
- [ ] `PollStates` with a token that ended: an error, and no ticket is `missing`.
- [ ] A ticket that was moved to another project, one that was deleted, and one that this token may not see.
- [ ] Each way in which people close a ticket there: the right `reason`, and `other` for a word that you do not know.
- [ ] `FindTicket` with a key, a number, an address, an address of another site, and a ticket of a project that is not yours.
- [ ] `Assign` to somebody who may not have tickets there, and to nobody.
- [ ] A webhook without a signature, with a wrong one, and without a secret in Rampart: refused.
- [ ] A `TicketTracker` that the CRD accepts: a key it does not know is dropped without a word.
- [ ] Once with a real account.
