# 60. The security report

A PDF about the applications of a tenant, for people who do not open Rampart: a manager, an auditor, a customer. It is made from the Reports page about now, or by a `ScheduledReport` ([04](04-crds.md)) at set times. The decisions are D241 (when it is made and who gets it) and D284 (what it says).

## 1. What each part holds

| Part | For whom | What is in it |
|---|---|---|
| 1. Summary | a manager | what it covers, its period and reference; what is open in sentences and by risk; the open findings by day, new and fixed; the posture score and how it is made up; the contents |
| 2. Where the risk is | a manager, a team lead | the applications by risk; which kinds of testing each one had; how many applications meet each framework; how long findings have been open; how fast they are repaired; whether deadlines were kept |
| 3. What comes first | a team lead | what is known to be exploited, what is past its deadline, and the highest scores of the others |
| 4. Each application | the team | its facts, the polygon of what was tested, **where the data comes from**, the assets that lack a test, where it stands against its frameworks, and its open findings with place, fix, deadline and score |
| 5. Plan and accepted risks | a manager, an auditor | campaigns and how far they are; risks that somebody accepted, who, why and until when |
| 6. How the numbers are made | an auditor | the way from a tool to a finding; the sources of what is known and when each was last read; the points of the score; the deadlines; what the words mean and what the report cannot say |
| 7. What standards ask for | an auditor | the table of section 6 below, and lines for a review and an approval |

A report about one application leaves out what would only repeat its numbers.

## 2. Where the data comes from

Each application has a table with a row for each tool and scan source.

| Column | What it says | When it is not known |
|---|---|---|
| Tool | the name, and the last version that its parser gave, also of a report without findings (D286). A report that holds several tools gives none | no version is written: some tools do not say it in their report |
| Looks for | the kinds of testing the tool does (D258) | empty |
| Report read by | the parser, or that an analyzer looked at the SBOM; and the scan source | |
| Last scan | when the tool ran, in UTC | the time when the report arrived, called "Time of arrival" |
| Runs | how many reports were read in the period | |
| Open | how many open findings the tool still reports | |
| Data is | how old that is; red after 14 days | |

A report that arrived later and could not be read stands under the last good one, in red, with the reason. An application without a tool says that nothing is open **and** that nobody looked.

## 3. How the points are counted

The score of a finding is the points of its severity plus the points of every condition that holds, from 0 to 1,000. The conditions, their points and the deadlines are those of the policies in force ([06](06-risk-and-sla.md) and [36](36-application-context-and-scoring.md) say why the built-in ones are what they are). The report prints them all in part 6, and beside each finding the ones that counted:

`400 high severity + 300 known to be exploited + 100 on the internet + 100 critical application = 900`

The posture score starts at 1,000 and loses points for open findings, for missed deadlines and for applications without a scan in 14 days. The first page shows each loss.

## 4. Compliance of an application

**Which frameworks.** The application says it, in `spec.complianceScope`:

```yaml
kind: Application
spec:
  complianceScope: [pci-dss, iso-27001]
```

| The application | What the report has |
|---|---|
| lists a scope that a framework was installed for (`appliesTo.complianceScope`, [27](27-compliance.md)) | that framework |
| lists a scope that only a built-in framework answers to by its name | the built-in one: `pci-dss` is `pci-dss-4.0.1-req6`, `iso-27001` is `iso27001-2022-a8`, `owasp-top10` is both of its editions |
| lists a scope that nobody has | a line in red that names it, as nothing can be said about it |
| lists nothing | every framework that is for everybody, and a line that says so |

A framework that was installed without a scope is for every application, whatever it lists.

**Where it stands.** Each control is in one of four states, read as on the page of the application:

| State | Meaning |
|---|---|
| Met | what it needs was scanned, and nothing is open against it |
| At risk | something is open, and none of it is past its deadline |
| Not met | something is past its deadline, or a person attested that it fails |
| Not known | no scan of the kind that it needs, or a person has to attest it and nobody did |

Under the numbers are the broken controls with the reason and the first deadline, and then what is missing to know the others. A control that is met is no certificate: it says what the scans saw.

## 5. Assets that lack a test

A control can be met while an asset was never looked at. So each application lists its assets that were not tested for all that they should be in the last 30 days, those that nothing ever looked at first. The list of what an asset needs is ours:

| Asset | Tested for |
|---|---|
| repository, branch | faults in the code, packages, secrets |
| container image | its packages |
| address | a test from outside (DAST) |
| cloud resource | its settings |
| SBOM | its packages |
| any other | some scan |

## 6. What standards ask for

"Standard" is what the text asks for, "Ours" is how Rampart answers it.

| Text | Standard | Ours | Was the text read? |
|---|---|---|---|
| NIST SP 800-115, 8.2 | "Internal reports should include test methodology, test results, analysis, and POA&M." | method: part 6; results: part 4; analysis: parts 2 and 3; plan of action: part 5 and the deadline of each finding | yes |
| NIST SP 800-53 r5, RA-5 | scan at a set frequency, analyse the reports, remediate "in accordance with an organizational assessment of risk" | tools and last scan: part 4; deadlines: parts 2 and 6 | yes |
| NIST SP 800-40 r4 | metrics that "reflect the relative importance of each vulnerability and patch" | scores and deadlines that depend on the application | yes |
| FIRST CVSS v4.0 User Guide | a base score "should not be used alone to assess risk" | threat and context are added to the severity | yes |
| ISO/IEC 27001:2022, 7.5, 9.1, A 8.8 | documented information, measurement, management of technical vulnerabilities (in our words) | reference, date, handling and review lines; what is measured and how; parts 2 to 5 | **no**, ISO sells it |

None of them gives a layout, and a report makes nobody compliant.

## 7. Limits

- At most 100 applications are described, and 1,000 findings listed, at least ten for each application. What is left out is counted where it is left out.
- Of each framework the first 15 broken controls are listed, and of each application the first 20 assets that lack a test.
- Accepted risks: the 100 that end first. Campaigns: the 20 that are due first.
- A title, path or message of more than 400 characters ends early and says so. So does any other text of a table after 900.
- Any member of the tenant can make a report and read those that are kept. That changes with the read restriction for each application, which is planned.
- English only.
