# Projects

A **project** gathers everything about one application, usually one repository: its reports,
its findings, its trend and its gate, and who may read or triage it. Every review is saved in a
project.

The REST API and the detailed rules are in
[Access control through the REST API](../advanced/access-control-api.md#projects).

## Name of a project

The name is **normalized**: lowercase, the last segment of a repository URL, and a single `-`
between words. `Mobile App`, `mobile_app` and `git@github.com:acme/mobile-app.git` all give the
project `mobile-app`, so that the members of a team reach the same project whatever they type
(see [project name](../reference/prompts-tools.md#project-name)).

## How a project appears

| Way | Who | Result |
|---|---|---|
| **New project** button of the **Projects** page | A person with `projects.create` | Created at once ([creating a project](#creating-a-project)) |
| The agent of a developer asks for it before a review | A developer with a [personal MCP token](tokens.md#personal-mcp-and-ci-tokens) | Created at once, read by the developer, if they may create projects (even when their token already reaches every project); otherwise listed in **Pending projects**, to approve ([enrollment](../advanced/architecture/mcp-server.md#enrollment-personal-token-and-project-requests)) |
| First report saved for it | A token that reaches it (pipeline, token for **All projects**) | The project shows with its first report |

A project created without a report shows **No report yet** until its first review.

While requests wait for a decision, the **Projects** entry of the menu shows their number in a
badge, for the users who may approve them (`projects.create`).

![The Projects page with a project requested by the agent of a developer](../assets/screenshots/projects-pending.png)

## Members

The **members** of a project are the accounts that have it in their projects, each with its
per-project permissions there (reading, writing, triage). Its creator, or the developer whose
request was approved, gets its reading and writing (`reports.read` and `reports.write`), never
its triage.

A person with `users.manage` sees the **Members** section at the bottom of the page of the
project (folded: click its header to unfold it), also opened by the people button of its row on the **Projects**
page: type a name and choose the account in the suggested list to add it (with the reading), choose the permissions of
each member (**Write the reports** for those whose agent saves reviews) or remove it: each change is saved at once. The same projects are given in **Users** ([roles and
projects of an account](access-control.md#roles-and-projects-of-an-account)), or by approving the
**Access request** filed by an agent in **Projects**. The accounts that have every project,
themselves or by an [OIDC mapping](sso.md#oidc-mappings), are listed apart, under **Inherited from "All projects"**, read only: change their permissions in **Users** or in the mapping.

![The members of a project](../assets/screenshots/project-members.png)

## Gate of a project

The **Gate** column of the **Projects** page tells whether the [gate](../review/gate.md) of each
project passes or blocks, with the number of blocking findings; it can be sorted and filtered.
On the page of a project, the **Security gate** card shows the state, names the policy that judges it (without one: the
severity it blocks from, set in the **Findings to fix without a policy** card of the **Security
policies** page) and lists
every rule its open findings break (severity threshold, set by the
[findings to fix](../review/policies.md#findings-to-fix) of the policy whatever their age, too many open findings, deadline to fix exceeded, blocked
category, CWE or rule); a green (passed) or
red (blocked) dot next to the project name repeats it. This is the gate the pipeline gets without
`--fail-on`.

## Security frameworks

The **Security frameworks** button of the page of a project opens a page that sums up its
[default branch](#default-branch) against a security framework, one per tab:

- **OWASP Top 10:2025**: the ten categories, with the CWEs the OWASP maps to each of them;
- **CRA (Annex I, Part I)**: the essential requirements of the Cyber Resilience Act (Regulation (EU)
  2024/2847) on the properties of the product, points (2)(a) to (m). The regulation maps no CWE:
  the mapping is an interpretation made by Security Review. Part II (vulnerability handling:
  SBOM, disclosure policy...) is about the organization and is not shown.

Each requirement shows its open findings (the `info` observations left out), with the worst
severity and the most frequent CWEs (a click lists the findings of that CWE, on every branch), the
accepted risks, and its state:

| State | Meaning |
|---|---|
| **Open findings** | At least one open finding breaks the requirement |
| **Checked, nothing open** | No open finding, and the latest full review judged every checklist item linked to the requirement |
| **Partly checked** | No open finding, but some of these items were not covered or could not be verified |
| **Not checked** | No open finding, but nothing checked the requirement: run a [full codebase review](#full-codebase-review) |
| **To assess by hand** | A code review cannot judge it (security updates, removal of the data by the user...) |

How a finding is classified:

- its CWE decides; without a CWE known to the framework, its OWASP label does (`A03:2021` counts
  in the matching category of 2025);
- a vulnerable dependency counts in **A03** and in the requirement **a** of the CRA, whatever its CWE;
- every open finding counts in the requirement **a** of the CRA (no known exploitable
  vulnerability), and a finding may count in several requirements;
- the open findings that match no category, such as a denial of service (CWE-400) for the OWASP Top
  10, are counted under the table.

Only the latest [full codebase review](#full-codebase-review) of the default branch linked to its code
scan, and the dependency scans, count as checks: the review of a diff says nothing about the rest of
the code. While the default branch is unknown, every branch counts.

!!! warning "Not a proof of conformity"
    The page guides the reviews. It certifies nothing: a requirement without any open finding is
    not necessarily met, and the CRA also covers the risk assessment, the documentation and the
    handling of the vulnerabilities.

### Estimated risk

The top of the page estimates two risks of the application, from **Low** to **Critical**:

- the **inherent risk**: the exposure of the application times the impact of a compromise, whatever
  protects it. The impact is the worst of the sensitive data and of the business criticality of the
  [identity card](#identity-card);
- the **residual risk**: the inherent risk, lowered only by what is proved.

| Lowered by | When all of this is proved |
|---|---|
| One level | A full codebase review of less than 180 days that judged at least 80 % of its checklist items, a dependency scan of less than 180 days that compared every file with the advisories, and no critical or high finding |
| One more level | In addition, an authentication and, on the Internet, a WAF, confirmed by a person on the identity card |

Without these proofs, the residual risk equals the inherent one. An accepted risk still counts: accepting
a finding does not remove it.

**An agent never makes an application look safer.** A value it reports alone counts only when it is the
worst one, such as an exposure on the Internet. The page shows **Not assessable** and names the fields to
confirm on the card while the exposure, the sensitive data or the business criticality is unknown.

The estimate changes neither the gate nor the findings. It does not replace a risk assessment.

### PDF report for an external auditor

**PDF report**, at the top of the page, creates a dated report on both frameworks, in the language of
the interface: identity of the reviewed code (branch, commit of the latest full review, dates),
summary, the [identity card](#identity-card) of the application with the origin of each value (confirmed
by a person, or reported by the agent), [estimated risk](#estimated-risk), scope, method and limits, results by requirement, and the checklist items of the latest full
review with their result. The recipient and the author are optional.

The list of the open findings and of the accepted risks is attached only when you tick it: title,
severity, CWE, dates and requirements (at most 500 findings, the worst first; the counts cover all of
them). The report never holds the code, its location, the reason of an acceptance nor the name of its
approver. With this list comes that of the **vulnerable components**: package, version, CVE (or the id of the
advisory), CVSS v3 base score, severity, version that fixes it and state. The score is that of the
[advisory database](../review/analysis/dependencies.md): a dash means that the advisory has no CVSS v3
vector, or that it was imported before the scores were kept (import it again). Read the titles of the findings before sending the file: they are written by the reviewer
and may describe a flaw that is still open. The URLs of the identity card are left out too, unless you
tick **Show the URLs of the application**.

The browser creates the file from what you may read: nothing is sent to another service nor kept by
the Controller server. The file is neither signed nor encrypted: send it through a channel that
protects it.

## Security policy

A person with `policies.manage` assigns a [security policy](../review/policies.md) to the project
in the **Security policy** card of its page (folded by default): its gate then applies it.
The card lists its rules, including the **Findings to fix**, which also fail the gate.
Without one, the project follows the default policy, if there is one.

**Override for this project**, next to the list, opens the policy dialog on the rules that judge
the project: what is saved there judges this project alone, the policy and its other projects
keep their rules. The card then shows the overridden rules, marked **Overridden**; **Back to the
policy** drops them, and so does choosing another policy for the project.

## Creating a project

With the `projects.create` permission, the **New project** button shows on the **Projects**
page. Creating a project adds it to your projects with its reading and writing: you read it at
once, and your agent can save its reviews there.

## Renaming a project

With the `projects.delete` permission, a pencil button shows on each row of the **Projects**
page. The new name is normalized as any project name and must not be known yet, nor given by an
OIDC mapping. Everything that
refers to the project follows the new name: its reports, its findings **and their triage**
(a later report under the new name keeps the decisions taken), its members, the OIDC mappings,
the tokens and the connector destinations.

Pipelines and agents that send reports under the old name must use the new one: the tokens no
longer reach the old name. The audit log keeps the events of the old name and records
`project.renamed`. An operator may also rename a project with
[`security-review-controller project rename`](../reference/cli.md#security-review-controller).

## Deleting a project

With the `projects.delete` permission, a trash button shows on each row of the **Projects**
page. The deletion **cannot be undone** and removes everything that refers to the project:

- its reports, findings and comments;
- the project in the projects of the users and of the OIDC mappings (a mapping left without
  project is deleted);
- the project in the tokens: a token that reached only this project is **revoked**, so a
  pipeline that used it stops.

The audit log keeps the events of the project. A confirmation is asked before the deletion.

## Joining a project

The agent of a developer may ask to join an existing project. Its request shows, waiting for
approval, in **Pending projects** on the **Projects** page.

A person with the `projects.create` and `users.manage` permissions may approve this request; a
person with `users.manage` may also give the project to the user ([members](#members)).

With the `projects.autojoin` permission, the developer **joins the project at once**, without
any request: their agent's request adds the project to theirs with its reading and writing, so
that their agent saves its review (never more: no triage). A developer who already reads the
project without **Write the reports** files a request instead: the autojoin never widens what an
administrator gave. This permission does not create a new
project: that takes `projects.create`.

## Blocking the autojoin

With the `users.manage` permission, a lock button shows on each row of the **Projects** page,
for the projects you read: `projects.create` alone neither blocks nor allows the autojoin. It **blocks the autojoin** of the project: the holders of
`projects.autojoin` then file a request that waits for approval, as the others do. The project
shows the **Autojoin blocked** badge; the unlock button allows the autojoin again. The users who
already joined the project keep their access: remove them from its [members](#members) if
needed.

## Identity card

The **Identity card** of a project says what its application is and how it is reached: description, kind (API, web
application, library...), **exposure** (Internet, partners or VPN, internal network, not deployed),
URLs or domain names, authentication, sensitive data and upstream protections (WAF, CDN, API gateway).

**The agent fills it, you confirm it.** `request_project` asks for it from the first review, as soon as the
project is created or joined. While it reviews the code, the MCP agent reads the manifests, routes and
deployment files, and reports what they show with the file as evidence. It asks the developer one
question at most: whether the application is reached from the Internet, when nothing shows it. It is
asked again after 180 days, only for what nobody confirmed; the exposure is asked for at each review
until it is reported, even as unknown.

The **internal reference** is the identifier of the application in the software inventory of your company
(CMDB, application portfolio...), for example `APP-01234`. A person alone enters it: the agent neither
reports it, is asked for it nor gets it. The PDF report shows it.

The **business criticality** (low, moderate, high, critical) says what a compromise or an outage of the
application would cost your company. No code shows it: a person alone enters it, and the agent never gets
it. It serves to [estimate the risk](#estimated-risk).

The **description** says what the application does and for whom, in one paragraph of 500 characters at most. The
agent suggests it, you correct and confirm it. As it is free text, no agent ever gets it: it cannot carry
instructions from one agent to another. It is shown under the name of the project, at the top of the page, with a
robot icon until somebody confirms it, and in the PDF report.

With `findings.triage` on the project, from a session of the web interface only, unfold the card, correct what
is wrong and select **Confirm the card**. The button shows once you change a field, or while values of
the agent are to confirm. A confirmed value wins: the agent never changes it, and the
card shows what the agent reports when it differs. A field left empty is not confirmed. When a
repository holds several applications, give the widest exposure.

The card also holds the [default branch](#default-branch) of the project, saved on its own.

While a value reported by the agent is not confirmed, the card shows **To confirm**, the
field says so in yellow, and the **Projects**
page shows a card icon next to the name of the project. For a person with `findings.triage`, the card is
already unfolded on the page of the project when it has values to confirm or when the default branch is
unknown.

**None** says that somebody checked and there is none; it unticks the other values. With nothing ticked, the
card shows **Not specified**: the field is not confirmed, and the agent is asked to report it.

The header of the card shows the exposure with its icon, the same as in the list, then one icon for each kind of **sensitive data** (personal,
payment, health), named by its tooltip.

A project **exposed on the Internet** has a badge and a filter on the **Projects** page, and its exposure is
highlighted in the header of the card. The agent then also
walks through the [`internet-exposed` checklist](../review/checklists.md), and the card gives the
WAF recommendations.

- **An agent never lowers the exposure** it reported: the code it reads may be hostile. Only a person does.
- **The URLs are never contacted** nor resolved. They are visible to the readers of the project only,
  unless one of them adds them to the [PDF report](#pdf-report-for-an-external-auditor), and the
  audit log names the changed fields without the URLs.

### WAF recommendations

For an API or a web application exposed on the Internet, the card lists the measures to take in front
of it (WAF, origin that only accepts its traffic, rate limits, administration routes...) and the rule
families of the [OWASP Core Rule Set](https://coreruleset.org/) that filter attacks on the **open
findings** of the code, on the default branch. The agent gets the same with `get_waf_recommendations`.

While **WAF** is not ticked in the upstream protections, the card strongly recommends to set one up. Once it
is, the first measure becomes to check its settings.

**A WAF fixes nothing**: it changes neither the status nor the severity of a finding, nor the gate. The
card counts the open findings that no rule filters, such as a missing access control. The
vulnerable dependencies are not counted: upgrade them.

## Full codebase review

Under the name of a project, its page shows the **Latest full review** of the repository, the **Applied
interval** with the date of the next review, and the [default branch](#default-branch). The **flag** in front
of them asks the MCP agent to review the whole repository, not only a diff, for instance after an
incident or a new rule. It is filled while the request is pending, with its date in the tooltip; click it
again to cancel the request. The same button stands next to
**Refresh**, at the top of the page.

The periodic review is set by the
[security policy](../review/policies.md#periodic-full-codebase-review) of the project;
[override the policy](#security-policy) to change it for this project alone. An interval set on the
project itself, by an earlier version or the [API](../advanced/access-control-api.md#full-codebase-review-of-a-project),
still applies when it is shorter: the tooltip of the interval tells where it comes from, and the
**Security policy** card has a button to remove it.

With `findings.triage` on the project, from a session of the web interface only: an agent never
asks it of itself nor withdraws it. **Due** shows next to the latest review once the periodic one is
late. A reader without this permission sees the flag only while a request is pending. The **Projects** page shows a clock icon
next to the project; its tooltip explains it.

At the start of its next review, `request_project` tells the agent (and so does `save_security_report`, for an agent that skipped `request_project`), which offers the developer
the `codebase-review` prompt once its task is done, on the [default branch](#default-branch). Only a full review that went through the
Controller server meets the request: a `codebase-review` report linked (`review_group`) to the
code scan of [`scan_codebase`](../review/analysis/scan-codebase.md), run after the request (a report that reuses the `review_group` of an older review does not count). It is a reminder: the
[gate](../review/gate.md) does not depend on it. It is not sent when the workstations
[cannot run `security-review-ci`](../review/analysis/scan-codebase.md#workstations-without-security-review-ci).

### Default branch

A project has a default branch: the one of its repository, which the MCP agent gives to
`request_project` (not the branch under review). It is recorded at the first call on a project the
token reaches, then updated when the repository changes it; while the project is only requested,
nothing is recorded, and the first call after the approval records it. Once it is known, only a
review whose code scan (`scan_codebase`, or `security-review-ci scan-codebase --branch`) is on that
branch meets the request; until then, any branch counts.

The [identity card](#identity-card) shows the branch and whether the agent reported it or a person
pinned it; the top of the page recalls it. With `findings.triage` on the project, from a session of the web interface only, you can
pin another branch, which the agent then never changes, or unpin it: the branch is kept until the
agent reports another one. The branch is saved on its own with **Pin**, not with **Confirm the card**. A
pinned branch is read-only: unpin it first to pin another one.

## Points to watch

- **A pending request expires** after 7 days by default: the agent has to ask again.
- **Approving an access request** to an existing project also needs `users.manage`: creating
  projects never gives access to the others.
- **Deleting a project revokes its dedicated tokens**: warn the teams that use them.
- **`projects.autojoin` opens every project** whose autojoin is not blocked, and tells its
  holder which projects exist: block the autojoin of the sensitive projects.
- **A name is normalized**: `My.App` and `my-app` are the same project.
- **A known default branch also applies to past reviews**: once it is recorded, an earlier full
  review of another branch no longer counts, so a request it had met, or the periodic review, can
  fall due again. Existing projects keep counting every branch until then.
- **The default branch is only reported by an MCP agent** (at each review it starts): pin it
  yourself on a project that no agent reviews, such as one only scanned in CI/CD.
