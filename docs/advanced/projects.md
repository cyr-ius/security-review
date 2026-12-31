# Projects in detail

This page gives the rules behind the [projects](../usage/projects.md) and
[activity](../usage/activity.md) pages: how names, risks, the identity card, the full reviews and
the activity diagram work. The API calls are in
[Access control through the REST API](access-control-api.md#projects).

## Name normalisation

Every name is lowercase, keeps the last segment of a repository URL, and uses a single `-`
between words. It applies to every input
([project name](../reference/prompts-tools.md#project-name)).

## Joining and autojoin

A project's creator, or the developer whose request was approved, gets `reports.read` and
`reports.write`, never more.

With `projects.autojoin`, the agent's request adds the project to the developer's projects with
the same two permissions. It does not create a new project: that takes `projects.create`.

A developer who already reads the project without `reports.write` (**Write the reports**) files
a request instead. The autojoin never widens what an administrator gave.

Blocking the autojoin needs `users.manage` and reading the project: `projects.create` alone
neither blocks nor allows it.

The developer's request creates a project at once when they may create projects, even if their
token already reaches every project.

## Renaming and deleting

A renaming is refused when the new name is already known, or given by an OIDC mapping. Later
reports under the new name find the same issues and keep their triage.

The audit log keeps the events of the old name and records `project.renamed`. An operator may
also rename with
[`security-review-controller project rename`](../reference/cli.md#security-review-controller).

On deletion, an OIDC mapping left without project is deleted. A token that reaches no other
project is revoked.

## Security frameworks classification

- The CWE of a finding decides. Without a CWE known to the framework, its OWASP label does
  (`A03:2021` counts in the matching category of 2025).
- A vulnerable dependency counts in **A03** and in requirement **a** of the CRA, whatever its
  CWE.
- Every open finding counts in requirement **a** of the CRA (no known exploitable
  vulnerability). A finding may count in several requirements.
- Open findings that match no category, such as a denial of service (CWE-400) for the OWASP
  Top 10, are counted under the table.
- `info` observations are left out.

The CRA is Regulation (EU) 2024/2847. It maps no CWE: the mapping is an interpretation made by
Security Review. Part II (vulnerability handling: SBOM, disclosure policy...) is about the
organization and is not shown.

Only two things count as checks: the latest [full codebase review](#full-codebase-review-rules)
of the default branch linked to its code scan, and the dependency scans. The review of a diff
says nothing about the rest of the code. While the default branch is unknown, every branch
counts.

## Risk computation

The **inherent risk** is the exposure of the application times the impact of a compromise,
whatever protects it. The impact is the worst of the sensitive data and of the business
criticality of the [identity card](#identity-card-rules).

The **residual risk** is the inherent risk, lowered only by what is proved.

| Lowered by | When all of this is proved |
|---|---|
| One level | A recent full review and dependency scan, and no critical or high finding |
| One more level | In addition, an authentication and, on the Internet, a WAF, confirmed by a person on the card |

For the first level:

- the full codebase review is less than 180 days old and judged at least 80 % of its checklist
  items;
- the dependency scan is less than 180 days old and compared every file with the advisories.

Without these proofs, the residual risk equals the inherent one. An accepted risk still counts.

**An agent never makes an application look safer.** A value it reports alone counts only when it
is the worst one, such as an exposure on the Internet. The page shows **Not assessable** and
names the fields to confirm while the exposure, the sensitive data or the business criticality
is unknown.

## PDF report content

The report contains:

- the identity of the reviewed code (branch, commit of the latest full review, dates) and a
  summary;
- the [identity card](#identity-card-rules), each value marked as confirmed by a person or
  reported by the agent;
- the [estimated risk](#risk-computation), the scope, the method and the limits;
- the results by requirement, and the checklist items of the latest full review with their
  result.

The list of open findings and accepted risks is attached only when you tick it: title,
severity, CWE, dates and requirements. It holds at most 500 findings, the worst first; the
counts cover all of them.

With it comes the list of **vulnerable components**: package, version, CVE (or advisory id),
CVSS v3 base score, severity, fixed version and state. The score comes from the
[advisory database](../review/analysis/dependencies.md). A dash means the advisory has no
CVSS v3 vector, or was imported before scores were kept (import it again).

The report never holds the code, its location, the reason of an acceptance nor the name of its
approver. The URLs of the identity card are left out unless you tick **Show the URLs of the
application**. The browser creates the file from what you may read.

## Identity card rules

### How the agent fills it

`request_project` asks for the card from the first review, as soon as the project is created or
joined. While it reviews, the MCP agent reads the manifests, routes and deployment files, and
reports what they show with the file as evidence.

It asks the developer one question at most: whether the application is reached from the
Internet, when nothing shows it. It is asked again after 180 days, only for what nobody
confirmed. The exposure is asked for at each review until reported, even as unknown.

### Fields

- **Kind**: API, web application, library...
- **Exposure**: Internet, partners or VPN, internal network, not deployed. When a repository
  holds several applications, give the widest one.
- **Internal reference**: the identifier in your software inventory (CMDB, application
  portfolio...), for example `APP-01234`. A person alone enters it: the agent neither reports
  it, is asked for it nor gets it. The PDF report shows it.
- **Business criticality** (low, moderate, high, critical): what a compromise or an outage would
  cost your company. A person alone enters it, and the agent never gets it.
- **Description**: what the application does and for whom, one paragraph of 500 characters at
  most.

The agent suggests the description and you confirm it. As it is free text, no agent ever gets
it: it cannot carry instructions from one agent to another. It shows under the project name,
with a robot icon until somebody confirms it, and in the PDF report.

### Confirmation and display

- Confirming needs `findings.triage` and a session of the web interface.
- **Confirm the card** appears once you change a field, or while agent values are to confirm.
- The card shows what the agent reports when it differs from a confirmed value.
- With nothing ticked, the card shows **Not specified**. **None** unticks the other values.
- For a person with `findings.triage`, the card is unfolded when it has values to confirm or
  the default branch is unknown.
- The header shows the exposure icon and one icon per kind of sensitive data (personal,
  payment, health).
- On a project exposed on the Internet, the agent also walks through the
  [`internet-exposed` checklist](../review/checklists.md).

### Safeguards

- **An agent never lowers the exposure** it reported: the code it reads may be hostile. Only a
  person does.
- **The URLs are never contacted** nor resolved. Only readers of the project see them, unless
  one of them adds them to the PDF report. The audit log names the changed fields without the
  URLs.

The WAF recommendations use the open findings of the default branch. The agent gets the same
with `get_waf_recommendations`. The card counts the open findings that no rule filters, such as
a missing access control; vulnerable dependencies are not counted.

## Full codebase review rules

Asking or cancelling needs `findings.triage` and a session of the web interface: an agent never
asks it of itself nor withdraws it. The flag is filled while the request is pending, with its
date in the tooltip. A reader without this permission sees it only while a request is pending.

At the start of its next review, `request_project` tells the agent
(`save_security_report` too, for an agent that skipped `request_project`). The agent offers the
`codebase-review` prompt once its task is done, on the default branch.

Only a full review through the Controller server meets the request:

- a `codebase-review` report linked (`review_group`) to the code scan of
  [`scan_codebase`](../review/analysis/scan-codebase.md);
- run after the request: a report reusing an older `review_group` does not count.

The request is not sent when the workstations
[cannot run `security-review-ci`](../review/analysis/scan-codebase.md#workstations-without-security-review-ci).

An interval set on the project itself, by an earlier version or the
[API](access-control-api.md#full-codebase-review-of-a-project), still applies when it is
shorter than the policy's. The interval tooltip tells where it comes from, and the **Security
policy** card has a button to remove it.

## Default branch rules

The agent gives the default branch of the repository to `request_project`, not the branch under
review.

- It is recorded at the first call on a project the token reaches, then updated when the
  repository changes it.
- While the project is only requested, nothing is recorded; the first call after approval
  records it.
- Once known, only a review whose code scan (`scan_codebase`, or
  `security-review-ci scan-codebase --branch`) is on it meets a full review request. Until then,
  any branch counts.
- A pinned branch is never changed by the agent. Unpinned, it is kept until the agent reports
  another one.
- The branch is saved with **Pin**, not with **Confirm the card**. A pinned one is read only.

!!! warning "It also applies to past reviews"
    Once recorded, an earlier full review of another branch no longer counts. A request it had
    met, or the periodic review, can fall due again.

## Activity diagram in detail

The [Activity](../usage/activity.md) page reloads every 2 seconds while visible. The diagram
shows even without any engine: then the agents, the MCP servers and the Controller server only,
which says **Scans itself (engines off)** when engines are off.

### Pipelines and agents

On the left are the pipelines (`security-review-ci`, codebase reviews) and the agents
(`scan_code` fragments). Their **slots** are the occupied ones out of those of the active
engines, or out of the OpenGrep slots of the Controller server without engines.

The pipelines also give the **uploads**: scans sent by `security-review-ci` to the Controller
server since its previous heartbeat, with or without engines.

Under the pipelines, one circle per agent that sent a request to an MCP server in the last
5 minutes:

- it is linked to that server, and counts its running requests (tools, prompts, resources)
  since the previous heartbeat;
- its ring is split by request family;
- it bears the name of its MCP client (for example `claude-code`), never a person's or a
  token's name;
- the 6 most recent ones are stacked in the order of their MCP servers, so links never cross;
  a **+N** circle stands for the others;
- without any known agent (MCP servers of an earlier version), a single **Agents** circle
  stands for them.

### MCP servers

One yellow circle per running MCP server (HTTP transport), larger than the agents.

- Its center gives the most **requests** run at once since its previous heartbeat, and the
  number of linked agents. A short request stays there until the next heartbeat, about
  5 seconds.
- Its ring is split by request family; an agent circle gives its own requests the same way.
- Agents reach the Controller server through it. While the delegation of `scan_code` is off,
  the link is dashed with **Local scan**: fragments never reach the engines.
- Pipelines go straight to the Controller server.
- MCP servers in local mode (stdio) have their own database and never show.
- Without any MCP server running, the agents are linked straight to the Controller server.

### Controller server processes

One circle per running process, in the middle. Each keeps a heartbeat in the database every
5 seconds and disappears after 30 seconds without one.

The replicas share the database, so their circles show the same numbers: active engines, files
being processed, and a ring with the pipeline scans and fragments in progress.

An inner ring shows the scans this process receives, by family: files sent by
`security-review-ci`, and code and dependency scans relayed by the MCP servers.

Without engines, each process gives the scans it runs itself:

- its occupied OpenGrep **slots** out of its total
  (`SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` plus
  `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`), and the files it scans now;
- without OpenGrep, no slot limit: it gives its **files in progress** only.

Processes and engines with OpenGrep enabled have a blue icon.

### Scan engines

One circle per engine on the right, in columns of 4, linked from the left to the closest
Controller server.

- It is labelled **Scan engine** with its name below, or **No heartbeat** when down.
- It gives its occupied OpenGrep slots, the files it scans now and, with a warning sign, its
  failed scans since it started.
- Its ring is shared out of its capacity: blue for codebase scans, orange for `scan_code`
  fragments, grey for free slots. A full ring means a busy engine, which refuses the next
  scans.

### Links and counters

Thin links carry a moving dot while scans run:

- each family of running requests of an agent has its dot, going to its MCP server;
- a code scan goes on to the Controller server when `scan_code` is delegated;
- a blue dot goes from the pipelines while `security-review-ci` sends files;
- each engine heartbeat sends a green pulse to the Controller server.

An engine without a recent heartbeat is dimmed. Active fragments count concurrent `scan_code`
requests, not distinct agents. Hovering a circle shows details, including the counters since
the engine started (they restart from zero when it restarts and enrolls again).
