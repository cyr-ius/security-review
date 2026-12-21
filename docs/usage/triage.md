# Triage of findings

Triaging a finding means deciding what to do with it. The decision is always taken by a
**person** signed in to the web interface: an agent can only propose a status, never apply it.

To use the REST API, see [Triage through the REST API](../advanced/reports/triage-api.md).

| Status | Meaning | What is asked | Expires |
|---|---|---|---|
| **Open** | To be handled | Nothing | — |
| **Fixed** | The code was corrected | Nothing | — |
| **Risk accepted** | The issue is known and tolerated | A **Reason** and an **Expiry date** (90 days by default), or **No expiry** | Yes, at its date |
| **False positive** | The code is not vulnerable | An optional **Reason** | Never |

Worth knowing:

- **An agent may make a proposal**: it shows on the finding in a separate box, with its author,
  date and reason. The proposal comes from an agent that read the code: check it before
  applying it.
    - **Apply** takes the proposal over (the form opens for an acceptance or a false positive).
    - **Reject** removes the proposal.
    - On the **Findings to review** page, **With a proposal only** lists the findings waiting
      for such a check.
- **Low-severity findings** (`low` by default) are accepted by a plain validation,
  with no reason and no date.
- **An `info` finding is an observation, not a risk**: it cannot be accepted. Mark it
  **Read** (`acknowledged`, no reason nor date, kept in the next reports while it stays
  `info`), **Fixed** or **False positive**, or raise its severity first (it can then be
  accepted like any risk; a read observation raised to a risk is open again). Only an `info`
  finding can be marked **Read**; until then, an open `info` finding is shown as
  **Unread**, and the finding lists leave it out by default: choose **Unread** in the status
  filter to see it. The project counters, the posture, the **Findings** badge and the metrics count
  the open `info` findings apart, as observations: they are not open findings.
- **An expired acceptance counts as open again** everywhere: lists, posture, [gate](../review/gate.md),
  SARIF, trend. The card says that the decision has expired.
- The person who decides is recorded as the **approver**, and every decision is written to the
  [audit log](audit-metrics.md). Any decision removes the pending proposal.
- A triager may also send a finding to Jira or ServiceNow when its project has a destination
  ([connectors](connectors/index.md#sending-a-finding)).

![A finding with the proposal of an agent, to apply or reject](../assets/screenshots/triage-proposal.png)

![Accepting a risk: reason and expiry date](../assets/screenshots/triage-acceptance.png)

## Opening a finding directly

A finding has its own address, `/ui/findings/<id>` (the **Finding** page, with the usual triage
actions). It needs `reports.read`; an unknown finding and one outside your projects give the same
message, so the address reveals nothing. When you are not signed in, you come back to the address after
logging in. The [editors](../getting-started/ide.md) and the links of the reports use it.

## Several findings at once

On the **Findings to review** page, a triager ticks the findings to decide on (a click on the header of a card ticks it too, or
**Select**, which ticks every loaded finding), then chooses a **New status** and clicks **Apply to N
finding(s)**. The bar asks what a single decision asks: a **Reason** and an **Expiry date** to
accept a risk when one of the findings needs them, an optional **Reason** for a false positive. It refuses to accept a selection that holds an
`info` finding, and to mark as **Read** a selection that holds a risk.
The decision is saved for all the findings or for none: when one finding is refused, nothing
changes and the message names it. Each finding gets its own entry in the audit log.

## Code and dependencies

The **Findings to review** page has three tabs: **All**, **Code** and **Dependencies (SCA)**,
each with the number of findings that match the other filters. **Dependencies (SCA)** lists the
findings of category `dependency` (the [dependency analysis](../review/analysis/dependencies.md)
and the dependency reviews), fixed by upgrading a package; **Code** lists every other finding,
fixed in the code. The gate follows the same split for the
[rules of a policy](../review/gate.md). A link can open a tab with `?dimension=code` or
`?dimension=dependencies`.

## Finding reported again

When a later report raises the same issue again (same project, rule, file and title, whatever
the line), it does not add a second finding to review: the new occurrence **replaces** the
previous one. The system detects the duplicates. A dependency finding is recognized by its
advisory (or its hygiene rule and file name), whatever its title: a dependency review and a
dependency scan report a vulnerable package once.

- A still valid **acceptance** or **false positive** is carried over, with its reason, approver
  and expiry date, as are the comments and a raised severity. The gate does not block again,
  nor do `scan-codebase` and `scan-deps`; the finding is not counted in the risk level and the
  counts of the new report.
- A **fixed** finding that comes back is **open** again.
- A review (agent) that reports the issue with a **lower severity** does not lower it: the
  finding keeps the severity of its previous report, so the gate keeps blocking. Only a new
  scan of the Controller server (code or dependencies) follows its rules, lower or not. To close
  a risk, a person accepts it.
- The previous occurrence stays in its old report, marked **Reported again: see finding FN**,
  and can no longer be triaged.
- Lists, counters, gate and trend only count the latest occurrence; the time to remediate
  starts at the first one.
- A finding that a later report no longer raises is **not** closed: the review of a diff does
  not see the whole code. Mark it **Fixed** yourself.

## Severity of a finding

An analyst may **raise** the severity given by a report, for example when the code is exposed
to the Internet or handles sensitive data.
The **Raise the severity** button, at the top of the card, asks for the **New severity** and a
**Justification**. The raised severity counts everywhere, and the risk level of the report goes
up with it.

A severity never goes below the one of the report: the analyst can only go back to it to undo
the escalation. To close a finding judged less serious, accept the risk.

## Risk acceptances

The **Risk acceptances** page lists the accepted risks, expired ones included, nearest
expiry first: this is where you renew them, before or after their end. An acceptance that
expires within 14 days shows **Expires soon**.

- **Comments**: the history of the acceptance, oldest first. The reason is the first comment.
  A comment **can be neither edited nor deleted**, and stays with the finding even when the
  acceptance is removed.
- **Change the expiry date** renews the acceptance with the same reason; you become its approver.
- **Remove the acceptance** reopens the finding.

## What expires and what is deleted

| What | Behaviour |
|---|---|
| Risk acceptance | Ends at its expiry date (at most one year): the finding counts as open again, until it is renewed |
| False positive, acceptance with **No expiry** | Never expire: they last until someone reopens the finding |
| Agent proposal | Removed by any decision on the finding, or by **Reject** |
| Previous occurrence of a finding reported again | Kept in its report, but no longer counted |
| Report without findings | Deleted after 90 days by default, except the latest report of each project ([retention](../advanced/database.md#retention-of-reports-without-findings)) |
| Report with findings, comments | Never deleted automatically, whatever the status of the findings |
| Audit log | Events kept one year by default ([retention](audit-metrics.md#retention)) |

The durations above are the defaults: an administrator may change them
([configuration](../reference/configuration.md)).
