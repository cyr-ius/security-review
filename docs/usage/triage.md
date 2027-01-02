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
    - A [`secreview:ignore` comment](../review/rules.md#effect-on-a-finding-already-recorded) with a
      reason also makes a proposal, signed `secreview:ignore`.
    - So does a [closed ticket](connectors/index.md#when-a-ticket-is-closed) when an administrator asks
      for it, signed with the name of the tool (`Jira`).
    - **Apply** takes the proposal over (the form opens for an acceptance or a false positive).
    - **Reject** removes the proposal.
    - On the **Findings** page, the **Proposals** view lists the findings waiting for this check.
- **Low-severity findings** (`low` by default) are accepted by a plain validation,
  with no reason and no date.
- **An `info` finding is an observation, not a risk**: it cannot be accepted.
    - Mark it **Read** (`acknowledged`, no reason nor date), **Fixed** or **False positive**.
      **Read** stays in the next reports while the finding is `info`.
    - To accept it, raise its severity first. A read observation raised to a risk is open again.
    - Until handled it shows as **Unread**. Lists hide it by default: pick **Unread** in the
      status filter.
    - Counters, posture, the **Findings** badge and metrics count open `info` findings apart, as
      observations.

![A finding with the proposal of an agent, to apply or reject](../assets/screenshots/triage-proposal.png)

![Accepting a risk: reason and expiry date](../assets/screenshots/triage-acceptance.png)

## Opening a finding directly

A finding has its own address, `/ui/findings/<id>` (the **Finding** page, with the usual triage
actions). It needs `reports.read`; an unknown finding and one outside your projects give the same
message, so the address reveals nothing. When you are not signed in, you come back to the address after
logging in. The [editors](../getting-started/ide.md) and the links of the reports use it.

## The Findings page

The page has four views, for one project or for every project you read. Each tab shows its count:

| View | Lists |
|---|---|
| **Code** | The open findings of the code, worst first, expired acceptances included; the status filter shows the past decisions |
| **Dependencies (SCA)** | The open [vulnerabilities of the dependencies](#code-and-dependencies), which the first view does not list |
| **Proposals** | The findings an agent, or a `secreview:ignore` comment, proposed a status for, whatever their status; a filter keeps one proposal (**Fixed**, **False positive**...) |
| **Accepted risks** | The [risk acceptances](#risk-acceptances), nearest expiry first |

A finding is one row, with its details and triage actions under it:

- code findings are unfolded, dependencies folded: click a row to change it;
- the button of the last column header folds or unfolds all;
- click a column header to sort the whole list, including findings not loaded yet;
- the **Project** filter is kept between views;
- links open a view with `?view=dependencies`, `?view=proposals` or `?view=acceptances`.

The page can be used with the keyboard alone:

| Key | Effect |
|---|---|
| Up, Down | Previous or next row, also from the search field for the first one; Up, from the first row, goes to the open tab |
| Enter | Fold or unfold the row |
| Space | Tick or untick the row for a [decision on several findings](#several-findings-at-once) |
| Right, Left | On a row, go to **Raise the severity** of its finding, then to its status, and back |

| Right, Left | On a tab, open the next or previous view (not while a text is being written) |
| Backspace | Back to the project |

Ticking a row folds it, unticking unfolds it, with the mouse too. The header box does the same
for all rows.

## Several findings at once

To decide on several findings:

1. Tick them on the **Findings** page (the header box ticks all those shown).
2. Choose a **New status**.
3. Fill what is asked: a **Reason** and **Expiry date** to accept a risk, an optional **Reason**
   for a false positive.
4. Click **Apply to N finding(s)**.

It refuses to accept a selection holding an `info` finding, or to mark as **Read** a selection
holding a risk. All findings are saved or none: if one is refused, the message names it. Each
gets its own audit log entry.

## Code and dependencies

- **Code** lists the findings fixed in the code.
- **Dependencies (SCA)** lists the findings of category `dependency` (from the
  [dependency analysis](../review/analysis/dependencies.md) and dependency reviews), fixed by
  upgrading a package.

When a search also matches the other tab, a link opens it. In **Proposals**, the type filter
offers both, each with its count. The gate follows the same split for the
[rules of a policy](../review/gate.md). Links open a tab with `?dimension=code` or
`?dimension=dependencies`.

## Finding reported again

When a later report raises the same issue (same project, rule, file and title, whatever the
line), the new occurrence **replaces** the previous one: no duplicate to review.
[How issues are matched](../advanced/reports/triage-api.md#finding-reported-again).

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

The **Accepted risks** view of **Findings** lists them, expired ones included, nearest expiry
first. Renew them here, before or after their end.

- An acceptance expiring within 14 days shows **Expires soon**.
- The tab counts those with an expiry date, in the colour of the nearest: grey beyond 14 days,
  yellow within, red once expired. A sidebar hourglass counts those expired or about to.
- The list opens on dated acceptances: **Show all** or the **Expiry date** filter shows others.
- Project, expiry date, state and severity filters and search apply to all.

On an acceptance:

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
| Proposal of an agent or of a comment | Removed by any decision on the finding, or by **Reject** |
| Previous occurrence of a finding reported again | Kept in its report, but no longer counted |
| Report without findings | Deleted after 90 days by default, except the latest report of each project ([retention](../advanced/database.md#retention-of-reports-without-findings)) |
| Report with findings, comments | Never deleted automatically, whatever the status of the findings |
| Audit log | Events kept one year by default ([retention](audit-metrics.md#retention)) |

The durations above are the defaults: an administrator may change them
([configuration](../reference/configuration.md)).
