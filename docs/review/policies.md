# Security policies

A **security policy** says when the [gate](gate.md) of a project fails: how many open findings it
tolerates, for how long, and which findings never pass. One policy applies to several projects,
so that every team is judged by the same rules.

To set one up:

1. Open the **Security policies** page of the web interface. You need the
   [`policies.manage`](../usage/access-control.md#permissions) permission.
2. Create the policy.
3. Assign it on the [page of each project](../usage/projects.md#security-policy), or mark it as the
   **default** policy (at most one) for every project that has none.

## Rules of a policy

The limits are set separately for the **code** (every category except `dependency`) and for the
**dependencies** (category `dependency`):

| Rule | Meaning |
|---|---|
| `max_open` | Most open findings tolerated per severity (`critical`, `high`, `medium`, `low`, `info`) |
| `max_age_days` | Most days a finding of a severity may stay open (1 to 3650) |

- `max_open` empty means no limit, `0` means none tolerated. Above the limit, the gate blocks and
  lists every finding of that severity.
- `max_age_days` is a deadline to fix (SLA). It counts from the first occurrence of the finding,
  across reports.

Three lists block on any open finding that matches, whatever its severity:

| Rule | Example |
|---|---|
| `blocked_categories` | `secret` |
| `blocked_cwes` | `CWE-89` (`89` and `cwe-89` are accepted) |
| `blocked_rule_ids` | `PY-004` |

Each list holds at most 100 entries of 60 characters. Findings
[accepted or marked as a false positive](../usage/triage.md) by a person do not count, until the
decision expires.

**Example.** A policy for internet-facing services could set:

- no critical or high finding in the code, at most ten medium ones, none older than 90 days;
- no critical vulnerable dependency, no high one older than 30 days;
- any secret and any SQL injection (`CWE-89`) blocked;
- critical and high findings to fix, a full codebase review every 90 days, and
  [incomplete scans](#incomplete-code-scans) blocked.

Its JSON form is in the [REST API page](../advanced/policies-api.md#policies).

## Findings to fix

A policy also sets the [findings to fix](../reference/prompts-tools.md#findings-to-fix)
(`fix_min_severity`). It acts twice, for the projects of the policy:

- after a review, the agent fixes in the code the confirmed findings of that severity or above;
- an open finding of that severity or above fails the [gate](gate.md), even within the limits of
  the policy.

So a policy that limits neither `critical` nor `high` still blocks them when its findings to fix
are `high`.

Projects **without a policy** use another setting: the **Findings to fix without a policy** card of
the **Security policies** page (or `SECREVIEW_FIX_MIN_SEVERITY`). It is also the threshold of their
gate (`high` when empty). With a default policy, every project has a policy: the card is greyed out
and unused.

**Leave it empty to let the limits decide.** The agent then fixes what
[blocks the gate](../reference/prompts-tools.md#unblock-the-gate), and always the critical and high
findings its own change brings. A finding within the limits stays open without blocking.

**Set a severity for zero tolerance.** With `high`, a single open high finding blocks, even when
`max_open` tolerates three.

## Periodic full codebase review

A policy can ask for a [full codebase review](../usage/projects.md#full-codebase-review) of its
projects every so many days (`codebase_review_interval_days`, 1 to 3650; empty: not periodic). To
change or remove it for one project,
[override its policy](../usage/projects.md#security-policy). An override copies all the rules: the
project no longer follows the later changes of its policy.

This is only a reminder to the MCP agent: the [gate](gate.md) does not depend on it.

!!! warning "Before you save"
    A project never reviewed in full is due as soon as the policy is saved: with a default policy,
    that can be many projects at once. Upgrade the MCP server and the Controller server together
    first ([why](../advanced/gate.md#older-versions)).

An interval set on a project before can still apply: see
[Interval set on a project](../advanced/gate.md#interval-set-on-a-project).

## Incomplete code scans

On a very large project, OpenGrep may
[give up rules](../advanced/architecture/scan-engine.md#how-long-a-scan-takes-and-how-much-memory)
for lack of memory or time. The scan succeeds, but findings may be missing.

By default, this is only a warning (`security-review-ci`, SARIF log, page of the report). With
`block_incomplete_scans` (**Fail the gate when the code scan is incomplete** in the editor), the
gate also fails, with an `incomplete_scan` violation.

To unblock it, you need a complete scan; no triage decision does it:

1. Exclude the generated and third-party code, or scan with fewer jobs, or raise
   `SECREVIEW_OPENGREP_MAX_MEMORY_MB`.
2. Scan the commit again, without `--skip-if-saved`.

Which scan is judged, and older scans:
[Gate in detail](../advanced/gate.md#which-scan-is-judged-for-incomplete-scans).

## Policy of a project

A project uses its own policy, else the **default** policy. Without any policy, the gate keeps its
threshold `high`. A policy **replaces** that default threshold.

!!! warning "Check what a policy lets through"
    The **Security policies** page and its editor warn about a policy that lets critical or high
    findings stay open: limited neither by `max_open` nor by `max_age_days`, nor covered by its
    findings to fix.

Deleting a policy sends its projects back to the default policy. A project may also have its policy
[overridden for itself alone](../usage/projects.md#security-policy): those rules then judge its
gate, set its findings to fix and the interval of its full reviews.

The policy applies to `security-review-ci gate`, `scan-codebase`, `scan-deps`, the MCP tool
`check_project_gate` and the editors ([details](gate.md#answer-of-the-gate)). The exit code stays
`0` (passes), `1` (blocked) or `2` (error).

## With `--fail-on`

`--fail-on` is optional. It applies **on top of** the policy: it can only make the gate stricter.

| Policy | `--fail-on` | Threshold applied |
|---|---|---|
| none | not given | `high` |
| none | `medium` | `medium` |
| yes | not given | the policy alone, its [findings to fix](#findings-to-fix) included |
| yes | `critical` | the policy, and no open critical finding |

!!! note "Old clients"
    An older `security-review-ci` always sends `--fail-on high`, which adds that threshold to the
    policy. Upgrade it.

The REST API is in [Security policies through the REST API](../advanced/policies-api.md). Changes
are recorded in the [audit log](../advanced/audit-log.md).
