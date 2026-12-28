# Security policies

A **security policy** defines the risk a project may carry before its [gate](gate.md) fails: how
many open findings it tolerates, for how long, and which findings never pass. One policy
applies to several projects, so that every team is judged by the same rules.

A person with the [`policies.manage`](../usage/access-control.md#permissions) permission creates
the policies in the **Security policies** page of the web interface and assigns one to each project (on
the [page of the project](../usage/projects.md#security-policy)). Marking one policy as the
**default** policy (at most one) applies it to every project that has none.

## Rules of a policy

The rules are set separately for the **code** (every finding whose category is not
`dependency`) and for the **dependencies** (category `dependency`):

| Rule | Meaning |
|---|---|
| `max_open` | Most open findings tolerated for each severity (`critical`, `high`, `medium`, `low`, `info`). Empty: no limit; `0`: none tolerated. Above the limit, the gate blocks and lists every finding of that severity |
| `max_age_days` | Most days a finding of a severity may stay open (1 to 3650), counted from its first occurrence, kept across the reports. An older finding blocks: it is a deadline to fix (SLA) |

Whatever the severity, three more lists block on any open finding that matches them:

| Rule | Example |
|---|---|
| `blocked_categories` | `secret` |
| `blocked_cwes` | `CWE-89` (`89` and `cwe-89` are accepted) |
| `blocked_rule_ids` | `PY-004` |

A policy holds at most 100 entries of 60 characters per list. The findings that a person
[accepted or marked as a false positive](../usage/triage.md) do not count, until the decision
expires, as for the gate itself.

```json
{
  "name": "Production",
  "description": "Internet-facing services",
  "is_default": false,
  "rules": {
    "code": {"max_open": {"critical": 0, "high": 0, "medium": 10}, "max_age_days": {"medium": 90}},
    "dependencies": {"max_open": {"critical": 0}, "max_age_days": {"high": 30}},
    "blocked_categories": ["secret"],
    "blocked_cwes": ["CWE-89"],
    "blocked_rule_ids": [],
    "fix_min_severity": "high",
    "codebase_review_interval_days": 90,
    "block_incomplete_scans": true
  }
}
```

This policy tolerates no critical or high finding in the code, at most ten medium findings, none
older than 90 days, no critical vulnerable dependency, no high one older than 30 days, and
blocks any secret and any SQL injection (CWE-89); after a review, the agent fixes the critical and
high findings. It also asks for a full codebase review every 90 days, and blocks on an
[incomplete code scan](#incomplete-code-scans).

## Findings to fix

A policy also sets the [findings to fix](../reference/prompts-tools.md#findings-to-fix): after a
review of one of its projects, the agent fixes in the code the confirmed findings of that
severity or above (`fix_min_severity` in the rules). An open finding of
that severity or above also fails the [gate](gate.md) of its projects, whatever the limits of the
policy: a policy that limits neither `critical` nor `high` still blocks them when its findings
to fix are `high`. It replaces, for its
projects, the setting of the projects without a policy, chosen in the **Findings to fix without
a policy** card of the **Security policies** page (or `SECREVIEW_FIX_MIN_SEVERITY`). That
setting is also the threshold of the [gate](gate.md) of the projects without a policy: an open
finding of that severity or above fails it (`high` when the setting is empty). With a
default policy, every project has a policy: that card is greyed out and unused. The prompts,
`get_review_checklist` and `scan_code`, which do not know the project, give the severity of the
default policy.

**Leave it empty to let the limits decide.** The agent then fixes what
[blocks the gate](../reference/prompts-tools.md#unblock-the-gate), and always the critical and high
findings its own change brings; a finding within the limits stays open without blocking. Set a
severity for zero tolerance: with `high`, a single open high finding blocks, even when `max_open`
tolerates three.

## Periodic full codebase review

A policy can ask for a [full codebase review](../usage/projects.md#full-codebase-review) of its
projects every so many days (`codebase_review_interval_days` in the rules, 1 to 3650; empty: not
periodic). To change or remove it for one project,
[override its policy](../usage/projects.md#security-policy).

The page of a project no longer sets an interval. One set earlier, or with the
[API](../advanced/access-control-api.md#full-codebase-review-of-a-project), can only make the policy
stricter: the shorter one applies, until it is removed from the page of the project.

| Policy | Project | Interval applied |
|---|---|---|
| 90 days | not set | 90 days |
| 90 days | 30 days | 30 days |
| 90 days | 180 days | 90 days |
| none | 30 days | 30 days |

An override copies all the rules: the project no longer follows the later changes of its policy.

It is a reminder to the MCP agent: the [gate](gate.md) does not depend on it. A project never
reviewed in full is due as soon as the policy is saved: with a default policy, that can be many
projects at once.

!!! warning "Upgrade both servers together"
    A version that does not know this rule cannot read a policy saved by a newer one: its gate
    then blocks. Upgrade the MCP server and the Controller server together, before saving a policy.

## Incomplete code scans

On a very large project, OpenGrep may [give up rules](../advanced/architecture/scan-engine.md#how-long-a-scan-takes-and-how-much-memory)
for lack of memory or time: the scan succeeds, but findings may be missing. By default, this is only a
warning (`security-review-ci`, SARIF log, page of the report). With `block_incomplete_scans`
(**Fail the gate when the code scan is incomplete** in the editor), it also blocks, with an
`incomplete_scan` violation:

| Verdict | Scan judged |
|---|---|
| `scan-codebase`, `--changed` included | The scan itself |
| `gate` | The latest saved code scan of the project, or of the branch with `--branch` or `--new-only`; with `--report-id`, that report |
| `gate --new-only --diff-aware` | The scan of the head commit |

Only a complete scan unblocks it: no triage decision does. Exclude the generated and third-party code,
scan with fewer jobs, or raise `SECREVIEW_OPENGREP_MAX_MEMORY_MB`, then scan the commit again, without
`--skip-if-saved`, which keeps the saved scan. A scan saved before this version, or run by an older
scan engine, does not tell whether it was complete: it does not block.

## Policy of a project

The gate of a project applies its own policy, else the **default** policy. Without any policy,
the gate keeps its threshold `high`: a policy **replaces** that default threshold. The
**Security policies** page and its editor therefore warn about a policy that lets critical or
high findings stay open: limited neither by `max_open` nor by `max_age_days`, nor covered by its
findings to fix. Deleting a policy sends its projects back to the default policy. A project may also have its policy
[overridden for itself alone](../usage/projects.md#security-policy): those rules then judge its
gate, set its findings to fix and the interval of its full reviews.

The gate and the verdict of the pipeline scans apply the policy: `security-review-ci gate`,
`scan-codebase` and `scan-deps`, the MCP tool `check_project_gate` and the editors
([details](gate.md#answer-of-the-gate)). The exit code stays `0` (passes), `1` (blocked) or `2`
(error).

## With `--fail-on`

`--fail-on` is optional. When given, it applies **on top of** the policy: it can only make the gate
stricter, never looser.

| Policy | `--fail-on` | Threshold applied |
|---|---|---|
| none | not given | `high` |
| none | `medium` | `medium` |
| yes | not given | the policy alone, its [findings to fix](#findings-to-fix) included |
| yes | `critical` | the policy, and no open critical finding |

An older `security-review-ci` always sends `--fail-on high`: with a policy, that adds the
threshold `high` to it. Upgrade the client, or the pipeline keeps blocking on `high`.

The REST API of the policies is in [Security policies through the REST API](../advanced/policies-api.md);
the changes are recorded in the [audit log](../advanced/audit-log.md).
