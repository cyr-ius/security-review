# Gate in detail

This page gives the exact behaviour of the [CI/CD gate](../review/gate.md): its answer, how it
classifies findings and its edge cases.

## Response format

The same answer comes from `GET /api/v1/ci/gate`, `GET /api/v1/ide/gate` and the MCP tool
`check_project_gate`. `security-review-ci gate` prints it as JSON on its standard output.

| Field | Content |
|---|---|
| `passed` | Verdict |
| `branch` | Branch judged, null when not given |
| `new_since` | Target of the pull request, null when not given |
| `fail_on` | Threshold given by the caller, null when not given |
| `policy` | `{id, name}`, or null without a policy |
| `review_required` | An [agent review](#agent-review-rules) was required |
| `review_report_id` | Review found, null when none |
| `violations` | One entry per broken rule |

Each violation holds:

- `rule`: `fail_on`, `max_open`, `max_age`, `blocked_category`, `blocked_cwe`, `blocked_rule` or
  [`incomplete_scan`](../review/policies.md#incomplete-code-scans);
- `dimension`: `code`, `dependencies` or null;
- `severity`, `limit`, `value`, `count`;
- `message`, readable.

### Output of the command

When the gate fails, the reasons go to the error output, so that the CI log shows them.
`scan-codebase` and `scan-deps`, judged by the same policy, print the same verdict on their
standard output, or `RESULT: OK`.

A New Code gate blocked by a missing or incomplete codebase scan, without any violation, names the
commit to scan (`the head commit <sha> has no complete codebase scan`).

### Expiring decisions

`expiring_soon` counts the accepted or false-positive findings at or above the threshold that
expire within `expiry_warning_days` (14). The command prints a warning on the error output,
without changing its exit code.

A decision is carried to the same issue raised by a later report
([finding reported again](../usage/triage.md#finding-reported-again)). The gate of that report
does not block on it, and neither does the exit code of `scan-codebase` and `scan-deps`, saved or
not, until the decision expires.

## New findings only

`--new-only` without `--diff-aware` compares fingerprints.

**Branches**

- The branch is `--branch`, else the source branch of the pull request read from the CI/CD
  variables (as for `scan-codebase`), else the branch checked out by git.
- The target is `--base-branch`, else read from the variables of the pull request:
  `GITHUB_BASE_REF`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `CHANGE_TARGET` (Jenkins),
  `SYSTEM_PULLREQUEST_TARGETBRANCH` (Azure Pipelines), `BITBUCKET_PR_DESTINATION_BRANCH`.
- The command says on the error output where it read each one.

**What is new**

- A finding is new when a report of the branch holds its issue, and no report of the target branch
  nor report without a branch does.
- Issues are compared by their fingerprint
  ([finding reported again](../usage/triage.md#finding-reported-again)).
- The policy and `--fail-on` apply to these findings only.

**Edge cases**

- Without a target, or on the target itself, the gate judges the whole branch, as `--branch` does.
- Without reports on the target branch, every finding of the pull request counts as new.
- `--base-branch` needs `--new-only`. `--report-id` goes with neither `--branch` nor `--new-only`
  (code `2`).

## Diff-aware New Code gate

`gate --new-only --diff-aware` compares the saved scans of the merge base and of the checked-out
head. Without a scan of the merge base, it uses the
[nearest scanned ancestor](architecture/ci.md#diff-aware-new-code-gate).

### Required snapshots

The Controller server must hold a complete `scan-codebase --save` report for both exact commits,
with the matching branch and commit metadata. These are **not** enough:

- a missing report;
- a report that skipped a file of the diff, listed in `skipped_changed_files` (a skipped file
  outside the diff does not matter);
- a report the client marked not exact ([exact snapshots](architecture/ci.md#exact-snapshots)).

Missing or incomplete snapshots block on their own.

Both snapshots must use the same `--exclude` globs. Otherwise a finding of a directory excluded on
one side only would look new or fixed: every finding is then indeterminate
(`exclusions_mismatch`) and the gate blocks.

### Classification of the code findings

The gate uses the changed lines and, for a source-to-sink path, every location OpenGrep recorded
(`source`, `intermediate`, `sink`), even across several files.

| Case | Classification |
|---|---|
| A node of the taint path changed, even in another file than the finding | new |
| Comparable taint path, unchanged | existing |
| No taint path, fingerprint in the base, matched line untouched on both sides of the diff | existing |
| No taint path, fingerprint in the base, matched line changed | indeterminate |

An indeterminate finding is never treated as existing: it is judged like a new one, and blocks at
the threshold of the policy (`--fail-on`).

The client resolves the target branch locally, from `origin`, and can fetch it when the checkout
does not contain it. The CI runner therefore needs access to the `origin` remote.

Each evaluation is stored: the report page shows it, and an agent reads it with the MCP tool
`get_new_code_evaluation`.

### Classification of the dependencies

When the checkout has a manifest, a lockfile or an SBOM, the gate also compares the
`scan-deps --save` reports of both commits.

A dependency-scan report keeps the resolved versions of every component of its files (at most
`SECREVIEW_MAX_DEPENDENCY_INVENTORY`). The Controller server therefore knows what the base had,
even without an advisory.

An advisory of the head is identified by its ecosystem, package, file and id, without the version.

| In the base, the package of the same file | Classification |
|---|---|
| is absent | **new** (`dependency_added`) |
| has the same version | existing (`dependency_unchanged`) |
| has another version, also affected according to the current advisory database | existing (`version_changed_still_affected`) |
| has another version that is not affected | **new** (`version_changed_introduces_advisory`) |
| the database no longer lists the advisory, the base reported it | existing |
| the database no longer lists the advisory, the base did not report it | indeterminate (`advisory_unknown`) |

- An advisory published since against an unchanged dependency does not block the change.
- An upgrade or a downgrade that brings an advisory is new.
- New and indeterminate findings are judged by the `dependencies` dimension of the
  [security policy](../review/policies.md). Existing ones only with `--overall`.
- A version change that brings no advisory is never judged. The evaluation only counts the
  components added, removed or changed (`dependency_changes`) and the advisories resolved
  (`resolved_advisories`).
- Hygiene issues (`DEP-*`) are classified by their manifest line, like code findings.

### Missing dependency scans

The gate blocks (fail closed) when:

- the dependency scan of either commit is missing;
- it was saved by an older Controller server (no inventory), or holds too many components;
- a dependency file of the diff is missing from it, or was not checked (`vulnerability_check`
  other than `performed`).

An unchecked file outside the diff does not matter: its dependencies did not change.

The base fallback looks for an ancestor with both saved scans, code and dependencies.
`scan-deps --save --skip-if-saved` with a full `--commit` SHA exits `0` without scanning when the
Controller server already has the dependency scan of that commit on the branch.

`--no-dependencies` leaves them out (the result says `dependencies_evaluated: false`). A
Controller server older than this comparison refuses the field: the client then judges the code
only and warns on stderr, without failing
(`warning: the controller does not compare dependencies (older version)`).

!!! note "Upgrade"
    A diff-aware pipeline must save the dependency scan of both commits (`scan-deps --save`), or
    pass `--no-dependencies`. Otherwise the gate blocks.

## New Code baselines

Without a pull request target (no target variable, or a target equal to the branch), the gate
judges the branch on its own. It says so on stderr:
`note: no pull request target: the New Code of branch <b> is judged against an earlier commit of the branch (--branch-mode)`.

`--branch-mode` forces this mode. It is refused when a pull request target is detected.

The default baseline is, in order:

1. the commit the branch had before the push: GitLab `CI_COMMIT_BEFORE_SHA`, else the `before`
   field of the GitHub push event;
2. `HEAD^`, without these values or when the checkout lacks that commit.

Only a full commit SHA counts: the zeros of a new branch are ignored. The command says which one
it read (`note: --base-commit not given, commit <sha> read from <source>`).

Choose another baseline with only one of:

| Option | Baseline |
|---|---|
| `--base-branch main` | An explicit reference branch |
| `--base-commit <sha>` | A commit of the same branch (full SHA) |
| `--new-code-period previous-version` | The latest version tag before `HEAD`, a tag on `HEAD` excluded |
| `--new-code-period days:N` | The branch as it was `N` days ago |

- `--base-commit` suits a pre-push hook: give the commit the remote already has, so that every
  pushed commit is New Code.
- The baseline needs the same saved scans, code and dependencies. The head needs complete ones too.
- With `--new-code-period`, the nearest scanned ancestor is used when the commit has no saved
  scan. The checkout needs the tags and the history of the period.
- A missing baseline snapshot blocks the gate (fail closed).
- Keep the full history (GitHub Actions: `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`).

`--overall` (with `--diff-aware`, in branch mode or not) also evaluates every open finding of the
head snapshot. The gate then passes only when both scopes pass.

## Agent review rules

With `--require-review`:

- The review must be a report of the project on `--review-branch`, saved for one of
  `--review-commits`.
- `--review-commits` takes 100 ids at most, full or abbreviated, separated by spaces, commas or new
  lines.
- Give the commits of the pull request **and its base**: an agent often reviews before it commits.
- The branch is the source branch of the pull request (`$GITHUB_HEAD_REF`,
  `$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`...), the one the agent gives to `save_security_report`.

Only the reports of an agent count, written by the review prompts or by
`security-review-ci report`: `security-review`, `api-security-review`, `configuration-review`,
`dependency-review` and `codebase-review`. The `scan-codebase` and `dependency-scan` reports of the
pipeline never do.

The answer gives `review_required: true` and the review found in `review_report_id` (null: none,
and the command says so on the error output).

A commit pushed after the review, without a new one, still passes when an earlier commit of the
pull request was reviewed. With a branch protection rule, no change is merged without a review.

## Policy edge cases

See [Security policies](../review/policies.md) for the rules themselves.

### Which scan is judged for incomplete scans

With `block_incomplete_scans`:

| Verdict | Scan judged |
|---|---|
| `scan-codebase`, `--changed` included | The scan itself |
| `gate` | The latest saved code scan of the project (of the branch with `--branch` or `--new-only`) |
| `gate --report-id` | That report |
| `gate --new-only --diff-aware` | The scan of the head commit |

- Only a complete scan unblocks it: no triage decision does.
- To get one, exclude generated and third-party code, scan with fewer jobs or raise
  `SECREVIEW_OPENGREP_MAX_MEMORY_MB`.
- Then scan the commit again without `--skip-if-saved`, which keeps the saved scan.
- A scan saved before this rule existed, or run by an older scan engine, does not tell whether it
  was complete: it does not block.

### Older versions

- An older `security-review-ci` always sends `--fail-on high`. With a policy, that adds the
  threshold `high`. Upgrade the client, or the pipeline keeps blocking on `high`.
- A version that does not know `codebase_review_interval_days` cannot read a policy saved by a
  newer one: its gate then blocks. Upgrade the MCP server and the Controller server together,
  before saving a policy.

### Severity given without a project

The prompts, `get_review_checklist` and `scan_code` do not know the project: they give the severity
to fix of the default policy.

### Interval set on a project

The page of a project no longer sets a review interval. One set earlier, or with the
[API](access-control-api.md#full-codebase-review-of-a-project), can only make the policy stricter:
the shorter one applies, until it is removed from the page of the project.

| Policy | Project | Interval applied |
|---|---|---|
| 90 days | not set | 90 days |
| 90 days | 30 days | 30 days |
| 90 days | 180 days | 90 days |
| none | 30 days | 30 days |
