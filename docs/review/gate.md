# CI/CD gate

Without an agent or an MCP client, a Jenkins, GitLab or GitHub job can block a deployment while
critical findings remain open. The `security-review-ci gate` command does it through the
Controller server REST API, with a [`ci` token](../advanced/architecture/ci.md#ci-token-and-visible-projects): it needs only Python 3.14
on the build agent (no database driver, no SQLModel, no database URL). The Controller server CLI
(`security-review-controller`) has no pipeline command.

```bash
security-review-ci gate --project portal
# exit code: 0 = passes, 1 = blocked, 2 = error (project/report not found, outside the token,
# Controller server unreachable, token refused)
# options: --report-id N to judge only one report, --fail-on SEV to add a threshold,
# --require-review to also require an agent review of the change (see below),
# --new-only to judge only what a pull request brings (see below)
```

By default the gate judges the **whole project**: the open findings of all its reports,
whatever their branch. `--branch B` judges only the reports of branch `B` and those without a
branch.

The gate applies the [security policy](policies.md) of the project (its own, else the default
policy). `--fail-on` is optional: when given, it applies **on top of** the policy and can only make
the gate stricter, never looser. Without a policy and without `--fail-on`, the threshold is the severity of the
[findings to fix of the projects without a policy](policies.md#findings-to-fix), else `high`; a
policy replaces that default threshold with its own [findings to fix](policies.md#findings-to-fix)
(none when they are empty), and `--fail-on` then applies only if it is stricter.

## Answer of the gate

The answer (`GET /api/v1/ci/gate`, `GET /api/v1/ide/gate`, tool `check_project_gate`) holds
`passed`, `branch` and `new_since` (the branch judged and the target of the
[pull request](#judging-a-pull-request-new-findings-only), null when not given), `fail_on` (null when not given), `policy` (`{id, name}`, or null without a policy),
`review_required` and `review_report_id` ([agent review](#requiring-an-agent-review)) and
`violations`: one entry per broken rule, with `rule` (`fail_on`, `max_open`, `max_age`,
`blocked_category`, `blocked_cwe`, `blocked_rule` or
[`incomplete_scan`](policies.md#incomplete-code-scans)), `dimension` (`code`, `dependencies` or
null), `severity`, `limit`, `value`, `count` and a readable `message`. `security-review-ci gate`
prints this JSON answer on its standard output and, when the gate fails, explains why on its
error output, which the CI log shows:

```text
RESULT: BLOCKED (3 finding(s), policy Production)
  - code: 2 open critical finding(s), limit 0
  - …
```

A [New Code gate](#judging-a-pull-request-new-findings-only) blocked by a missing or incomplete
codebase scan, without any violation, names the commit to scan
(`the head commit <sha> has no complete codebase scan`). `scan-codebase` and `scan-deps`, judged by the same policy, print
the same verdict on their standard output, or `RESULT: OK`.

The client, its installation, the `ci` token and pipeline examples for GitHub Actions, GitLab CI,
Jenkins, Azure Pipelines, Bitbucket Pipelines and CircleCI: see
[Pipeline client (CI/CD)](../advanced/architecture/ci.md).

A finding stops blocking when a person moves it to `fixed`, `accepted`, `false_positive` or
`acknowledged` (an `info` observation read) in
the [web interface](../usage/triage.md): the decision stays recorded in
the database with its reason and its approver. An agent can only propose a status
(`propose_finding_status`), which does not unblock the gate. An acceptance or a false positive
expires: from its expiry date, the finding blocks again. Fourteen days before, the gate warns:
`expiring_soon` counts the decisions at or above the threshold that expire within
`expiry_warning_days` (14), and `security-review-ci gate` prints a warning on the error output,
without changing its exit code. A decision is carried to the same
issue raised by a later report ([finding reported again](../usage/triage.md#finding-reported-again)):
the gate of the next report does not block on an accepted risk, nor does the exit code of
`scan-codebase` and `scan-deps`, saved or not, until the decision expires (see
[typical pipeline](../advanced/architecture/ci.md#typical-pipeline)).

## Judging a pull request (new findings only)

Like the *new code* of other analysers, `--new-only` makes the gate of a pull request fail only
on the findings **the pull request brings**: an issue already reported on the target branch
does not block it, whatever its status there. With many developers, the
[typical pipeline](../advanced/architecture/ci.md#typical-pipeline) uses its diff-aware form, the
New Code gate, on the pull requests and on the pushes to the main branch.

```bash
security-review-ci scan-codebase . --project portal --save
security-review-ci gate --project portal --new-only
```

- The branch is `--branch`, else the source branch of the pull request read from the CI/CD
  variables (as for `scan-codebase`), else the branch checked out by git.
- The target is `--base-branch`, else read from the variables of the pull request:
  `GITHUB_BASE_REF`, `CI_MERGE_REQUEST_TARGET_BRANCH_NAME`, `CHANGE_TARGET` (Jenkins),
  `SYSTEM_PULLREQUEST_TARGETBRANCH` (Azure Pipelines), `BITBUCKET_PR_DESTINATION_BRANCH`.
  The command says on the error output where it read each one.
- A finding is new when a report of the branch holds its issue and no report of the target
  branch nor report without a branch does (issues are compared by their fingerprint, see
  [finding reported again](../usage/triage.md#finding-reported-again)). The policy and
  `--fail-on` then apply to these findings only.
- Without a target (a pipeline that builds a branch, not a pull request) or on the target
  itself, the gate judges the whole branch, as `--branch` does: the same command fits every
  pipeline.
- The target branch needs reports of its own (a `scan-codebase --save` in its pipeline): otherwise,
  every finding of the pull request counts as new.
- `--base-branch` needs `--new-only`, and `--report-id` goes with neither `--branch` nor
  `--new-only` (code `2`).

### Diff-aware New Code gate

`gate --new-only --diff-aware` judges only what a change brings, and is the form the typical
pipeline uses. It compares the saved scans of two commits, the merge base and the checked-out
head, and classifies each finding as new, existing or indeterminate from the changed lines and,
for a source-to-sink path, every location OpenGrep recorded (`source`, `intermediate`, `sink`),
even in several files. Without a scan of the merge base, it uses the nearest scanned ancestor.
To set it up, see [Initialize a project](../advanced/architecture/ci.md#initialize-a-project) and
the [pipeline setup](../advanced/architecture/ci.md#diff-aware-new-code-gate):

```bash
# Each branch pipeline must first store its complete scan
security-review-ci scan-codebase . --project portal --save
security-review-ci scan-deps . --project portal --save
# In the pull request pipeline
security-review-ci gate --project portal --new-only --diff-aware
```

- The Controller server must have a complete `scan-codebase --save` report for the exact merge-base commit
  and the checked-out head commit, with the corresponding branch and commit metadata. Missing
  reports are not sufficient evidence, nor are reports that skipped a file of the diff (listed
  in `skipped_changed_files`); a skipped file outside the diff does not matter. A report the
  client marked **not exact** (a modified working tree saved under the SHA of `HEAD`) is never
  a snapshot: see [exact snapshots](../advanced/architecture/ci.md#exact-snapshots).
- Both snapshots must be scanned with the same `--exclude` globs: otherwise a finding of a
  directory excluded on one side only would look new or fixed, so every finding is
  indeterminate (`exclusions_mismatch`) and the gate blocks.
- A changed taint-path node, including an intermediate node in a file different from the
  finding's file, classifies the finding as new.
- A comparable unchanged path is existing. Without a taint path, a finding whose fingerprint is
  in the base snapshot is existing when its matched line is untouched on both sides of the diff,
  whatever else changed; when that line changed, it is indeterminate.
- An indeterminate finding is never treated as an existing one: it is judged like a new one,
  and blocks at the threshold of the policy (`--fail-on`). Missing or incomplete snapshots block
  on their own.
- The client resolves the target branch locally, from `origin`, and can fetch it when the
  checkout does not contain it; the CI runner therefore needs access to the `origin` remote.
- When the checkout has a manifest, a lockfile or an SBOM, the gate also compares the
  `scan-deps --save` reports of both commits: an advisory is new only when the change adds the
  dependency or a version it affects, and is then judged by the `dependencies` dimension of the
  policy; an advisory published since against an unchanged dependency is existing (judged with
  `--overall`). A missing or incomplete dependency scan blocks; `--no-dependencies` leaves the
  dependencies out ([dependencies in the New Code gate](../advanced/architecture/ci.md#dependencies-in-the-new-code-gate)).
- Each evaluation is stored: the report page shows it, and an agent reads it with the MCP tool
  `get_new_code_evaluation`.
- Without `--diff-aware`, `--new-only` only compares the fingerprints of the findings, as
  described above.

See also [Whole codebase analysis](analysis/scan-codebase.md) and the
[CI/CD pipeline client documentation](../advanced/architecture/ci.md).

### Standalone branch gate: New Code and Overall Code

For a standalone branch (not a pull request), use `gate --new-only --diff-aware`: without a pull
request target, the gate judges the branch on its own, as `--branch-mode` does (which forces it).
The commit the branch had before the push (GitLab `CI_COMMIT_BEFORE_SHA`, the GitHub push event),
else the previous commit (`HEAD^`), is the New Code baseline and must have a complete saved
`scan-codebase` snapshot on the same branch. The current head must also have a complete snapshot.
The gate evaluates **New Code**: findings introduced since the previous commit, using the same
fail-closed classification as pull requests.

Add `--overall` (with `--diff-aware`, in branch mode or not) to also evaluate **Overall Code**:
every open finding in the head snapshot, existing ones included. The gate then passes only when
both scopes pass. It is off by default, so that the existing backlog does not block every push. Pass `--base-branch main` to use an explicit reference branch instead,
or `--base-commit SHA` to compare with a given commit of the same branch (a pre-push hook passes
the commit the remote already has, so that every pushed commit is New Code).
`--new-code-period` sets the baseline from a period instead: `previous-version` (the latest tag
before `HEAD`, a tag on `HEAD` itself excluded) or `days:N` (the branch as it was `N` days ago).
When that commit has no saved scan, its nearest scanned ancestor is used. Missing baseline
snapshots fail closed.

```bash
security-review-ci gate --project portal --new-only --diff-aware \
  --new-code-period previous-version
```

## Requiring an agent review

The [instructions of the MCP server](../advanced/architecture/mcp-server.md#prompts-tools-and-resources)
ask the agent for a security review of every change, but the developer controls the agent. To
make the review mandatory, the pipeline of the pull request adds `--require-review`: the gate
then also fails (code `1`) when no review written by an agent is stored for the change, whatever
the findings.

```bash
BASE=$(git merge-base origin/main HEAD)
security-review-ci gate --project portal --require-review \
  --review-branch "$BRANCH" --review-commits "$(git rev-list "$BASE..HEAD") $BASE"
```

- The review must be a report of the project on `--review-branch`, stored for one of
  `--review-commits` (100 at most, full or abbreviated ids, separated by spaces, commas or new
  lines): the commits of the pull request **and its base**, since an agent often reviews before
  it commits. The branch is the source branch of the pull request (`$GITHUB_HEAD_REF`,
  `$CI_MERGE_REQUEST_SOURCE_BRANCH_NAME`...): the one the agent gives to `save_security_report`.
- The job needs the history of the branch for `git merge-base` (GitHub Actions:
  `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`).
- Only the reports of an agent count: the review prompts and `security-review-ci report`
  `codebase-review`). The `scan-codebase` and `dependency-scan` reports of the pipeline never do.
- The answer gives `review_required: true` and the id of the review found in
  `review_report_id` (null: none, and the command says so on the error output).
- A commit pushed after the review, without a new one, still passes when an earlier commit of
  the pull request was reviewed. With a branch protection rule, no change is merged without a
  review.
