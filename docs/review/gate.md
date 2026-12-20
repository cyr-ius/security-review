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
# --require-review to also require an agent review of the change (see below)
```

The gate applies the [security policy](policies.md) of the project (its own, else the default
policy). `--fail-on` is optional: when given, it applies **on top of** the policy and can only make
the gate stricter, never looser. Without a policy and without `--fail-on`, the threshold is the severity of the
[findings to fix of the projects without a policy](policies.md#findings-to-fix), else `high`; a
policy replaces that default threshold with its own [findings to fix](policies.md#findings-to-fix)
(none when they are empty), and `--fail-on` then applies only if it is stricter.

## Answer of the gate

The answer (`GET /api/v1/ci/gate`, `GET /api/v1/ide/gate`, tool `check_project_gate`) holds
`passed`, `fail_on` (null when not given), `policy` (`{id, name}`, or null without a policy),
`review_required` and `review_report_id` ([agent review](#requiring-an-agent-review)) and
`violations`: one entry per broken rule, with `rule` (`fail_on`, `max_open`, `max_age`,
`blocked_category`, `blocked_cwe` or `blocked_rule`), `dimension` (`code`, `dependencies` or
null), `severity`, `limit`, `value`, `count` and a readable `message`. The command prints:

```text
RESULT: BLOCKED (3 finding(s), policy Production)
  - code: 2 open critical finding(s), limit 0
  - …
```

or `RESULT: OK`. The verdict of `scan-code` and `scan-deps` follows the same policy.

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
`scan-code` and `scan-deps`, saved or not, until the decision expires (see
[typical pipeline](../advanced/architecture/ci.md#typical-pipeline)).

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
  (`security-review`, `api-security-review`, `configuration-review`, `dependency-review`,
  `codebase-review`). The `code-scan` and `dependency-scan` reports of the pipeline never do.
- The answer gives `review_required: true` and the id of the review found in
  `review_report_id` (null: none, and the command says so on the error output).
- A commit pushed after the review, without a new one, still passes when an earlier commit of
  the pull request was reviewed. With a branch protection rule, no change is merged without a
  review.
