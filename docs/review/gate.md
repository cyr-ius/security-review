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
# options: --report-id N to judge only one report, --fail-on SEV to add a threshold
```

The gate applies the [security policy](policies.md) of the project (its own, else the default
policy). `--fail-on` is optional: when given, it applies **on top of** the policy and can only make
the gate stricter, never looser. Without a policy and without `--fail-on`, the threshold is the severity of the
[findings to fix of the projects without a policy](policies.md#findings-to-fix), else `high`; a
policy replaces that default threshold.

## Answer of the gate

The answer (`GET /api/v1/ci/gate`, `GET /api/v1/ide/gate`, tool `check_project_gate`) holds
`passed`, `fail_on` (null when not given), `policy` (`{id, name}`, or null without a policy) and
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
