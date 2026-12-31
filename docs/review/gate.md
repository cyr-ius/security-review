# CI/CD gate

The gate blocks a pipeline (and so a deployment) while findings break your security rules.
It needs no agent and no MCP client: any Jenkins, GitLab or GitHub job can run it.

The command is `security-review-ci gate`. It asks the Controller server, so the build agent only
needs:

- Python 3.14 (no database driver, no database URL);
- a [`ci` token](../advanced/architecture/ci.md#ci-token-and-visible-projects).

The Controller server CLI (`security-review-controller`) has no pipeline command.

## Choose the command

| You want to | Command |
|---|---|
| Judge only what a change brings (recommended) | `gate --new-only --diff-aware` |
| Judge the whole project, existing findings included | `gate` |
| Also require a review by the agent | `gate --require-review` ([how](#requiring-an-agent-review)) |

```bash
security-review-ci gate --project portal
```

Without `--project`, the project is named after the repository. All options:
[Command line](../reference/cli.md#security-review-ci).

The recommended pipeline saves a scan of the code and the dependencies, then runs the gate:

```bash
COMMIT="$(git rev-parse HEAD)"
security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
    --with-base --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci gate --new-only --diff-aware
```

Ready-made files for GitHub Actions, GitLab CI, Jenkins, Azure Pipelines, Bitbucket Pipelines and
CircleCI: [Pipeline client](../advanced/architecture/ci.md#examples-by-platform).

## What makes the gate fail

The gate applies the [security policy](policies.md) of the project, else the default policy.

Without any policy, the threshold is the severity of the
[findings to fix](policies.md#findings-to-fix) set for projects without a policy, else `high`.

`--fail-on SEV` is optional. It adds a threshold on top of the policy: it can make the gate
stricter, never looser.

By default, `gate` judges the **whole project**: the open findings of all its reports, on every
branch. `--branch B` keeps only the reports of branch `B` and those without a branch.

## Answer of the gate

| Exit code | Meaning | What to do |
|---|---|---|
| `0` | Passes | Nothing |
| `1` | Blocked | Read the reasons in the CI log (see below) |
| `2` | Error | Check the URL, the token and the project name |

Code `2` also covers a report not found, a project outside the token and a refused token.

When the gate fails, the log says why:

```text
RESULT: BLOCKED (3 finding(s), policy Production)
  - code: 2 open critical finding(s), limit 0
  - …
```

| You read | What to do |
|---|---|
| `open critical finding(s), limit 0` (or another severity) | Fix them, then scan again. Or have a person [triage them](../usage/triage.md) |
| A finding open for too long | The deadline of the policy has passed: fix it or have it triaged |
| `the head commit <sha> has no complete codebase scan` | Run `scan-codebase --save` on that commit, then the gate again |
| `no agent security review is stored for this change` | Ask the agent to review the change and save its report on this branch |
| An [incomplete code scan](policies.md#incomplete-code-scans) | Exclude generated and third-party code, then scan again |

The command also prints the full answer as JSON on its standard output. Its fields are described
in [Gate in detail](../advanced/gate.md#response-format).

### Unblock a finding

A finding stops blocking when a person, in the [web interface](../usage/triage.md), moves it to
`fixed`, `accepted`, `false_positive` or `acknowledged` (an `info` observation read). The decision
is kept with its reason and its approver.

An agent can only propose a status (`propose_finding_status`). This does not unblock the gate.

!!! warning "Decisions expire"
    From its expiry date, an accepted risk or a false positive blocks again. The gate warns
    14 days before, without changing its exit code.

A decision follows the same issue in later reports
([finding reported again](../usage/triage.md#finding-reported-again)). Until it expires, neither
the gate nor the scans block on it.

## Judging a pull request (new findings only)

With `--new-only`, a pull request fails only on the findings **it brings**. An issue already
reported on the target branch does not block it, whatever its status there.

```bash
security-review-ci scan-codebase . --project portal --save
security-review-ci gate --project portal --new-only
```

- The branches are read from the CI/CD variables. You can give them with `--branch` and
  `--base-branch`.
- The target branch needs saved reports of its own. Otherwise every finding counts as new.
- On a build of a branch, without a pull request, the same command judges the whole branch.

The exact rules are in [Gate in detail](../advanced/gate.md#new-findings-only).

### Diff-aware New Code gate

`gate --new-only --diff-aware` is the recommended form. It compares the saved scans of two
commits, before and after the change, and looks at the changed lines.

```bash
# Each branch pipeline must first store its complete scan
security-review-ci scan-codebase . --project portal --with-deps --save
# In the pull request pipeline
security-review-ci gate --project portal --new-only --diff-aware
```

Three things to know:

- Both commits need a complete saved scan, with the same `--exclude` options. A missing one
  blocks the gate. The `--with-base` option of the scans creates it for you.
- When the gate cannot tell whether a finding is new, it treats it as new.
- Vulnerable dependencies brought by the change are judged too (`--no-dependencies` skips them).

First setup: [Initialize a project](../advanced/architecture/ci.md#initialize-a-project). How
findings are classified: [Gate in detail](../advanced/gate.md#diff-aware-new-code-gate).

### Standalone branch gate: New Code and Overall Code

The same command works on a push to a branch, without a pull request. **New Code** is then what
the push brings.

Add `--overall` to also judge **Overall Code**: every open finding, existing ones included. It is
off by default, so that the existing backlog does not block every push.

```bash
security-review-ci gate --project portal --new-only --diff-aware \
  --new-code-period previous-version
```

To compare with another reference (branch, commit, last version, last days), see
[New Code baselines](../advanced/gate.md#new-code-baselines).

## Requiring an agent review

The MCP server asks the agent to review every change, but the developer controls the agent. To
make this review mandatory, add `--require-review` in the pull request pipeline.

The gate then also fails (code `1`) when no agent review is saved for the change, whatever the
findings.

```bash
BASE=$(git merge-base origin/main HEAD)
security-review-ci gate --project portal --require-review \
  --review-branch "$BRANCH" --review-commits "$(git rev-list "$BASE..HEAD") $BASE"
```

- `$BRANCH` is the source branch of the pull request: the one the agent saved its report on.
- The job needs the Git history (GitHub Actions: `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`).
- The scans of the pipeline never count as a review.
- `--require-review` cannot be combined with `--diff-aware` yet.

Which reports count: [Gate in detail](../advanced/gate.md#agent-review-rules).

## Go further

- [Security policies](policies.md): decide what blocks.
- [Gate in detail](../advanced/gate.md): answer format, classification rules, edge cases.
- [Pipeline client](../advanced/architecture/ci.md): installation, token, platforms.
- [Whole codebase analysis](analysis/scan-codebase.md).
