# Pipeline client (CI/CD)

The pipeline client runs in the CI/CD jobs and on the workstations of the developers: it
sends the files of the repository to the [Controller server](controller.md), which scans them, and
reads the gate, the SARIF log and the trend of a project.

`security-review-ci` is a lightweight client of the Controller server: it calls the pipeline routes of
the REST API (`/api/v1/ci/gate`, `/api/v1/ci/sarif`, `/api/v1/ci/trend`; `/api/v1/ci/scan/code` and
`/api/v1/ci/scan/deps` for the scans; `/api/v1/ci/gate/new-code` and
`/api/v1/ci/gate/new-code/base` for the [New Code gate](#diff-aware-new-code-gate);
`/api/v1/ci/reports` for `report`) and opens no database. It only
uses the Python standard library (Python 3.14), and is published alone on PyPI as
`security-review-ci`, at the version of the server, without its dependencies.

## Installation

| Machine | Command |
|---|---|
| Workstation without Python (Linux, macOS, Windows) | [uv](https://docs.astral.sh/uv/getting-started/installation/), then `uv tool install security-review-ci`: uv downloads a Python when none is installed |
| Build agent or workstation with Python ≥ 3.14 | `uv pip install security-review-ci` in the virtual environment of the job (`--system` without one) |
| Workstation or agent without PyPI, from the Controller server | `uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest …`: the [client of the Controller server](#from-the-controller-server), at its version |
| Agent without access to PyPI | Copy the directory `security_review/ci_client/` (or the `security_review_ci` wheel attached to the GitHub release) and run it with `python3 -m ci_client` |
| Docker | `docker run --rm -v "$PWD:/src:ro" -w /src -e SECREVIEW_CONTROLLER_URL -e SECREVIEW_CI_TOKEN --entrypoint security-review-ci ghcr.io/sec-review/security-review …` |

The `security-review` package also installs `security-review-ci`: do not install both
packages in the same environment. Install the version of your Controller server
(`uv tool install security-review-ci==X.Y.Z`); `uv tool upgrade security-review-ci` updates it.

### From the Controller server

Unless `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false`, the Controller server serves its own client on
`/api/ci-client/`: a links page for `uv --find-links` and the wheel
`security_review_ci-<version>-py3-none-any.whl`, built from its code, at its version. The
developers and the build agents then need neither PyPI nor a version to maintain:

```bash
uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
  security-review-ci@latest scan-deps uv.lock --project shop-api
```

- `--no-index` keeps uv away from PyPI, so no other package of the same name can be installed;
  `@latest` makes uv read the page again at each run and follow the version of the Controller server.
- uv checks the SHA-256 given by the page. Serve the Controller server over HTTPS: uv also accepts a
  plain HTTP URL, but then the page and the wheel can be replaced on the way, SHA-256 included,
  and the developers would run that code (see
  [Controller server in plain HTTP](../commit-hooks.md#controller-server-in-http-without-tls)).
- The two routes are public (uv sends no token) and read-only; like the API documentation, they
  tell the version of the Controller server: `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false` hides them.

## Commands

| Sub-command | Role |
|---|---|
| `gate` | [Gate](../../review/gate.md) of the project |
| `sarif` | SARIF 2.1.0 log of the project, optionally of one branch with `--branch` (`branch` parameter of `GET /api/v1/ci/sarif`, [SARIF export](../reports/sarif.md)) |
| `trend` | Trend report of the project ([Trend report](#trend-report)) |
| `scan-codebase` | Sends the files of the repository to the Controller server, which scans them with its rules ([Whole codebase analysis](../../review/analysis/scan-codebase.md)); `--with-deps` also runs `scan-deps` |
| `scan-deps` | Sends manifests and lockfiles to the Controller server, which checks them against its advisories ([Dependencies](../../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps)) |
| `report` | Stores a whole review written as JSON by an agent without MCP, such as the [Agent Skill](../agent-skill.md#recording-the-review) |
| `lsp` | Language server of the [editors](../ide.md) (stdio; OAuth sign-in from the editor, or personal `ci` token in `SECREVIEW_CI_TOKEN`) |
| `guard` | Checks the files that the coding agent is about to read for hidden text and text addressed to an assistant, offline (hook of the agent, [Read guard](../../review/analysis/read-guard.md)) |

All their options: [Command line](../../reference/cli.md#security-review-ci).

Common options (except `guard` and `lsp`): `--url` (default `SECREVIEW_CONTROLLER_URL`), `--token-stdin` (reads the token
on stdin instead of `SECREVIEW_CI_TOKEN`), `--cafile` (CA of the Controller server certificate),
`--allow-http`, `--timeout` (seconds without an answer, default 900
for `scan-codebase` and `scan-deps`, 60 for the others), `--busy-retries` (default 3).

### Queue of the code scans

`scan-codebase` takes a place in the queue of the Controller server before it sends any file, waits
for its turn, then sends the files once. When a slot is free, its turn comes at once.

- The scans are served by arrival, one per project in turn: a project that starts many scans does
  not make the others wait for all of them.
- `--queue-wait` (seconds, default 900) bounds the wait: beyond, the command fails with exit code
  `2`. `0` skips the queue. Give the job a time limit above this wait and the scan itself.
- With several Controller servers behind a load balancer and no scan engine, the scan may reach one
  whose slots are all taken: the client keeps its place and sends the files again, after 5 to 15
  seconds, within the same limit. With [scan engines](scan-engine.md), any Controller server
  reaches any free engine.
- A client that stops loses its place within 2 minutes. A scan ticket of `scan_codebase` stays
  valid while its scan waits, for one hour at most.
- The clients of an earlier version and the scans of the editors take a slot only when nobody
  waits: update `security-review-ci` in every pipeline.
- `scan-deps` does not queue: it takes no OpenGrep slot.

Without a place (an earlier client, `--queue-wait 0`, more than 500 scans in the queue or 100 for
one token, no active scan engine), the Controller server refuses with `503` and `Retry-After` a
scan that finds no free slot: the client sends it again up to `--busy-retries` times, after the delay asked
for (at most 60 seconds), and a scan ticket of `scan_codebase` stays valid for these tries.
A `503` without `Retry-After` is not retried: the Controller server is stopped, unreachable behind
the reverse proxy, or has no authentication configured.

- The token is never accepted on the command line (process list, job log) and never written in
  an error message.
- Plain HTTP is refused except to `localhost` (or with `--allow-http`), and so are credentials
  in the URL; redirects are not followed, so the token is only sent to the given Controller server.
- The two variables are read from the environment only (the `.env` file is ignored).
- The answers are bounded (64 MiB) and the control characters of the text output are removed.

## `ci` token and visible projects

A `ci` token only reaches the pipeline routes: neither `/mcp`, nor the rest of the REST API,
nor the web interface. It is **always restricted to projects**: it sees the gate, the SARIF
log and the trend of the selected projects only, and only stores scan reports for them; another
project answers `404`, like a project that does not exist. `--project` is
[normalized](../../reference/prompts-tools.md#project-name) like the project of a review: give the repository
name.

- In the web interface, **Tokens** page: **Usage** **CI/CD pipeline**, then tick the
  **Allowed projects**. The secret is shown once.
- From the CLI:

```bash
security-review-controller token create --label jenkins-portal --role ci \
  --project portal --project portal-api
```

On a workstation, a developer uses a
[personal `ci` token](../../usage/tokens.md#personal-mcp-and-ci-tokens) instead, created in
**My account**: it reaches the projects the developer may read, and saves scans only on those
of `reports.write`.

Web sessions and `api` tokens (within the projects they read) and `admin` tokens may also call
the gate, SARIF and trend routes; `mcp` tokens may not, personal ones included. The scans, which store reports, need a `ci` or
`admin` token (`403` otherwise, web sessions included).

## Initialize a project

The examples below run the pipeline; prepare each project once before its first run:

1. **Token**: create a [`ci` token](#ci-token-and-visible-projects) allowed on this project only.
   This also creates the project if it does not exist. Give it the name of the repository,
   otherwise every command needs `--project`.
2. **CI/CD variables**: store the token in a secret of the platform (`SECREVIEW_CI_TOKEN`) and set
   `SECREVIEW_CONTROLLER_URL`.
3. **Pipeline**: copy the [example of your platform](#examples-by-platform) and adapt the version
   of the client, the main branch, the dependency files and the `--exclude` options.
4. **Required gate**: once a push to the main branch has passed, make the job required on the
   pull requests.

Once for the whole Controller server, an administrator also imports the
[advisory database](../../review/analysis/dependencies.md#offline-vulnerability-database-osv-format)
(without it, `--require-database` stops the job with code `2`) and sets the
[security policy](../../review/policies.md), which decides what blocks.

The New Code gate compares each change with an earlier scan, which a new project does not have.
Nothing to run by hand: the `--with-base` option of the scans, in every example, saves the missing
scan first ([first run and missing base](#first-run-and-missing-base)). The findings already in the
code are then the backlog: they show in the web interface, where you can triage them, and do not
block the next changes.

## Typical pipeline

With many developers and an existing backlog, judge each change on the code it brings
(**New Code**): the backlog then never blocks a developer who did not write it, while every scan
is still saved for the history, the SARIF log and the trend. One job runs on each pull request
and on each push to the main branch, with the `ci` token of the project in `SECREVIEW_CI_TOKEN`,
the URL of the Controller server in `SECREVIEW_CONTROLLER_URL` and a checkout with the whole
history (GitHub Actions: `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`):

```bash
COMMIT="$(git rev-parse HEAD)"
security-review-ci scan-codebase . --save --skip-if-saved --with-base \
    --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --save --skip-if-saved --with-base \
    --require-database --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate --new-only --diff-aware
```

1. `scan-codebase` and `scan-deps` send the files to the Controller server, which scans them and
   stores a `scan-codebase` and a `dependency-scan` report of the project
   ([Whole codebase analysis](../../review/analysis/scan-codebase.md), [Dependency analysis](../../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps)).
   Without `--branch`, they read the branch from the CI/CD variables: the source branch of a pull
   request, else the branch built ([Branch of the report](#branch-of-the-report)).
   `--commit "$(git rev-parse HEAD)"` names the commit the gate compares (on a platform that
   builds the merge commit of a pull request, that merge commit); `--skip-if-saved` does not scan
   again a commit already saved on the branch (job run again). The two scans are the snapshots
   the gate compares: neither fails the job when it finds something, the gate decides.
2. `sarif` downloads the open findings of the project, for the code scanning of the platform
   ([SARIF export](../reports/sarif.md)).
3. `gate` judges the code and the dependencies the change brings
   ([diff-aware New Code gate](#diff-aware-new-code-gate), [dependencies](#dependencies-in-the-new-code-gate)). On a pull request, it reads the
   target branch from the variables of the platform and compares with the saved scan of the merge
   base, or of its nearest scanned ancestor: the push jobs of the main branch provide these
   scans. On a push, without a pull request target, it judges the branch on its own (branch
   mode): it compares with the commit the branch had before the push, scanned by the previous
   push job ([Standalone branch](#standalone-branch-new-code-and-overall-code)). The same
   command line therefore fits both jobs.

The pipeline gives no `--fail-on`: the gate and the scans then follow the
[security policy](../../review/policies.md) of the project, which the administrators set and change
in the web interface for every project at once, without touching the pipelines. `--fail-on` only
adds a stricter threshold on top of the policy, for one pipeline.

The exit code of a scan counts the matches that break the security policy of the project or
reach its findings to fix (`fix_min_severity`); without a policy, the matches that reach the
findings to fix of the projects without a policy (web interface or `SECREVIEW_FIX_MIN_SEVERITY`),
else `high`. A `--fail-on` can only make this stricter. It leaves out the matches of an issue
that a person accepted or marked as a false positive in the project, until that decision
expires. `|| [ $? -eq 1 ]` lets a scan that found something (code `1`) go on to the gate, which
decides; an error (code `2`: Controller server unreachable, token refused...) still stops the
job.

Install the client at the version of the Controller server (`X.Y.Z` in the
[examples](#examples-by-platform)). Without `--project`, every command names the project
after the repository, from the CI/CD variables or the `origin` remote of git
([Project of the report](#project-of-the-report)): the same pipeline then fits every repository.
Give `--project` only when the project of the Controller server is not named after the repository.

### What blocks

| Finding | Judged by |
|---|---|
| Brought by the change, in the code | `gate --diff-aware`: the security policy of the project, or `--fail-on` added to it |
| Already in the code (backlog) | Nothing by default; `--overall` judges it with the policy: give the policy deadlines (`max_age_days`) that the backlog can meet, or every change blocks |
| Vulnerable dependency brought by the change (added dependency, new version that an advisory affects) | `gate --diff-aware`: the `dependencies` dimension of the security policy, or `--fail-on` added to it |
| Advisory published since against an unchanged dependency, or still affecting an upgraded one | Nothing by default, like the backlog; `--overall` judges it with the policy (`max_age_days`) |
| Missing or incomplete code or dependency scan, file of the diff skipped or not checked by the scan | The gate blocks (fail closed) |
| Code scan where OpenGrep gave up rules | A warning by default; the gate blocks with a policy that [blocks incomplete scans](../../review/policies.md#incomplete-code-scans) |
| Missing agent review | `--require-review`, with the [whole project gate](#whole-project-gate) only: it cannot be combined with `--diff-aware` yet |

### Adoption and limits

- The first job of a project scans two commits, the one before the change and `HEAD`; the next ones
  scan `HEAD` only ([first run and missing base](#first-run-and-missing-base)).
- On a push, the branch mode compares with the commit the branch had before the push, without
  fallback. GitHub and GitLab give it (push event, `CI_COMMIT_BEFORE_SHA`): a push of several
  commits (rebase merge, direct push) is then judged as a whole. The other platforms compare
  with `HEAD^`: one push of one commit (merge commit or squash of a pull request) keeps it
  scanned, a push of several commits does not. A cancelled job also
  leaves the baseline without a scan: `--with-base` saves the missing one in all these cases.
  Without the option the gate blocks; pass `--base-commit`, or a `--new-code-period`, which falls
  back to the nearest scanned ancestor.
- A shallow clone may lack the commit before the push: the gate and `--with-base` then use `HEAD^`,
  and without any earlier commit there is nothing to compare with. Check out the whole history.
- The gate needs `git` in the image of the job, and may fetch the target branch from `origin`
  when the checkout lacks it.

### Whole project gate

This gate judges all the open findings of the project, backlog included. Use it for a job without
the Git history, with `--require-review`, or for a project whose backlog must block too; it is not
needed to [initialize a project](#initialize-a-project):

```bash
security-review-ci scan-codebase . --save --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --save --require-database \
    --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate
```

`gate` fails (code `1`) while open findings break the [security policy](../../review/policies.md)
of the project, or reach `--fail-on` if given, added to the policy (without a policy: the
findings to fix of the projects without a policy, else `high`), backlog included. On a pull
request, `--new-only` makes it fail only on the findings the pull request brings, compared by
fingerprint ([new findings only](../../review/gate.md#judging-a-pull-request-new-findings-only)),
and `--require-review` also makes it fail without an
[agent review](../../review/gate.md#requiring-an-agent-review) of the change. Without
`|| [ $? -eq 1 ]`, the scans block by themselves.

### Diff-aware New Code gate

The New Code gate (`gate --new-only --diff-aware`) judges only what a change brings. It compares
two saved scans, the one of the merge base (the point where the pull request diverged from the
target branch) and the one of the checked-out commit, and classifies each code finding as new,
existing or indeterminate, from the changed lines and the OpenGrep taint path. The
[dependencies](#dependencies-in-the-new-code-gate) are compared too, by their versions.

Both scans must be complete and each cover the exact commit: a scan of the latest head of the
target branch does not replace the one of the merge base when that branch has moved on since.

When the merge base itself has no saved scan, the gate sends its first 200 first-parent
ancestors to the Controller server (`POST /api/v1/ci/gate/new-code/base`) and compares with the
nearest one scanned on the target branch, saying so on stderr; the evaluation keeps both commits
(`base_commit`, `merge_base_commit`) and sets `base_fallback`. The diff then starts from that
ancestor: the target-branch changes made after it count as changed code, so the gate may judge
more findings as new, never fewer. Saving a scan of every target-branch commit avoids it:
`scan-codebase --save --skip-if-saved` with a full `--commit` SHA exits `0` without scanning
when the Controller server already has a saved scan of that commit on the branch.

#### First run and missing base

With `--with-base` (and `--save --commit`), `scan-codebase` and `scan-deps` look for the commit the
gate compares `HEAD` with: the merge base with the target of the pull request or its nearest
scanned ancestor, else the commit before the push, else `HEAD^`. When the Controller server has no
usable scan of it, the client checks that commit out in a temporary git worktree, scans it with the
same options and saves it on its branch **before** the scan of `HEAD`. It says so on stderr
(`note: <sha> of <branch> had no scan to compare with: saved as report #N`). The gate itself is
never skipped, and the findings of the base never change the exit code of the scan.

- The target branch is read from the CI/CD variables, or given with `--base-branch` (CircleCI): give
  the same one to the gate. The option does not follow the `--base-commit` and `--new-code-period`
  of the gate.
- A base scanned with other `--exclude` options is scanned again.
- The very first commit of a repository has no base. A base without any dependency file has no
  dependency scan either: the gate blocks the change that adds the first manifest, unless it is
  given `--no-dependencies` for that change.
- When the main branch was never scanned, the job of a pull request saves an older commit on it:
  the next push to the main branch brings its findings up to date.

#### Exact snapshots

A snapshot is the latest saved `scan-codebase` report (`scan-deps` for the dependencies) of the
project, branch and commit that is not marked inexact. With `--save`, a `--commit` and files
listed by git, both commands record in the report whether the scanned tree is **exactly** that commit: `HEAD` is the
commit and `git status --porcelain` shows no change under the scanned directory (modified,
staged or untracked file not ignored). Otherwise the report is marked not exact, and the client
says why on stderr: the gate and `--skip-if-saved` ignore it, and use the exact scan of the
commit instead (or block when there is none). A report without the mark (older client,
`--no-git`, or files walked outside a git repository) is still accepted. A file given to
`scan-deps` by name only has to be unmodified: an untracked one, such as an SBOM generated by the
pipeline, is accepted.

A pipeline checkout is clean: scan it before any step that writes files git does not ignore
(build output, generated code). To scan another commit, check it out in a detached worktree
(`git worktree add --detach`, as in the example below), never a copy of the working tree.

The report also records the `--exclude` globs of the scan (`tests/` and `./tests` are the
same). When the base and head snapshots recorded different globs, the gate does not compare
them: every finding is indeterminate (`exclusions_mismatch`), the result says
`exclusions_match: false` with both lists (`base_excludes`, `head_excludes`), and the gate
blocks. `--skip-if-saved` scans again a commit whose saved scan excluded other paths. Give the
same `--exclude` options to every `scan-codebase` of a project.

In the [typical pipeline](#typical-pipeline), the push jobs of the target branch save these
scans. When its commits are not all scanned, the pull-request job can save the exact merge base
itself instead of relying on the fallback, before the scan of `HEAD` and the gate (GitHub Actions
variables; map the source and target branch variables of the other platforms):

```bash
TARGET_BRANCH="$GITHUB_BASE_REF"
SOURCE_BRANCH="$GITHUB_HEAD_REF"
git fetch --no-tags origin "$TARGET_BRANCH"

BASE_COMMIT="$(git merge-base HEAD "origin/$TARGET_BRANCH")"
HEAD_COMMIT="$(git rev-parse HEAD)"
BASE_WORKTREE="$(mktemp -d)/base"
git worktree add --detach "$BASE_WORKTREE" "$BASE_COMMIT"

# Save the exact base snapshot under the target branch (skipped when already saved).
security-review-ci scan-codebase "$BASE_WORKTREE" --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

security-review-ci scan-deps "$BASE_WORKTREE" --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

# Save the exact head snapshot under the source branch.
security-review-ci scan-codebase . --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps . --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]

security-review-ci gate --new-only --diff-aware
```

Do not ignore the scan's `scope`: if a file of the diff was skipped (too large...), the
diff-aware gate fails closed and lists it in `skipped_changed_files`; a skipped file outside the
diff does not matter.

The gate resolves the merge base and changed line ranges itself. It resolves the target branch
from the local ref or `origin`, fetching it when necessary; the runner therefore needs a Git
checkout and access to the `origin` remote. `--diff-aware` requires `--new-only` and a target
branch (detected from pull-request variables or supplied with `--base-branch`), and cannot be
combined with `--require-review` yet. Without `--diff-aware`, `--new-only` only
compares the fingerprints of the findings, whatever the diff
([new findings only](../../review/gate.md#judging-a-pull-request-new-findings-only)).

### Dependencies in the New Code gate

When the checkout has a manifest, a lockfile or an SBOM, `gate --diff-aware` also compares the
dependency scans saved by `scan-deps --save` for the same two commits. A dependency-scan report
keeps the resolved versions of every component of its files (at most
`SECREVIEW_MAX_DEPENDENCY_INVENTORY`), so the Controller server knows what the base had, even
without an advisory. An advisory of the head is identified by its ecosystem, package, file and id,
without the version:

| In the base, the package of the same file... | Classification |
|---|---|
| is absent | **new** (`dependency_added`) |
| has the same version | existing (`dependency_unchanged`): an advisory published since does not block the change |
| has another version that the current advisory database also finds affected | existing (`version_changed_still_affected`) |
| has another version that is not affected | **new** (`version_changed_introduces_advisory`): an upgrade or a downgrade that brings it |
| the advisory database no longer lists the advisory | existing when the base reported it, else indeterminate (`advisory_unknown`) |

New and indeterminate findings are judged by the `dependencies` dimension of the
[security policy](../../review/policies.md); existing ones only with `--overall`. A version
change that brings no advisory is never judged: the evaluation only counts the components added,
removed or changed (`dependency_changes`) and the advisories the change resolves
(`resolved_advisories`). Hygiene issues (`DEP-*`) are classified by their manifest line, like
code findings.

The gate blocks (fail closed) when the dependency scan of either commit is missing, was saved by
an older Controller server (no inventory), holds too many components, or when a dependency file
of the diff is missing from it or was not checked (`vulnerability_check` other than `performed`).
An unchecked file outside the diff does not matter: its dependencies did not change. The base
fallback looks for an ancestor with both saved scans, the code and the dependencies:
`scan-deps --save --skip-if-saved` with a full `--commit` SHA exits `0` without scanning when the
Controller server already has the dependency scan of that commit on the branch.

`--no-dependencies` leaves the dependencies out (the result says `dependencies_evaluated:
false`). A Controller server older than this comparison refuses the field: the client then judges
the code only and warns on stderr (`warning: the controller does not compare dependencies (older
version)`), without failing.

!!! note "Upgrade"
    A diff-aware pipeline must now save the dependency scan of both commits
    (`scan-deps --save`, as in the [typical pipeline](#typical-pipeline)), or pass
    `--no-dependencies`: otherwise the gate blocks, the dependency snapshots being missing.

### Standalone branch: New Code and Overall Code

For a standalone branch pipeline, save a complete codebase scan for every commit,
and a dependency scan when the checkout has a manifest, a lockfile or an SBOM
([dependencies](#dependencies-in-the-new-code-gate)), then run:

```bash
security-review-ci gate --new-only --diff-aware
```

Without a pull request target (no target variable, or a target equal to the branch), the gate
judges the branch on its own, as `--branch-mode` does, and says so on stderr
(`note: no pull request target: the New Code of branch <b> is judged against an earlier commit
of the branch (--branch-mode)`); `--branch-mode` forces it, and is refused when a pull request
target is detected. It compares `HEAD` with the commit the branch had before the push: GitLab
`CI_COMMIT_BEFORE_SHA`, else the `before` field of the GitHub push event (a full commit SHA; the
zeros of a new branch are ignored), and says so on stderr (`note: --base-commit not given,
commit <sha> read from <source>`). Without them, or when the checkout lacks that commit, it
compares with `HEAD^`. The Controller server evaluates New Code
against the changed diff; add `--overall` to also evaluate Overall Code, every open finding in
the head snapshot, in which case either failure blocks the gate. The exact previous-commit snapshot must already be saved on that branch. The checkout must retain
full history (GitHub Actions: `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`).
Choose another baseline with only one of:

- `--base-branch main`: an explicit reference branch;
- `--base-commit <sha>`: a given commit (full SHA), for example the one the remote already has
  in a pre-push hook; it needs the same saved scans, code and dependencies;
- `--new-code-period previous-version` or `days:N`: the latest version tag before `HEAD`, or the
  branch as it was `N` days ago (the checkout needs the tags and the history of the period); its
  nearest scanned ancestor is used when it has no saved scan.

### Branch of the report

Without `--branch`, `scan-codebase`, `scan-deps` and `report` (the latter only if the JSON review has
no `branch`) read the branch from the CI/CD variables, the first one found winning, and print
`note: --branch not given, branch <b> read from <VAR>` on stderr:

| Order | Variable | Platform |
|---|---|---|
| 1 | `GITHUB_HEAD_REF` | GitHub, pull request |
| 2 | `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME` | GitLab, merge request |
| 3 | `CHANGE_BRANCH` | Jenkins, pull request |
| 4 | `SYSTEM_PULLREQUEST_SOURCEBRANCH` | Azure, pull request |
| 5 | `BITBUCKET_BRANCH` | Bitbucket |
| 6 | `CI_COMMIT_BRANCH` | GitLab |
| 7 | `GITHUB_REF` | GitHub (`refs/heads/<branch>`) |
| 8 | `BUILD_SOURCEBRANCH` | Azure (`refs/heads/<branch>`) |
| 9 | `BRANCH_NAME` | Jenkins multibranch |
| 10 | `CIRCLE_BRANCH` | CircleCI |

A value starting with `refs/` counts only under `refs/heads/`: a tag or a pull request ref names
no branch. Without any of these variables (on a workstation, outside a pipeline), they read the
branch checked out in the git repository of the scanned directory (of the current directory for
`report`) and print `read from git`; `--no-git` turns this off, and a detached HEAD names no
branch. `scan-codebase` and `scan-deps --save` fail without a branch (option, variable or git).
A report without a branch is shown in the [editors](../ide.md#which-findings-are-shown) next
to every branch. An explicit `--branch` stays valid.

### Project of the report

`--project` is optional: without it, every command names the project after the repository, and
prints `note: --project not given, project <p> read from <source>` on stderr. The first variable
found wins, and the project is its last segment (`acme/shop-api` gives `shop-api`):

| Order | Variable | Platform |
|---|---|---|
| 1 | `GITHUB_REPOSITORY` | GitHub (`owner/repo`) |
| 2 | `CI_PROJECT_PATH` | GitLab (`group/repo`) |
| 3 | `BITBUCKET_REPO_SLUG` | Bitbucket |
| 4 | `BUILD_REPOSITORY_NAME` | Azure |
| 5 | `CIRCLE_PROJECT_REPONAME` | CircleCI |

Without any of these variables (Jenkins, a workstation), the client reads the `origin` remote of
the git repository of the scanned directory, else of the current directory (a copy made by
`git archive` has no remote; a worktree, as the pre-push hook scans, shares the remotes of its
repository); `--no-git` only changes how files are listed. Only the repository name is kept: the credentials a remote URL may carry are never
printed nor sent. The command fails with exit code `2` when nothing names the repository. The
Controller server [normalizes the name](../../usage/projects.md) as it does for every client; give
`--project` when the project is not named after the repository.

## Examples by platform

Each example stores the token as a secret of the platform, never in the file, and runs the
[typical pipeline](#typical-pipeline) on the pull requests and on the pushes to the main branch.
[Initialize the project](#initialize-a-project) first.

=== "GitHub Actions"

    ```yaml
    # .github/workflows/security-review.yml
    name: Security review
    on:
      push:
        branches: [main]
      pull_request:
    permissions:
      contents: read
      security-events: write   # upload of the SARIF log
    jobs:
      security-review:
        runs-on: ubuntu-latest
        env:
          SECREVIEW_CONTROLLER_URL: https://secreview.example.com
          SECREVIEW_CI_TOKEN: ${{ secrets.SECREVIEW_CI_TOKEN }}
        steps:
          - uses: actions/checkout@v5
            with:
              fetch-depth: 0   # history of the New Code gate
          - uses: actions/setup-python@v5
            with:
              python-version: "3.14"
          - run: pip install security-review-ci==X.Y.Z
          - run: |
              COMMIT="$(git rev-parse HEAD)"
              security-review-ci scan-codebase . --save --skip-if-saved --with-base \
                --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base \
                --require-database --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci sarif -o security.sarif
          - uses: github/codeql-action/upload-sarif@v4
            with:
              sarif_file: security.sarif
          - run: |
              security-review-ci gate --new-only --diff-aware
    ```

    Pin each action on the SHA of a commit in production. The secrets do not reach the pull
    requests of a fork.

    The upload of a SARIF log needs GitHub Advanced Security on a private repository. Without
    it, `security-review-ci scan-codebase . --format github` prints
    annotations that GitHub shows on the lines of the pull request (written on the standard
    output of the step, run from the root of the repository).

=== "GitLab CI"

    ```yaml
    # .gitlab-ci.yml
    workflow:
      rules:
        - if: $CI_PIPELINE_SOURCE == "merge_request_event"
        - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

    security-review:
      stage: test
      image: python:3.14-slim
      variables:
        SECREVIEW_CONTROLLER_URL: https://secreview.example.com
        GIT_DEPTH: 0   # history of the New Code gate
        # SECREVIEW_CI_TOKEN: masked CI/CD variable (ci token)
      script:
        - apt-get update && apt-get install -y --no-install-recommends git
        - pip install security-review-ci==X.Y.Z
        - COMMIT="$(git rev-parse HEAD)"
        - security-review-ci scan-codebase . --save --skip-if-saved --with-base
            --commit "$COMMIT" --format gitlab -o gl-code-quality-report.json || [ $? -eq 1 ]
        - security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base
            --require-database --commit "$COMMIT" || [ $? -eq 1 ]
        - security-review-ci sarif -o security.sarif
        - security-review-ci gate --new-only --diff-aware
      artifacts:
        when: always
        paths: [security.sarif]
        reports:
          codequality: gl-code-quality-report.json
    ```

    GitLab does not read SARIF natively: the log is kept as an artifact. The Code Quality
    report of `--format gitlab` shows the matches of `scan-codebase` in the merge request.
    A protected variable does not reach the merge request pipelines of the unprotected branches:
    leave the `ci` token masked but not protected, or run these pipelines on protected branches.

=== "Jenkins"

    ```groovy
    // Jenkinsfile (multibranch): the ci token is a "Secret text" credential; security-review-ci
    // is installed on the agent (uv tool install security-review-ci==X.Y.Z)
    pipeline {
      agent any
      environment {
        SECREVIEW_CONTROLLER_URL = 'https://secreview.example.com'
      }
      stages {
        stage('Security review') {
          when { anyOf { branch 'main'; changeRequest() } }
          steps {
            withCredentials([string(credentialsId: 'secreview-ci', variable: 'SECREVIEW_CI_TOKEN')]) {
              sh '''
                COMMIT="$(git rev-parse HEAD)"
                security-review-ci scan-codebase . --save --skip-if-saved --with-base \
                  --commit "$COMMIT" || [ $? -eq 1 ]
                security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base \
                  --require-database --commit "$COMMIT" || [ $? -eq 1 ]
                security-review-ci sarif -o security.sarif
                security-review-ci gate --new-only --diff-aware
              '''
            }
          }
        }
      }
      post {
        always {
          // Warnings Next Generation plugin
          recordIssues tool: sarif(pattern: 'security.sarif')
        }
      }
    }
    ```

    The git in `sh` does not have the credentials of the checkout: clone without the shallow
    option, and fetch the target branch in the checkout (ref spec
    `+refs/heads/main:refs/remotes/origin/main`) so that the gate does not have to fetch it.

=== "Azure Pipelines"

    ```yaml
    # azure-pipelines.yml: SECREVIEW_CI_TOKEN is a secret variable of the pipeline
    trigger: [main]
    pr: [main]   # GitHub repository; Azure Repos: build validation policy of the main branch
    pool:
      vmImage: ubuntu-latest
    variables:
      SECREVIEW_CONTROLLER_URL: https://secreview.example.com
    steps:
      - checkout: self
        fetchDepth: 0   # history of the New Code gate
      - task: UsePythonVersion@0
        inputs:
          versionSpec: "3.14"
      - script: pip install security-review-ci==X.Y.Z
      - script: |
          set -e
          COMMIT="$(git rev-parse HEAD)"
          security-review-ci scan-codebase . --save --skip-if-saved --with-base \
            --commit "$COMMIT" || [ $? -eq 1 ]
          security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base \
            --require-database --commit "$COMMIT" || [ $? -eq 1 ]
          security-review-ci sarif -o security.sarif
          security-review-ci gate --new-only --diff-aware
        env:
          SECREVIEW_CI_TOKEN: $(SECREVIEW_CI_TOKEN)   # a secret variable is never mapped implicitly
      - publish: security.sarif
        artifact: CodeAnalysisLogs
        condition: always()
    ```

    The **SARIF SAST Scans Tab** extension shows the `CodeAnalysisLogs` artifact in the build.
    `set -e` stops the script at the first error: without it, only the last command counts.

=== "Bitbucket Pipelines"

    ```yaml
    # bitbucket-pipelines.yml: SECREVIEW_CI_TOKEN is a secured repository variable
    image: python:3.14-slim
    clone:
      depth: full   # history of the New Code gate
    definitions:
      steps:
        - step: &security-review
            name: Security review
            script:
              - apt-get update && apt-get install -y --no-install-recommends git
              - export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
              - pip install security-review-ci==X.Y.Z
              - COMMIT="$(git rev-parse HEAD)"
              - security-review-ci scan-codebase . --save --skip-if-saved --with-base
                  --commit "$COMMIT" || [ $? -eq 1 ]
              - security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base
                  --require-database --commit "$COMMIT" || [ $? -eq 1 ]
              - security-review-ci sarif -o security.sarif
              - security-review-ci gate --new-only --diff-aware
            artifacts:
              - security.sarif
    pipelines:
      branches:
        main:
          - step: *security-review
      pull-requests:
        '**':
          - step: *security-review
    ```

=== "CircleCI"

    ```yaml
    # .circleci/config.yml: SECREVIEW_CI_TOKEN is an environment variable of the project (or of a
    # context); project setting "Only build pull requests" (the main branch is always built)
    version: 2.1
    jobs:
      security-review:
        docker:
          - image: cimg/python:3.14
        environment:
          SECREVIEW_CONTROLLER_URL: https://secreview.example.com
        steps:
          - checkout
          - run: pip install security-review-ci==X.Y.Z
          - run: |
              COMMIT="$(git rev-parse HEAD)"
              # CircleCI gives no target branch: name it
              if [ -n "$CIRCLE_PULL_REQUEST" ]; then BASE="--base-branch main"; fi
              security-review-ci scan-codebase . --save --skip-if-saved --with-base $BASE \
                --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base $BASE \
                --require-database --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci sarif -o security.sarif
              security-review-ci gate --new-only --diff-aware $BASE
          - store_artifacts:
              path: security.sarif
    workflows:
      security:
        jobs: [security-review]
    ```

Replace `uv.lock` with the manifests and lockfiles of the repository
([supported files](../../review/analysis/dependencies.md#supported-files)), and `main` with the
main branch of the repository.

## Trend report

```bash
security-review-ci trend --project my-project --days 90 --granularity week --format markdown
```

Options: `--granularity day|week|month` (default `week`), `--format markdown|json`
(default `markdown`), `--days` (default 90).

For each period:

- new and fixed findings;
- open backlog;
- risk score (critical 10, high 5, medium 2, low 1) and direction (±10 % margin over the last
  two periods).

Overall: mean time to remediate (MTTR) by severity, oldest open finding, most frequent CWEs.

The same report is available on the MCP side with the `get_trend_report` tool.
