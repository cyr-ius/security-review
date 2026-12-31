# Pipeline client (CI/CD)

`security-review-ci` runs in your CI/CD jobs and on developer workstations. It sends the files of
the repository to the [Controller server](controller.md), which scans them. It also reads the gate,
the SARIF log and the trend of a project.

To start, [install it](#installation), [prepare the project](#initialize-a-project), then copy the
[example of your platform](#examples-by-platform).

The client is light:

- it uses only the Python standard library (Python 3.14);
- it opens no database;
- it is published alone on PyPI as `security-review-ci`, at the version of the server, without its
  dependencies.

It calls these pipeline routes of the REST API:

| Use | Routes |
|---|---|
| Gate, SARIF, trend | `/api/v1/ci/gate`, `/api/v1/ci/sarif`, `/api/v1/ci/trend` |
| Scans | `/api/v1/ci/scan/code`, `/api/v1/ci/scan/deps` |
| [New Code gate](#diff-aware-new-code-gate) | `/api/v1/ci/gate/new-code`, `/api/v1/ci/gate/new-code/base` |
| `report` | `/api/v1/ci/reports` |

## Installation

| Machine | Command |
|---|---|
| Workstation without Python (Linux, macOS, Windows) | [uv](https://docs.astral.sh/uv/getting-started/installation/), then `uv tool install security-review-ci` |
| Build agent or workstation with Python ≥ 3.14 | `uv pip install security-review-ci` in the virtual environment of the job (`--system` without one) |
| Without PyPI, from the Controller server | `uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest …` |
| Agent without access to PyPI | Copy `security_review/ci_client/` and run `python3 -m ci_client` |
| Docker | `docker run --rm -v "$PWD:/src:ro" -w /src -e SECREVIEW_CONTROLLER_URL -e SECREVIEW_CI_TOKEN --entrypoint security-review-ci ghcr.io/sec-review/security-review …` |

- With uv, a Python is downloaded when none is installed.
- Without access to PyPI, you can also use the `security_review_ci` wheel attached to the GitHub
  release.
- The `security-review` package also installs `security-review-ci`: do not install both packages in
  the same environment.
- Install the version of your Controller server (`uv tool install security-review-ci==X.Y.Z`).
  `uv tool upgrade security-review-ci` upgrades it.

### From the Controller server

The Controller server serves its own client on `/api/ci-client/`, at its version. Developers and
build agents then need neither PyPI nor a version to maintain:

```bash
uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
  security-review-ci@latest scan-deps uv.lock --project shop-api
```

- `--no-index` keeps uv away from PyPI, so no other package of the same name can be installed.
- `@latest` makes uv read the page again at each run and follow the version of the Controller server.
- The route serves a links page for `uv --find-links` and the wheel
  `security_review_ci-<version>-py3-none-any.whl`, built from the code of the server.
- The two routes are public (uv sends no token) and read-only. Like the API documentation, they tell
  the version of the Controller server: `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false` hides them.

!!! warning "Serve the Controller server over HTTPS"
    uv checks the SHA-256 given by the page. uv also accepts a plain HTTP URL, but then the page and
    the wheel can be replaced on the way, SHA-256 included, and developers would run that code (see
    [Controller server in plain HTTP](../commit-hooks.md#controller-server-in-http-without-tls)).

## Commands

| Sub-command | Role |
|---|---|
| `gate` | [Gate](../../review/gate.md) of the project |
| `sarif` | [SARIF export](../reports/sarif.md) of the project, or of one branch with `--branch` |
| `trend` | [Trend report](#trend-report) of the project |
| `scan-codebase` | [Scans the code](../../review/analysis/scan-codebase.md) on the Controller server; `--with-deps` also runs `scan-deps` |
| `scan-deps` | [Checks manifests and lockfiles](../../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps) against the advisories of the Controller server |
| `report` | Stores a review written as JSON by an agent without MCP, such as the [Agent Skill](../agent-skill.md#recording-the-review) |
| `lsp` | Language server of the [editors](../ide.md) |
| `guard` | [Read guard](../../review/analysis/read-guard.md): hook of the coding agent |

`lsp` runs over stdio and signs in with OAuth from the editor, or with a personal `ci` token in
`SECREVIEW_CI_TOKEN`. `guard` works offline: it checks the files the agent is about to read for
hidden text and for instructions addressed to it.

All their options: [Command line](../../reference/cli.md#security-review-ci).

Common options (except `guard` and `lsp`):

| Option | Effect | Default |
|---|---|---|
| `--url` | URL of the Controller server | `SECREVIEW_CONTROLLER_URL` |
| `--token-stdin` | Reads the token on stdin | `SECREVIEW_CI_TOKEN` is used |
| `--cafile` | CA of the Controller server certificate | System CAs |
| `--allow-http` | Allows plain HTTP | Refused, except to `localhost` |
| `--timeout` | Seconds without an answer | 900 for the two scans, 60 for the others |
| `--busy-retries` | Retries when the server is busy | 3 |

Security of the connection:

- The token is never accepted on the command line (process list, job log) and never written in an
  error message.
- Credentials in the URL are refused like plain HTTP. Redirects are not followed, so the token only
  goes to the given Controller server.
- The two variables are read from the environment only (the `.env` file is ignored).
- Answers are bounded (64 MiB) and control characters are removed from the text output.

### Queue of the code scans

`scan-codebase` takes a place in the queue of the Controller server before it sends any file. It
waits for its turn, then sends the files once. When a slot is free, its turn comes at once.

- Scans are served by arrival, one per project in turn: a project that starts many scans does not
  make the others wait for all of them.
- `--queue-wait` (seconds, default 900) bounds the wait. Beyond, the command fails with exit code
  `2`. `0` skips the queue.
- Give the job a time limit above this wait plus the scan itself.
- A client that stops loses its place within 2 minutes.
- A scan ticket of `scan_codebase` stays valid while its scan waits, for one hour at most.
- `scan-deps` does not queue: it takes no OpenGrep slot.
- Update `security-review-ci` in every pipeline: earlier clients, and the scans of the editors, take
  a slot only when nobody waits.

With several Controller servers behind a load balancer and no scan engine, the scan may reach one
whose slots are all taken. The client then keeps its place and sends the files again, after 5 to
15 seconds, within the same limit. With [scan engines](scan-engine.md), any Controller server
reaches any free engine.

**Refusals without a place.** The Controller server answers `503` with `Retry-After` to a scan that
finds no free slot and has no place in the queue. This happens with:

- an earlier client, or `--queue-wait 0`;
- more than 500 scans in the queue, or 100 for one token;
- no active scan engine.

The client then sends the scan again up to `--busy-retries` times, after the delay asked for (at
most 60 seconds). A scan ticket of `scan_codebase` stays valid for these tries.

A `503` without `Retry-After` is not retried: the Controller server is stopped, unreachable behind
the reverse proxy, or has no authentication configured.

## `ci` token and visible projects

A `ci` token only reaches the pipeline routes: neither `/mcp`, nor the rest of the REST API, nor
the web interface.

It is **always restricted to projects**. It sees the gate, the SARIF log and the trend of the
selected projects only, and only stores scan reports for them. Another project answers `404`, like
a project that does not exist.

`--project` is [normalized](../../reference/prompts-tools.md#project-name) like the project of a
review: give the repository name.

Create the token:

- in the web interface, **Tokens** page: **Usage** **CI/CD pipeline**, then tick the **Allowed
  projects** (the secret is shown once);
- or from the CLI:

```bash
security-review-controller token create --label jenkins-portal --role ci \
  --project portal --project portal-api
```

On a workstation, a developer uses a
[personal `ci` token](../../usage/tokens.md#personal-mcp-and-ci-tokens) instead, created in **My
account**. It reaches the projects the developer may read, and saves scans only on those of
`reports.write`.

Who else may call these routes:

| Caller | Gate, SARIF, trend | Scans (they store reports) |
|---|---|---|
| `ci` or `admin` token | Yes | Yes |
| Web session, `api` token (within the projects it reads) | Yes | No (`403`) |
| `mcp` token, personal ones included | No | No |

## Initialize a project

Prepare each project once, before its first run:

1. **Token**: create a [`ci` token](#ci-token-and-visible-projects) allowed on this project only.
   This also creates the project if it does not exist. Give it the name of the repository, otherwise
   every command needs `--project`.
2. **CI/CD variables**: store the token in a secret of the platform (`SECREVIEW_CI_TOKEN`) and set
   `SECREVIEW_CONTROLLER_URL`.
3. **Pipeline**: copy the [example of your platform](#examples-by-platform). Adapt the version of
   the client, the main branch, the dependency files and the `--exclude` options.
4. **Required gate**: once a push to the main branch has passed, make the job required on the pull
   requests.

Once for the whole Controller server, an administrator also:

- imports the [advisory database](../../review/analysis/dependencies.md#offline-vulnerability-database-osv-format)
  (without it, the New Code gate blocks every change of a dependency file);
- sets the [security policy](../../review/policies.md), which decides what blocks.

The New Code gate compares each change with an earlier scan, which a new project does not have.
There is nothing to run by hand: `--with-base`, in every example, saves the missing scan first
([first run and missing base](#first-run-and-missing-base)). The findings already in the code are
the backlog: you can triage them in the web interface, and they do not block the next changes.

## Typical pipeline

Judge each change on the code it brings (**New Code**). The backlog then never blocks a developer
who did not write it, and every scan is still saved for the history, the SARIF log and the trend.

One job runs on each pull request and on each push to the main branch. It needs:

- the `ci` token of the project in `SECREVIEW_CI_TOKEN`;
- the URL of the Controller server in `SECREVIEW_CONTROLLER_URL`;
- a checkout with the whole history (GitHub Actions: `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`).

```bash
COMMIT="$(git rev-parse HEAD)"
security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
    --with-base --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate --new-only --diff-aware
```

1. **Scan.** `scan-codebase --with-deps` finds the dependency files, then sends them and the code
   to the Controller server, which stores a `scan-codebase` and a `dependency-scan` report
   ([Whole codebase analysis](../../review/analysis/scan-codebase.md),
   [Dependency analysis](../../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps)).
2. **Export.** `sarif` downloads the open findings of the project, for the code scanning of the
   platform ([SARIF export](../reports/sarif.md)).
3. **Judge.** `gate` judges the code and the dependencies the change brings.

About the scans:

- Without `--branch`, they read the branch from the CI/CD variables: the source branch of a pull
  request, else the branch built ([Branch of the report](#branch-of-the-report)).
- `--commit "$(git rev-parse HEAD)"` names the commit the gate compares (on a platform that builds
  the merge commit of a pull request, that merge commit).
- `--skip-if-saved` does not scan again a commit already saved on the branch (job run again).
- Neither scan fails the job when it finds something: the gate decides.

Run `scan-deps` on its own, next to `scan-codebase`, when you need:

- an SBOM generated by the build: `--with-deps` skips the build directories and the
  files git ignores;
- `--require-database`, to stop the job at once when there is no advisory database;
- another output than `text` or `summary` for the code scan, such as `--format gitlab`.

About the gate:

- On a pull request, it reads the target branch from the variables of the platform. It compares with
  the saved scan of the merge base, or of its nearest scanned ancestor, provided by the push jobs of
  the main branch.
- On a push, it judges the branch on its own (branch mode): it compares with the commit the branch
  had before the push, scanned by the previous push job
  ([Standalone branch](#standalone-branch-new-code-and-overall-code)).
- The same command line therefore fits both jobs.

The pipeline gives no `--fail-on`: the gate and the scans follow the
[security policy](../../review/policies.md) of the project, which administrators change in the web
interface without touching the pipelines. `--fail-on` only adds a stricter threshold, for one
pipeline.

**Exit code of a scan.** It counts the matches that break the security policy of the project or
reach its findings to fix (`fix_min_severity`). Without a policy, it counts those that reach the
findings to fix of the projects without a policy (web interface or
`SECREVIEW_FIX_MIN_SEVERITY`), else `high`.

A `--fail-on` can only make this stricter. Matches of an issue that a person accepted or marked as
a false positive are left out until the decision expires.

`|| [ $? -eq 1 ]` lets a scan that found something (code `1`) go on to the gate. An error (code
`2`: Controller server unreachable, token refused...) still stops the job.

Install the client at the version of the Controller server (`X.Y.Z` in the
[examples](#examples-by-platform)). Without `--project`, every command names the project after the
repository ([Project of the report](#project-of-the-report)), so the same pipeline fits every
repository.

### What blocks

| Finding | Judged by |
|---|---|
| Brought by the change, in the code | `gate --diff-aware`: the security policy, or `--fail-on` added to it |
| Already in the code (backlog) | Nothing by default; `--overall` judges it with the policy |
| Vulnerable dependency brought by the change | `gate --diff-aware`: the `dependencies` dimension of the policy, or `--fail-on` added to it |
| Advisory published since, against an unchanged or upgraded dependency | Nothing by default; `--overall` judges it with the policy (`max_age_days`) |
| Missing or incomplete scan, file of the diff skipped or not checked | The gate blocks (fail closed) |
| Code scan where OpenGrep gave up rules | A warning; blocks if the policy [blocks incomplete scans](../../review/policies.md#incomplete-code-scans) |
| Missing agent review | `--require-review`, with the [whole project gate](#whole-project-gate) only |

- A vulnerable dependency is brought by the change when it is added, or gets a new version that an
  advisory affects.
- With `--overall`, give the policy deadlines (`max_age_days`) that the backlog can meet, or every
  change blocks.
- `--require-review` cannot be combined with `--diff-aware` yet.

### Adoption and limits

- The first job of a project scans two commits, the one before the change and `HEAD`. The next ones
  scan `HEAD` only ([first run and missing base](#first-run-and-missing-base)).
- On a push, the branch mode compares with the commit before the push, without fallback. GitHub and
  GitLab give it (push event, `CI_COMMIT_BEFORE_SHA`): a push of several commits (rebase merge,
  direct push) is judged as a whole.
- The other platforms compare with `HEAD^`. One push of one commit (merge commit or squash of a pull
  request) keeps it scanned, a push of several commits does not.
- A cancelled job also leaves the baseline without a scan. `--with-base` saves the missing one in all
  these cases. Without it the gate blocks: pass `--base-commit`, or a `--new-code-period`, which
  falls back to the nearest scanned ancestor.
- A shallow clone may lack the commit before the push: the gate and `--with-base` then use `HEAD^`,
  and without any earlier commit there is nothing to compare with. Check out the whole history.
- The gate needs `git` in the image of the job, and may fetch the target branch from `origin` when
  the checkout lacks it.

### Whole project gate

This gate judges all the open findings of the project, backlog included. Use it:

- for a job without the Git history;
- with `--require-review`;
- for a project whose backlog must block too.

It is not needed to [initialize a project](#initialize-a-project).

Here, `scan-deps` runs on its own with `--require-database`: without an advisory database, this gate
would pass without having checked the dependencies.

```bash
security-review-ci scan-codebase . --save --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --save --require-database \
    --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate
```

`gate` fails (code `1`) while open findings break the [security policy](../../review/policies.md),
or reach `--fail-on` if given. Without a policy, the threshold is the findings to fix of the
projects without a policy, else `high`. Without `|| [ $? -eq 1 ]`, the scans block by themselves.

On a pull request:

- `--new-only` makes it fail only on the findings the pull request brings, compared by fingerprint
  ([new findings only](../../review/gate.md#judging-a-pull-request-new-findings-only));
- `--require-review` also makes it fail without an
  [agent review](../../review/gate.md#requiring-an-agent-review) of the change.

### Diff-aware New Code gate

`gate --new-only --diff-aware` compares two saved scans:

- the one of the merge base (the point where the pull request diverged from the target branch);
- the one of the checked-out commit.

It classifies each finding as new, existing or indeterminate. The exact rules are in
[Gate in detail](../gate.md#diff-aware-new-code-gate).

Both scans must be complete and each cover the exact commit. A scan of the latest head of the target
branch does not replace the one of the merge base when that branch has moved on.

**Merge base without a scan.** The gate sends its first 200 first-parent ancestors to the
Controller server (`POST /api/v1/ci/gate/new-code/base`). It compares with the nearest one scanned
on the target branch, and says so on stderr.

The evaluation keeps both commits (`base_commit`, `merge_base_commit`) and sets `base_fallback`.
The diff then starts from that ancestor: later changes of the target branch count as changed code.
The gate may judge more findings as new, never fewer.

To avoid it, save a scan of every commit of the target branch.
`scan-codebase --save --skip-if-saved` with a full `--commit` SHA exits `0` without scanning when
the Controller server already has that scan.

The gate resolves the merge base and the changed lines itself. It reads the target branch from the
local ref or `origin`, fetching it when necessary: the runner needs a Git checkout and access to
`origin`. `--diff-aware` requires `--new-only` and a target branch (detected from pull-request
variables or given with `--base-branch`).

#### First run and missing base

With `--with-base` (and `--save --commit`), `scan-codebase` and `scan-deps` look for the commit the
gate compares `HEAD` with:

1. the merge base with the target of the pull request, or its nearest scanned ancestor;
2. else the commit before the push;
3. else `HEAD^`.

When the Controller server has no usable scan of it, the client checks it out in a temporary git
worktree, scans it with the same options and saves it on its branch **before** the scan of `HEAD`.
It says so on stderr (`note: <sha> of <branch> had no scan to compare with: saved as report #N`).


The gate is never skipped, and the findings of the base never change the exit code of the scan.

- The target branch is read from the CI/CD variables, or given with `--base-branch` (CircleCI): give
  the same one to the gate.
- The option does not follow the `--base-commit` and `--new-code-period` of the gate.
- A base scanned with other `--exclude` options is scanned again.
- The very first commit of a repository has no base.
- A base without any dependency file has no dependency scan either: the gate blocks the change that
  adds the first manifest, unless given `--no-dependencies` for that change.
- When the main branch was never scanned, the job of a pull request saves an older commit on it: the
  next push to the main branch brings its findings up to date.

#### Exact snapshots

A snapshot is the latest saved `scan-codebase` report (`scan-deps` for the dependencies) of the
project, branch and commit that is not marked inexact.

With `--save`, a `--commit` and files listed by git, both commands record whether the scanned tree is
**exactly** that commit. It is when:

- `HEAD` is the commit;
- `git status --porcelain` shows no change under the scanned directory (modified, staged or untracked
  file not ignored).

Otherwise the report is marked not exact, and the client says why on stderr. The gate and
`--skip-if-saved` ignore it, and use the exact scan of the commit instead (or block when there is
none).

- A report without the mark (older client, `--no-git`, or files walked outside a git repository) is
  still accepted.
- A file given to `scan-deps` by name only has to be unmodified: an untracked one, such as an SBOM
  generated by the pipeline, is accepted.
- A pipeline checkout is clean: scan it before any step that writes files git does not ignore (build
  output, generated code).
- To scan another commit, check it out in a detached worktree (`git worktree add --detach`), never a
  copy of the working tree.

The report also records the `--exclude` globs of the scan (`tests/` and `./tests` are the same).
When base and head recorded different globs, the gate does not compare them:

- every finding is indeterminate (`exclusions_mismatch`);
- the result says `exclusions_match: false`, with both lists (`base_excludes`, `head_excludes`);
- the gate blocks.

`--skip-if-saved` scans again a commit whose saved scan excluded other paths. Give the same
`--exclude` options to every `scan-codebase` of a project.

**Saving the base in the pull-request job.** In the [typical pipeline](#typical-pipeline), the push
jobs of the target branch save these scans. When its commits are not all scanned, the job can save
the exact merge base itself instead of relying on the fallback (GitHub Actions variables; map the
branch variables of the other platforms):

```bash
TARGET_BRANCH="$GITHUB_BASE_REF"
SOURCE_BRANCH="$GITHUB_HEAD_REF"
git fetch --no-tags origin "$TARGET_BRANCH"

BASE_COMMIT="$(git merge-base HEAD "origin/$TARGET_BRANCH")"
HEAD_COMMIT="$(git rev-parse HEAD)"
BASE_WORKTREE="$(mktemp -d)/base"
git worktree add --detach "$BASE_WORKTREE" "$BASE_COMMIT"

# Save the exact base snapshot under the target branch (skipped when already saved).
security-review-ci scan-codebase "$BASE_WORKTREE" --with-deps --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

# Save the exact head snapshot under the source branch.
security-review-ci scan-codebase . --with-deps --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]

security-review-ci gate --new-only --diff-aware
```

Do not ignore the `scope` of a scan: if a file of the diff was skipped (too large...), the gate
fails closed and lists it in `skipped_changed_files`. A skipped file outside the diff does not
matter.

### Dependencies in the New Code gate

When the checkout has a manifest, a lockfile or an SBOM, `gate --diff-aware` also compares the
dependency scans saved by `scan-deps --save` for the same two commits.

- An advisory is new only when the change adds the dependency, or a version it affects.
- An advisory published since against an unchanged dependency is existing.
- A missing or incomplete dependency scan blocks.
- `--no-dependencies` leaves the dependencies out.

The exact rules are in [Gate in detail](../gate.md#classification-of-the-dependencies).

### Standalone branch: New Code and Overall Code

For a branch pipeline without a pull request, save a complete codebase scan for every commit, and a
dependency scan when the checkout has a manifest, a lockfile or an SBOM. Then run:

```bash
security-review-ci gate --new-only --diff-aware
```

The gate compares `HEAD` with the commit the branch had before the push, else with `HEAD^`. That
previous snapshot must already be saved on the branch, and the checkout must keep the full history.

Add `--overall` to also evaluate every open finding of the head snapshot. Either failure then blocks
the gate. To choose another reference, see [New Code baselines](../gate.md#new-code-baselines).

### Branch of the report

Without `--branch`, `scan-codebase`, `scan-deps` and `report` read the branch from the CI/CD
variables. `report` does so only if the JSON review has no `branch`. The first variable found wins,
and the command prints `note: --branch not given, branch <b> read from <VAR>` on stderr.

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

- A value starting with `refs/` counts only under `refs/heads/`: a tag or a pull request ref names no
  branch.
- Without any of these variables, they read the branch checked out in the git repository of the
  scanned directory (the current one for `report`) and print `read from git`.
- `--no-git` turns this off, and a detached HEAD names no branch.
- `scan-codebase` and `scan-deps --save` fail without a branch (option, variable or git).
- A report without a branch is shown in the [editors](../ide.md#which-findings-are-shown) next to
  every branch.
- An explicit `--branch` stays valid.

### Project of the report

`--project` is optional. Without it, every command names the project after the repository, and prints
`note: --project not given, project <p> read from <source>` on stderr. The first variable found wins,
and the project is its last segment (`acme/shop-api` gives `shop-api`):

| Order | Variable | Platform |
|---|---|---|
| 1 | `GITHUB_REPOSITORY` | GitHub (`owner/repo`) |
| 2 | `CI_PROJECT_PATH` | GitLab (`group/repo`) |
| 3 | `BITBUCKET_REPO_SLUG` | Bitbucket |
| 4 | `BUILD_REPOSITORY_NAME` | Azure |
| 5 | `CIRCLE_PROJECT_REPONAME` | CircleCI |

Without any of these variables (Jenkins, a workstation), the client reads the `origin` remote of git:

- of the scanned directory, else of the current directory;
- a copy made by `git archive` has no remote;
- a worktree, as the pre-push hook scans, shares the remotes of its repository;
- `--no-git` only changes how files are listed.

Only the repository name is kept: credentials a remote URL may carry are never printed nor sent. The
command fails with exit code `2` when nothing names the repository.

The Controller server [normalizes the name](../../usage/projects.md) as for every client. Give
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
              security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
                --with-base --commit "$COMMIT" || [ $? -eq 1 ]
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

    `scan-deps` runs on its own here: `--with-deps` does not go with `--format gitlab`. Replace
    `uv.lock` with the [dependency files](../../review/analysis/dependencies.md#supported-files) of
    the repository.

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
                security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
                  --with-base --commit "$COMMIT" || [ $? -eq 1 ]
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
          security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
            --with-base --commit "$COMMIT" || [ $? -eq 1 ]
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
              - security-review-ci scan-codebase . --with-deps --save --skip-if-saved
                  --with-base --commit "$COMMIT" || [ $? -eq 1 ]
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
              security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
                --with-base $BASE --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci sarif -o security.sarif
              security-review-ci gate --new-only --diff-aware $BASE
          - store_artifacts:
              path: security.sarif
    workflows:
      security:
        jobs: [security-review]
    ```

Replace `main` with the main branch of the repository.

## Trend report

```bash
security-review-ci trend --project my-project --days 90 --granularity week --format markdown
```

Options:

- `--granularity day|week|month` (default `week`);
- `--format markdown|json` (default `markdown`);
- `--days` (default 90).

For each period, the report gives:

- new and fixed findings;
- open backlog;
- risk score (critical 10, high 5, medium 2, low 1) and direction (±10 % margin over the last two
  periods).

Overall, it gives the mean time to remediate (MTTR) by severity, the oldest open finding and the
most frequent CWEs. The MCP tool `get_trend_report` gives the same report.
