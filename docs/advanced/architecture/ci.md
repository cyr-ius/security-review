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
| Docker | `docker run --rm -v "$PWD:/src:ro" -w /src -e SECREVIEW_CONTROLLER_URL -e SECREVIEW_CI_TOKEN --entrypoint security-review-ci ghcr.io/cyr-ius/security-review …` |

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
| `scan-codebase` | Sends the files of the repository to the Controller server, which scans them with its rules ([Whole codebase analysis](../../review/analysis/scan-codebase.md)) |
| `scan-deps` | Sends manifests and lockfiles to the Controller server, which checks them against its advisories ([Dependencies](../../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps)) |
| `report` | Stores a whole review written as JSON by an agent without MCP, such as the [Agent Skill](../agent-skill.md#recording-the-review) |
| `lsp` | Language server of the [editors](../ide.md) (stdio; OAuth sign-in from the editor, or personal `ci` token in `SECREVIEW_CI_TOKEN`) |
| `guard` | Checks the files that the coding agent is about to read for hidden text and text addressed to an assistant, offline (hook of the agent, [Read guard](../../review/analysis/read-guard.md)) |

All their options: [Command line](../../reference/cli.md#security-review-ci).

Common options (except `guard` and `lsp`): `--url` (default `SECREVIEW_CONTROLLER_URL`), `--token-stdin` (reads the token
on stdin instead of `SECREVIEW_CI_TOKEN`), `--cafile` (CA of the Controller server certificate),
`--allow-http`, `--timeout` (seconds, default 60), `--busy-retries` (default 3).

When every OpenGrep slot or scan engine is taken, the Controller server refuses a scan with `503`
and `Retry-After`: the client sends it again up to `--busy-retries` times, after the delay asked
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

## Typical pipeline

A job of the pipeline chains four commands, with the `ci` token of the project in
`SECREVIEW_CI_TOKEN` and the URL of the Controller server in `SECREVIEW_CONTROLLER_URL`:

```bash
security-review-ci scan-codebase . --project portal --save --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --project portal --save --require-database \
    --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif --project portal -o security.sarif
security-review-ci gate --project portal --fail-on high
```

1. `scan-codebase` and `scan-deps` send the files to the Controller server, which scans them and, with
   `--save`, stores a `scan-codebase` and a `dependency-scan` report of the project
   ([Whole codebase analysis](../../review/analysis/scan-codebase.md), [Dependency analysis](../../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps)).
2. `sarif` downloads the open findings of the project, for the code scanning of the platform
   ([SARIF export](../reports/sarif.md)).
3. `gate` decides: it fails (code `1`) while open findings break the [security policy](../../review/policies.md) of the project or reach `--fail-on`, optional and added to the policy (without a policy: the findings to fix of the projects without a policy, else `high`). On a pull request, `--new-only` makes it fail only on the findings the pull request brings ([new findings only](../../review/gate.md#judging-a-pull-request-new-findings-only)), and `--require-review` also makes it fail without an [agent review](../../review/gate.md#requiring-an-agent-review) of the change.

The exit code of a scan counts the matches above its own `--fail-on`, except those of an issue
that a person accepted or marked as a false positive in the project, until that decision
expires (with or without `--save`); the gate decides on all the open findings of the project (of the branch, or only the new ones, with `--branch` or `--new-only`). `|| [ $? -eq 1 ]` lets a scan that found something (code `1`) go on to the gate,
but still stops the job on an error (code `2`: Controller server unreachable, token refused...).
Without it, the scans block by themselves, which is enough for a first test.

Install the client at the version of the Controller server (`X.Y.Z` below). The project name is
[normalized](../../reference/prompts-tools.md#project-name): the name of the repository given by the
platform works as it is.

### Diff-aware New Code gate

The opt-in `gate --new-only --diff-aware` mode classifies code findings using the OpenGrep taint
path and the changed lines between the merge base and the checked-out commit. Unlike the
fingerprint-only `--new-only` mode, it needs **complete saved code scans for those two exact
commits**. A scan of the current target-branch tip is not a substitute when that tip is newer
than the merge base of the pull request.

When the merge base itself has no saved scan, the gate sends its first 200 first-parent
ancestors to the Controller server (`POST /api/v1/ci/gate/new-code/base`) and compares with the
nearest one scanned on the target branch, saying so on stderr; the evaluation keeps both commits
(`base_commit`, `merge_base_commit`) and sets `base_fallback`. The diff then starts from that
ancestor: the target-branch changes made after it count as changed code, so the gate may judge
more findings as new, never fewer. Saving a scan of every target-branch commit avoids it:
`scan-codebase --save --skip-if-saved` with a full `--commit` SHA exits `0` without scanning
when the Controller server already has a saved scan of that commit on the branch.

The pull-request job must therefore:

1. Check out the repository with enough history to calculate the merge base (GitHub Actions:
   `actions/checkout` with `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`).
2. Fetch the target branch and calculate `git merge-base HEAD origin/<target>`.
3. Save a complete `scan-codebase` report for that merge-base commit, labelled with the target
   branch and the exact base commit.
4. Save a complete report for the checked-out `HEAD`, labelled with the source branch and the
   exact head commit.
5. Run the gate with `--new-only --diff-aware`.

Example for GitHub Actions (the same shell sequence applies to other CI platforms after mapping
their source/target branch variables):

```bash
TARGET_BRANCH="$GITHUB_BASE_REF"
SOURCE_BRANCH="$GITHUB_HEAD_REF"
git fetch --no-tags origin "$TARGET_BRANCH"

BASE_COMMIT="$(git merge-base HEAD "origin/$TARGET_BRANCH")"
HEAD_COMMIT="$(git rev-parse HEAD)"
BASE_WORKTREE="$(mktemp -d)/base"
git worktree add --detach "$BASE_WORKTREE" "$BASE_COMMIT"

# Save the exact base snapshot under the target branch (skipped when already saved).
security-review-ci scan-codebase "$BASE_WORKTREE" --project portal --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

# Save the exact head snapshot under the source branch.
security-review-ci scan-codebase . --project portal --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]

security-review-ci gate --project portal --new-only --diff-aware
```

The `|| [ $? -eq 1 ]` pattern lets a scan that found blocking matches still be saved and lets
the gate make the final decision; an operational error (exit code `2`) still stops the job.
Do not ignore the scan's `scope`: if a file of the diff was skipped (too large...), the
diff-aware gate fails closed and lists it in `skipped_changed_files`; a skipped file outside the
diff does not matter.

The gate resolves the merge base and changed line ranges itself. It resolves the target branch
from the local ref or `origin`, fetching it when necessary; the runner therefore needs a Git
checkout and access to the `origin` remote. `--diff-aware` requires `--new-only` and a target
branch (detected from pull-request variables or supplied with `--base-branch`), and cannot be
combined with `--require-review` yet. The ordinary fingerprint-only `--new-only` behavior is
unchanged when `--diff-aware` is omitted.

### Standalone branch: New Code and Overall Code

For a standalone branch pipeline, save a complete codebase scan for every commit and run:

```bash
security-review-ci gate --project portal --new-only --diff-aware --branch-mode
```

This compares `HEAD` with `HEAD^` on the same branch. The Controller server evaluates New Code
against the changed diff; add `--overall` to also evaluate Overall Code, every open finding in
the head snapshot, in which case either failure blocks the gate. The exact previous-commit snapshot must already be saved on that branch. The checkout must retain
full history (GitHub Actions: `fetch-depth: 0`; GitLab CI: `GIT_DEPTH: 0`).
The baseline is the first parent by default. Choose another one with only one of:

- `--base-branch main`: an explicit reference branch;
- `--base-commit <sha>`: a given commit (full SHA), for example the one the remote already has
  in a pre-push hook; it needs a complete saved scan;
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
to every branch. An explicit `--branch`, as in the examples below, stays valid.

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
`git archive`, as the pre-push hook scans, has no remote); `--no-git` only changes how files are
listed. Only the repository name is kept: the credentials a remote URL may carry are never
printed nor sent. The command fails with exit code `2` when nothing names the repository. The
Controller server [normalizes the name](../../usage/projects.md) as it does for every client; give
`--project` when the project is not named after the repository.

## Examples by platform

Each example stores the token as a secret of the platform, never in the file, and runs the
[typical pipeline](#typical-pipeline).

=== "GitHub Actions"

    ```yaml
    # .github/workflows/security-review.yml
    name: Security review
    on: [push, pull_request]
    permissions:
      contents: read
      security-events: write   # upload of the SARIF log
    jobs:
      security-review:
        runs-on: ubuntu-latest
        env:
          SECREVIEW_CONTROLLER_URL: https://secreview.example.com
          SECREVIEW_CI_TOKEN: ${{ secrets.SECREVIEW_CI_TOKEN }}
          PROJECT: ${{ github.event.repository.name }}
        steps:
          - uses: actions/checkout@v5
          - uses: actions/setup-python@v5
            with:
              python-version: "3.14"
          - run: pip install security-review-ci==X.Y.Z
          - run: |
              security-review-ci scan-codebase . --project "$PROJECT" --save \
                --branch "$GITHUB_REF_NAME" --commit "$GITHUB_SHA" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --project "$PROJECT" --save --require-database \
                --branch "$GITHUB_REF_NAME" --commit "$GITHUB_SHA" || [ $? -eq 1 ]
              security-review-ci sarif --project "$PROJECT" -o security.sarif
          - uses: github/codeql-action/upload-sarif@v4
            with:
              sarif_file: security.sarif
          - run: security-review-ci gate --project "$PROJECT" --fail-on high
    ```

    Pin each action on the SHA of a commit in production.

    The upload of a SARIF log needs GitHub Advanced Security on a private repository. Without
    it,     `security-review-ci scan-codebase . --project "$PROJECT" --branch "$GITHUB_REF_NAME" --format github` prints
    annotations that GitHub shows on the lines of the pull request (written on the standard
    output of the step, run from the root of the repository).

=== "GitLab CI"

    ```yaml
    # .gitlab-ci.yml
    security-review:
      stage: test
      image: python:3.14-slim
      variables:
        SECREVIEW_CONTROLLER_URL: https://secreview.example.com
        # SECREVIEW_CI_TOKEN: masked and protected CI/CD variable (ci token)
      script:
        - pip install security-review-ci==X.Y.Z
        - security-review-ci scan-codebase . --project "$CI_PROJECT_NAME" --save
            --branch "$CI_COMMIT_REF_NAME" --commit "$CI_COMMIT_SHA"
            --format gitlab -o gl-code-quality-report.json || [ $? -eq 1 ]
        - security-review-ci scan-deps uv.lock --project "$CI_PROJECT_NAME" --save --require-database
            --branch "$CI_COMMIT_REF_NAME" --commit "$CI_COMMIT_SHA" || [ $? -eq 1 ]
        - security-review-ci sarif --project "$CI_PROJECT_NAME" -o security.sarif
        - security-review-ci gate --project "$CI_PROJECT_NAME" --fail-on high
      artifacts:
        when: always
        paths: [security.sarif]
        reports:
          codequality: gl-code-quality-report.json
    ```

    GitLab does not read SARIF natively: the log is kept as an artifact. The Code Quality
    report of `--format gitlab` shows the matches of `scan-codebase` in the merge request.

=== "Jenkins"

    ```groovy
    // Jenkinsfile: the ci token is a "Secret text" credential; security-review-ci is installed
    // on the agent (uv tool install security-review-ci==X.Y.Z)
    pipeline {
      agent any
      environment {
        SECREVIEW_CONTROLLER_URL = 'https://secreview.example.com'
        PROJECT = 'portal'
      }
      stages {
        stage('Security review') {
          steps {
            withCredentials([string(credentialsId: 'secreview-ci', variable: 'SECREVIEW_CI_TOKEN')]) {
              sh '''
                security-review-ci scan-codebase . --project "$PROJECT" --save \
                  --branch "$BRANCH_NAME" --commit "$GIT_COMMIT" || [ $? -eq 1 ]
                security-review-ci scan-deps uv.lock --project "$PROJECT" --save --require-database \
                  --branch "$BRANCH_NAME" --commit "$GIT_COMMIT" || [ $? -eq 1 ]
                security-review-ci sarif --project "$PROJECT" -o security.sarif
                security-review-ci gate --project "$PROJECT" --fail-on high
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

=== "Azure Pipelines"

    ```yaml
    # azure-pipelines.yml: SECREVIEW_CI_TOKEN is a secret variable of the pipeline
    trigger: [main]
    pool:
      vmImage: ubuntu-latest
    variables:
      SECREVIEW_CONTROLLER_URL: https://secreview.example.com
    steps:
      - task: UsePythonVersion@0
        inputs:
          versionSpec: "3.14"
      - script: pip install security-review-ci==X.Y.Z
      - script: |
          security-review-ci scan-codebase . --project "$(Build.Repository.Name)" --save \
            --branch "$(Build.SourceBranchName)" --commit "$(Build.SourceVersion)" || [ $? -eq 1 ]
          security-review-ci scan-deps uv.lock --project "$(Build.Repository.Name)" --save --require-database \
            --branch "$(Build.SourceBranchName)" --commit "$(Build.SourceVersion)" || [ $? -eq 1 ]
          security-review-ci sarif --project "$(Build.Repository.Name)" -o security.sarif
          security-review-ci gate --project "$(Build.Repository.Name)" --fail-on high
        env:
          SECREVIEW_CI_TOKEN: $(SECREVIEW_CI_TOKEN)   # a secret variable is never mapped implicitly
      - publish: security.sarif
        artifact: CodeAnalysisLogs
        condition: always()
    ```

    The **SARIF SAST Scans Tab** extension shows the `CodeAnalysisLogs` artifact in the build.

=== "Bitbucket Pipelines"

    ```yaml
    # bitbucket-pipelines.yml: SECREVIEW_CI_TOKEN is a secured repository variable
    image: python:3.14-slim
    pipelines:
      default:
        - step:
            name: Security review
            script:
              - export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
              - pip install security-review-ci==X.Y.Z
              - security-review-ci scan-codebase . --project "$BITBUCKET_REPO_SLUG" --save
                  --branch "$BITBUCKET_BRANCH" --commit "$BITBUCKET_COMMIT" || [ $? -eq 1 ]
              - security-review-ci scan-deps uv.lock --project "$BITBUCKET_REPO_SLUG" --save --require-database
                  --branch "$BITBUCKET_BRANCH" --commit "$BITBUCKET_COMMIT" || [ $? -eq 1 ]
              - security-review-ci sarif --project "$BITBUCKET_REPO_SLUG" -o security.sarif
              - security-review-ci gate --project "$BITBUCKET_REPO_SLUG" --fail-on high
            artifacts:
              - security.sarif
    ```

=== "CircleCI"

    ```yaml
    # .circleci/config.yml: SECREVIEW_CI_TOKEN is an environment variable of the project (or of a context)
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
              security-review-ci scan-codebase . --project "$CIRCLE_PROJECT_REPONAME" --save \
                --branch "$CIRCLE_BRANCH" --commit "$CIRCLE_SHA1" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --project "$CIRCLE_PROJECT_REPONAME" --save --require-database \
                --branch "$CIRCLE_BRANCH" --commit "$CIRCLE_SHA1" || [ $? -eq 1 ]
              security-review-ci sarif --project "$CIRCLE_PROJECT_REPONAME" -o security.sarif
              security-review-ci gate --project "$CIRCLE_PROJECT_REPONAME" --fail-on high
          - store_artifacts:
              path: security.sarif
    workflows:
      security:
        jobs: [security-review]
    ```

Replace `uv.lock` with the manifests and lockfiles of the repository
([supported files](../../review/analysis/dependencies.md#supported-files)).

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
