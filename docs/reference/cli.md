# Command line

Security Review comes with four commands. Most of the time, you only need one of them:

| You want to… | Command |
|---|---|
| Scan code or block a pipeline | [`security-review-ci`](#security-review-ci) |
| Administer the server: accounts, tokens, projects, rules | [`security-review-controller`](#security-review-controller) |
| Start the server the agents connect to | [`security-review-mcp`](#security-review-mcp) |
| Run the code scans on another machine (optional) | [`security-review-scan-engine`](#security-review-scan-engine) |

Add `--help` to a command to see all its options, and `--version` to print the installed version.
To understand which one does what, see the [architecture](../advanced/architecture/index.md).

## `security-review-ci`

The client to install in your pipelines or on your workstation. It sends the files to the
Controller server, which scans them, and only needs Python 3.14.

=== "From PyPI"

    ```bash
    uv pip install security-review-ci
    ```

=== "From the Controller server, without PyPI"

    ```bash
    uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest --help
    ```

See also the [detailed installation](../advanced/architecture/ci.md#installation).

| Command | Role |
|---|---|
| [`scan-codebase`](#scan-codebase) | Scans the code of the repository |
| [`scan-deps`](#scan-deps) | Looks for vulnerable dependencies |
| [`gate`](#gate) | Blocks the pipeline when the project breaks the rules |
| [`sarif`](#sarif) | Exports the findings as SARIF |
| [`trend`](#trend) | Shows how the findings evolve |
| [`report`](#report) | Stores a review written by an agent without MCP |
| [`guard`](#guard) | Protects a coding agent from booby-trapped text |
| [`lsp`](#lsp) | Feeds the editor extensions |

### Connection and common options

Give the address of the server and a `ci` token through environment variables:

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=...
```

An `admin` token works too. On your workstation, use a
[personal `ci` token](../usage/tokens.md#personal-mcp-and-ci-tokens).

Every command accepts these options, except `guard` and `lsp`:

| Option | Effect | Default |
|---|---|---|
| `--project P` | Project to work on | [Repository name](../advanced/architecture/ci.md#project-of-the-report) |
| `--url URL` | Address of the Controller server | `SECREVIEW_CONTROLLER_URL` |
| `--token-stdin` | Reads the token on standard input | `SECREVIEW_CI_TOKEN` |
| `--cafile CA` | Certificate authority to use | Those of the system |
| `--allow-http` | Allows HTTP without TLS: the token travels in clear | Refused, except locally |
| `--timeout S` | Longest wait for an answer, in seconds | `900` for the scans, `60` otherwise |
| `--busy-retries N` | Retries when the server is busy (`503`), from 0 to 10 | `3` |

Without arguments, `security-review-ci` prints its help and exits with code `2`.

### `scan-codebase`

Scans the code of a directory with the rules of the Controller server.

```bash
security-review-ci scan-codebase .          # prints the results
security-review-ci scan-codebase . --save   # also stores them in a report
security-review-ci scan-codebase . --save --with-deps   # code and dependencies
```

**Choose the files**

| Option | Effect |
|---|---|
| `--exclude GLOB` | Skips files or directories (repeatable) |
| `--max-file-bytes N` | Skips larger files (1 MiB by default) |
| `--no-git` | Walks the directory instead of using `git ls-files` |
| `--changed` | Only scans the changed files and their neighbours, without storing anything ([scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff)) |
| `--since REF` | With `--changed`, what to compare with |
| `--with-deps` | First runs `scan-deps` on the same directory ([a single command](../review/analysis/scan-codebase.md#code-and-dependencies-in-one-command)) |

**Choose the output**

| Option | Effect |
|---|---|
| `--format text` | Every result (default) |
| `--format summary` | The counts and the main files and rules, for an AI agent |
| `--format json` or `sarif` | For another tool |
| `--format github` | GitHub Actions annotations |
| `--format gitlab` | GitLab Code Quality report |
| `-o FILE` | Writes to a file |
| `--fail-on SEV` | Adds a blocking threshold, as for [`gate`](#gate) |

**Control the wait**: `--queue-wait S` sets the longest wait for a scan slot (`900` seconds by
default, `0` not to wait), see the [queue](../advanced/architecture/ci.md#queue-of-the-code-scans).

`scan-codebase` also accepts the [storage options](#storing-a-scan).

Full page: [Whole codebase analysis](../review/analysis/scan-codebase.md).

### `scan-deps`

Checks your dependencies against the vulnerability database of the Controller server. Give
manifests, lockfiles or CycloneDX SBOMs, or a directory to search for them.

```bash
security-review-ci scan-deps .
security-review-ci scan-deps package-lock.json uv.lock --save
```

| Option | Effect |
|---|---|
| `--exclude GLOB` | Skips files or directories (repeatable) |
| `--no-git` | Walks the directory instead of using `git ls-files` |
| `--format text` or `json` | Format of the output |
| `--fail-on SEV` | Adds a blocking threshold, as for [`gate`](#gate) |
| `--require-database` | Fails (code `2`) when there is no advisory database |

`scan-deps` also accepts the [storage options](#storing-a-scan).

Full page: [Dependency analysis](../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps).

### Storing a scan

`scan-codebase` and `scan-deps` share these options:

| Option | Effect |
|---|---|
| `--save` | Stores a report |
| `--branch B` | Branch of the report; otherwise read from the CI/CD, then from git |
| `--commit SHA` | Commit of the report |
| `--repository URL` | Address of the repository |
| `--author USER` | Developer; not needed with a personal token |
| `--skip-if-saved` | Does not scan again a commit already stored |
| `--with-base` | First scans the commit the gate compares with, when it is missing |
| `--base-branch B` | With `--with-base`, target branch of the pull request |
| `--skip-unconfigured` | Exits with `0` and a warning when no server address is set, for a [commit hook](../advanced/commit-hooks.md) |

Good to know:

- `scan-codebase` fails when no branch is found
  ([branch of the report](../advanced/architecture/ci.md#branch-of-the-report)).
- `--skip-if-saved` needs `--save` and a full SHA in `--commit`. For `scan-codebase`, the
  exclusions must also be the same.
- `--with-base` needs `--save` and `--commit`
  ([first run](../advanced/architecture/ci.md#first-run-and-missing-base)).
- A scan run with uncommitted changes is stored as "not exact": the New Code gate does not use it
  ([exact snapshots](../advanced/architecture/ci.md#exact-snapshots)).

### `gate`

Checks the stored findings of a project and exits with code `1` when it must block.

```bash
# Judge the whole project
security-review-ci gate

# Judge only what the pull request or the push brings
security-review-ci gate --new-only --diff-aware
```

The decision follows the [security policy](../review/policies.md) of the project. Without a policy,
the gate blocks from the severity set for the findings to fix, else `high`.

**Choose what is judged**

| Option | Effect |
|---|---|
| `--fail-on SEV` | Adds a threshold: `info`, `low`, `medium`, `high` or `critical` |
| `--branch B` | Judges the reports of this branch and those without a branch |
| `--report-id N` | Judges a single report |
| `--new-only` | Judges only the [new findings](../review/gate.md#judging-a-pull-request-new-findings-only) |
| `--base-branch T` | With `--new-only`, target branch; otherwise read from the CI/CD |

**Compare two commits with `--diff-aware`**

This option goes with `--new-only`. It compares the stored scans of the two commits, and blocks
when one of them is missing. It needs the git history and the `origin` remote.

| Option | Effect |
|---|---|
| `--overall` | Also judges every open finding, even old ones |
| `--no-dependencies` | Does not compare the [dependencies](../advanced/architecture/ci.md#dependencies-in-the-new-code-gate) |
| `--branch-mode` | Judges the branch on its own, even when a pull request is detected |
| `--base-commit SHA` | Compares with this commit of the same branch |
| `--new-code-period previous-version` | Compares with the latest version tag |
| `--new-code-period days:N` | Compares with the branch as it was `N` days ago |

Without a pull request, the comparison is made with the commit before the push, else with the
previous commit. `--base-commit` and `--new-code-period` are refused with a pull request target.

**Require an agent review**

| Option | Effect |
|---|---|
| `--require-review` | Also fails when no [agent review](../review/gate.md#requiring-an-agent-review) is stored |
| `--review-branch B` | Branch of the change |
| `--review-commits "SHA …"` | Commits accepted for this review |

`--require-review` cannot be combined with `--diff-aware`.

Full page: [CI/CD gate](../review/gate.md).

### `sarif`

Exports the findings as SARIF 2.1.0.

```bash
security-review-ci sarif -o findings.sarif
```

| Option | Effect |
|---|---|
| `--branch B` | Only the findings of the reports of this branch |
| `--include-resolved` | Adds the resolved findings |
| `-o FILE` | Writes to a file |

Full page: [SARIF export](../advanced/reports/sarif.md).

### `trend`

Shows how the findings of a project evolve.

```bash
security-review-ci trend --days 90 --granularity week
```

| Option | Effect |
|---|---|
| `--days N` | Period covered |
| `--granularity G` | `day`, `week` or `month` |
| `--format F` | `markdown` or `json` |

Full page: [Trend report](../advanced/architecture/ci.md#trend-report).

### `report`

Stores a whole review that an agent without MCP wrote as JSON. It is the equivalent of the
`save_security_report` tool.

```bash
security-review-ci report review.json   # "-" reads standard input
```

| Option | Effect |
|---|---|
| `--fail-on SEV` | Exits with `1` when the review holds a finding of this severity or above |
| `--repository`, `--branch`, `--commit`, `--author` | Origin of the review, as for [a scan](#storing-a-scan) |

Full page: [Agent Skill](../advanced/agent-skill.md#recording-the-review).

### `guard`

Plugs into a coding agent and checks the files before it reads them. Hidden text is refused; for
text addressed to an AI agent, the person is asked.

The `--agent` option chooses the agent: `claude` (default), `copilot` or `codex`. The command works
offline and always exits with `0`.

Full page: [Read guard](../review/analysis/read-guard.md).

### `lsp`

Language server started by the VS Code and IntelliJ extensions. You do not have to start it
yourself.

Full page: [Editors](../getting-started/ide.md).

## `security-review-controller`

Starts the Controller server and administers the installation.

### Server and database

| Command | Role |
|---|---|
| `serve` | Starts the web interface (`/ui`) and the REST API (`/api/v1`) |
| `db status` | Shows the version of the schema |
| `db upgrade` | Updates the schema and installs the default rules |
| `db prune` | Deletes the old reports without findings |

- `serve` accepts `--host`, `--port`, `--tls-certfile` and `--tls-keyfile` (see
  [TLS](../advanced/tls.md)).
- The schema is updated at start-up: `db upgrade` is only useful to a
  [dedicated migration job](../advanced/database.md#dedicated-migration-job).
- `db prune --days N` chooses the age of the deleted reports. The latest report of each project and
  its current dependency scan are
  [always kept](../advanced/database.md#retention-of-reports-without-findings).

### Accounts and roles

| Command | Role |
|---|---|
| `user list` | Lists the accounts, their roles and their projects |
| `user create NAME` | Creates an account |
| `user set-access NAME` | Replaces the roles and projects of an account |
| `user reset-password NAME` | Changes the password and closes the sessions |
| `user delete NAME` | Deletes an account |
| `role list` | Lists the roles and their permissions |
| `role mappings` | Lists the OIDC mappings |

```bash
# An account that reads and triages the findings of the shop project
security-review-controller user create alice --project shop=reports.read,findings.triage

# Give an administrator their permissions back
security-review-controller user set-access alice --role admin --all-projects
```

| Option | Effect |
|---|---|
| `--role R` | Role on the whole server (repeatable) |
| `--project P[=PERMISSIONS]` | Project of the account; read only when no permission is given (repeatable) |
| `--all-projects [PERMISSIONS]` | Every project; reading and triage when no permission is given |
| `--sso` | OIDC account, without a password (`user create`) |
| `--password-stdin` | Reads the password on standard input (`user create`, `user reset-password`) |

Good to know:

- Without `--password-stdin`, the password is generated and shown only once.
- `user set-access` keeps the roles and projects that come from the OIDC mappings.
- A deleted OIDC account is not created again at the next login.
- The last account able to manage the users cannot be deleted.

Full pages: [User accounts](../usage/user-accounts.md),
[Roles and permissions](../usage/access-control.md#roles),
[Lost password](../advanced/architecture/controller.md#lost-password).

### Tokens

| Command | Role |
|---|---|
| `token list` | Lists the tokens (`--project P` for a single project) |
| `token create --label NAME` | Creates a token and shows its secret only once |
| `token rotate ID` | Replaces the secret of a token |
| `token revoke ID` | Revokes a token |

```bash
security-review-controller token create --label ci-shop --role ci --project shop
```

| Option | Effect |
|---|---|
| `--role ROLE` | `mcp` (default), `ci`, `admin` or `metrics` (`token create`) |
| `--project P` | Limits the token to this project (`token create`, repeatable) |
| `--expires-in-days N` | Validity (`token create`, `token rotate`) |
| `--grace-hours H` | Keeps the previous secret valid for `H` hours, from `0` to `168` (`token rotate`) |

`token rotate` and `token revoke` accept the identifier or the label.

Full pages: [Bearer tokens](../advanced/bearer-tokens.md), [token roles](../usage/tokens.md).

### Projects

| Command | Role |
|---|---|
| `project list` | Lists the projects requested by the agents |
| `project approve ID` | Accepts a request: the requester can read and write in the project |
| `project reject ID` | Refuses a request |
| `project rename PROJECT NEW_NAME` | Renames a project with all its data |

In the list, `existing` marks a request to access a project that already exists.

Full pages: [Projects](../usage/projects.md#renaming-a-project),
[Enrollment](../advanced/architecture/mcp-server.md#enrollment-personal-token-and-project-requests).

### Scan rules

| Command | Role |
|---|---|
| `rules list` | Lists the rules |
| `rules import PATH…` | Imports TOML packs |
| `rules export` | Exports the rules |
| `rules enable ID…` / `rules disable ID…` | Enables or disables rules |
| `rules delete ID…` | Deletes custom rules |
| `rules skill` | Exports the review as an [Agent Skill](../advanced/agent-skill.md) |
| `opengrep list` | Lists the OpenGrep rules provided |
| `opengrep install` | Copies the OpenGrep rules provided into the database |

The `opengrep` commands accept `--language L`. `opengrep install` keeps the rules already there,
except with `--overwrite`.

Full pages: [Rules](../review/rules.md#rules-command),
[OpenGrep rules](../review/analysis/opengrep.md#default-rules).

### Vulnerability database

| Command | Role |
|---|---|
| `advisories status` | Shows the state of the database |
| `advisories update` | Downloads and imports the OSV advisories |
| `advisories import PATH` | Imports advisories from a file, offline |
| `advisories import-exploits --kev FILE --epss FILE` | Imports the [exploitation data](../advanced/scans.md#exploitation-data-kev-and-epss) from files, offline |

`advisories update --ecosystem E` is limited to one ecosystem (repeatable). The command exits with
`2` when one of them fails.

Full page: [Dependency analysis](../review/analysis/dependencies.md#automatic-update-by-the-controller-server).

### Audit log

| Command | Role |
|---|---|
| `audit list` | Prints the events as JSON, newest first |
| `audit prune` | Deletes the old events |

- `audit list` is filtered with `--action`, `--project`, `--actor` and `--since`, and paginated with
  `--limit` and `--offset`.
- `audit prune` accepts `--days N` (maximum age) and `--max-events N` (maximum number).

Full page: [Audit log](../advanced/audit-log.md).

### Enrolled scan engines

| Command | Role |
|---|---|
| `engine list` | Lists the engines, their version and their last activity |
| `engine revoke ID` | Revokes an engine, with immediate effect |

Full page: [Scan engines](../advanced/architecture/scan-engine.md#administration).

## `security-review-mcp`

Starts the MCP server, which the agents connect to.

| Command | Role | Page |
|---|---|---|
| `serve` | Shared mode, over HTTP | [Manual installation](../advanced/deployment/manual-install.md#5-start-the-mcp-server) |
| `local` | Local mode (stdio), on a SQLite database of your workstation | [Local mode](../getting-started/stdio.md) |

| Option | Effect |
|---|---|
| `--database-url URL` | Chooses the database; a SQLite file for `local` |
| `--host`, `--port` | Listening address (`serve`) |
| `--tls-certfile`, `--tls-keyfile` | [TLS](../advanced/tls.md) certificate and key (`serve`) |
| `--transport T` | `streamable-http` (default) or `stdio`, with SQLite only (`serve`) |

!!! warning "Database password"
    The value of `--database-url` shows in the process list. When the URL holds a password, put it
    in `SECREVIEW_DATABASE_URL`. The `local` command ignores this variable.

Over HTTP, the MCP server does not update the schema of the database: it refuses to start (code
`2`) until the Controller server has done it. With stdio, it does it itself.

## `security-review-scan-engine`

Starts a scan engine, which runs the code scans in place of the Controller server. It never
accesses the database.

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_SCAN_ENGINE_TOKEN=...
security-review-scan-engine
```

Both variables are required: without them, the command exits with `2`. The options are `--host`,
`--port`, `--tls-certfile` and `--tls-keyfile`.

Full page: [Scan engines](../advanced/architecture/scan-engine.md#enabling).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Success |
| `1` | Blocked: a finding reaches the threshold or breaks the security policy |
| `2` | Error: project not found, unreadable file, invalid option… |

- `db status` exits with `1` when the schema is not up to date.
- The administration commands only use `0` and `2`, and write the error as JSON on stderr.
