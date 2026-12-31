# Command line

The `security-review` package installs two commands, one per process (see
[Architecture](../advanced/architecture/index.md)), an optional scan engine and a pipeline client:

- `security-review-mcp`: the **MCP server** (stdio or HTTP);
- `security-review-controller`: the **Controller server** (REST API and web interface), the database
  and the administration;
- `security-review-scan-engine`: an optional **scan engine**, which runs the code scans in place
  of the Controller server (no database access);
- `security-review-ci`: the **pipeline client** of the Controller server REST API (`ci` token, Python
  standard library only, no database access): gate, SARIF, trend, code and dependency scans.
  It is published alone, without the server, on PyPI as the `security-review-ci` package
  (Python 3.14, see [Installation](../advanced/architecture/ci.md#installation)), or can be
  installed [from the Controller server](../advanced/architecture/ci.md#from-the-controller-server).

```bash
# From PyPI
uv pip install security-review-ci
```

```bash
# From the Controller server, without PyPI
uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest --help
```

## `security-review-mcp`

| Command | Role | Page |
|---|---|---|
| `serve [--transport …] [--host …] [--port …] [--tls-certfile …] [--tls-keyfile …] [--database-url …]` | Starts the MCP server (`streamable-http` by default, for the shared mode; `--transport stdio` accepts a SQLite database only); `--database-url` overrides `SECREVIEW_DATABASE_URL` | [Manual installation](../advanced/deployment/manual-install.md#5-start-the-mcp-server) |
| `local [--database-url …]` | Starts the MCP server of the local mode (stdio), on the local SQLite database: ignores `SECREVIEW_DATABASE_URL`; `--database-url` chooses another SQLite file | [Local mode](../getting-started/stdio.md) |

Without a command, `security-review-mcp` prints its usage.

The value of `--database-url` shows in the process list: put a URL with a password in
`SECREVIEW_DATABASE_URL` rather than on the command line.

With stdio, the server migrates its database itself at start-up. With HTTP, it **only checks** the schema: it refuses to
start (code `2`) while `security-review-controller db upgrade` has not been run.

## `security-review-controller`

| Command | Role | Page |
|---|---|---|
| `serve [--host …] [--port …] [--tls-certfile …] [--tls-keyfile …]` | Serves the REST API (`/api/v1`) and the web interface (`/ui`) | [Controller server](../advanced/architecture/controller.md), [TLS](../advanced/tls.md) |
| `db upgrade` / `db status` | Migrates the schema (Alembic) and seeds the default rules, or shows the revision | [Schema migrations](../advanced/database.md#schema-migrations) |
| `db prune [--days N]` | Deletes the reports without findings older than `N` days (default `SECREVIEW_EMPTY_REPORT_RETENTION_DAYS`), except the latest of each project and its current dependency scan | [Retention](../advanced/database.md#retention-of-reports-without-findings) |
| `token create --label NAME [--role ROLE] [--project P …] [--expires-in-days N]` | Creates a Bearer token, possibly limited to several projects and with a validity, and shows its secret once | [Bearer tokens](../advanced/bearer-tokens.md), [roles](../usage/tokens.md) |
| `token list [--project P]` / `token revoke ID\|LABEL` | Lists or revokes the tokens | [Bearer tokens](../advanced/bearer-tokens.md) |
| `token rotate ID\|LABEL [--grace-hours H] [--expires-in-days N]` | Replaces the secret of a token (same label, role and projects) and shows the new one once; the previous one works for `H` more hours (`0` to `168`) | [Expiry and rotation](../advanced/bearer-tokens.md#expiry-and-rotation-of-tokens) |
| `engine list` / `engine revoke ID` | Lists the enrolled scan engines (name, version, address, last activity, never a secret) or revokes one: its access token stops working at once | [Scan engines](../advanced/architecture/scan-engine.md#administration) |
| `audit list [--action A] [--project P] [--actor WHO] [--since DATE] [--limit N] [--offset N]` / `audit prune [--days N] [--max-events N]` | Reads the audit log (JSON, newest first) or deletes the events older than `N` days (default `SECREVIEW_AUDIT_RETENTION_DAYS`), then the oldest beyond `--max-events` (default `SECREVIEW_AUDIT_MAX_EVENTS`) | [Audit log](../advanced/audit-log.md) |
| `user create NAME [--sso] [--role R …] [--project P[=PERMISSIONS] …] [--all-projects [PERMISSIONS]] [--password-stdin]` | Creates a [web interface account](../usage/user-accounts.md) with the roles `R` (permissions on the whole server) and the known projects `P` with their comma-separated per-project permissions (reading by default; `--all-projects`: on every project, reading and triage by default), the only source of its permissions: local (without `--password-stdin`, the password is generated and shown once) or OIDC with `--sso` (no password; it also gets the roles and projects of its OIDC mappings at each login) | [User accounts](../usage/user-accounts.md) |
| `user list` / `user set-access NAME [--role R …] [--project P[=PERMISSIONS] …] [--all-projects [PERMISSIONS]]` / `user delete NAME` | Lists the accounts (never their digest) with their roles, projects and permissions, replaces the roles and projects of an account (those of its OIDC mappings are kept; `--role admin --all-projects` restores an administrator) or deletes it (a deleted OIDC account is no longer created again by a login); the last holder of `users.manage` is kept | [User accounts](../usage/user-accounts.md) |
| `role list` / `role mappings` | Lists the roles (permissions) or the OIDC mappings (claim value, role, projects); they are managed in the web interface | [Roles and permissions](../usage/access-control.md#roles) |
| `project rename PROJECT NEW_NAME` | Renames a project with everything that refers to it (reports, findings and their triage, members, OIDC mappings, tokens, connector destinations) | [Projects](../usage/projects.md#renaming-a-project) |
| `project list` / `project approve ID` / `project reject ID` | Lists the projects requested by the MCP agents of users (requester, address, expiry; `existing`: access request to an existing project), adds the project to the requester with its reading and writing (created for a new project) or deletes the request | [Enrollment](../advanced/architecture/mcp-server.md#enrollment-personal-token-and-project-requests) |
| `user reset-password NAME [--password-stdin]` | Replaces the password of a local account (generated by default) and closes its sessions | [Lost password](../advanced/architecture/controller.md#lost-password) |
| `rules list` / `rules import PATH…` / `rules export` / `rules skill` | Lists, imports (TOML packs) or exports the rules stored in the database; exports the review as an [Agent Skill](../advanced/agent-skill.md) | [Rules](../review/rules.md#rules-command) |
| `rules enable ID…` / `rules disable ID…` / `rules delete ID…` | Enables, disables (default or custom rules) or deletes custom rules | [Rules](../review/rules.md#rules-command) |
| `opengrep list [--language L …]` / `opengrep install [--language L …] [--overwrite]` | Lists the default OpenGrep rules shipped with the package, or copies them into the database (existing rules kept unless `--overwrite`) | [Default OpenGrep rules](../review/analysis/opengrep.md#default-rules) |
| `advisories import PATH` / `advisories status` | Management of the offline OSV database | [Dependencies](../review/analysis/dependencies.md#offline-vulnerability-database-osv-format) |
| `advisories update [--ecosystem E …]` | Downloads the OSV exports (`SECREVIEW_OSV_*`, optional proxy) and imports them; code `2` if an ecosystem fails | [Automatic update](../review/analysis/dependencies.md#automatic-update-by-the-controller-server) |

`serve` and the other commands migrate the schema at start-up when needed: `db upgrade` is
only useful to a [dedicated migration job](../advanced/database.md#dedicated-migration-job).

## `security-review-scan-engine`

| Command | Role | Page |
|---|---|---|
| `security-review-scan-engine [--host …] [--port …] [--tls-certfile …] [--tls-keyfile …]` | Starts a scan engine: it enrolls with the Controller server, reads its rules, then runs the rules and OpenGrep of the code scans it receives. Needs `SECREVIEW_SCAN_ENGINE_TOKEN` and `SECREVIEW_CONTROLLER_URL` (code `2` without them); never opens a database | [Scan engines](../advanced/architecture/scan-engine.md#enabling) |
| `security-review-scan-engine --version` | Prints the version | |

## `security-review-ci`

Options accepted by every sub-command, except `guard`:

`--project P` (default: the repository name, see [project of the report](../advanced/architecture/ci.md#project-of-the-report)), `--url URL` (default `SECREVIEW_CONTROLLER_URL`), `--token-stdin`
(default: `SECREVIEW_CI_TOKEN`), `--cafile CA`, `--allow-http`, `--timeout S`, `--busy-retries N`
(retries of a scan refused because the Controller server is busy, `503` with `Retry-After`; 0 to
10, default 3).

Without arguments, `security-review-ci` prints its help and exits with code `2`.

| Command | Role | Page |
|---|---|---|
| `gate [--project P] [--fail-on SEV] [--report-id N] [--branch B] [--new-only [--base-branch T]] [--diff-aware [--overall] [--no-dependencies]] [--branch-mode] [--base-commit SHA \| --new-code-period previous-version\|days:N] [--require-review --review-branch B --review-commits "SHA …"]` | Deployment gate through the REST API, on the [security policy](../review/policies.md) of the project; `--fail-on`: lowest blocking severity, on top of the security policy of the project (default: the policy alone; without a policy, the findings to fix of the projects without a policy, else `high`); `--require-review`: also fails without an [agent review](../review/gate.md#requiring-an-agent-review) on branch `B` for one of the commits; `--branch`: only the reports of a branch (and those without a branch); `--new-only`: only the findings the branch brings against the target of the [pull request](../review/gate.md#judging-a-pull-request-new-findings-only); `--diff-aware`: classify code findings from exact complete base/head scans and changed taint-path locations (requires Git history and `origin`; incompatible with `--require-review`); without a pull request target, judges the branch on its own (branch mode) against the commit before the push (GitLab, GitHub push event), else the first parent; `--branch-mode`: forces the branch mode, also with an explicit base branch; `--base-commit`: a commit of the same branch; `--new-code-period`: the latest version tag or the branch N days ago (both refused with a pull request target); `--overall`: with `--diff-aware`, also fails on every open finding of the head snapshot (Overall Code); with `--diff-aware`, the dependency scans (`scan-deps --save`) of both commits are compared too when the checkout has a manifest, a lockfile or an SBOM ([dependencies in the New Code gate](../advanced/architecture/ci.md#dependencies-in-the-new-code-gate)); `--no-dependencies` leaves them out | [Pipeline client](../advanced/architecture/ci.md) |
| `sarif [--project P] [--include-resolved] [--branch B] [-o FILE]` | SARIF 2.1.0 export through the REST API; `--branch` keeps only the findings of the reports of that branch | [SARIF](../advanced/reports/sarif.md) |
| `gate [--project P] [--new-only --diff-aware [--overall]]` | For a standalone branch (no pull request target), compare against the commit before the push, else the first parent (New Code), and with `--overall` also judge every open finding (Overall Code); requires complete saved scans for both commits | [Quality Gate](../review/gate.md) |
| `trend [--project P] [--days N] [--granularity G] [--format markdown\|json]` | Trend report through the REST API | [Trends](../advanced/architecture/ci.md#trend-report) |
| `lsp` | Language server of the editors (stdio, `--stdio` accepted and ignored; address in `SECREVIEW_CONTROLLER_URL`, token in `SECREVIEW_CI_TOKEN`); started by the VS Code extension and the IntelliJ plugin | [Editors](../getting-started/ide.md) |
| `scan-codebase [PATH] [--project P] [--branch B] [--exclude GLOB …] [--max-file-bytes N] [--queue-wait S] [--no-git] [--fail-on SEV] [--format text\|json\|sarif\|summary\|github\|gitlab] [-o FILE] [--with-deps] [--changed [--since REF]] [--save [--skip-if-saved] [--with-base [--base-branch B]]]` | Reads the files of the repository (`--changed`: only those changed since `REF` and the nearest files around them, never saved, see [scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff); `--fail-on`: same as `gate`) and has the Controller server scan them with its rules; `--skip-if-saved` (with `--save` and a full `--commit` SHA): exits `0` without scanning when the Controller server already has an exact saved scan of this commit on the branch with the same exclusions, for [diff-aware](../review/gate.md#diff-aware-new-code-gate) baselines; `--with-base [--base-branch B]` (with `--save` and `--commit`): first saves the scan of the commit the gate compares with, when it is missing ([first run](../advanced/architecture/ci.md#first-run-and-missing-base)); with `--save` and `--commit`, a modified git tree is saved as not exact ([exact snapshots](../advanced/architecture/ci.md#exact-snapshots)); a branch is required (`--branch`, a [CI/CD variable or git](../advanced/architecture/ci.md#branch-of-the-report)); `--with-deps`: also runs `scan-deps` on the directory first, with its own report ([code and dependencies in one command](../review/analysis/scan-codebase.md#code-and-dependencies-in-one-command)); `--save` stores a report; `summary` prints only the counts and the files and rules with the most matches (for an AI agent); `github` prints GitHub Actions annotations, `gitlab` a GitLab Code Quality report | [Whole codebase analysis](../review/analysis/scan-codebase.md) |
| `scan-deps FILE\|DIR… [--project P] [--exclude GLOB …] [--no-git] [--fail-on SEV] [--format text\|json] [--require-database] [--skip-unconfigured] [--save [--skip-if-saved] [--with-base [--base-branch B]]]` | Sends manifests, lockfiles or CycloneDX SBOMs (`--fail-on`: same as `gate`) to the Controller server, which checks them against its advisory database; a directory (`.`) is searched for them like `scan-codebase` lists its files; `--save` stores a report; `--skip-if-saved` (with `--save` and a full `--commit` SHA): exits `0` without scanning when the Controller server already has an exact saved dependency scan of this commit on the branch; with `--save` and `--commit`, a modified git tree is saved as not exact ([exact snapshots](../advanced/architecture/ci.md#exact-snapshots)); `--with-base [--base-branch B]` (with `--save` and `--commit`): first saves the scan of the commit the gate compares with, when it is missing ([first run](../advanced/architecture/ci.md#first-run-and-missing-base)); `--skip-unconfigured` exits successfully even if the Controller server is unreachable | [Dependencies](../review/analysis/dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps) |
| `report FILE\|- [--project P] [--fail-on SEV] [--repository URL] [--branch B] [--commit SHA] [--author USER]` | Stores a whole review written as JSON by an agent without MCP (summary, findings, checklist results, scan leads): the equivalent of `save_security_report`; `--fail-on` exits with `1` when the review holds a finding of that severity or above | [Agent Skill](../advanced/agent-skill.md#recording-the-review) |
| `guard [--agent claude\|copilot\|codex]` | Hook of the coding agent before a tool call: reads the event on stdin, scans the files read by the call with the `AI-*` rules, offline, and writes the decision (refuse hidden text, ask about text addressed to an assistant); never contacts the Controller server; always exits with `0` | [Read guard](../review/analysis/read-guard.md) |

`scan-codebase`, `scan-deps` and `report` also accept `--repository`, `--branch`, `--commit` and `--author`;
stored with the report (`--author` is not needed with a personal token, whose user is the
author). Without `--branch`, they read the branch from the CI/CD variables of the platform, else
from git (the branch checked out, unless `--no-git`), and print it on stderr (`report`: only when the JSON review has no `branch`); `scan-codebase` fails
fails from version 15.0.0 (see [Branch of the report](../advanced/architecture/ci.md#branch-of-the-report)).
They need a `ci` or `admin` token (on a workstation, a [personal `ci` token](../usage/tokens.md#personal-mcp-and-ci-tokens)).

`--skip-unconfigured` exits with `0` and a warning when no Controller server URL is set (commit hook).

## Exit codes

The check commands (`security-review-ci gate`, `scan-codebase` and `scan-deps`, `db status`) share the same convention:

| Code | Meaning |
|---|---|
| `0` | Passes |
| `1` | Blocked: at least one finding reaches the `--fail-on` threshold or breaks the security policy (or, for `db status`, schema not up to date) |
| `2` | Error (project or report not found, unreadable file, schema to migrate…) |

The administration commands (`token`, `rules`, `advisories`, `db upgrade`,
`db prune`) return `0`
on success and `2` on error (unknown identifier, invalid pack…), with the error as JSON on
stderr.

Every command accepts `--help` for the full list of its options. `security-review-mcp
--version`, `security-review-controller --version` and `security-review-ci --version` print
the installed version.
