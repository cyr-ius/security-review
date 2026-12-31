# IDE integration (design record)

!!! note "Status: implemented"
    The feature is implemented on the `feat/ide-integration` branch. This page is kept as the
    **design record** (decisions, contract, deviations). For usage, see
    [Editors (VS Code, IntelliJ)](../getting-started/ide.md) and
    [Editors, language server](../advanced/ide.md).

## Context

The vast majority of developers work with an AI agent, which uses the MCP server
for reviews. Some do not have one. The editors in use are **VS Code** and
**IntelliJ**; Cursor and Windsurf are not used.

Today, a developer sees findings in the web interface, in the output of
`security-review-ci` or, if configured, in a SARIF viewer. Nothing displays them
directly in the editor, at the relevant line, without an agent.

## Goals

1. **Show open findings in the editor**: underlines and problems panel, at the
   recorded line, with the rule, the CWE and the recommendation.
2. **Scan the file on save**, with the rules of the Controller server, without
   saving a report.
3. **Flag hidden text** (`AI-*` rules) offline, like `security-review-ci guard`.
4. **Offer quick actions**: insert a justified `secreview:ignore <ID>`, open the
   finding in the web interface.
5. **Make connecting to the MCP server easier** in VS Code.

## Out of scope

- **Triage in the editor.** `accepted` and `false_positive` remain decided by a person
  logged in to the web interface (session, never a Bearer token). The editor only
  offers a link to the finding.
- **Replacing the MCP server.** Developers who have an agent continue their reviews
  through MCP; the editor displays the results.
- **Running the rules on the workstation**, apart from the `AI-*` rules already copied into the client.
  The rules stay on the Controller server.
- Cursor, Windsurf and Open VSX.

## Architecture

The logic is written **once**, in an LSP (Language Server Protocol) server
provided by the pipeline client: `security-review-ci lsp`. Each editor only has a
**thin wrapper**, which starts this server, keeps the token in the editor's vault
and adds a few commands.

```mermaid
flowchart LR
    subgraph poste["Developer workstation"]
        vscode["VS Code extension<br/>(TypeScript)"]
        intellij["IntelliJ plugin<br/>(Kotlin)"]
        lsp["security-review-ci lsp<br/>(Python, standard library)"]
        vscode -- "LSP (stdio)" --> lsp
        intellij -- "LSP (stdio)" --> lsp
    end
    controller["Controller server<br/>/api/v1/..."]
    mcp["MCP server<br/>/mcp"]
    lsp -- "HTTPS + token" --> controller
    vscode -. "MCP server declaration" .-> mcp
```

**Why in `security-review-ci`**:

- it already knows how to reach the Controller server (`call`, `controller_endpoint`, HTTPS required
  outside the loopback, bounded responses), read a token without logging it, detect the language
  of a file (`detect_language`) and apply exclusions;
- it already contains the `AI-*` rules of `guard`, usable offline;
- it is published on its own on PyPI and downloadable from the Controller server
  (`/api/ci-client/`): its distribution is already solved;
- JSON-RPC over stdio can be written with the standard library: the client's constraint
  is respected;
- it is tested with pytest, like the rest of the client (`main(argv, fetch=...)`).

**The trade-off**: the workstation must have Python, or `uv`, which installs it. This is already the case for
commit hooks and for `guard`.

### Client structure: a small package

`ci_client.py` (nearly 1,500 lines) becomes a package. The LSP server, which runs continuously,
then the OAuth flow (M4) would double its size, and they have nothing to do with the pipeline
commands.

```
src/security_review/ci_client/
├── __init__.py   # pipeline commands, guard, main: the current content of ci_client.py
├── __main__.py   # python -m
├── lsp.py        # JSON-RPC protocol, diagnostics, quick actions
└── oauth.py      # OAuth flow of the ide role (M4)
```

- **Relative imports only** (`from . import ...`): the same code works as
  `security_review.ci_client` (full package) and as `security_review_ci` (standalone distribution).
- **Standard library only**, checked by a test on the imports of the whole package.
- `main` loads `lsp` only for the `lsp` command: the pipeline commands load nothing more than
  today.
- The entry point (`security_review.ci_client:main`) and the modules that import `ci_client`
  (`codescan`, `cli`, `server`...) do not change: `__init__.py` keeps the same names.
- `scripts/build_ci_client.py` copies the directory as `security_review_ci/`, and
  `clients/ci_wheel.py` puts every `.py` file of the package in the wheel served by the
  Controller server.
- What changes for the user: one no longer copies a single file to a build agent
  (`python3 ci_client.py`), but a directory (`python3 -m ci_client`). Installing with
  `uv tool install security-review-ci` or from the Controller server is unchanged.
  `docs/advanced/architecture/ci` will be updated.

## The LSP server

### Configuration

The wrapper passes the following to the server, in `initializationOptions`:

| Option | Role | Default |
|---|---|---|
| `controllerUrl` | URL of the Controller server | `SECREVIEW_CONTROLLER_URL` |
| `project` | Project of the findings | repository name (`git remote get-url origin`), normalized by the server |
| `scanOnSave` | Scan the file on save | `false` until the project is confirmed |
| `minSeverity` | Minimum severity displayed | `low` |
| `refreshMinutes` | Refresh interval of the findings | `10` |
| `fallbackBranch` | Comma-separated base branches whose findings the current branch inherits (the first one with reports) | found in the git history among the branches of the reports (`ci` token: default branch of the repository, `git symbolic-ref refs/remotes/origin/HEAD`) |
| `readSecret` | `true` when the wrapper answers `secreview/readSecret` (vault shared by its windows) | `false` |

The token is **never** an LSP option or a command argument: the wrapper passes it in the
`SECREVIEW_CI_TOKEN` environment variable when it starts the process (see
[Authentication](#authentication)).

### Open findings

At startup, then every `refreshMinutes`, on each branch change, on command and on each new revision
of the [event stream](../advanced/ide.md#live-updates) (`ide` token), the server
reads the open findings **of the current branch** and publishes diagnostics
(`textDocument/publishDiagnostics`):

| LSP field | Value |
|---|---|
| `range` | `line_start` to `line_end` of the finding |
| `severity` | `critical`, `high` → Error; `medium` → Warning; `low` → Information; `info` → Hint |
| `code` | rule identifier (`PY-012`, `OPENGREP:...`) |
| `codeDescription.href` | `<controllerUrl>/ui/findings/<id>` (see [Address of a finding](#address-of-a-finding)) |
| `source` | `secreview` |
| `message` | title, CWE, recommendation, then `Report of branch <name>` (with `(inherited)` for another branch than the current one) or `Report without branch`, plus `, commit abc1234` when known |

**Current branch**:

- the branch is read with `git rev-parse --abbrev-ref HEAD`, and read again when `.git/HEAD`
  changes (`workspace/didChangeWatchedFiles`);
- the findings of the reports of this branch are shown, with those of the reports saved
  without a branch (`scan-deps` or `report` without `--branch`, older reports): `unbranched=include`;
- the findings inherited from the **base branch** (the branch the current one was created from)
  are always added, whether the current branch has reports of its own or not (see
  [Base branch](#base-branch));
- an inherited finding of a scan report (`scan-codebase`, `dependency-scan`) whose file a later report
  of the same kind on the current branch scanned carries `fixed_on_branch_at`: had the scan found
  it again, its occurrence would have replaced it. Its diagnostic is a hint
  (`Not found again by the scan of <branch> of <date>`); it stays open and in the gate;
- a detached HEAD (rebase in progress, tag checkout) shows the base branch, else the reports without
  a branch alone (`unbranched=only`), never every branch mixed. The gate uses the same scope;
- each diagnostic names the branch of its own report (or "without branch").

#### Base branch

The request is `base=<branch>` of `ide/findings` and `ide/gate`. It keeps the issues known on
either branch (by fingerprint), whatever the branch of their latest occurrence. A Controller server
that does not answer `base` (older), or the SARIF of the `ci` token, gives each branch apart: the
server merges the two lists, each finding once.

**How the branch is chosen**

With the list of `GET /api/v1/ide/branches`, it is the first `fallbackBranch` candidate listed
there. Without that option, the server takes, in the list (at most 20, the latest reported first):

1. the branch whose commit lacks the fewest commits of `HEAD`
   (`git rev-list --left-right --count <commit>...HEAD`);
2. then the closest;
3. then the latest reported.

Two kinds of branch are ignored:

- a branch without a local ref nor `origin/<branch>`: deleted after its merge, its reports would
  make it the closest one;
- a branch whose `first_report_at` is later than that of the current branch: it was created from
  it (except the default branch, `origin/HEAD`).

The commit is the one of the latest report of the branch when the clone has it, else
`origin/<branch>` or the local branch. The result is kept until `HEAD`, the list or the existing
branches change.

With the `ci` token (no list), it is the first `fallbackBranch` candidate with reports of its own,
else the default branch of the repository when it has some.

**v0 source**: `GET /api/v1/ci/sarif?project=...&branch=...`. This route already returns the
open findings (expired decisions included), with their location, their severity and
`properties.findingId`; it lacks the `branch` filter (see
[Changes to the Controller server](#changes-to-the-controller-server)).

**Shifted lines**: a finding points to the line of the report's commit. If the file has
changed since that commit (`git diff --quiet <commit> -- <file>`), the diagnostic is downgraded
to Hint, with the note "line at commit `abc1234`". Files absent from the workstation are
ignored.

### Scan on save

On `textDocument/didSave`, if `scanOnSave` is enabled:

- the file must be in the workspace, tracked by git or not ignored, without a symbolic
  link, of a language recognized by `detect_language`, and under the maximum size;
- a 2-second delay groups saves that are close together, with a single request in
  flight per file;
- the content is sent to `POST /api/v1/ci/scan/code` with **a single file** and `save: false`:
  nothing is saved;
- the results replace the `secreview (scan)` diagnostics of that file, distinct from the saved
  findings;
- a 503 with `Retry-After` or a 429 suspends scans for the requested delay, without showing
  an error on every save.

### Hidden text, offline

On `textDocument/didOpen` and `didChange`, the server applies the `AI-*` rules of `guard`
(`guard_matches`) to the open content, without network. Matches are
Warning diagnostics with the source `secreview (ai)`.

### Quick actions and commands

| Action | Effect |
|---|---|
| Ignore with justification | Inserts `secreview:ignore <ID> (<reason entered>)` as a comment, in the syntax of the language |
| Open in the web interface | `window/showDocument` (external) to the finding |
| `secreview.refresh` | Reloads the open findings |
| `secreview.scanFile` | Scans the current file, even without `scanOnSave` |

No action changes a status, proposes a status or saves a report.

### Logging

stdout is reserved for the LSP protocol, as for the MCP server over stdio: logs go to
stderr or through `window/logMessage`, without a token or a URL with credentials.

### Contract with the wrappers

This contract is shared by the LSP server, the VS Code extension and the IntelliJ plugin. Any
change is made here first.

**Startup**: `security-review-ci lsp`, over stdio. Environment variables read at startup:

| Variable | Role |
|---|---|
| `SECREVIEW_CONTROLLER_URL` | URL of the Controller server, when `controllerUrl` is not given |
| `SECREVIEW_CI_TOKEN` | Personal `ci` token (v0, and fallback after M4) |
| `SECREVIEW_IDE_REFRESH_TOKEN` | OAuth refresh token of the `ide` role, kept by the wrapper (M4) |

**Response to `initialize`**: `serverInfo` = `{"name": "security-review-ci", "version": "<version>"}`.
The wrapper compares this version with its minimum version.

**Commands** (`workspace/executeCommand`, announced in `executeCommandProvider`):

| Command | Arguments | Effect |
|---|---|---|
| `secreview.refresh` | none | Reads the findings and the gate again |
| `secreview.scanFile` | `[uri]` | Scans this file, even without `scanOnSave` |
| `secreview.openFinding` | `[findingId]` | Opens `/ui/findings/<id>` with `window/showDocument` (`external: true`) |
| `secreview.signIn` | none | OAuth sign-in of the `ide` role (M4) |
| `secreview.signOut` | none | Forgets the OAuth tokens (M4) |

**Server notification `secreview/status`**, sent after each refresh:

```json
{
  "project": "security-review",
  "branch": "feat/ide-integration",
  "shownBranch": "feat/ide-integration",
  "baseBranch": "dev",
  "baseSource": "auto",
  "findings": 12,
  "inheritedFindings": 9,
  "fixedOnBranch": 1,
  "hiddenFindings": 3,
  "gate": {"passed": false, "failOn": "high", "blocking": 2},
  "authenticated": true,
  "error": null,
  "codebaseReview": {"due": true, "reasons": ["requested"], "lastReviewAt": "2026-11-02T10:00:00+00:00"},
  "newCode": {"passed": true, "headCommit": "3f1c…", "blocking": 0, "new": 1, "existing": 4, "indeterminate": 0, "baseFallback": false, "evaluatedAt": "2026-12-22T10:00:00+00:00"},
  "summary": {
    "code": {"info": 0, "low": 3, "medium": 5, "high": 2, "critical": 0},
    "dependency": {"info": 0, "low": 0, "medium": 1, "high": 3, "critical": 1}
  }
}
```

The fields of this notification:

| Field | Meaning |
|---|---|
| `baseBranch` | Base branch whose findings are inherited (`null`: none) |
| `baseSource` | How it was chosen: `auto` (git history or default branch) or `setting` (`fallbackBranch`) |
| `inheritedFindings` | Diagnostics of the reports of another branch than the current one (not those without a branch) |
| `fixedOnBranch` | Those of them carrying `fixed_on_branch_at` |
| `hiddenFindings` | Open findings of other branches left out by the branch filter |
| `authenticated` | `false` without a token or when the Controller server refused it (401) |
| `gate` | `null` when it could not be read |
| `error` | Short message, without a token or a URL with credentials |
| `codebaseReview` | Whether a review of the whole repository is due |
| `newCode` | Verdict of the diff-aware gate for the checked-out `HEAD` |
| `summary` | Open findings of the shown branch, by group and severity |
| `findings` | Count of the diagnostics shown |

- **`hiddenFindings`** comes from `other_branches` of `ide/findings`. It is `null` with the `ci`
  token (SARIF route) or an older Controller server.
- **`authenticated`**: when `false`, VS Code only offers the sign-in in its menu.
- **`error`**: the wrapper shows it in the status bar.
- **`codebaseReview`**:
  [review of the whole repository](../usage/projects.md#full-codebase-review), with `reasons`
  `requested` and/or `interval`. It is read with the OAuth token only, and is `null` otherwise or
  when it could not be read. The wrappers show it in the status bar and offer the review.
- **`newCode`**: the [diff-aware gate](../review/gate.md#diff-aware-new-code-gate) of `ide/new-code`,
  which a pre-push hook or a pull request applies, and which `gate` (the historical gate of the
  stored reports) may contradict. It is read with the OAuth token only, and is `null` otherwise, on
  a detached `HEAD`, when `HEAD` was not evaluated or with an older Controller server.
- **`summary`** counts from `minSeverity` up, even when the file is missing locally: `dependency`
  for the findings of category `dependency` (vulnerable dependencies), `code` for every other
  category. It is `null` when the refresh failed.

The diagnostics of the `dependency` findings have the source `secreview (dependency)`, the others
`secreview`.

**Client request `secreview/findings`** (no parameter): the open findings read by the last
refresh, whatever `minSeverity`, for a view of the wrapper. Worst first, at most 5000 whatever the token (the summary of `secreview/status` is not capped, but leaves out those below `minSeverity`):

```json
{
  "project": "security-review",
  "branch": "feat/x",
  "shownBranch": "feat/x",
  "baseBranch": "dev",
  "findings": [
    {"id": 42, "title": "Vulnerable lodash 4.17.20", "severity": "critical", "category": "dependency",
     "ruleId": "GHSA-xxxx", "file": "web/package-lock.json", "line": 1, "branch": "dev",
     "inherited": true, "fixedOnBranchAt": null,
     "uri": "file:///work/web/package-lock.json", "url": "https://sr.example.com/ui/findings/42"}
  ],
  "error": null
}
```

`error` is the error of the last refresh (as in `secreview/status`), `null` when it succeeded. When
it is set, `findings` is the list of the previous refresh, empty when there was none: the wrapper
must show the error, never "no open finding".

Fields of each finding:

- `branch`: branch of the report of the finding, `null` for a report without a branch;
- `inherited`: it is another branch than the current one;
- `fixedOnBranchAt`: date of the scan of the current branch that no longer found it;
- `uri`: `null` when the file is missing locally;
- `url`: page of the finding, `null` without a Controller URL or a finding id.

Before the first refresh, `findings` is empty. Each finding also carries its explanation, `null`
when unknown: `description` (why it matters), `evidence` (the excerpt, secrets masked),
`recommendation`, `cwe`, `owasp` and `reportId` (for `get_security_report`).

**Hover** (`textDocument/hover`, `hoverProvider`): on the line of a stored finding, a Markdown
card: severity, rule, CWE (link to MITRE), OWASP, title, why it matters, the excerpt in a code
block, how to fix it and the link to its page. The text of the finding is escaped: no link, image
nor HTML of its own.

**Server request `secreview/storeSecret`** (M4): `{"name": "refreshToken", "value": "..."}`,
or `"value": null` to erase it. The wrapper keeps it in its vault and passes it again in
`SECREVIEW_IDE_REFRESH_TOKEN` at the next startup. It answers `null` once the vault is written.

**Server request `secreview/readSecret`**: `{"name": "refreshToken"}`. The wrapper answers the
value now in its vault, or `null`. Sent only when `readSecret` is `true`: every window of the
editor shares one grant, whose refresh replaces both tokens, so the server reads the vault before
it refreshes and after a refusal.

**Wrapper notification `secreview/secretChanged`**: `{}`, when the value of the vault changes
(VS Code: `secrets.onDidChange`), whatever the window. The server reads the vault again and
reloads the findings if the user signed in or out. The value is never in the notification.

## Changes to the Controller server

Two changes, compatible with the existing behavior, are needed from M1.

### Branch filter of the SARIF

`GET /api/v1/ci/sarif` (and `security-review-ci sarif`) accepts an optional `branch` parameter
(bounded like the `branch` field of a report). With it, only the findings of the reports of
this branch are returned, with the same rules as today: open ones by default, an expired
decision counted as open, replaced occurrences excluded. Without it, nothing changes. The
filter is applied in `reports/services/` (`collect_sarif_items`), not in the route.

The `unbranched` parameter (`include`, `exclude` or `only`) says what a branch filter does with
the reports without a branch: `include` adds them, `exclude` leaves them out, `only` returns them
alone (`branch` ignored). It is `exclude` by default on `ci/sarif`, so pipelines are unchanged.
Each SARIF result carries the `branch` of its report in `properties` (`null` without a branch).

### Address of a finding

A new address of the web interface, **`/ui/findings/<id>`**, opens a finding directly:

- Angular route protected by the `reports.read` permission, behind the usual login, with a
  return to the requested address after login;
- it reads `GET /api/v1/findings/{id}`, which already exists and returns 404 outside the scope
  of the user: the address reveals nothing to someone without access to the project;
- it shows the detail of the finding as the project's **Findings** page does (reuse of the
  existing component), with the usual triage actions;
- an unknown identifier or one outside the scope shows the same "finding not found" message;
- any new text goes through the translation catalogs, in the three languages.

This address is also useful elsewhere: `helpUri` or link of SARIF results, connector messages,
Markdown reports.

## Authentication

### v0: personal `ci` token

A developer creates a personal `ci` token in **My account**, if they are enabled. The wrapper
asks for it once, keeps it in the editor's vault (`SecretStorage` in VS Code,
`PasswordSafe` in IntelliJ) and passes it to the LSP server through `SECREVIEW_CI_TOKEN`.

Limitation: a `ci` token can also save reports (`POST /api/v1/ci/reports`,
`save: true`). A token stolen from the workstation therefore allows writing reports to the
developer's projects. This is acceptable for a v0, not as a target.

### Target: `ide` role issued through OAuth

The Controller server is already an OAuth 2.1 authorization server for MCP clients
(dynamic registration, code + PKCE, redirect to the loopback, refresh
tokens, consent page, revocation in **My account**). Proposal:

- a **second scope**, `ide`, bound to the URL of the Controller server (RFC 8707), alongside `mcp`;
- a **new `ide` role**, which reaches only the `/api/v1/ide/*` routes: reading open
  findings and scanning without saving. No write route;
- the MCP server rejects an `ide` token, and the Controller server rejects an `mcp` token on
  `/api/v1/ide/*`;
- the LSP server drives the flow (browser opened by `window/showDocument`, listening on the loopback
  with `http.server`), then asks the wrapper to keep the refresh token
  through a dedicated LSP request (`secreview/storeSecret`): the OAuth logic is written only
  once;
- the consent page states that this is an editor, not an MCP agent.

This work touches `auth/oauth_server.py`, `auth/token_store.py`, `http_server.py` (role and
set of roles), `web_api/deps.py`, the audit, probably a migration (scope of an
authorization) and the consent page.

### Routes to add (target)

**Status: done on the server side (M4).** Served together with the OAuth login of the MCP clients
(no separate setting).
See [OAuth login, editors](../advanced/mcp-oauth.md#editors-ide-scope).

| Route | Roles | Effect |
|---|---|---|
| `GET /api/v1/ide/findings?project=&branch=&unbranched=&file=&limit=&offset=` | `ide`, web roles | Open findings, paginated (see below) |
| `GET /api/v1/ide/gate?project=&branch=&unbranched=&fail_on=` | `ide`, web roles | Gate, as `/api/v1/ci/gate`, restricted to the reports of the branch when given and, by default (`unbranched=include`), to those without a branch |
| `GET /api/v1/ide/codebase-review?project=` | `ide`, web roles | Whether a review of the whole repository is due, as `GET /api/v1/projects/{project}/codebase-review` (read only) |
| `GET /api/v1/ide/new-code?project=&branch=&head_commit=` | `ide`, web roles | Latest [New Code evaluation](../review/gate.md#diff-aware-new-code-gate) of the branch and its head commit (full SHA), as `GET /api/v1/projects/{project}/new-code`; 404 until the commit is evaluated |
| `GET /api/v1/ide/events?project=` | `ide`, web roles | Stream that says when the project changed (see below) |
| `POST /api/v1/ide/scan` | `ide`, web roles | Scan of a single file `{project, path, content, fail_on?}`, never saved, bounded size; answer of `/api/v1/ci/scan/code` (without `fail_on`, its verdict uses the threshold of the [gate](../review/gate.md)) |

**`ide/findings`** is bounded by `SECREVIEW_MAX_LIST_LIMIT`. Each finding comes with its URL
(`url`: `/ui/findings/<id>`, relative), category, description, excerpt, CWE, OWASP and
recommendation. `unbranched` (`include` by default) is echoed, and `other_branches` counts the open
findings of the project (and of `file`) that the branch filter left out (0 without a filter).

**`ide/events`** sends server-sent events `revision`, whose data is an opaque value: the current one
first, then each new one (report, triage, New Code evaluation). No finding is in the stream. It is
closed after 4 to 5 minutes, and answers 503 when disabled or when too many streams are open.

Each route declares its response model in `web_api/schemas/ide.py` (the scan and gate reuse
`CodeScanResult` and `GateResult`). The branch and file filter avoids downloading the whole SARIF of
a large project.

`ide/findings`, `ide/gate` and `ide/branches` answer 404 for a project that does not exist, as for a
project the caller does not read. The language server then reports the project name it used
(`error` of `secreview/status`) instead of showing no finding and a passed gate.

Choices made while implementing M4:

- **OAuth parameters**: registration with `scope=ide` (or `mcp ide`); `/authorize` with
  `scope=ide` and `resource=<controller URL>/api/v1/ide` (default resource of the scope when
  left out); one scope per request; a scope and a resource of different kinds are refused
  (`invalid_target`), a scope not served `invalid_scope`. The token answer gives
  `"scope": "ide"`.
- **Scope stored** on the request and the grant (`scope` column, migration `0059`).
- **Role `ide`**: never a stored token; same projects as the user's (like `mcp`), no
  permission; `ci`, `mcp` and `metrics` tokens are refused on `/api/v1/ide/*`.
- **The scan takes no `language`**: the language is detected from `path`, as for
  `/api/v1/ci/scan/code` (an extra field is ignored).
- **No separate setting**: the `ide` scope follows the OAuth login of the MCP clients
  (variable or web interface).

Choices made while implementing the LSP side (`ci_client/oauth.py`):

- **Secret kept by the wrapper**: compact JSON
  `{"issuer":"https://...","client_id":"...","refresh_token":"..."}`
  (`storeSecret` `value`, and `SECREVIEW_IDE_REFRESH_TOKEN`).
    - With `readSecret` set to `true`, it also holds `access_token` and `expires_at` (epoch
      seconds), so that a restart refreshes without registering again.
    - `issuer` is the URL of the Controller server that issued the tokens: a language server set to
      another URL neither sends nor erases them.
    - A secret without `issuer` (older version) is accepted, and completed at the next rotation.
    - Each sign-in registers a new client (the loopback port changes).
- **Sign-in**: a one-shot listener on `127.0.0.1` (ephemeral port, 5 minutes) takes the first
  `GET /callback`; a wrong `state` ends the sign-in. If the editor refuses `window/showDocument`,
  the URL is shown with `window/showMessage`.
- **Routes**: with a valid OAuth token the server reads `ide/findings` (pages of 500, at most
  5000), `ide/gate` (of the shown branch), `ide/codebase-review`, `ide/new-code` and `ide/scan`; otherwise the `ci` routes. A 401 renews
  the access token once. Each finding carries its own commit for the shifted-line downgrade.

## The wrappers

Both live in the [sec-review/security-review-ide](https://github.com/sec-review/security-review-ide)
repository.

### VS Code extension (`vscode/`)

- TypeScript, `vscode-languageclient`, npm lockfile, Dependabot.
- Starts `security-review-ci lsp`: configured path, otherwise
  `uvx --from security-review-ci security-review-ci lsp`, otherwise the index of the Controller server
  (`uv --find-links <controller>/api/ci-client/`).
- **Security Review: Set token** command → `SecretStorage`.
- **MCP server**: declared through `contributes.mcpServerDefinitionProviders`, with the URL of the MCP
  server; VS Code itself drives the existing MCP OAuth connection.
- Status bar: result of the project gate (`GET /api/v1/ci/gate`).
- Published on the VS Code Marketplace.

### IntelliJ plugin (`intellij/`)

- Kotlin, Gradle, IntelliJ Platform Gradle Plugin, verification with the Plugin Verifier.
- LSP client: the platform's LSP API, or the LSP4IJ plugin if the editions
  where this API is not available must be covered (to be verified, see [Open questions](#open-questions)).
- Token in `PasswordSafe`, settings page.
- The MCP connection depends on the agent used in IntelliJ: out of v0, documented only.
- Published on the JetBrains Marketplace.

## Security

| Invariant | Enforcement |
|---|---|
| No triage outside the web interface | No LSP action changes or proposes a status |
| Token never exposed | Editor vault, environment variable, never in settings, argv or logs |
| HTTPS | Required, except to the loopback (current rule of `controller_endpoint`) |
| Controlled content sent | Workspace files only, no symbolic link, under the maximum size, exclusions applied, scan on save disabled by default |
| Bounded responses | Maximum size read, lower than for CI |
| Secrets masked | Already done by the Controller server in the returned excerpts |
| MCP / Controller separation | The LSP server only talks to the Controller server; no route added to the MCP server |
| Supply chain | Lockfiles, npm and Gradle Dependabot, actions pinned by SHA, publication secrets in a protected GitHub environment |

## Versions and publication

- The LSP server follows the version of the Python package and of the `security-review-ci` client.
- The extension and the plugin are released from their own repository, each with its own
  Release Please component and version: a fix to the wrapper does not publish the Python
  package. Their publication refuses a minimum server version that is not on PyPI.
- The wrapper checks the version of the LSP server (`serverInfo.version` in the response to
  `initialize`) and offers an update below the minimum version.
- New workflows: build and tests on PR; publication on the component's tag
  (VS Code Marketplace token, JetBrains Marketplace token).

## Tests

- **LSP server**: pytest, JSON-RPC messages in and out, simulated `fetch` (no
  network); one case per feature and one error case (token refused, server unavailable).
- **VS Code extension**: smoke test with `@vscode/test-electron` (the server starts, a
  diagnostic is displayed).
- **IntelliJ plugin**: Plugin Verifier and a startup test.
- **`ide` routes**: `tests/test_web_api.py` (accepted and rejected roles, response model,
  bounds).
- **Branch filter**: a test of the service (findings of a single branch, expired decision
  counted as open) and a test of the SARIF route.
- **Client package**: a test checks that the whole package imports only the standard
  library or relative modules, and that the served wheel contains every file.
- **Address of a finding**: `npm --prefix web run build`; the API route is already tested.

## Milestones

| Milestone | Content | Server change |
|---|---|---|
| M0 | Doc: SARIF Viewer with `security-review-ci sarif`, `.vscode/mcp.json` template | none |
| M1 | Client as a package; `security-review-ci lsp` v0: findings of the current branch (SARIF), scan on save, hidden text, quick actions | `branch` filter of the SARIF, `/ui/findings/<id>` address |
| M2 | VS Code extension v0 | none |
| M3 | IntelliJ plugin v0 | none |
| M4 | `ide` role, `ide` OAuth scope, `/api/v1/ide/*` routes; the LSP server uses them, the `ci` token remains a fallback | yes |
| M5 | (merged into M1: gate in `secreview/status`) | none |

M0 can ship right away, on `dev`. M1 needs two small compatible changes to the Controller
server; M2 and M3 none.

## Decisions

| Question | Decision |
|---|---|
| One file or a package for the client | A small package, with relative imports (see [Client structure](#client-structure-a-small-package)) |
| Findings shown | Those of the current branch, with those inherited from its base branch (git history or `fallbackBranch`) |
| Address of a finding | Yes: `/ui/findings/<id>` (see [Address of a finding](#address-of-a-finding)) |
| IntelliJ LSP client | LSP4IJ, which works with the Community and Ultimate editions |
| Project gate | In the `secreview/status` notification, from M1 (formerly M5) |

## Open questions

1. **Personal `ci` token**: are personal tokens enabled on your instance? If not,
   v0 waits for M4 or uses a token created by an administrator.
2. **Rate limit**: does scan on save from many workstations stay within the
   limits of the `RateLimitMiddleware`, which counts per client address (a corporate NAT
   groups workstations together)?
