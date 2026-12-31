# Editors, language server

The [VS Code extension and the IntelliJ plugin](../getting-started/ide.md) are thin wrappers around a
language server provided by the pipeline client, `security-review-ci lsp`. Any editor with an LSP
client can use it.

Both extensions only add the editor parts: settings, token vault, commands and status bar. This page
holds their details, then the language server itself.

## The extensions

### Client lookup and versions

`security-review-ci` is looked up in this order:

1. the **Server path** setting;
2. the `PATH`;
3. `uvx`, from PyPI, or from `--find-links <controller>/api/ci-client/` when the Controller server
   [serves its client](architecture/ci.md#from-the-controller-server).

Without `uv`, install `security-review-ci` yourself (Python 3.14 required): the extension finds it on
the `PATH`, or at the location given by **Server path**.

The current extensions expect `security-review-ci` **15.3.0 or later** and warn when it is older.

Version 14.2.2 is the first with the `lsp` command. The Controller server needs it too, for the filter
by branch, the `/ui/findings/<id>` page and **Sign in**. With an older one, the findings of every
branch are shown and only a personal `ci` token works.

The Security Review view, the explanation card and the findings report need `security-review-ci`
14.5.0 or later, as does the separate dependency count of the status bar.

### Setting scopes

- In a remote window (dev container, SSH, WSL), the **Remote** settings override `controllerUrl` and
  `mcpUrl`. `serverPath`, a path of the remote machine, is only read there.
- A value of these three settings in the `settings.json` of a workspace is ignored.
- The other settings can be set per workspace. `project`, `scanOnSave`, `minSeverity` and
  `fallbackBranch` can also be set per folder.
- In a remote window, the extension and the language server run on the remote side: Python or `uv`
  must exist there, not on your computer.
- To use a development version, point to its virtual environment:
  `"securityReview.serverPath": "/path/to/.venv/bin/security-review-ci"`.

The extension also declares the MCP server to VS Code (`mcpUrl`), which runs the
[MCP login](mcp-oauth.md) itself.

### Folders and servers

Each folder starts its own language server. A folder inside another one shares its server, unless it
is a git repository itself.

Open the root of a repository rather than several of its subfolders: the paths of the findings are
relative to that root. A project set in the workspace settings would apply to every folder.

### Review requests

Each review follows a [prompt](../reference/prompts-tools.md#prompts) of the MCP server:

| Review | Prompt |
|---|---|
| My changes before the push, a file | `security-review` |
| The dependencies | `dependency-review` |
| The whole codebase | `codebase-review` |

The request only holds:

- the name of the prompt and the project;
- the folder name of the repository (review before the push, in VS Code);
- the paths of the files and the lines of the selection.

A path holding a backtick, a quote, a newline or `..` is refused. The request never holds the content
of a file: the agent reads it itself.

A dependency review applies to a manifest or a lockfile: `package.json`, `pyproject.toml`, `uv.lock`,
`pom.xml`, `go.mod`, `Cargo.toml`...

From the command palette, a dependency review takes the manifests of the workspace (20 at most).

**Menu of the status bar (VS Code).** It offers the reviews, **Report of the findings** and
**Refresh findings**.

| State | The menu only offers |
|---|---|
| Not signed in, or token refused | **Sign in** and **Set token** |
| No valid **Controller server URL** | That setting |
| Language server stopped | **Restart server** |

### Review of each commit

!!! warning "Deprecated"
    This setting is off by default since the VS Code extension 1.1.0 and the IntelliJ plugin 0.10.0
    (`ask` before), and the next major version of each one removes it. The
    [MCP server](../getting-started/host.md) already asks the agent to review its own changes.

After a new commit (`commit`, `amend` or `merge`, read from `.git/logs/HEAD`), the extension prepares
a request for your coding agent. A checkout, a pull or a rebase starts nothing.

The agent is asked to read the commit with `git show`, follow the `security-review` prompt, then call
`save_security_report` with the project, the branch and the commit.

| Mode | VS Code | IntelliJ |
|---|---|---|
| `off` | Nothing | Nothing |
| `ask` | A notification offers **Review** (opens the agent with the request) or **Copy prompt** | A notification offers **Copy review prompt** |
| `auto` | The agent opens with the request | The request is copied to the clipboard |

- In VS Code, commits made within a few seconds make a single request, and two windows open on the
  same repository ask only once.
- In VS Code, commits signed by a coding agent (`Co-Authored-By` of Claude, Copilot, Cursor or
  Codex) start nothing: the agent reviews its own changes.
- In IntelliJ, the commit is detected with the Git plugin of the IDE.
- The request only holds the SHA of the commits, the project and, in VS Code, the folder name of the
  repository: never the commit message nor the content of a file.

### Sign-in and token storage

- VS Code keeps a personal token in `SecretStorage`, IntelliJ in its password safe.
- The sign-in belongs to the editor, not to the project. VS Code keeps it on your computer and shares
  it between its windows, dev containers included. IntelliJ shares it between its open projects.
- The sign-in is tied to the Controller server that issued it: its tokens are never sent to another.
  Signing in to a second Controller server replaces the first sign-in.
- Older versions do not share the renewed tokens (VS Code extension 1.0.1, IntelliJ plugin 0.9.0 and
  older, or an old `security-review-ci`). Several windows or projects then sign each other out: use a
  personal `ci` token (**Clear token**, then **Set token**).

### Status bar details

- The tooltip gives the project, the branch and the gate. With inherited findings, it also counts
  them, those probably fixed on the branch and those of other branches not shown.
- With `security-review-ci` 14.5.0 or later, code findings and vulnerable dependencies are counted
  apart. The count covers the open findings of the branch from **Minimum severity** up, also in files
  missing locally. The tooltip gives them by severity; the view still lists the lower ones.
- `NC` appears when the pipeline or the pre-push hook evaluated the checked-out commit with the
  [diff-aware gate](../review/gate.md#diff-aware-new-code-gate). The tooltip gives its new, existing
  and indeterminate findings. It needs the browser sign-in and recent enough versions.
- `review due` is shown for a review asked by a person or periodic, and a notification offers it once
  per session. It is read with the OAuth sign-in only.

### Problem sources

| Source | What |
|---|---|
| `secreview` | Open findings stored on the Controller server; the link of the rule opens `/ui/findings/<id>` |
| `secreview (dependency)` | Open vulnerable dependencies stored on the Controller server, on the manifest or the lockfile |
| `secreview (scan)` | Leads of the scan on save, not stored |
| `secreview (ai)` | Hidden text found offline (`AI-*` rules) |

A line shown at a commit older than your file is downgraded to a hint ("line at commit ..."). This is
checked again at each save, without asking the Controller server.

A finding of the view opens its file at its line, or its page in the web interface when the file is
missing locally. The buttons of the view refresh, start a dependency review and open the report.

The card shown on hover gives the severity, rule, CWE (link to MITRE), OWASP category, why it matters,
the code excerpt, how to fix it and the link to its page. The view's tooltip gives the same card.
**Show details** (VS Code) or the details panel (IntelliJ) shows it for a finding without a local
file, such as a dependency.

### Fix with the agent

The finding goes to your coding agent (`reviewAgent`; IntelliJ: the clipboard). The agent reads it
with `get_security_report`, explains it and proposes a minimal fix.

The request only holds the ids of the finding and of its report, its rule, its file and its line:
never the text of the finding. The agent does not change the status; at most it proposes `fixed` with
`propose_finding_status`.

The light bulb names the rule of each finding, so a line with several findings tells them apart. **Fix
with the agent** is also offered on a finding of the view.

### Report contents

The report gives the project, the branch shown (with its base branch: `feat/x ← dev`), the date (UTC)
and the number of open findings. Then come a summary table by group (**Code**, **Dependencies**) and
severity, and the explanation of each finding, worst first.

- VS Code opens it in a Markdown preview, read-only, and closes it without asking to save. IntelliJ
  opens an in-memory file in an editor tab, rendered when the Markdown plugin is installed.
- It holds the findings already loaded by the view.
- The text of the findings is escaped (no link, image nor HTML from a finding). The only links are
  the CWE ones and the pages of the configured Controller server.

## Starting the server

`security-review-ci lsp` speaks LSP over stdio (stdout is reserved to the protocol, logs go through
`window/logMessage` and stderr). It reads its environment at startup:

| Variable | Role |
|---|---|
| `SECREVIEW_CONTROLLER_URL` | Address of the Controller server, when `controllerUrl` is not given |
| `SECREVIEW_CI_TOKEN` | Personal `ci` token |
| `SECREVIEW_IDE_REFRESH_TOKEN` | OAuth refresh token of the `ide` scope, kept by the editor |

The token is never an option or an argument. The editor gives the other settings in the
`initializationOptions` of `initialize`: `controllerUrl`, `project`, `scanOnSave`, `minSeverity`,
`refreshMinutes`, `fallbackBranch` (same meaning as the [settings](../getting-started/ide.md#settings)),
and `readSecret: true` when it answers `secreview/readSecret`.
The answer carries `serverInfo` with the version of the client.

A server handles **one folder**: the first of `workspaceFolders`, else `rootUri`. For a window with
several folders, the editor starts one server per folder, as the VS Code extension does.

## What it offers

- `textDocument/publishDiagnostics`:
    - the open findings of the current branch, of its base branch and of the reports without a
      branch (source `secreview`);
    - the scan of the saved file (`secreview (scan)`);
    - the hidden text (`secreview (ai)`).

    Each `secreview` message ends with `Report of branch <name>` (followed by `(inherited)` for
    another branch), or `Report without branch`.
- Commands (`workspace/executeCommand`): `secreview.refresh`, `secreview.scanFile`,
  `secreview.openFinding`, `secreview.signIn`, `secreview.signOut`.
- Notification `secreview/status`, for the status bar:
    - project, branch and branch shown;
    - base branch (`baseBranch`) and how it was chosen (`baseSource`: `auto` or `setting`);
    - number of findings, of inherited findings (`inheritedFindings`), of those probably fixed on
      the branch (`fixedOnBranch`) and of other branches' open findings left out (`hiddenFindings`);
    - gate, authentication and last error.
- Request `secreview/storeSecret`: the server asks the editor to keep the refresh token in its vault.
- Request `secreview/readSecret` (with `readSecret: true`): the server asks for the secret as it is
  now in the vault. The windows of the editor share one sign-in: the access token is then kept in
  the vault too, and a window takes the tokens another one has renewed.
- Notification `secreview/secretChanged`, from the editor: the vault changed (sign-in, sign-out or
  renewal in another window); the server reads it again.

## Live updates

Signed in with OAuth, the server keeps a stream open on the Controller server
(`GET /api/v1/ide/events`, server-sent events). When a report is saved or a finding is triaged,
the findings are read again within a few seconds (at most one refresh every 10 seconds).

The stream only says that the project changed: the findings are read by the usual routes. The
Controller server closes it after 4 to 5 minutes and the server opens it again, which checks the
token and its projects again.

**The periodic refresh (`refreshMinutes`, 10 minutes by default) always stays on.** It is the only one:

- with a `ci` token, which does not reach the stream;
- with an older Controller server, or when `SECREVIEW_IDE_EVENTS_MAX_STREAMS` is `0` or reached;
- when a proxy holds back or cuts the stream: the server tries again 3 times, then at each
  periodic refresh. `No live updates` in its log gives the reason.

It also picks up what sends no event, such as an acceptance that expires.

## Which findings are shown

- The current branch, with the reports saved **without a branch** (for example `scan-deps --save`
  without `--branch`). They count in the gate too, as in the pipeline.
- **Plus the findings inherited from its base branch**, the branch it was created from, even when the
  current branch already has reports of its own.
- Inherited findings are merged issue by issue: an issue of the base branch reported again on a third
  branch is still shown, once. They count in the gate of the editor, as they will after the merge.

### How the base branch is chosen

The base branch is the first `fallbackBranch` candidate that has reports.

Without that setting (the default), it is found in the git history, among the branches of the reports
(`GET /api/v1/ide/branches`). The winner is the one whose latest report lacks the fewest commits of
`HEAD`, then the closest one.

- A branch deleted from the clone (neither local nor `origin/<branch>`), for example after its merge,
  is ignored. Run `git fetch --prune` to forget those deleted on the remote.
- Git compares the commit of that report when the clone has it, else the tip of `origin/<branch>`. A
  shallow clone may find none: set `fallbackBranch` then.
- A branch whose first report is later than the first one of the current branch was created from it,
  not the reverse. It is ignored, except the default branch of the repository. On `dev`, a merged
  `feat/x` that still exists is thus not a base.
- With a `ci` token, the base is the default branch of the repository (`origin/HEAD`) when it has
  reports.

### Fixed findings, detached HEAD and other branches

- An inherited finding is **probably fixed** on the branch when a scan (`scan-codebase`, `scan-deps`)
  found it, and a later scan of the current branch covered its file without finding it again.
- It is then shown as a hint (`Not found again by the scan of <branch>`), and the server counts it in
  `fixedOnBranch`. It stays open, and in the gate, until a person triages it: propose it as `fixed`.
- On a detached HEAD (rebase in progress, tag checkout), the findings of the base branch, else the
  reports without a branch alone; never every branch mixed.
- The findings of other branches are not shown: their number is given by `hiddenFindings`, and the
  editor can show it next to the branch.

The full contract is in the [design record](../contributing/ide-integration.md).

## Routes of the Controller server

With a `ci` token, the server reads `GET /api/v1/ci/sarif` (findings of a branch, see
[SARIF export](reports/sarif.md)), `GET /api/v1/ci/gate` and, on a save,
`POST /api/v1/ci/scan/code` with a single file and `save: false`. A token of the `ide` scope reaches
only the read-only [`/api/v1/ide/*` routes](mcp-oauth.md#editors-ide-scope). No route saves a report
or changes a status from the editor.
