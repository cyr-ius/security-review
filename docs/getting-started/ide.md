# Editors (VS Code, IntelliJ)

The VS Code extension and the IntelliJ plugin show the findings of the
[Controller server](../advanced/architecture/controller.md) in the editor, at the right line,
without an AI agent. Both start the same language server, `security-review-ci lsp`, and only add
the editor parts (settings, token vault, commands, status bar). Their source code lives in the
[sec-review/security-review-ide](https://github.com/sec-review/security-review-ide) repository.

## What you get

- **Findings of the current branch**: underlined in the file and listed in the problems panel,
  with the rule, the CWE and the recommendation, plus those of the reports saved without a branch.
  A branch of your own (a new feature branch) also shows the findings it **inherits** from the
  branch it was created from, found in the git history, and the status bar names it
  (`feat/x ← dev`, [details](../advanced/ide.md#which-findings-are-shown)).
- **Scan on save** (off by default): the saved file is scanned with the rules of the Controller
  server; nothing is stored.
- **Reviews on demand**: a review of your changes before the push, a security review of a file or
  a selection, a dependency review or a review of the whole codebase, handed to your coding agent
  from the menus (see [Reviews on demand](#reviews-on-demand)).
- **Hidden text, offline**: the `AI-*` rules of the [Read guard](../review/analysis/read-guard.md)
  flag hidden characters and text addressed to an assistant as you type, without network.
- **Findings report**: the open findings of the branch in a single Markdown report, to read or
  save (see [Findings report](#findings-report)).
- **Quick actions**: insert a justified `secreview:ignore <ID>` comment, or open the finding in the
  web interface (`/ui/findings/<id>`).
- **Gate in the status bar**: the result of the project [gate](../review/gate.md).
- **MCP server declaration** (VS Code): the MCP server of your project is offered to VS Code, which
  runs the [MCP login](../advanced/mcp-oauth.md) itself.

A line shown at a commit older than your file is downgraded to a hint ("line at commit ...").
This is checked again each time you save the file, without asking the Controller server: a line
you fixed leaves the problems panel at once. The finding stays open on the Controller server until
a person [triages it](../usage/triage.md) (for example as `fixed`).

## Prerequisites

- A [Controller server](deploy.md) reachable from the workstation (HTTPS, except on a loopback address).
- Python 3.14 or [uv](https://docs.astral.sh/uv/getting-started/installation/), which installs it.
- `security-review-ci` is looked up in this order: the **Server path** setting, the `PATH`, then
  `uvx` (from PyPI, or from `--find-links <controller>/api/ci-client/` when the Controller server
  serves its client, see [pipeline client](../advanced/architecture/ci.md#from-the-controller-server)).
- A project with the name of the repository, or the **Project** setting.
- Version **14.2.2 or later** of `security-review-ci` (the first with the `lsp` command) and of the
  Controller server (filter by branch, `/ui/findings/<id>` page, **Sign in**). With an older
  Controller server, the findings of every branch are shown and only a personal `ci` token works.

## Install

**VS Code** (1.101 or later): install the `Security Review` extension from the Marketplace, or the
`.vsix` attached to the release (**Extensions: Install from VSIX...**). The extension does not run
in an untrusted workspace.

**IntelliJ** (2025.3 or later): install the **LSP4IJ** plugin (required), then **Security Review**
from the JetBrains Marketplace or the `.zip` attached to the release (**Settings > Plugins > Install
Plugin from Disk**). The settings are in **Settings > Tools > Security Review**, the actions in
**Tools > Security Review**.

## Settings

| VS Code key | IntelliJ field | Role | Default |
|---|---|---|---|
| `securityReview.controllerUrl` | Controller server URL | Address of the Controller server | `SECREVIEW_CONTROLLER_URL` |
| `securityReview.mcpUrl` | (none) | Address of the MCP server (`/mcp`), declared to VS Code when set | empty |
| `securityReview.project` | Project | Project of the findings | name of the repository |
| `securityReview.scanOnSave` | Scan on save | Scan the file when it is saved | off |
| `securityReview.minSeverity` | Minimum severity | Lowest severity displayed | `low` |
| `securityReview.refreshMinutes` | Refresh every (minutes) | Longest time between two refreshes of the findings; signed in, they are also refreshed [as soon as a report is saved](../advanced/ide.md#live-updates) | `10` |
| `securityReview.fallbackBranch` | Base branches | Base branches to inherit findings from, comma separated, in order of preference; empty: detected from the git history | none (detected from the git history) |
| `securityReview.serverPath` | Server path | Path of `security-review-ci` | `PATH`, then `uvx` |
| `securityReview.reviewAgent` | (none) | Agent that receives the requests (reviews, fix of a finding): `copilot` (VS Code chat) or `claude-code` | `copilot` |
| `securityReview.reviewOnCommit` | Review each commit (deprecated) | **Deprecated**: `off`, `ask` or `auto` (see [Review of each commit](#review-of-each-commit)) | `off` |

The token is never a setting: it stays in the vault of the editor.

In VS Code, set `controllerUrl`, `mcpUrl` and `serverPath` in the **user** settings. In a remote
window (dev container, SSH, WSL), the **Remote** settings override the two URLs, and `serverPath`,
a path of the remote machine, is only read there. A value of these three settings in the
`settings.json` of a workspace is ignored, so an opened repository can neither start another
program nor send your token to another server. The other settings can be set per workspace;
`project`, `scanOnSave`, `minSeverity` and `fallbackBranch` can also be set per folder (see
[Several folders in a window](#several-folders-in-a-window)).

### Example (VS Code)

In **Settings** (search `Security Review`), or in the user `settings.json`:

```json
{
  "securityReview.controllerUrl": "https://controller.example.com",
  "securityReview.scanOnSave": true
}
```

and, if needed, in the `settings.json` of the workspace:

```json
{
  "securityReview.project": "my-project"
}
```

- **Server path** is only needed when `security-review-ci` is neither on the `PATH` nor
  installable with `uvx`, or to use a development version, for example the one of a virtual
  environment: `"securityReview.serverPath": "/path/to/.venv/bin/security-review-ci"`.
- In a remote window (dev container, SSH, WSL), the extension and the language server run on the
  remote side: the path, Python or `uv` must exist there, not on your computer.
- **MCP server URL** (`securityReview.mcpUrl`) declares the MCP server to VS Code: leave it empty
  when your `.vscode/mcp.json` already declares it (see [Connecting the host](host.md)), to avoid
  a duplicate.

### Several folders in a window

In a VS Code window with several folders (multi-root workspace), each folder has its own project,
branch and findings, with one sign-in for all of them:

- the status bar shows the folder of the active file (`secreview [web]: 3`);
- the **Security Review** view groups the findings by folder;
- a review is about one folder: the one of the active file, else the one you pick. **Report of the
  findings** always asks for the folder.

Set `securityReview.project` in the settings of the **folder** (its `.vscode/settings.json`), not
in those of the workspace, which would give the same project to every folder.

Each folder starts its own language server. A folder inside another one shares its server, unless it
is a git repository itself. Open the root of a repository rather than several of its subfolders: the
paths of the findings are relative to that root.

## Reviews on demand

The extension hands a review prompt of the MCP server to your coding agent. The agent does
the review and saves the report: it must have the Security Review [MCP server](host.md) configured.

| Review | Prompt | VS Code | IntelliJ |
|---|---|---|---|
| Review of my changes before the push | `security-review` | Command palette > **Security Review: Review my changes before the push (agent)** | **Tools > Security Review > Review My Changes Before the Push (Agent)** |
| Security review of the file | `security-review` | Right click in the editor (the selection only, if any) or on files of the explorer > **Security Review: Security review of the file (agent)** | Right click in the editor or the project view > **Security Review of the File (Agent)** |
| Dependency review | `dependency-review` | Right click on a manifest or a lockfile (`package.json`, `pyproject.toml`, `uv.lock`, `pom.xml`, `go.mod`, `Cargo.toml`...) > **Dependency review (agent)**; from the command palette, the manifests of the workspace (20 at most) | Right click on a manifest or a lockfile, or **Tools > Security Review > Dependency Review (Agent)** |
| Review of the whole codebase | `codebase-review` | Command palette > **Security Review: Review the whole codebase (agent)**, after a confirmation | **Tools > Security Review > Review the Whole Codebase (Agent)**, after a confirmation |

The review before the push covers all the commits to push, together, and what is not committed yet.
Use it for the changes you make by hand.

The request reaches the agent of the `reviewAgent` setting:

- **`copilot`**: the VS Code chat opens in agent mode and the request is sent.
- **`claude-code`**: the [Claude Code](https://code.claude.com/docs/en/vs-code) extension opens in
  the current window with the request pre-filled; press Enter to start it. When it cannot be
  opened, the request is copied to the clipboard.
- **IntelliJ** has no API to drive an agent: the request is copied to the clipboard, paste it in the
  agent of your choice.

In VS Code, a click on the status bar opens a menu with these reviews, **Report of the findings**
and **Refresh findings**. When you are not signed in, or when the token was refused, it only offers
**Sign in** and **Set token**; without a valid **Controller server URL**, it only opens that setting.
When the language server is stopped, it only offers **Restart server**.
The request only holds the name of the prompt, the project, the folder name of the repository
(review before the push, in VS Code), the paths of the files (refused if they hold a backtick, a
quote, a newline or `..`) and the lines of the selection: never the content of a file, which the
agent reads itself. A review of the whole codebase scans and reads
every file: it takes time and the tokens of your agent.

When a [full codebase review](../usage/projects.md#full-codebase-review) is due on the project
(asked by a person or periodic), the status bar says `review due` and a notification offers the
review once per session. It is read with the OAuth sign-in only.

## Review of each commit (deprecated) { #review-of-each-commit }

!!! warning "Deprecated"
    This setting is off by default since the VS Code extension 1.1.0 and the IntelliJ plugin
    0.10.0 (`ask` before), and the next major version of each one removes it. The
    [MCP server](host.md) already asks the agent to review its own changes; for the commits you
    make by hand, use **Review my changes before the push** ([Reviews on demand](#reviews-on-demand)).

After a new commit (`commit`, `amend` or `merge`, read from `.git/logs/HEAD`; a checkout, a pull or
a rebase starts nothing), the extension prepares a request for your coding agent: read the commit
with `git show`, follow the `security-review` prompt of the MCP server, then call
`save_security_report` with the project, the branch and the commit.

| Mode | VS Code | IntelliJ |
|---|---|---|
| `off` | Nothing | Nothing |
| `ask` | A notification offers **Review** (opens the agent with the request) or **Copy prompt** | A notification offers **Copy review prompt** |
| `auto` | The agent opens with the request | The request is copied to the clipboard |

- In VS Code, commits made within a few seconds make a single request, and two windows open on the
  same repository ask only once. The commits signed by a coding agent (`Co-Authored-By` of Claude,
  Copilot, Cursor or Codex) start nothing: the agent reviews its own changes.
- In IntelliJ, the commit is detected with the Git plugin of the IDE.
- The request only holds the SHA of the commits, the project and, in VS Code, the folder name of
  the repository: never the commit message nor the content of a file.

## Authentication

- **Sign in** (when the administrator turned on the OAuth login of the MCP clients, see
  [OAuth login, editors](../advanced/mcp-oauth.md#editors-ide-scope)): run **Security Review: Sign in**
  in VS Code, or **Tools > Security Review > Sign In** in IntelliJ. The browser opens on the
  Controller server; **Sign out** forgets the tokens.
- **Personal `ci` token** otherwise: create it in **My account** > **Personal tokens**, then run
  **Security Review: Set token** in VS Code, or fill **CI token** in the IntelliJ settings. VS Code
  keeps it in `SecretStorage`, IntelliJ in its password safe. **Security Review: Clear token**
  removes it.

The sign-in belongs to the editor, not to the project: VS Code keeps it on your computer and shares
it between its windows, dev containers included; IntelliJ shares it between its open projects. With
an extension, a plugin or a `security-review-ci` that does not yet share the renewed tokens
(VS Code extension 1.0.1, IntelliJ plugin 0.9.0 and older), several windows or projects open at once
sign each other out: use a personal `ci` token (**Clear token**, then **Set token**).

The editor keeps one sign-in, tied to the Controller server that issued it: its tokens are never sent
to another one. Signing in to a second Controller server replaces the first sign-in; sign in again
to go back.

## What you see

- **Status bar**: `secreview: 12 ✓` (open findings, gate passed) or `secreview: 12 ✗` (gate
  blocked). Its tooltip gives the project, the branch and the gate. When the branch inherits the
  findings of its base branch, the text names both (`secreview: 3 ✓ feat/x ← dev`) and the tooltip
  gives the number of inherited findings, those probably fixed on the branch and those of other
  branches not shown;
  `review due` when a full codebase review is due. A click opens the menu of the reviews (or the sign-in) in VS Code,
  refreshes in IntelliJ. `secreview: !` means the last
  refresh failed, `secreview: not started` that the language server could not start.
  With `security-review-ci` 14.5.0 or later, the text separates the code findings from the
  vulnerable dependencies (`secreview: 8 · deps 4 ✓`), counting the open findings of the branch
  from **Minimum severity** up (also in files missing locally); the tooltip gives them by
  severity. The Security Review view still lists those below.
  When the pipeline or the pre-push hook evaluated the checked-out commit with the
  [diff-aware gate](../review/gate.md#diff-aware-new-code-gate), the text adds
  its verdict after the gate (`secreview: 12 ✗ · NC ✓`: the project gate blocks, the New Code of
  the commit passes) and the tooltip gives its new, existing and indeterminate findings. It needs
  the browser sign-in, a `security-review-ci` and an extension recent enough to send and show it.
- **Security Review view** (VS Code: in the Explorer; IntelliJ: **Security Review** tool window):
  all the open findings of the branch, whatever **Minimum severity**, in two groups, **Code** and
  **Dependencies**, then by severity.
  A finding opens its file at its line, or its page in the web interface when the file is missing
  locally. Buttons refresh, start a dependency review and open the
  [findings report](#findings-report). It needs `security-review-ci` 14.5.0 or later.
- **Problems panel** (VS Code) or **Problems** tool window (IntelliJ), by source:

    | Source | What |
    |---|---|
    | `secreview` | Open findings stored on the Controller server; the link of the rule opens `/ui/findings/<id>` |
    | `secreview (dependency)` | Open vulnerable dependencies stored on the Controller server, on the manifest or the lockfile |
    | `secreview (scan)` | Leads of the scan on save, not stored |
    | `secreview (ai)` | Hidden text found offline (`AI-*` rules) |

- **Explanation of a finding**: hover its line for a card with its severity, its rule, its CWE
  (link to MITRE) and OWASP category, why it matters, the code excerpt, how to fix it and the link
  to its page. In the Security Review view, the tooltip of a finding gives the same card, and
  **Show details** (VS Code) or the details panel (IntelliJ) shows it for a finding without a
  local file, such as a dependency. It needs `security-review-ci` 14.5.0 or later.
- **Quick fixes** (light bulb) on a finding: **Ignore <rule> with a justification**, **Open
  <rule> in Security Review** and **Fix <rule> with the agent** (also on a finding of the view).
  Each one names the rule of its finding, so the light bulb of a line with several findings tells
  them apart.
- **Fix with the agent**: hands the finding to your coding agent (`reviewAgent`; IntelliJ: the
  clipboard). The agent reads it with `get_security_report`, explains it and proposes a minimal fix
  of the code, which you accept or not. The request only holds the ids of the finding and of its
  report, its rule, its file and its line: never the text of the finding. The agent does not change
  the status of the finding; at most it proposes `fixed` with `propose_finding_status`.
- **Findings report**: see [Findings report](#findings-report).
- **Logs**: **View > Output > Security Review** in VS Code; in IntelliJ, the **Language Servers**
  tool window of LSP4IJ. They never contain a token.

## Findings report

**Report of the findings** gathers the open findings of the Security Review view in one Markdown
document:

| VS Code | IntelliJ |
|---|---|
| Button of the Security Review view, menu of the status bar or command palette > **Security Review: Report of the findings**; opens in a Markdown preview | Button of the **Security Review** tool window, or **Tools > Security Review > Report of the Findings**; opens in an editor tab (rendered when the Markdown plugin is installed) |

The report gives the project, the branch shown (with its base branch: `feat/x ← dev`), the date
(UTC) and the number of open findings, then a summary table by group (**Code**, **Dependencies**)
and severity, then the explanation of each finding, worst first: the same card as on hover
(severity, rule, CWE, OWASP, why it matters, excerpt, how to fix, link to its page).

- It holds the findings already loaded by the view: refresh first for the latest state. It needs
  `security-review-ci` 14.5.0 or later, like the view.
- The document lives in memory only: nothing is written to disk. In VS Code it is read-only and
  closes without asking to be saved; in IntelliJ it is an in-memory file.
- The text of the findings is escaped (no link, image nor HTML from a finding); the only links are
  the CWE ones and the pages of the configured Controller server.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `secreview: not started`, "cannot start the server" | `security-review-ci` not found, or a version without the `lsp` command | Install `uv` or `security-review-ci` 14.2.2 or later, or set **Server path**; in VS Code, then run **Security Review: Restart server** |
| "the server is not running" (VS Code) | The language server crashed several times in a row and is no longer started again | Read the **Security Review** output channel, then run **Security Review: Restart server** |
| "security-review-ci ... is older than ..." | The language server is older than the extension expects | `uv tool upgrade security-review-ci`, or update the environment of **Server path**; in VS Code, then run **Security Review: Restart server** |
| `secreview: !` | Controller server unreachable, URL refused (HTTP to a remote host) or token refused (401) | Read the logs; check **Controller server URL**; run **Set token** or **Sign in** again |
| `secreview: !`, "Project '...' not found on the Controller server" | The name of the repository (git remote `origin`) is not the project of the reports | Set **Project** to the name shown in the web interface |
| No finding, `secreview: 0` | Wrong project, no report on this branch nor on a base branch found in the git history (shallow clone: set **Base branches**), or **Minimum severity** too high | Check **Project** and the tooltip (branch shown); open the project in the web interface |
| **Sign in** fails | The OAuth login of the MCP clients is off, or the Controller server is older than 14.2.2 | Use a personal `ci` token, or ask the administrator ([OAuth login, editors](../advanced/mcp-oauth.md#editors-ide-scope)) |
| Nothing after a save | **Scan on save** is off, the file is outside the workspace, ignored by git, of an unsupported type or too large, or the Controller server is busy (scans paused for the time it asks) | Turn on **Scan on save**, or run **Security Review: Scan current file** |

A problem with the extension or the plugin themselves is reported in the
[sec-review/security-review-ide issues](https://github.com/sec-review/security-review-ide/issues);
a problem with the findings, the scan or the Controller server in those of Security Review.

## What leaves the workstation

- The Controller server receives the project name, the branch and, on a scan on save, the content of
  the saved file (a single file, never a symbolic link, under the size limit, nothing stored).
- The hidden-text check runs locally and sends nothing.
- The findings report is built locally from the findings already loaded: it sends nothing and
  writes nothing to disk.
- The reviews are done by your coding agent, with its MCP server: the extension only
  opens the agent, it sends nothing itself.
- **There is no triage in the editor**: the status of a finding is decided by a person in the
  [web interface](../usage/triage.md). The editor only links to the finding.

Details for other editors: [Editors, language server](../advanced/ide.md).
