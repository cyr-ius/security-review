# Editors (VS Code, IntelliJ)

The VS Code extension and the IntelliJ plugin show the findings of your project in your editor, at
the right line. They use the REST API of the Controller server: no AI agent is needed to show the
findings.

!!! info "Prerequisites"
    - A [Controller server](deploy.md) **15.3.0 or later** (shared mode), reachable from your workstation
      over HTTPS (HTTP only on `127.0.0.1` or `localhost`). The extensions do not work with the local mode
      alone.
    - [uv](https://docs.astral.sh/uv/getting-started/installation/) on your workstation. The extension
      uses it to download and start the `security-review-ci` client: you have nothing else to install
      ([without `uv`](../advanced/ide.md#client-lookup-and-versions)).
    - A [first review](../review/index.md) of the repository already done with your agent, so that the
      extension finds the project and its findings.

## What you get

- **Findings of your branch**, underlined in the file and listed in the problems panel. A new branch
  also shows the findings [inherited](../advanced/ide.md#which-findings-are-shown) from the branch it
  was created from.
- **[Quick actions](#quick-actions) on a finding**: ignore it with a justification, open it in
  the web interface, or have your agent fix it.
- **[Reviews by your agent](#ask-your-agent-for-a-review)**, started from the menus, to look for new
  problems.
- **Scan on save** (off by default): the saved file is scanned, and nothing is stored.
- **Hidden text, offline**: hidden characters and text addressed to an agent are flagged as you
  type ([Read guard](../review/analysis/read-guard.md) `AI-*` rules).
- **[Findings report](#findings-report)** of the branch, in Markdown.
- **Gate in the status bar**: the result of the project [gate](../review/gate.md).

## Install

=== "VS Code (1.101 or later)"

    1. Install the `Security Review` extension from the Marketplace. You can also use the `.vsix`
       of the release (**Extensions: Install from VSIX...**).
    2. Trust the workspace: the extension does not run in an untrusted one.
    3. Set the [Controller server URL](#settings), then [sign in](#authentication).

=== "IntelliJ (2025.3 or later)"

    1. Install the **LSP4IJ** plugin (required).
    2. Install **Security Review** from the JetBrains Marketplace, or from the `.zip` of the release
       (**Settings > Plugins > Install Plugin from Disk**).
    3. Set the server URL in **Settings > Tools > Security Review**, then [sign in](#authentication).

    The actions are in **Tools > Security Review**.

## Authentication

=== "Sign in (recommended)"

    1. Run **Security Review: Sign in** (VS Code) or **Tools > Security Review > Sign In**
       (IntelliJ).
    2. Approve in the browser, which opens on the Controller server.

    **Sign out** forgets the tokens. Sign in works only if your administrator turned on the
    [OAuth login](../advanced/mcp-oauth.md#editors-ide-scope).

=== "Personal `ci` token"

    1. Create it in **My account** > **Personal tokens**.
    2. In VS Code, run **Security Review: Set token**. In IntelliJ, fill **CI token** in the
       settings.

    **Security Review: Clear token** removes it.

The editor keeps one sign-in, for one Controller server. See
[sign-in details](../advanced/ide.md#sign-in-and-token-storage), also if your windows sign each
other out.

## What you see

Here is what the extension adds to your editor, place by place.

=== "VS Code"

    ![VS Code with the extension: underlined lines, Security Review panel and status bar](../assets/screenshots/ide-overview.png)

=== "IntelliJ"

    ![IntelliJ with the plugin: underlined lines, Security Review window and status bar](../assets/screenshots/ide-intellij-overview.png)

### In the status bar

=== "VS Code"

    ![The status bar: 4 code findings, 1 dependency, gate blocked by 4 findings](../assets/screenshots/ide-status-bar.png)

=== "IntelliJ"

    ![The status bar of IntelliJ: 4 code findings, 1 dependency, gate blocked](../assets/screenshots/ide-intellij-status-bar.png)

| Text | Meaning |
|---|---|
| `secreview: 12 ✓` | 12 open findings, gate passed |
| `secreview: 12 ✗ 3` | Gate blocked by 3 findings (IntelliJ only shows `✗`) |
| `secreview: 3 ✓ feat/x ← dev` | Includes findings inherited from `dev` |
| `secreview: 8 · deps 4 ✓` | Code findings and vulnerable dependencies counted apart (VS Code shows an icon instead of `deps`) |
| `secreview: 12 ✗ 3 · NC ✓` | The project gate blocks, the New Code of your commit passes |
| `review due` | A [full codebase review](../usage/projects.md#full-codebase-review) is due |
| `secreview: !` | The last refresh failed |
| `secreview: not started` | The language server could not start |

A click opens the review menu (or the sign-in) in VS Code, and refreshes in IntelliJ. The tooltip
gives the details. See [status bar details](../advanced/ide.md#status-bar-details).

![The status bar menu in VS Code: refresh, start a review, open the report](../assets/screenshots/ide-menu.png)

### In the code

- **An underline** on each line that has a finding.
- **A card when you hover** the line: why it is a problem and how to fix it.
- **A light bulb** on the line, with the [quick actions](#quick-actions).

=== "VS Code"

    ![The card of a finding when hovering the line](../assets/screenshots/ide-hover.png)

=== "IntelliJ"

    ![The card of a finding when hovering the line](../assets/screenshots/ide-intellij-hover.png)

Once the line is fixed and the file saved, the underline goes away. The finding stays open until a
person [triages it](../usage/triage.md), for example as `fixed`.

#### Quick actions

The light bulb shows:

=== "VS Code"

    ![The three quick actions of the light bulb](../assets/screenshots/ide-quick-actions.png)

=== "IntelliJ"

    ![The quick actions of the light bulb in IntelliJ](../assets/screenshots/ide-intellij-quick-actions.png)

| Action | What it does |
|---|---|
| **Ignore &lt;rule&gt; with a justification** | Adds a `secreview:ignore <ID>` comment to the code |
| **Open &lt;rule&gt; in Security Review** | Opens the finding in the web interface |
| **Fix &lt;rule&gt; with the agent** (VS Code) | Asks your agent for an explanation and a minimal fix, which you accept or not |

In IntelliJ, start the fix by the agent with a right click on the line (**Fix Finding with the Agent**)
or with the light bulb button of the **Security Review** panel. **Fix with AI** is a JetBrains action,
unrelated to Security Review.

**Fix with the agent** never changes the status of the finding. See
[what the agent receives](../advanced/ide.md#fix-with-the-agent).

### In the panels

| Panel | VS Code | IntelliJ | What it shows |
|---|---|---|---|
| **Security Review** | In the **Explorer** | Tool window at the bottom | All the open findings of the branch, in two groups (**Code** and **Dependencies**), then by severity |
| **Problems** | Bottom panel | Tool window | The findings on their line, [by source](../advanced/ide.md#problem-sources) |

In the **Security Review** panel, a click on a finding (double click in IntelliJ) opens the file
at the right line. Its buttons
refresh the list, start a dependency review and open the [findings report](#findings-report).

### In the right-click menu

=== "VS Code"

    ![The right-click menu in the editor, with the review of the file by the agent](../assets/screenshots/ide-context-menu.png)

=== "IntelliJ"

    ![The right-click menu on a finding in IntelliJ: review of the file and fix by the agent](../assets/screenshots/ide-intellij-context-menu.png)

| Where | What is added |
|---|---|
| In the editor, or on a file | Have your agent review the file |
| On a manifest or a lockfile | Have your agent review the dependencies |
| On a finding (**Security Review** panel of VS Code, editor of IntelliJ) | Have your agent fix it |

The exact labels are in [Ask your agent for a review](#where-to-start-it).

### In the menus

![The Tools > Security Review menu in IntelliJ](../assets/screenshots/ide-intellij-menu.png)

All the commands are in the command palette of VS Code (type `Security Review`) and in
**Tools > Security Review** of IntelliJ:

- start a [review by your agent](#ask-your-agent-for-a-review);
- scan the current file, without saving anything;
- refresh the findings;
- open the [findings report](#findings-report);
- sign in or sign out.

## Ask your agent for a review

From the menus of the editor, you ask your coding agent (Copilot, Claude Code...) to **look for new
problems** in your code. The findings of the report then show in the editor.

To act on a finding **already shown**, use the [quick actions](#quick-actions) instead.

The agent must be connected to the Security Review [MCP server](host.md).

### Which review to choose

| Review | When to use it |
|---|---|
| **My changes before the push** | You changed code by hand. Covers the commits to push and what is not committed |
| **A file** | You want to check a file, or only the selected lines |
| **The dependencies** | You added or updated a library |
| **The whole codebase** | You want a full picture of the repository, on its default branch. Takes time and uses the tokens of your agent |

### Where to start it

=== "VS Code"

    | Review | Menu |
    |---|---|
    | My changes | Command palette > **Security Review: Review my changes before the push (agent)** |
    | A file | Right click in the editor or the explorer > **Security Review: Security review of the file (agent)** |
    | The dependencies | Right click on a manifest or lockfile (`package.json`, `pom.xml`...) > **Security Review: Dependency review (agent)** |
    | The whole codebase | Command palette > **Security Review: Review the whole codebase (agent)**, after a confirmation |

    A click on the status bar also opens a menu with these reviews.

    The request then goes to the agent chosen by the `reviewAgent` setting:

    - **`copilot`**: the chat opens in agent mode and the request is sent.
    - **`claude-code`**: the [Claude Code](https://code.claude.com/docs/en/vs-code) extension opens
      with the request pre-filled. Press Enter. If it cannot open, the request is copied to the
      clipboard.

=== "IntelliJ"

    | Review | Menu |
    |---|---|
    | My changes | **Tools > Security Review > Review My Changes Before the Push (Agent)** |
    | A file | Right click in the editor or the project view > **Security Review of the File (Agent)** |
    | The dependencies | Right click on a manifest or a lockfile, or **Tools > Security Review > Dependency Review (Agent)** |
    | The whole codebase | **Tools > Security Review > Review the Whole Codebase (Agent)**, after a confirmation |

    The request is copied to the clipboard. Paste it in the agent of your choice.

The request never holds the content of a file: see
[what it holds](../advanced/ide.md#review-requests).

## Findings report

**Report of the findings** gathers the open findings of the branch in one Markdown document: a
summary table, then the explanation of each finding, worst first.

![The findings report opened in VS Code](../assets/screenshots/ide-report.png)

| Editor | Where |
|---|---|
| VS Code | Button of the Security Review view, status bar menu or **Security Review: Report of the findings** |
| IntelliJ | Button of the **Security Review** tool window, or **Tools > Security Review > Report of the Findings** |

Refresh first to get the latest state. Nothing is written to disk. See
[report contents](../advanced/ide.md#report-contents).

## Settings

Only the Controller server URL is needed to start.

| VS Code key | IntelliJ field | Role | Default |
|---|---|---|---|
| `securityReview.controllerUrl` | Controller server URL | Address of the Controller server | `SECREVIEW_CONTROLLER_URL` |
| `securityReview.mcpUrl` | (none) | Optional: connects Copilot to the MCP server without an `mcp.json` file ([when to set it](#when-to-set-mcpurl)) | empty |
| `securityReview.project` | Project | Project of the findings | name of the repository |
| `securityReview.scanOnSave` | Scan on save | Scan the file when it is saved | off |
| `securityReview.minSeverity` | Minimum severity | Lowest severity displayed | `low` |
| `securityReview.refreshMinutes` | Refresh every (minutes) | Longest time between two refreshes ([live updates](../advanced/ide.md#live-updates) when signed in) | `10` |
| `securityReview.fallbackBranch` | Base branches | Branches to inherit findings from, comma separated, preferred first | none (detected from the git history) |
| `securityReview.serverPath` | Server path | Path of `security-review-ci` | `PATH`, then `uvx` |
| `securityReview.reviewAgent` | (none) | Agent that receives your requests: `copilot` (VS Code chat) or `claude-code` | `copilot` |
| `securityReview.reviewOnCommit` | Review each commit (deprecated) | **Deprecated**: `off`, `ask` or `auto` (see [Review of each commit](#review-of-each-commit)) | `off` |

The token is never a setting: it stays in the vault of the editor.

In VS Code, set `controllerUrl`, `mcpUrl` and `serverPath` in the **user** settings (or **Remote**
settings). A workspace cannot change these three: an opened repository can neither run another
program nor send your token elsewhere. See [setting scopes](../advanced/ide.md#setting-scopes).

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

**Server path** is only useful when `security-review-ci` is not found, or for a development version. In
a remote window, it is a path of the remote machine.

### When to set `mcpUrl`

Showing the findings does not need it. This setting only connects GitHub Copilot to the MCP server, in
all your repositories, without adding a file to them.

| Your case | `mcpUrl` |
|---|---|
| The repository already holds a `.mcp.json` or a `.vscode/mcp.json` ([step 2](host.md)) | Leave it empty, otherwise the server is declared twice |
| Copilot, no file in the repository, OAuth login enabled on the server | Set it: `https://secreview.example.internal/mcp` |
| Connection to the MCP server with a personal token | Leave it empty and use [`.vscode/mcp.json`](host.md): this setting sends no token |
| Claude Code | Leave it empty: it reads its own configuration |

### Several folders in a window

In a multi-root workspace, each folder has its own project, branch and findings. You sign in once.

- The status bar shows the folder of the active file (`secreview [web]: 3`).
- The **Security Review** view groups the findings by folder.
- A review is about one folder: that of the active file, else the one you pick. **Report of the
  findings** always asks.

Set `securityReview.project` in the settings of each **folder** (its `.vscode/settings.json`), not
of the workspace. See [how folders are handled](../advanced/ide.md#folders-and-servers).

## Review of each commit (deprecated) { #review-of-each-commit }

!!! warning "Deprecated"
    Off by default, and removed by the next major version of each extension. Use **Review my changes
    before the push** instead ([Ask your agent for a review](#ask-your-agent-for-a-review)).

The `reviewOnCommit` setting still works until then. See
[review of each commit](../advanced/ide.md#review-of-each-commit).

## Troubleshooting

Logs are in **View > Output > Security Review** (VS Code) or the **Language Servers** tool window of
LSP4IJ (IntelliJ). They never contain a token.

| Symptom | Cause | Fix |
|---|---|---|
| `secreview: not started`, "cannot start the server" | `security-review-ci` not found, or a version without the `lsp` command | Install `uv`, or `security-review-ci` 15.3.0 or later, or set **Server path**; in VS Code, then run **Security Review: Restart server** |
| "the server is not running" (VS Code) | The language server crashed several times in a row and is no longer started again | Read the **Security Review** output channel, then run **Security Review: Restart server** |
| "security-review-ci ... is older than ..." | The language server is older than the extension expects | `uv tool upgrade security-review-ci`, or update the environment of **Server path**; in VS Code, then run **Security Review: Restart server** |
| `secreview: !` | Controller server unreachable, URL refused (HTTP to a remote host) or token refused (401) | Read the logs; check **Controller server URL**; run **Set token** or **Sign in** again |
| `secreview: !`, "Project '...' not found on the Controller server" | The name of the repository (git remote `origin`) is not the project of the reports | Set **Project** to the name shown in the web interface |
| No finding, `secreview: 0` | Wrong project, no report for this branch or its base branch, or **Minimum severity** too high | Check **Project** and the branch in the tooltip. Shallow clone: set **Base branches** |
| **Sign in** fails | The OAuth login of the MCP clients is off, or the Controller server is older than 14.2.2 | Use a personal `ci` token, or ask the administrator ([OAuth login, editors](../advanced/mcp-oauth.md#editors-ide-scope)) |
| Nothing after a save | **Scan on save** is off, the file is not scannable, or the Controller server is busy | Turn on **Scan on save**, or run **Security Review: Scan current file** |

Report a problem with the extension or plugin in
[its issues](https://github.com/sec-review/security-review-ide/issues). Report a problem with the
findings, the scan or the Controller server in those of Security Review.

## What leaves the workstation

- **To the Controller server**: the project name, the branch and, on a scan on save, the content of
  the saved file. It is a single file, never a symbolic link, under the size limit, and nothing is
  stored.
- **Nothing**: the hidden-text check and the findings report stay on your machine.
- **Reviews**: your coding agent does them, with its MCP server. The extension sends nothing itself.
- **No triage in the editor**: a person decides the status of a finding in the
  [web interface](../usage/triage.md).

Other editors and internals: [Editors, language server](../advanced/ide.md).
