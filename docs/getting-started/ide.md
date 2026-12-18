# Editors (VS Code, IntelliJ)

The VS Code extension and the IntelliJ plugin show the findings of the
[Controller server](../advanced/architecture/controller.md) in the editor, at the right line,
without an AI agent. Both start the same language server, `security-review-ci lsp`, and only add
the editor parts (settings, token vault, commands, status bar).

## What you get

- **Findings of the current branch**: underlined in the file and listed in the problems panel,
  with the rule, the CWE and the recommendation. A branch with no report yet (a new feature
  branch) shows the findings of the fallback branch, and the message says so.
- **Scan on save** (off by default): the saved file is scanned with the rules of the Controller
  server; nothing is stored.
- **Hidden text, offline**: the `AI-*` rules of the [Read guard](../review/analysis/read-guard.md)
  flag hidden characters and text addressed to an assistant as you type, without network.
- **Quick actions**: insert a justified `secreview:ignore <ID>` comment, or open the finding in the
  web interface (`/ui/findings/<id>`).
- **Gate in the status bar**: the result of the project [gate](../review/gate.md).
- **MCP server declaration** (VS Code): the MCP server of your project is offered to VS Code, which
  runs the [MCP login](../advanced/mcp-oauth.md) itself.

A line shown at a commit older than your file is downgraded to a hint ("line at commit ...").

## Prerequisites

- A [Controller server](deploy.md) reachable from the workstation (HTTPS, except on a loopback address).
- Python 3.14 or [uv](https://docs.astral.sh/uv/getting-started/installation/), which installs it.
- `security-review-ci` is looked up in this order: the **Server path** setting, the `PATH`, then
  `uvx` (from PyPI, or from `--find-links <controller>/api/ci-client/` when the Controller server
  serves its client, see [pipeline client](../advanced/architecture/ci.md#from-the-controller-server)).
- A project with the name of the repository, or the **Project** setting.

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
| `securityReview.refreshMinutes` | Refresh every (minutes) | Refresh interval of the findings | `10` |
| `securityReview.fallbackBranch` | Fallback branch | Branch shown when the current one has no report | default branch of the repository |
| `securityReview.serverPath` | Server path | Path of `security-review-ci` | `PATH`, then `uvx` |

The token is never a setting: it stays in the vault of the editor.

## Authentication

- **Sign in** (when the administrator turned on the OAuth login of the MCP clients, see
  [OAuth login, editors](../advanced/mcp-oauth.md#editors-ide-scope)): run **Security Review: Sign in**
  in VS Code, or **Tools > Security Review > Sign In** in IntelliJ. The browser opens on the
  Controller server; **Sign out** forgets the tokens.
- **Personal `ci` token** otherwise: create it in **My account** > **Personal tokens**, then run
  **Security Review: Set token** in VS Code, or fill **CI token** in the IntelliJ settings. VS Code
  keeps it in `SecretStorage`, IntelliJ in its password safe. **Security Review: Clear token**
  removes it.

## What leaves the workstation

- The Controller server receives the project name, the branch and, on a scan on save, the content of
  the saved file (a single file, never a symbolic link, under the size limit, nothing stored).
- The hidden-text check runs locally and sends nothing.
- **There is no triage in the editor**: the status of a finding is decided by a person in the
  [web interface](../usage/triage.md). The editor only links to the finding.

Details for other editors: [Editors, language server](../advanced/ide.md).
