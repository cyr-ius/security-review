# Editors, language server

The [VS Code extension and the IntelliJ plugin](../getting-started/ide.md) are thin wrappers
around a language server provided by the pipeline client: `security-review-ci lsp`. Any editor
with an LSP client can use it.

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
`refreshMinutes`, `fallbackBranch` (same meaning as the [settings](../getting-started/ide.md#settings)).
The answer carries `serverInfo` with the version of the client.

## What it offers

- `textDocument/publishDiagnostics`: the open findings of the current branch and of the reports without a branch (source `secreview`; each message ends with `Report of branch <name>` or `Report without branch`),
  the scan of the saved file (`secreview (scan)`) and the hidden text (`secreview (ai)`).
- Commands (`workspace/executeCommand`): `secreview.refresh`, `secreview.scanFile`,
  `secreview.openFinding`, `secreview.signIn`, `secreview.signOut`.
- Notification `secreview/status`: project, branch, branch shown, number of findings, number of open
  findings of other branches left out (`hiddenFindings`), gate, authentication and last error, for the
  status bar.
- Request `secreview/storeSecret`: the server asks the editor to keep the refresh token in its vault.

## Which findings are shown

- The current branch, with the reports saved **without a branch** (for example `scan-deps --save`
  without `--branch`): they count in the gate too, as in the pipeline.
- A branch with no finding from a report of its own (a new feature branch) falls back to the
  first `fallbackBranch` candidate that has reports of its own; if none has any, only the reports
  without a branch remain.
- On a detached HEAD (rebase in progress, tag checkout), the first `fallbackBranch` candidate with
  reports of its own, else the reports without a branch alone; never every branch mixed.
- The findings of other branches are not shown: their number is given by `hiddenFindings`, and the
  editor can show it next to the branch.

The full contract is in the [design record](../contributing/ide-integration.md).

## Routes of the Controller server

With a `ci` token, the server reads `GET /api/v1/ci/sarif` (findings of a branch, see
[SARIF export](reports/sarif.md)), `GET /api/v1/ci/gate` and, on a save,
`POST /api/v1/ci/scan/code` with a single file and `save: false`. A token of the `ide` scope reaches
only the read-only [`/api/v1/ide/*` routes](mcp-oauth.md#editors-ide-scope). No route saves a report
or changes a status from the editor.
