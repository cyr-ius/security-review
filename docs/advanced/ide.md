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
`refreshMinutes`, `fallbackBranch` (same meaning as the [settings](../getting-started/ide.md#settings)),
and `readSecret: true` when it answers `secreview/readSecret`.
The answer carries `serverInfo` with the version of the client.

A server handles **one folder**: the first of `workspaceFolders`, else `rootUri`. For a window with
several folders, the editor starts one server per folder, as the VS Code extension does.

## What it offers

- `textDocument/publishDiagnostics`: the open findings of the current branch, of its base branch and of the reports without a branch (source `secreview`; each message ends with `Report of branch <name>`, followed by `(inherited)` for another branch, or `Report without branch`),
  the scan of the saved file (`secreview (scan)`) and the hidden text (`secreview (ai)`).
- Commands (`workspace/executeCommand`): `secreview.refresh`, `secreview.scanFile`,
  `secreview.openFinding`, `secreview.signIn`, `secreview.signOut`.
- Notification `secreview/status`: project, branch, branch shown, base branch (`baseBranch`) and how
  it was chosen (`baseSource`: `auto` or `setting`), number of findings, of inherited findings
  (`inheritedFindings`), of those probably fixed on the branch (`fixedOnBranch`) and of open findings
  of other branches left out (`hiddenFindings`), gate, authentication and last error, for the status
  bar.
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
  without `--branch`): they count in the gate too, as in the pipeline.
- **Plus the findings inherited from its base branch**, the branch it was created from, whether
  the current branch already has reports of its own or not: a developer who works on a branch of
  their own keeps seeing the issues of the code they started from. They are merged issue by
  issue: an issue of the base branch reported again on a third branch is still shown, once.
  They count in the gate of the editor, as they will count after the merge.
- The base branch is the first `fallbackBranch` candidate that has reports. Without that setting
  (the default), it is found in the git history among the branches of the reports
  (`GET /api/v1/ide/branches`): the one whose latest report lacks the fewest commits of `HEAD`,
  then the closest one. A branch deleted from the clone (neither local nor `origin/<branch>`), for
  example after its merge, is ignored; run `git fetch --prune` to forget those deleted on the
  remote. Git compares the commit of that report when the clone has it, else the
  tip of `origin/<branch>`; a shallow clone may find none: set `fallbackBranch` then. A branch whose
  first report is later than the first one of the current branch was created from it, not the
  reverse: it is ignored too, except the default branch of the repository. On `dev`, a merged
  `feat/x` that still exists is thus not a base. With a
  `ci` token, the default branch of the repository (`origin/HEAD`) when it has reports.
- An inherited finding found by a scan (`scan-codebase`, `scan-deps`) whose file a later scan of the
  current branch covered without finding it again is **probably fixed** on the branch: it is
  shown as a hint (`Not found again by the scan of <branch>`), and the server counts it in
  `fixedOnBranch`. It stays open, and in the gate, until a person triages it: propose it as
  `fixed`.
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
