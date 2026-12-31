# SARIF export

SARIF is a standard file format for findings. Use it to show them in your CI platform or your editor.

The [pipeline client](../architecture/ci.md) downloads the SARIF
log of a project through the Controller server REST API, with a `ci` token and without database access:

```bash
security-review-ci sarif --project my-project -o results.sarif   # SECREVIEW_CONTROLLER_URL, SECREVIEW_CI_TOKEN
```

`--branch my-branch` (parameter `branch` of `GET /api/v1/ci/sarif`) keeps only the findings of the
reports of that branch; the [editors](../ide.md) use it to show the findings of the current branch.

`unbranched` (`include`, `exclude` or `only`) says what that filter does with the reports saved
without a branch: `exclude` by default (pipelines unchanged), `include` adds them, `only` returns
them alone. Each result carries the `branch` of its report in `properties` (`null` without a
branch).

The log of a single report is exported by the MCP tool `export_sarif` or the REST API
(`GET /api/v1/sarif?report_id=N`). The produced file is SARIF 2.1.0 (validated against the
official schema).

- Only **open** findings are exported; `--include-resolved` adds the others
  (`baselineState: absent` for the fixed ones, `suppressions` for the accepted / false
  positives / read observations). An expired acceptance or false positive is exported as open.
- For a project, a finding reported in several reports appears only once (its latest
  occurrence, see [finding reported again](../../usage/triage.md#finding-reported-again)). Distinct
  findings of one report are all exported, even with the same fingerprint (several lines of a file,
  or `pyproject.toml` files of several directories).
- The fingerprint (`partialFingerprints`) ignores the line number: it stays stable when the
  code moves. A dependency finding with a `rule_id` ignores its title too (see
  [triage API](triage-api.md#finding-reported-again)).
- Without a file path, the finding only has a logical location.

## Integrations

| Platform | Ingestion |
|---|---|
| **GitHub** | `github/codeql-action/upload-sarif` (code scanning) |
| **GitLab** | Does **not** ingest SARIF natively (`sast` reports in the GitLab format); keep the file as an artifact or convert it |
| **Jenkins** | Warnings Next Generation plugin |

GitHub Actions example:

```yaml
- run: security-review-ci scan-codebase . --project my-project --format sarif -o code.sarif
  env:
    SECREVIEW_CONTROLLER_URL: https://secreview.example.com
    SECREVIEW_CI_TOKEN: ${{ secrets.SECREVIEW_CI_TOKEN }}
  continue-on-error: true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: code.sarif
```

## Open the findings in your editor

To see the open findings of a project next to the code, download the log and open it in the
editor. The file is a snapshot: run the command again to refresh it.

```bash
security-review-ci sarif --project my-project -o secreview.sarif   # SECREVIEW_CONTROLLER_URL, SECREVIEW_CI_TOKEN
```

- **VS Code**: install the Microsoft extension **SARIF Viewer**
  (`MS-SarifVSCode.sarif-viewer`), then open `secreview.sarif`. The findings are listed with
  their location and jump to the code.
- **IntelliJ**: SARIF files can be opened with a plugin that reads them, such as the JetBrains
  **Qodana** plugin; check the plugin documentation for the exact steps.
- To let the agent of your editor query the server directly (without a file), declare the MCP
  server in the host: see [Host configuration](../../getting-started/host.md) (the
  `.vscode/mcp.json` template for VS Code is there).

Add `secreview.sarif` to `.gitignore`.
