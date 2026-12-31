# Whole codebase analysis

A review of a merge request only sees its diff, and `scan_code` only takes one piece of code at a
time. This page shows how to analyze the **whole** repository, and how to scan a change.

## Choosing a mode

Two modes exist, independent and complementary:

| | [Automatic scan](#mode-1-automatic-scan-security-review-ci-scan-codebase) | [Agent review](#mode-2-agent-review-codebase-review-prompt) |
|---|---|---|
| Started by | `security-review-ci scan-codebase`, in a pipeline or on a workstation | the `codebase-review` prompt in your host (Claude, Copilot, Codex…) |
| Who analyzes | the Controller server, without AI | the AI agent, which reads the code |
| Applies | the [rules](../rules.md) only | rules, [checklists](../checklists.md) and reasoning |
| Files | every eligible file | those the agent chooses to read |
| Result | **leads** (pattern matches) | **confirmed findings** |
| Cost | fast, no token | slow, many tokens |
| Typical use | each commit, with a [gate](../gate.md) | first review, periodic audit |

They combine: the JSON output of the scan is the starting point of the agent review
(`scan_results` argument). Internals of both scans: [scans in detail](../../advanced/scans.md).

## Mode 1: automatic scan (`security-review-ci scan-codebase`)

The [pipeline client](../../advanced/architecture/ci.md) reads the files of the repository and sends
them to the Controller server, which scans them with its [rules](../rules.md). No AI is involved.

1. Set the address of the Controller server and a
   [`ci` token](../../advanced/architecture/ci.md#ci-token-and-visible-projects) of the project
   (or an `admin` token). On a workstation, use a
   [personal `ci` token](../../usage/tokens.md#personal-mcp-and-ci-tokens).
2. Run the command with the format you need.

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=...   # ci token restricted to the project (or admin token)

security-review-ci scan-codebase . --project portal --branch "$BRANCH"                               # text summary, exit code 0/1/2
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format json -o scan.json    # for the codebase-review prompt
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format sarif -o code.sarif  # GitHub code scanning, Jenkins...
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format github             # annotations of a GitHub pull request
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format gitlab -o gl-code-quality-report.json  # GitLab Code Quality (merge request)
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --save --commit "$CI_COMMIT_SHA"
```

The pipeline needs only Python and the token: no database, no package.

### File selection

The client chooses the files; the Controller server never reads its own disk.

- Files come from `git ls-files`, so `.gitignore` is honored.
- Only source, configuration, CI/CD and AI agent instruction files are sent. Lockfiles,
  `*.min.js` and `*.d.ts` are skipped.
- `--exclude GLOB` (repeatable, e.g. `--exclude tests/`) leaves files out.
- Binaries, symbolic links and files over `--max-file-bytes` (1 MiB) are skipped and reported.

The full list of extensions is in [scans in detail](../../advanced/scans.md#file-selection).

!!! note "The content leaves the build agent"
    The source code is sent to the Controller server over HTTPS. HTTP is only accepted to
    `127.0.0.1` or `localhost`, or with `--allow-http`. Exclude what must not leave the agent with `--exclude`.

### Code and dependencies in one command

The code scan sends neither lockfiles nor most manifests (`package.json`, `pom.xml`,
`requirements.txt`…). Add `--with-deps` to run
[`scan-deps`](dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps) first:

```bash
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --with-deps --save
```

- With `--save`, each scan stores its own report (`dependency-scan` and `scan-codebase`).
- The exit code is the worst of both: `1` when one blocks, `2` when one fails. The code scan still
  runs when the dependency scan fails.
- Without any manifest, lockfile or SBOM, only the code is scanned, with a note on stderr.
- `--exclude`, `--no-git`, `--fail-on`, `--skip-if-saved` and `--with-base` apply to both scans.
- It only works with `--format text` or `summary`, and not with `--changed`. For other formats or
  `--require-database`, run `scan-deps` on its own.

### Limits of the Controller server

| Variable | Default | Effect |
|---|---|---|
| `SECREVIEW_MAX_SCAN_REQUEST_MB` | `64` | Larger request: `413` (exit code `2`) |
| `SECREVIEW_MAX_SCAN_FILES` | `10000` | More files in a request: `422` |
| `SECREVIEW_MAX_SCAN_FILE_CHARS` | `1048576` | A larger file is not scanned, listed as skipped |

### Files already scanned

When the files, rules and settings are identical to a recent scan, the Controller server reuses its
matches. The answer, verdict and rights are those of any scan, and `--save` still stores a report.

Nothing to configure. To turn it off, set `SECREVIEW_SCAN_CACHE_TTL_SECONDS=0`. See
[how results are reused](../../advanced/scans.md#reuse-of-recent-results).

### Threshold and saving

- `--fail-on` adds a blocking threshold on top of the [security policy](../policies.md) of the
  project. By default the policy alone applies. Without a policy: the findings to fix of such
  projects, else `high`.
- The [rules](../rules.md) and the `secreview:ignore` markers apply as for `scan_code`.
- `--save` stores the matches as a `scan-codebase` report, visible on the **Report** page.
- `--repository`, `--branch` and `--commit` record the context. With a `ci` token that is not
  personal, `--author` adds the developer
  ([author of a report](../../reference/prompts-tools.md#author-of-a-report)).

Content of a saved report: [what a scan saves](../../advanced/scans.md#what-a-saved-scan-contains).

!!! warning "Triage before blocking"
    Matches are **leads**. Triage them (`triage-report` prompt) before a [gate](../gate.md) depends
    on this report, otherwise false positives will block it.

## Mode 2: agent review (`codebase-review` prompt)

The agent reviews the whole repository like an auditor: it follows the data from one file to another
and walks through the checklists. It works without mode 1, but builds on it when available.

### Starting the review

For a [requested review](../../usage/projects.md#full-codebase-review), run it on the
[default branch](../../usage/projects.md#default-branch) of the project, up to date with its remote.

In your host, start the `codebase-review` prompt, either:

- **with scan results** in `scan_results`: the JSON of
  `security-review-ci scan-codebase . --project portal --format json`, possibly filtered;
- **without them**: the agent calls [`scan_codebase`](#scan-started-by-the-agent-scan_codebase).
  Otherwise it runs `security-review-ci scan-codebase` with a personal `ci` token, or asks you to run
  it and paste the output.

`languages` selects the checklists, `focus` and `context` steer the review (see
[prompts and tools](../../reference/prompts-tools.md#prompts)). For the dependencies, the
`dependency-review` prompt works the same way
([dependency analysis](dependencies.md#scan-started-by-the-agent)).

### Scan started by the agent (`scan_codebase`)

This tool is only for a review of the whole repository or of all its dependencies. For a change, see
[Scan of a change](#scan-of-a-change-scan_changes-scan_diff).

The Controller server scans the repository **without the agent reading the files**. The developer
installs nothing and creates no `ci` token. It needs the HTTP MCP server and the
[delegation of `scan_code`](opengrep.md#fragment-scans-scan_code).

1. The agent calls `scan_codebase` with the project and branch. It receives a
   **single-use ticket**, valid a few minutes.
2. It runs the returned command at the root of the repository (only `uv` is needed):

    ```bash
    echo 'secreview_scan_…' | uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
        security-review-ci@X.Y.Z scan-codebase . --format summary --with-deps \
        --url https://secreview.example.com --project portal --save --token-stdin --branch main
    ```

3. The Controller server scans and saves the reports. The summary tells the agent which files to
   read first.

The ticket only works for this project, once. Its rights and the related reports are described in
[the scan ticket](../../advanced/scans.md#the-scan-ticket).

### Scan of a change (`scan_changes`, `scan_diff`)

To review a change, the agent never scans the whole repository. It takes the lightest tool that
fits:

| Tool | When | Follows data between files |
|---|---|---|
| `scan_code` | one changed file of at most 300 lines | no |
| `scan_changes` | several files or a larger one, before a push | yes |
| `scan_diff` | `security-review-ci` cannot run (no shell, no `uvx`) | no |

What leaves the workstation:

- `scan_code`: the file, copied by the model into the call;
- `scan_changes`: the changed files and those around them, sent by `security-review-ci`;
- `scan_diff`: the output of `git diff`.

The 300 lines count the whole file. Change it on the
[**Activity**](../../usage/activity.md#settings-of-the-agents) page or with
[`SECREVIEW_SCAN_CODE_MAX_LINES`](../../reference/configuration.md). See
[the size threshold](../../advanced/scans.md#size-threshold-of-scan_code).

**`scan_changes`** has the same requirements as `scan_codebase`. You can also run its command
yourself with a `ci` token:

```bash
security-review-ci scan-codebase . --changed                  # since the upstream of the branch
security-review-ci scan-codebase . --changed --since main     # since the merge base with main
```

Its result is never saved (`--save` is refused): only the report of the agent is. Which files it
takes: [files of a change scan](../../advanced/scans.md#files-of-a-change-scan).

**`scan_diff`** scans the output of `git diff -W <base>`, in every mode, local (stdio) included.
New files not yet added to git are not in the diff: the agent calls `scan_code` on them. Its limits
are in [scan of a diff](../../advanced/scans.md#scan-of-a-diff).

### Workstations without `security-review-ci`

`scan_changes` and `scan_codebase` need `uvx` on the workstation. Without it, the agent falls back
to `scan_diff` by itself.

If no workstation can run it (no `uv`, downloaded packages forbidden, Controller server out of
reach), turn off **The agents can run security-review-ci on the workstations** on the
[**Activity**](../../usage/activity.md#settings-of-the-agents) page, or set
`SECREVIEW_AGENT_CI_CLIENT_ENABLED=false`. Then:

- both tools are withdrawn, and instructions and prompts no longer send the agent to them;
- a change is scanned with `scan_code` or `scan_diff` (which only needs `git`): data is no longer
  followed between files;
- `codebase-review` uses `scan_code` and `dependency-review` uses `scan_dependencies`: no scan of
  the repository is saved;
- `request_project` no longer reminds of a
  [full codebase review](../../usage/projects.md#full-codebase-review), which only
  `scan_codebase` can meet. It stays shown as due: do not request one in this mode.

Pipelines are not affected: keep `security-review-ci scan-codebase` there. This setting guides the
agents, it is not an access control.

### What `codebase-review` does

The prompt reads no file: it gives the agent a **method**, and the agent reads the code in its
workspace.

1. **Inventory**: files (honoring `.gitignore`, without generated or vendored code), languages,
   entry points, configuration and CI/CD.
2. **Leads**: from the scan results, else, as a last resort, `scan_code` on each file read.
3. **Priorities**: first what an attacker can reach (entry points, authentication, input validation,
   database, files and processes, deserialization, outgoing requests, secrets), then configuration.
4. **Tracing**: untrusted data is followed to the sensitive calls, across files.
5. **Checklists**, then a `codebase-review` **report**, saved once, listing the files read and
   **those not read**.

**Does it read every file?** No. The *scan* covers every eligible file
([file selection](#file-selection)). The agent reads those that matter and says what remains.

**Does it use the rules and checklists?** Yes. Rules apply through the scan, and the checklists are
embedded in the prompt. See
[rules and checklists of the review](../../advanced/scans.md#rules-and-checklists-of-codebase-review).

**Does it consume many tokens?** Yes, it is the most expensive prompt. To limit it:

- give `scan_results`, or let the agent run `scan_codebase`: copying files into `scan_code` costs
  the most;
- filter the scan (`--exclude tests/`, `--exclude docs/`, `--fail-on`): `scan_results` is limited to
  `SECREVIEW_MAX_CONTENT_CHARS` (200,000 characters);
- narrow with `focus` (for example `authentication, file upload`) or `context`, or review one part at
  a time;
- for a merge request, use `security-review` on the diff instead.
