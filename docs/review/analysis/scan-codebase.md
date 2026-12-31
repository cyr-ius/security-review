# Whole codebase analysis

The review prompts work on what the agent gives them, often the diff of a merge request, and
`scan_code` is limited to `SECREVIEW_MAX_CONTENT_CHARS` per call. To cover the **whole**
repository, there are two modes, independent and complementary:

| | [Automatic scan](#mode-1-automatic-scan-security-review-ci-scan-codebase) | [Agent review](#mode-2-agent-review-codebase-review-prompt) |
|---|---|---|
| Started by | the `security-review-ci scan-codebase` command (CI/CD pipeline or workstation) | the user, with the `codebase-review` prompt in their host (Claude, Copilot, Codex…) |
| Who analyzes | the Controller server, without AI | the AI agent, which reads the code |
| What is applied | the [rules](../rules.md) of the database, only | the rules (through the scan), the [checklists](../checklists.md) and the reasoning of the agent (flows between files, business logic) |
| Files | every eligible file of the repository | those the agent chooses to read (leads of the scan, sensitive areas) |
| Result | **leads** (pattern matches), `scan-codebase` report with `--save` | **confirmed findings**, `codebase-review` report |
| Cost | fast, deterministic, no token | slow, consumes many tokens |
| Typical use | at each commit or merge request, with a [gate](../gate.md) | first review of a repository, periodic audit |

The two combine: the JSON output of the automatic scan is the starting point of the agent
review (`scan_results` argument), which confirms or dismisses each lead.

## Mode 1: automatic scan (`security-review-ci scan-codebase`)

The [pipeline client](../../advanced/architecture/ci.md) `security-review-ci scan-codebase` reads
the files of the repository and sends their content to the Controller server, which scans them
with the [rules](../rules.md) of its database. No AI agent is involved: it is a pattern scan,
like `scan_code`, applied to the whole repository.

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

The pipeline needs neither the database nor the package: only Python and the
[`ci` token](../../advanced/architecture/ci.md#ci-token-and-visible-projects) of the project. On a workstation,
use a [personal `ci` token](../../usage/tokens.md#personal-mcp-and-ci-tokens).

### File selection

The client chooses the files; the Controller server never reads its own disk.

- Files come from `git ls-files` (tracked + untracked not ignored: `.gitignore` is honored).
  Outside a git repository, or with `--no-git`, the tree is walked, skipping `node_modules`,
  `.venv`, `dist`, `build`, `target`, `obj`, etc.
- The language is inferred from the name: `.py`, `.java`, `.go`, `.cs`/`.cshtml`/`.razor`, `.rs`, `.php`, `.rb`/`.erb`/`.rake`,
  `.kt`/`.kts`, `AndroidManifest.xml` and `network_security_config*.xml`, `.tf`/`.tfvars`, `.ts`, `.js`, `.html` (templates), `.vue`, `.twig`, `.jinja`/`.jinja2`, `.yml`/`.yaml`, `.properties`, `.toml`, `.env*`, `Dockerfile*`, `Jenkinsfile`,
  `.gitlab-ci.yml`, and the files that steer an AI assistant (`AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`,
  `*.mdc`, `*.instructions.md`, `*.prompt.md`, `*.md` under `.claude/`, `.cursor/`, `.windsurf/`
  or `.clinerules/`), scanned for hidden text and injected instructions (`AI-*` rules).
  Lockfiles, `*.min.js` and `*.d.ts` are skipped. Only these files are sent.
- Skipped files: `--exclude GLOB` (repeatable, e.g. `--exclude tests/`, only counted), and,
  reported, files beyond `--max-file-bytes` (1 MiB by default), binaries, symbolic links and
  files reached through a linked directory (outside the scanned folder).
- With `--save` and `--commit`, the report records the `--exclude` globs and whether the
  scanned tree is exactly that commit (clean git tree, `HEAD` is the commit): a report of a
  modified tree is marked not exact (said on stderr) and the
  [diff-aware gate](../../advanced/architecture/ci.md#exact-snapshots) ignores it.

!!! note "The content leaves the build agent"
    The source code is sent to the Controller server (HTTPS, or plain HTTP to a loopback address or
    with `--allow-http`). Exclude what must not leave the agent with `--exclude`.

### Code and dependencies in one command

The code scan does not send the lockfiles nor most manifests (`package.json`, `pom.xml`,
`requirements.txt`…). With `--with-deps`, the same command first runs
[`scan-deps`](dependencies.md#scan-in-a-pipeline-security-review-ci-scan-deps) on the directory:

```bash
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --with-deps --save
```

- With `--save`, each scan stores its own report (`dependency-scan` and `scan-codebase`).
- The exit code is the worst of both: `1` when one of them blocks, `2` when one fails. The code
  scan still runs when the dependency scan fails.
- Without any manifest, lockfile or SBOM, only the code is scanned, with a note on stderr.
- `--exclude`, `--no-git`, `--fail-on`, `--skip-if-saved` and `--with-base` apply to both scans.
- Only with `--format text` or `summary`, and not with `--changed`. For the other formats or
  `--require-database`, run `scan-deps` on its own.

### Limits of the Controller server

| Variable | Default | Effect |
|---|---|---|
| `SECREVIEW_MAX_SCAN_REQUEST_MB` | `64` | Size of the request: beyond it, the Controller server answers `413` (exit code `2`) |
| `SECREVIEW_MAX_SCAN_FILES` | `10000` | Files per request: beyond it, `422` |
| `SECREVIEW_MAX_SCAN_FILE_CHARS` | `1048576` | A larger file is not scanned and is listed as skipped |

### Files already scanned

A pipeline often sends files that did not change since a recent scan: commit of documentation on
excluded files, pipeline started again, merge. The Controller server then reuses the matches of that
scan instead of running the rules and OpenGrep again. The answer, the SARIF log, the verdict and the
rights are those of any scan, and `--save` still stores a report, on the new commit.

- **Identical** means the same paths, languages and contents, the same active rules and OpenGrep
  rules, the same OpenGrep settings and executable, and the same version of Security Review. One
  changed file scans everything again.
- With [scan engines](../../advanced/architecture/scan-engine.md#files-already-scanned), a result
  is reused while the engine that found it is active.
- Only the matches are kept, never the content of a file, in the memory of the Controller server
  process: at most 256 results and 32 MiB, for `SECREVIEW_SCAN_CACHE_TTL_SECONDS` (one day by default,
  `0` turns the reuse off). A restart empties it, and each replica has its own.
- A scan that failed, or in which OpenGrep [gave up
  rules](opengrep.md#operational-security), is never reused. Nor is a `scan_code` fragment.
- What is saved is the scan only: the client still sends all the files and waits for its turn in the
  [queue](../../advanced/architecture/ci.md#queue-of-the-code-scans).

Measured on 200 commits of each project, the scan time avoided was 8% (Gitea), 23% (Django) and 42%
(Spring Boot).

### Threshold and saving

- `--fail-on` adds a blocking threshold on top of the [security policy](../policies.md) of the project (default: the policy alone; without a policy, the findings to fix of the projects without a policy, else `high`); the [rules](../rules.md) of the
  database and the `secreview:ignore` markers apply as for `scan_code`.
- `--save` stores the matches as a `scan-codebase` report (at most
  `SECREVIEW_MAX_FINDINGS_PER_REPORT` findings, the most severe first), with the list of files
  not analyzed in `scope` and the label of the token as the device that saved it; the user of a
  personal `ci` token is the author, else `--author` adds the username of the developer (see
  [author of a report](../../reference/prompts-tools.md#author-of-a-report)), `--repository`,
  `--branch` and `--commit` the context. The **Report** page lists the files of the scan in a
  collapsible **Scanned files** section: language, lines and number of leads of each scanned
  file, and the reason of each file not scanned (this list is not returned by
  `get_security_report`).
- With `--save --format sarif`, the SARIF log carries the ids of the stored findings.

!!! warning "Triage before blocking"
    Matches are **leads**. Triage them (`triage-report` prompt) before making a
    [gate](../gate.md) depend on this report, otherwise the false positives will block it.

## Mode 2: agent review (`codebase-review` prompt)

The `codebase-review` prompt of the MCP server has the AI agent of the user review the whole
repository, as an auditor would: it does not stop at the rules, it follows the data from one
file to another and walks through the checklists. It does not depend on mode 1, but builds on it
when it is available.

### Starting the review

When the review answers a [request](../../usage/projects.md#full-codebase-review), run it on the
[default branch](../../usage/projects.md#default-branch) of the project, up to date with its remote.

In the host, start the `codebase-review` prompt, either:

- **with the results of the automatic scan** in `scan_results` (the JSON of
  `security-review-ci scan-codebase . --project portal --format json`, possibly filtered): the
  agent starts from these leads;
- **without `scan_results`**: an agent that can run commands calls
  [`scan_codebase`](#scan-started-by-the-agent-scan_codebase) and runs the commands
  it gives, without any token nor installation on the workstation. Otherwise, it launches
  `security-review-ci scan-codebase` itself (with a personal `ci` token), or asks the user to run it
  and paste the output. The files thus reach the Controller server as they are, instead of being
  copied by the model into `scan_code` calls.

`languages` selects the checklists, `focus` and `context` steer the review (see
[prompts and tools](../../reference/prompts-tools.md#prompts)). The `dependency-review` prompt does the same
for the dependencies: `scan_codebase` with `scope` `deps`, else `security-review-ci scan-deps`
([dependency analysis](dependencies.md#scan-started-by-the-agent)).

### Scan started by the agent (`scan_codebase`)

This tool is only for a review of the whole repository or of all its dependencies. To review a
change, before a push included, see [Scan of a change](#scan-of-a-change-scan_changes-scan_diff).

With the HTTP MCP server and the [delegation of `scan_code`](opengrep.md#fragment-scans-scan_code)
turned on (`SECREVIEW_SCANCODE_DELEGATED`, or the switch of the
[**Activity**](../../usage/activity.md) page, which covers both tools), the agent scans the whole repository on the Controller server **without reading the
files** and without the developer installing anything or creating a `ci` token:

1. the agent calls `scan_codebase` with the project and the branch name for every scope;
   the MCP server relays its token (an OAuth access or a personal `mcp` token) to
   the Controller server, which issues a
   **single-use ticket** valid a few minutes (`SECREVIEW_SCAN_TICKET_TTL_SECONDS`, 600 seconds
   by default);
2. the tool returns one command, which scans the code and the dependencies (only one of them with
   `scope` `code` or `deps`) and which the agent runs at the root of the repository:

    ```bash
    echo 'secreview_scan_…' | uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
        security-review-ci@X.Y.Z scan-codebase . --format summary --with-deps \
        --url https://secreview.example.com --project portal --save --token-stdin --branch main
    ```

    `uvx` runs the [client served by the Controller server](../../advanced/architecture/ci.md#from-the-controller-server)
    without installing it (only `uv` is needed), at the version of the MCP server (`X.Y.Z`);
    the ticket goes on the standard input, never on the command line;
    `branch` is required for every codebase scan scope (`all`, `code` or `deps`) and is added
    to the returned command. The agent adds `--commit` only when the working tree is clean
    (`git status --porcelain` prints nothing): the scan of a modified tree is saved as
    [not exact](../../advanced/architecture/ci.md#exact-snapshots), and the diff-aware gate
    ignores it.
3. the Controller server scans the files and saves a `scan-codebase` report (and a
    `dependency-scan` report with [`--with-deps`](#code-and-dependencies-in-one-command), which
    finds the manifests, lockfiles and SBOMs itself); `--format summary` only prints the
    counts and the files and rules with the most matches, so the agent knows what to read first
    without loading every match in its context.

The ticket only reaches the code scan and the dependency scan of its project, **once each**
(only the scan of `scope` when the agent asks for `code` or `deps`), with the rights of the token that asked for it, read again at each use: only a user who may
save reports on the project (`reports.write`) gets one. It passes through the context of the
model, which copies it into the command: it is worth nothing once used or expired
([security](../../reference/security.md#security-of-the-server-itself)).

The tool also returns a `review_group`: the id of the ticket, which is not a credential. The
reports of the scans saved with the ticket carry it, and the agent passes it to
`save_security_report` for its own review: the **Report** page of each of them then shows the
others under **Related reports** (for example the `scan-codebase`, the `dependency-scan` and the
`codebase-review` of one review). The server keeps a `review_group` declared by the agent only
when a ticket or a report of the same project has it; otherwise it saves the report without it,
with a warning.

### Scan of a change (`scan_changes`, `scan_diff`)

To review a change, the agent never scans the whole repository. It uses the lightest tool that
fits:

| Tool | When | What leaves the workstation | Data flow between files |
|---|---|---|---|
| `scan_code` | one changed file of at most 300 lines | the file, copied by the model into the call | no |
| `scan_changes` | several files or a larger one, before a push | the changed files and the files around them, sent by `security-review-ci` | yes |
| `scan_diff` | `security-review-ci` cannot run (no shell, no `uvx`) | the output of `git diff`, in one call | no |

The size counts the lines of the whole file, not the changed ones: the model copies the file into
the call. Set it on the [**Activity**](../../usage/activity.md#settings-of-the-agents) page or with
[`SECREVIEW_SCAN_CODE_MAX_LINES`](../../reference/configuration.md) (`0`: the
agent always prefers `scan_changes`, else `scan_diff`). It is guidance given to the agent:
`scan_code` still scans a longer content, with a reminder in its answer. From two files on,
`scan_changes` is preferred whatever their size, because it follows the data between them.

**`scan_changes`** needs the same setup as `scan_codebase` (HTTP MCP server, delegation of
`scan_code`) and returns one command to run at the root of the repository, with a single-use
ticket. It runs `security-review-ci scan-codebase . --changed`, which you can also run yourself
with a `ci` token:

```bash
security-review-ci scan-codebase . --changed                  # since the upstream of the branch
security-review-ci scan-codebase . --changed --since main     # since the merge base with main
```

- It takes the files changed since the merge base with the upstream of the branch (else the
  default branch of `origin`, else `HEAD`): committed, modified and new files.
- It reads the imports on the workstation and adds the nearest files that the changed ones import
  or that import them (two levels, at most 30 files and 300,000 characters, tests excluded). They
  only serve to follow the data: a lead of an unchanged file is reported only when the data goes
  through a changed one. The steps of the flow are printed under the lead.
- The result is never saved (`--save` is refused): it is not a snapshot of the repository for the
  gate. Only the report of the agent is.
- The imports are recognized by name in Python, TypeScript/JavaScript, Java, Kotlin, Go, C#, PHP,
  Ruby and Rust. A link they do not show (dependency injection by a string, reflection) or beyond
  the bounds is missed: the scan of the whole repository by the pipeline covers it.

**`scan_diff`** takes the output of `git diff -W <base>` (`-W` shows whole functions). The server
rebuilds the new lines of each file, scans them like a fragment, and gives the line numbers of the
file; `added` tells whether a lead is on a line the change adds. It works in every mode, local
(stdio) included, on at most 50 files and `SECREVIEW_MAX_CONTENT_CHARS` characters. New files not
yet added to git are not in the diff: the agent calls `scan_code` on them.

### Workstations without `security-review-ci`

`scan_changes` and `scan_codebase` need `uvx` on the workstation. When it cannot run, the agent
falls back to `scan_diff` by itself. If no workstation can run it (no `uv`, a policy that forbids
downloaded packages, a Controller server out of reach), turn off **The agents can run
security-review-ci on the workstations** on the
[**Activity**](../../usage/activity.md#settings-of-the-agents) page, or set
`SECREVIEW_AGENT_CI_CLIENT_ENABLED=false`:

- both tools are withdrawn, and the instructions and the prompts no longer send the agent to them;
- a change is scanned with `scan_code` (one small file) or `scan_diff`, which only needs `git`: the
  data is no longer followed from one file to another by the scan;
- `codebase-review` scans the files it reads with `scan_code`, and `dependency-review` calls
  `scan_dependencies` on each file: no scan of the repository is saved;
- `request_project` no longer reminds the agent of a
  [full codebase review](../../usage/projects.md#full-codebase-review), which only a
  `scan_codebase` scan can meet: the project stays shown as due in the web interface. Do not
  request one in this mode.

The pipelines are not affected: keep `security-review-ci scan-codebase` there (mode 1), which scans the
whole repository and follows the data between files. The setting guides the agents, it is not an
access control: the routes of the Controller server do not change.

### What `codebase-review` does

The prompt reads no file itself: it gives the agent a **method**, and the agent reads the code
in its workspace.

1. **Inventory.** The agent lists the files of the repository, honoring `.gitignore`, without
   generated code, vendored dependencies nor build output. It spots the languages, the entry
   points (HTTP routes, CLI, message consumers, scheduled jobs) and the configuration and CI/CD
   files.
2. **Leads.** It starts from the scan results (`scan_results`, `scan_codebase` or
   `security-review-ci scan-codebase` run by itself), else, as a last resort, calls `scan_code` on
   each file it reads.
3. **Prioritization.** It reads first what an attacker can reach: entry points,
   authentication, input validation, database, files and processes, deserialization, outgoing
   requests, cryptography and secrets, then configuration and pipelines.
4. **Tracing.** It follows untrusted data from each entry point to the sensitive calls, across
   files: what a diff review misses.
5. **Checklists**, then **report** saved once (`review_type`: `codebase-review`), with the
   files read and **those not read** in `scope`, and the files read in `files_reviewed`: with
   the `review_group` of the scans, the report lists the files with leads the agent did not
   read ([review coverage](../../reference/prompts-tools.md#review-coverage)).

**Does it take every file of the repository?** Not all at once. The *scan* covers every
eligible file ([file selection](#file-selection)); the *reading* by the agent targets the
files that matter (leads of the scan, entry points, sensitive areas). On a large repository,
the agent does not read everything in one session: the prompt asks it to say what remains
instead of pretending it was covered.

**Does it use the rules and the checklists?**

- **Rules**: yes, through the scan. `security-review-ci scan-codebase` applies every active rule of
  the database (built-in and internal); `scan_code` does the same file by file. Their matches
  are leads that the agent confirms or dismisses by reading the code.
- **Checklists**: yes, embedded in the prompt: those of the languages given in `languages`, then
  `api`, `config` and `cicd`, the `*` (every language) and `company` checklists; the other
  available checklists are named, for the agent to fetch with `get_review_checklist` when they
  apply ([details](../checklists.md#checklists-in-review-prompts)).

**Can it consume many tokens?** Yes, it is the most expensive prompt: the agent reads a large
part of the repository, and every file read counts in its context. To keep it under control:

- give `scan_results`, or let the agent run `scan_codebase` (or
  `security-review-ci scan-codebase`): the files reach the
  Controller server without going through the model, which then only reads the leads and the
  sensitive areas. Without it, the agent copies each file into a `scan_code` call, which
  costs the most;
- filter the scan (`--exclude tests/`, `--exclude docs/`, `--fail-on`): `scan_results` is
  limited to `SECREVIEW_MAX_CONTENT_CHARS` (200,000 characters by default);
- narrow the review with `focus` (for example `authentication, file upload`) or `context`, or
  review one part of the repository at a time;
- for a merge request, use `security-review` on the diff instead: `codebase-review` is meant
  for a first review or a periodic audit.
