# Scans in detail

This page explains how the scans work internally. To run them, see
[whole codebase analysis](../review/analysis/scan-codebase.md) and
[dependency analysis](../review/analysis/dependencies.md). The OpenGrep engine has
[its own page](opengrep.md).

## Codebase scan

### File selection

Files come from `git ls-files` (tracked and untracked not ignored: `.gitignore` is honored).
Outside a git repository, or with `--no-git`, the tree is walked, skipping `node_modules`, `.venv`,
`dist`, `build`, `target`, `obj`, etc.

The language is inferred from the name:

- **Code**: `.py`, `.java`, `.go`, `.cs`/`.cshtml`/`.razor`, `.rs`, `.php`, `.rb`/`.erb`/`.rake`,
  `.kt`/`.kts`, `.ts`, `.js`, `.vue`;
- **Templates**: `.html`, `.twig`, `.jinja`/`.jinja2`;
- **Configuration and CI/CD**: `AndroidManifest.xml`, `network_security_config*.xml`,
  `.tf`/`.tfvars`, `.yml`/`.yaml`, `.properties`, `.toml`, `.env*`, `Dockerfile*`, `Jenkinsfile`,
  `.gitlab-ci.yml`;
- **AI agent files**: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `copilot-instructions.md`,
  `.cursorrules`, `.windsurfrules`, `.clinerules`, `*.mdc`, `*.instructions.md`, `*.prompt.md`,
  `*.md` under `.claude/`, `.cursor/`, `.windsurf/` or `.clinerules/`.

AI agent files are scanned for hidden text and injected instructions (`AI-*` rules).
Lockfiles, `*.min.js` and `*.d.ts` are skipped. Only these files are sent.

Files are skipped in two ways:

- `--exclude GLOB` (repeatable): only counted;
- reported: files beyond `--max-file-bytes` (1 MiB by default), binaries, symbolic links, and files
  reached through a linked directory (outside the scanned folder).

### Exact commits

With `--save` and `--commit`, the report records the `--exclude` globs and whether the scanned tree
is exactly that commit (clean git tree, `HEAD` is the commit). A report of a modified tree is marked
not exact, said on stderr, and the [diff-aware gate](architecture/ci.md#exact-snapshots) ignores it.

### Reuse of recent results

A pipeline often sends files that did not change since a recent scan: commit of documentation on
excluded files, pipeline started again, merge. The Controller server then reuses the matches of that
scan instead of running the rules and OpenGrep again. The answer, SARIF log, verdict and rights are
those of any scan, and `--save` still stores a report, on the new commit.

**Identical** means all of these:

- the same paths, languages and contents (one changed file scans everything again);
- the same active rules and OpenGrep rules;
- the same OpenGrep settings and executable;
- the same version of Security Review.

What is kept:

- the matches only, never the content of a file;
- in the memory of the Controller server process: at most 256 results and 32 MiB, for
  `SECREVIEW_SCAN_CACHE_TTL_SECONDS` (one day by default, `0` turns the reuse off);
- a restart empties it, and each replica has its own.

A scan that failed, or in which OpenGrep
[gave up rules](../review/analysis/opengrep.md#operational-security), is never reused. Nor is a
`scan_code` fragment. With [scan engines](architecture/scan-engine.md#files-already-scanned), a
result is reused while the engine that found it is active.

Only the scan is saved: the client still sends all the files and waits for its turn in the
[queue](architecture/ci.md#queue-of-the-code-scans).

Measured on 200 commits of each project, the scan time avoided was 8% (Gitea), 23% (Django) and
42% (Spring Boot).

### What a saved scan contains

A `scan-codebase` report holds:

- at most `SECREVIEW_MAX_FINDINGS_PER_REPORT` findings, the most severe first;
- in `scope`, the list of files not analyzed;
- the label of the token, as the device that saved it;
- the user of a personal `ci` token as author, else the username given with `--author`;
- the context given by `--repository`, `--branch` and `--commit`.

The **Report** page lists the files in a collapsible **Scanned files** section: language, lines and
number of leads of each scanned file, and the reason of each file not scanned. `get_security_report`
does not return this list.

With `--save --format sarif`, the SARIF log carries the ids of the stored findings. Without a
security policy, the blocking threshold is the findings to fix of the projects without a policy,
else `high`.

## Scan started by the agent

The agent calls `scan_codebase` with the project and the branch name, required for every scope
(`all`, `code` or `deps`).

- The MCP server relays its token (an OAuth access or a personal `mcp` token) to the Controller
  server, which issues the ticket.
- The delegation is turned on with `SECREVIEW_SCANCODE_DELEGATED` or the switch of the
  [**Activity**](../usage/activity.md) page, which covers `scan_code` and `scan_codebase`
  ([delegation](opengrep.md#delegation-of-fragment-scans)).
- The command scans the code and the dependencies, or only one with `scope` `code` or `deps`.
- `uvx` runs the [client served by the Controller server](architecture/ci.md#from-the-controller-server)
  without installing it, at the version of the MCP server (`X.Y.Z`).
- The ticket goes on the standard input, never on the command line.
- The agent adds `--commit` only when the working tree is clean (`git status --porcelain` prints
  nothing), else the scan is saved as not exact.

The Controller server saves a `scan-codebase` report, and a `dependency-scan` report with
`--with-deps`, which finds the manifests, lockfiles and SBOMs itself. `--format summary` only prints
the counts and the files and rules with the most matches, so the agent does not load every match in
its context.

### The scan ticket

- It is single-use and valid for `SECREVIEW_SCAN_TICKET_TTL_SECONDS` (600 seconds by default).
- It only reaches the code scan and the dependency scan of its project, **once each** (only the scan
  of `scope` when the agent asks for `code` or `deps`).
- It has the rights of the token that asked for it, read again at each use: only a user who may save
  reports on the project (`reports.write`) gets one.
- It passes through the context of the model, which copies it into the command: it is worth nothing
  once used or expired ([security](../reference/security.md#security-of-the-server-itself)).

### Related reports

The tool also returns a `review_group`: the id of the ticket, which is not a credential.

- The reports of the scans saved with the ticket carry it.
- The agent passes it to `save_security_report` for its own review.
- The **Report** page of each then shows the others under **Related reports** (for example the
  `scan-codebase`, `dependency-scan` and `codebase-review` of one review).
- A `review_group` declared by the agent is kept only when a ticket or a report of the same project
  has it. Otherwise the report is saved without it, with a warning.

## Rules and checklists of `codebase-review`

- **Rules**: applied through the scan. `security-review-ci scan-codebase` applies every active rule
  of the database (built-in and internal), and `scan_code` does the same file by file. Their matches
  are leads that the agent confirms or dismisses by reading the code.
- **Checklists**: embedded in the prompt: those of the `languages` given, then `api`, `config` and
  `cicd`, the `*` (every language) and `company` checklists. The other checklists are named, for the
  agent to fetch with `get_review_checklist` when they apply
  ([details](../review/checklists.md#checklists-in-review-prompts)).

The report lists the files read in `files_reviewed`. With the `review_group` of the scans, it also
lists the files with leads the agent did not read
([review coverage](../reference/prompts-tools.md#review-coverage)).

## Change scans

### Size threshold of `scan_code`

The threshold counts the lines of the whole file, not the changed ones: the model copies the file
into the call. `0` makes the agent always prefer `scan_changes`, else `scan_diff`. It is guidance
given to the agent: `scan_code` still scans a longer content, with a reminder in its answer. From
two files on, `scan_changes` is preferred whatever their size, because it follows the data between
them.

### Files of a change scan

`scan_changes` returns one command with a single-use ticket, which runs
`security-review-ci scan-codebase . --changed`.

- It takes the files changed since the merge base with the upstream of the branch (else the default
  branch of `origin`, else `HEAD`): committed, modified and new files.
- It reads the imports on the workstation and adds the nearest files that the changed ones import or
  that import them: two levels, at most 30 files and 300,000 characters, tests excluded.
- Those files only serve to follow the data. A lead of an unchanged file is reported only when the
  data goes through a changed one. The steps of the flow are printed under the lead.
- The result is never a snapshot of the repository for the gate.
- Imports are recognized by name in Python, TypeScript/JavaScript, Java, Kotlin, Go, C#, PHP, Ruby
  and Rust. A link they do not show (dependency injection by a string, reflection) or beyond the
  bounds is missed: the whole repository scan of the pipeline covers it.

### Scan of a diff

`scan_diff` takes the output of `git diff -W <base>` (`-W` shows whole functions). The server
rebuilds the new lines of each file, scans them like a fragment, and gives the line numbers of the
file. `added` tells whether a lead is on a line the change adds. At most 50 files and
`SECREVIEW_MAX_CONTENT_CHARS` characters.

### Workstations without the client: guidance only

The setting of workstations without `security-review-ci` guides the agents. It is not an access
control: the routes of the Controller server do not change. The pipelines still scan the whole
repository and follow the data between files.

## Dependency scan

### Ecosystem details

| Ecosystem | Best file |
|---|---|
| [Go](#go) | `go.mod` |
| [Rust](#rust-cratesio) | `Cargo.lock` |
| [.NET](#net-nuget) | `packages.lock.json` |
| [PHP](#php-packagist) | `composer.lock` |
| [Ruby](#ruby-rubygems) | `Gemfile.lock` |
| [Dart / Flutter](#dart-flutter-pub) | `pubspec.lock` |
| [Elixir / Erlang](#elixir-erlang-hex) | `mix.lock` |

In a `uv.lock`, the project itself and its workspace members (editable or virtual sources) are not
dependencies and are skipped. Any other `git`, `url`, `path`, `directory` or `editable` source
raises `DEP-003`.

#### Go

- Since Go 1.17, `go.mod` lists every module of the build (`// indirect` included) at its selected
  version: it is handled like a lockfile.
- `replace` directives are applied: a fork raises `DEP-003`, a local path `DEP-007`.
- Pseudo-versions (`v0.0.0-<date>-<commit>`) are compared by date.
- The standard library (`go` and `toolchain` directives) is not checked: use `govulncheck`.

#### Rust (crates.io)

- `Cargo.lock`: every crate of the build, transitive included; workspace members are skipped.
- A `git` source raises `DEP-003`, another registry `DEP-005`.
- `Cargo.toml` only holds ranges (`"1.0"` is `^1.0`): it is checked for hygiene (`*`, `git`,
  `path`, `registry`, `[patch]`, `workspace = true`).

#### .NET (NuGet)

- `packages.lock.json`: the packages of every target framework are checked.
- In a `*.csproj`, `Version="1.2.3"` is the version restored (lowest applicable) and is checked.
- Floating versions (`1.*`) raise `DEP-002`; versions managed in `Directory.Packages.props` or by an
  MSBuild property raise `DEP-009`.
- `nuget.config` is checked for HTTP sources (`DEP-004`) and for several sources without
  `packageSourceMapping` (`DEP-005`, dependency confusion).

#### PHP (Packagist)

- `composer.lock`: every package, `packages-dev` included (marked `dev`).
- A package locked on a branch (`dev-main`) raises `DEP-002`, a download over HTTP `DEP-004`.
- `composer.json` only holds constraints: it is checked for hygiene (`*`, `dev-*`, no upper bound,
  `vcs` / `path` / extra `composer` repositories, `secure-http: false`, install scripts).
- `php`, `ext-*` and `lib-*` are skipped.

#### Ruby (RubyGems)

- `Gemfile.lock`: every gem of the bundle, transitive included.
- A platform suffix (`-x86_64-linux`) is dropped from the version.
- Gems of a `GIT` section raise `DEP-003`, of a `PATH` section `DEP-007`.
- A source other than rubygems.org raises `DEP-005`, over HTTP `DEP-004`.
- The `Gemfile` is not read.

#### Dart / Flutter (Pub)

- `pubspec.lock`: every hosted package, transitive included (`direct dev` marked `dev`).
- SDK packages (`flutter`...) are skipped.
- A `git` package raises `DEP-003`, a `path` package `DEP-007`, a host other than pub.dev
  `DEP-005`.

#### Elixir / Erlang (Hex)

- `mix.lock`: every Hex package, transitive included.
- A repository other than `hexpm` raises `DEP-005`, a `git` dependency `DEP-003`, a `path`
  dependency `DEP-007`.

### CycloneDX SBOM

- Read in JSON (`bomFormat: "CycloneDX"`) or XML (CycloneDX namespace), nested components included.
- An XML SBOM with a `DOCTYPE` or `ENTITY` is refused.
- Each component is identified by its package URL (`purl`): `pkg:maven/...` (Maven), `pkg:npm/...`
  (npm), `pkg:pypi/...` (PyPI), `pkg:golang/...` (Go), `pkg:cargo/...` (crates.io),
  `pkg:nuget/...` (NuGet), `pkg:composer/...` (Packagist), `pkg:gem/...` (RubyGems), `pkg:pub/...`
  (Pub) and `pkg:hex/...` (Hex).
- An SBOM may mix these ecosystems. Other types (`pkg:swift`, `pkg:conan`...) and components without
  a `purl` are counted in a note and not checked.
- Versions are resolved: the SBOM is handled like a lockfile. A component of scope `excluded` is
  marked `dev`; a Maven `-SNAPSHOT` version raises `DEP-002`.

## Advisory database

### Withdrawn advisories

An advisory withdrawn by its publisher (`withdrawn` field of the OSV record, for example an issue
that turned out not to be a vulnerability) is not imported. An import deletes it when a previous one
stored it: the counter `withdrawn` of the result gives how many. The automatic update does the same.

### Automatic OSV download

The MCP server never connects outside: only the Controller server downloads.

- A change made on the **OSV database** page applies within 15 minutes, without a restart, and is
  recorded in the [audit log](audit-log.md) (`osv_download.changed`).
- The download switch and interval are locked while `SECREVIEW_OSV_AUTO_UPDATE` or
  `SECREVIEW_OSV_UPDATE_INTERVAL_HOURS` is set.
- The due time depends on the age of the database (last import, manual or automatic). A restart or a
  second replica does not download again before the end of the interval
  (`SECREVIEW_OSV_UPDATE_INTERVAL_HOURS`, 24 by default). An empty or too old database is updated at
  start-up.
- A failed ecosystem (network, size, invalid archive) does not prevent the others. It is logged and
  retried one hour later.
- One update runs at a time, in the background. The history covers scheduled, CLI and web updates.

**Ecosystems.** `SECREVIEW_OSV_ECOSYSTEMS` (`PyPI,npm,Maven,Go,crates.io,NuGet` by default) limits
the exports; `Packagist`, `RubyGems`, `Pub` and `Hex` can be added. While it is not set, an
administrator ticks them in **Downloaded ecosystems** on the **OSV database** page, applied at the
next update.

**Mirror.** `SECREVIEW_OSV_URL` replaces the source (Nexus, Artifactory, internal bucket…) if it
serves `<URL>/<ecosystem>/all.zip` over HTTPS. Plain HTTP, credentials in the URL and redirects to
anything other than HTTPS are refused.

**Disk.** Each archive is bounded by `SECREVIEW_OSV_MAX_DOWNLOAD_MB` (1024 MiB), written to a
temporary folder then deleted. The Controller server downloads at most a few hundred MiB a day (the
npm export is the largest): plan that space in its temporary folder (`/tmp`).

### Exploitation data (KEV and EPSS)

Turned on with the switch of the **OSV database** page, or with `SECREVIEW_EXPLOIT_DATA_ENABLED=true`
(which locks the switch), each OSV update (scheduled, CLI or web) also downloads:

- the **KEV** catalog of the CISA (vulnerabilities known to be exploited), from `SECREVIEW_EXPLOIT_KEV_URL`;
- the **EPSS** scores of FIRST (probability of exploitation), from `SECREVIEW_EXPLOIT_EPSS_URL`.

Same rules as the OSV download: HTTPS only, outgoing proxy, `SECREVIEW_OSV_CAFILE`; 50 MiB at most per
file. Nothing about your projects is sent. The history of the updates shows both sources; one that
fails keeps its previous data. Once turned off, the data already downloaded stays shown, without updates. Only the scores of the CVEs of the OSV database are kept.

Without Internet access, download the files elsewhere, then, after the import of the OSV advisories:

```bash
security-review-controller advisories import-exploits \
  --kev known_exploited_vulnerabilities.json --epss epss_scores-current.csv.gz
```

An advisory without a CVE has neither. This data changes neither the severity of a finding nor the gate.

### Outgoing proxy and hosts without proxy

The download goes through the outgoing proxy of the Controller server:

- `HTTPS_PROXY` (else `HTTP_PROXY`; lowercase names accepted), as
  `http://[user:password@]host:port` (`host:port` means `http://host:port`), with a `CONNECT` tunnel
  to the HTTPS site;
- except to the hosts of `NO_PROXY`;
- without these variables, the connection is direct.

The same proxy serves the [OIDC login](oidc.md). If the proxy inspects TLS, give its CA with
`SECREVIEW_OSV_CAFILE` (it then replaces the system CAs).

An administrator can also set the proxy in **Outgoing proxy of the Controller server** on the
[**General**](../usage/index.md#pages) page. `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, when set,
take precedence over the page. The values apply to the next download.

Matching of `NO_PROXY`:

- An IP entry only applies to a URL whose host **is** that address (`https://10.0.0.5/...`): a host
  name is never resolved. To bypass the proxy for a server reached by its name, give its domain.
- A port (`10.0.0.5:8443`) is ignored.
- A CIDR range (`10.0.0.0/8`) matches no host in `NO_PROXY`, and the **General** page refuses it.
- The loopback (`localhost`, `127.0.0.0/8`, `::1`) is always reached directly.

## Dependency scan started by the agent

`scan-deps .` finds the manifests, lockfiles and SBOMs itself (`git ls-files`, `--exclude GLOB` to
skip some) and sends them as they are. The agent does not read them, and a large lockfile is not
limited by the size of a tool call, as with `scan_dependencies`. Files keep their path in the
repository (`web/package-lock.json`), so the manifests of a monorepo give distinct findings.

Without this tool (stdio, delegation of `scan_code` off), the agent falls back on
`security-review-ci scan-deps` with a personal `ci` token, then on `scan_dependencies` file by file.

## Saved dependency scan

- The user of a personal `ci` token is the author, else `--author` stores the username of the
  developer ([author of a report](../reference/prompts-tools.md#author-of-a-report)).
- `--repository`, `--branch` and `--commit` give the context; the label of the token is the device.
- `--save` without any branch fails.
- The **Report** page lists the files in a collapsible **Scanned files** section: ecosystem, number
  of components and findings, and the files whose check could not run. `get_security_report` does
  not return this list.
- Each file is limited to `SECREVIEW_MAX_DEPENDENCY_CHARS` of the Controller server, the request to
  `SECREVIEW_MAX_SCAN_REQUEST_MB`. Symbolic links are not read.

For the diff-aware gate:

- a saved report keeps the resolved version of every component
  (`SECREVIEW_MAX_DEPENDENCY_INVENTORY`);
- the gate blocks only on the advisories the change brings (added dependency, new version),
  comparing the saved scans of both commits;
- `--skip-if-saved` does not scan again a commit already saved on the branch;
- `--with-base` first saves the scan the gate compares with
  ([when it is missing](architecture/ci.md#first-run-and-missing-base)).

## How results are built

- Advisories that share an alias, such as a GHSA and its CVE, are merged.
- One release often fixes many advisories of a package: the report summary counts vulnerable
  components and their advisories apart, and the web interface groups the advisories of one
  component (**Report** and **Findings** pages, open findings of a **Project**).
- Each component is marked `dev` or not. In `pyproject.toml`, the extras named after development
  (`dev`, `test`, `docs`, `lint`...) and the `[dependency-groups]` are `dev`. The other extras
  (`postgres`...) are installed in production and stay runtime dependencies.
- For an SBOM that mixes ecosystems, the check is `performed` as soon as one of them has advisories;
  a note names the ecosystems that could not be checked.
