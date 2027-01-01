# Dependency analysis

Security Review finds the known vulnerabilities of your dependencies, and risky declarations
(unpinned versions, unusual sources). Versions are compared with an advisory database stored in the
Controller server.

## Supported files

`requirements*.txt`, `pyproject.toml` (PEP 621/735, Poetry), `poetry.lock`, `Pipfile.lock`,
`uv.lock`, `package.json`, `package-lock.json` / `npm-shrinkwrap.json`, `yarn.lock` (v1 and
berry), `pnpm-lock.yaml` (v5, v6 and v9), `pom.xml`, `build.gradle(.kts)`, `go.mod`, `Cargo.lock`, `Cargo.toml`,
`packages.lock.json`, `*.csproj` / `*.fsproj` / `*.vbproj`, `Directory.Packages.props`,
`Directory.Build.props`, `packages.config`, `nuget.config`, `composer.lock`, `composer.json`,
`Gemfile.lock`, `pubspec.lock`, `mix.lock`, CycloneDX SBOMs (`bom.json`,
`bom.xml`, `sbom.json`, `*.cdx.json`, `*.cdx.xml`...).

Scan the lockfile when there is one: it gives the versions really installed.

| Ecosystem | Best file to scan |
|---|---|
| Go | `go.mod` (lists every module of the build since Go 1.17) |
| Rust (crates.io) | `Cargo.lock` |
| .NET (NuGet) | `packages.lock.json` (enable `<RestorePackagesWithLockFile>true</RestorePackagesWithLockFile>`) |
| PHP (Packagist) | `composer.lock` |
| Ruby (RubyGems) | `Gemfile.lock` |
| Dart / Flutter (Pub) | `pubspec.lock` |
| Elixir / Erlang (Hex) | `mix.lock` |

The Go standard library is not checked: scan the binary with `govulncheck`. What is read and
reported for each ecosystem: [ecosystem details](../../advanced/scans.md#ecosystem-details).

### CycloneDX SBOM (transitive dependencies)

`pom.xml` and `build.gradle` only list the direct dependencies. The transitive ones, often the
vulnerable ones, are not checked (a note says so in the result). Generate a CycloneDX SBOM in the
pipeline and scan it:

```bash
# Maven: writes target/bom.json and target/bom.xml
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
security-review-ci scan-deps target/bom.json --project my-project --require-database
```

With Gradle, the `cyclonedxBom` task of the `org.cyclonedx.bom` plugin produces the same file.
For npm, use `npm sbom --sbom-format cyclonedx`. JSON and XML are both read:
[how an SBOM is read](../../advanced/scans.md#cyclonedx-sbom).

## Offline vulnerability database (OSV format)

The MCP server calls no external service: it reads an OSV advisory database. Fill it in one of two
ways:

- **manual import**, without any network access;
- **daily update by the Controller server**, if it can reach the Internet, directly or through a
  proxy.

### Manual import

1. On a connected machine, download the osv.dev exports
   (`https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip`, same for `npm`, `Maven`,
   `Go`, `crates.io`, `NuGet`, `Packagist`, `RubyGems`, `Pub` and `Hex`).
2. Transfer them.
3. Import them (CLI only, can be run again):

```bash
security-review-controller advisories import PyPI.zip      # .json, folder or .zip
security-review-controller advisories import npm.zip
security-review-controller advisories import Maven.zip --ecosystem Maven   # optional filter
security-review-controller advisories status
```

[Withdrawn advisories](../../advanced/scans.md#withdrawn-advisories) are not imported.

### Automatic update by the Controller server

It is **disabled by default**. Once on, `security-review-controller serve` downloads and imports
the exports, then again every 24 hours.

Turn it on on the **OSV database** page, with the switch **Download the OSV advisories
automatically** and its **Interval (hours)**. Or use variables, which take precedence over the page:

```bash
SECREVIEW_OSV_AUTO_UPDATE=true
# Optional: outgoing HTTP proxy of the Controller server (credentials accepted, never logged)
HTTPS_PROXY=http://user:password@proxy.example.com:3128
```

The same page shows the state of the database, the history, and an **Update** button (available
while the download is on).

Behind a proxy, a mirror or with other ecosystems:
[OSV download in detail](../../advanced/scans.md#automatic-osv-download). It can also tell
[which vulnerabilities are exploited](../../usage/vulnerabilities.md#which-ones-to-fix-first).

To update on demand, or from a `CronJob`:

```bash
security-review-controller advisories update                  # ecosystems of SECREVIEW_OSV_ECOSYSTEMS
security-review-controller advisories update --ecosystem npm  # repeatable option
# exit code: 0 = all imported, 2 = at least one ecosystem failed or invalid setting
```

#### Hosts without proxy

`NO_PROXY` (or the list of the **General** page) gives, comma separated, the destinations reached
**without** the proxy:

| Entry | Example | Effect |
|---|---|---|
| Domain | `corp.example` or `.corp.example` | The domain and all its subdomains (`sso.corp.example`) |
| Subdomain wildcard | `*.corp.example` | Same as `.corp.example` |
| IP address | `10.0.0.5`, `[fd00::5]` | This address (a port is ignored) |
| Everything | `*` | No connection goes through the proxy |

```bash
NO_PROXY=.corp.example,10.0.0.5
```

Address ranges (`10.0.0.0/8`) are not supported. Matching rules and the proxy settings of the web
interface: [outgoing proxy](../../advanced/scans.md#outgoing-proxy-and-hosts-without-proxy).

## Scan started by the agent

During a `dependency-review`, an agent that can run shell commands calls
[`scan_codebase`](scan-codebase.md#scan-started-by-the-agent-scan_codebase) with `scope` `deps`,
and runs the command it returns at the root of the repository:

```bash
echo 'secreview_scan_…' | uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
    security-review-ci@X.Y.Z scan-deps . --url https://secreview.example.com \
    --project my-project --save --token-stdin
```

You install nothing (only `uv` is needed) and create no `ci` token: a single-use ticket goes on the
standard input. Without this tool, the agent falls back on
[other ways](../../advanced/scans.md#dependency-scan-started-by-the-agent).

## Scan in a pipeline (`security-review-ci scan-deps`)

!!! tip "Do you also scan the code?"
    Use [`scan-codebase --with-deps`](scan-codebase.md#code-and-dependencies-in-one-command): one
    command scans both. `scan-deps` is for the dependencies alone, or a generated SBOM.

The [pipeline client](../../advanced/architecture/ci.md) sends the dependency files to the
Controller server, which checks them and, with `--save`, stores a `dependency-scan` report. The
pipeline only needs a [`ci` token](../../advanced/architecture/ci.md#ci-token-and-visible-projects)
(or `admin`) of the project:

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=...   # ci token restricted to my-project
security-review-ci scan-deps package-lock.json requirements.txt \
    --require-database --project my-project --save
# exit code: 0 = ok, 1 = blocked, 2 = error
```

- `--require-database` refuses the scan (code `2`, nothing stored) when the vulnerability check
  cannot run for a file.
- The exit code judges every dependency sent, including a new advisory on a dependency nobody
  touched. In a pull request pipeline, let the
  [diff-aware New Code gate](../../advanced/architecture/ci.md#dependencies-in-the-new-code-gate)
  decide (`|| [ $? -eq 1 ]`): it blocks only on what the change brings.
- `--save` needs a branch: `--branch`, else the CI/CD variables, else git
  ([branch of the report](../../advanced/architecture/ci.md#branch-of-the-report)).

Author, limits and content of the report:
[saved dependency scan](../../advanced/scans.md#saved-dependency-scan).

A scan is a snapshot. For vulnerabilities published later, open the
[**Vulnerabilities**](../../usage/vulnerabilities.md) page: it compares the last saved scan of each
project with the current database.

## Scan from a workstation (commit hook)

Step-by-step setup: [Commit hooks](../../advanced/commit-hooks.md).

1. Create a [personal `ci` token](../../usage/tokens.md#personal-mcp-and-ci-tokens) in **My
   account**. It reaches the projects you may read, and saves only on those where you have
   `reports.write`.
2. Install the client with uv, no Python needed
   ([Installation](../../advanced/architecture/ci.md#installation)):

```bash
uv tool install security-review-ci
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=<personal ci token>
security-review-ci scan-deps uv.lock web/package-lock.json --project my-project --require-database
# exit code: 0 = ok, 1 = blocked, 2 = error (Controller server unreachable, token refused...)
```

The files are sent exactly as they are on disk.

To run it on each commit that changes a manifest or a lockfile, add a hook
([prek](https://prek.j178.dev) or [pre-commit](https://pre-commit.com)):

```yaml
repos:
  - repo: local
    hooks:
      - id: scan-deps
        name: dependency scan
        entry: security-review-ci scan-deps --skip-unconfigured --require-database --project my-project
        language: python
        additional_dependencies: ["security-review-ci==X.Y.Z"] # version of your Controller server
        files: (^|/)(uv\.lock|requirements[^/]*\.txt|pyproject\.toml|package(-lock)?\.json)$
```

- With `language: python`, the hook installs the client itself. prek also downloads Python;
  pre-commit needs one.
- With the client already installed (`uv tool install`), use `language: system`.
- `--skip-unconfigured` lets the commit through, with a warning, when `SECREVIEW_CONTROLLER_URL` is
  not set (contributors without a Controller server).
- The two variables are read from the environment only, never from the `.env` file.

## Reading the result

The `vulnerability_check` field says whether the check took place:

| Value | Meaning |
|---|---|
| `performed` | The versions were compared with the database |
| `skipped_no_advisory_database` | No database imported |
| `skipped_no_advisories_for_ecosystem` | No advisory for this ecosystem |

!!! danger "Empty list ≠ safe dependencies"
    In the last two cases, **an empty list does not mean that the dependencies are safe**.
    `--require-database` makes the pipeline fail in that case.

- A database older than 30 days is reported.
- A severity missing from the advisory counts as `medium` (`severity_known: false`).
- Range versions (`>=2`) cannot be checked: analyze the lockfile.
- Hygiene rules `DEP-001` to `DEP-009` report unpinned versions, URL / VCS sources, HTTP, extra
  index, `--trusted-host`, etc.
- Each advisory is one finding, titled with the component and the issue
  (`pillow 12.3.0: Heap buffer overflow in ImagingJpegDecode`).

Grouping of advisories, `dev` components and mixed SBOMs:
[how results are built](../../advanced/scans.md#how-results-are-built).
