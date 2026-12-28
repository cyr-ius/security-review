# OpenGrep engine

The Controller server runs OpenGrep as a second static-analysis engine during a
whole-codebase scan (`security-review-ci scan-codebase`). The built-in scanner remains enabled and
unchanged. On the MCP server, fragment scans (`scan_code`) only use OpenGrep when they are
[delegated to the Controller server](#fragment-scans-scan_code).

The OpenGrep rules are stored in the database, like the internal rules: every replica of the
Controller server sees the same rules, and none is lost when a container restarts. OpenGrep only
reads files, so each process that runs it (the Controller server, a
[scan engine](../../advanced/architecture/scan-engine.md#rules)) copies the rules into its own
working directory, `SECREVIEW_OPENGREP_RULES_DIR`, and updates that copy before a scan when a
rule changed. The directory is a cache: it needs no persistent or shared volume.

## Fragment scans (`scan_code`)

By default, the `scan_code` tool scans the fragment it receives with the rules of the MCP server
only, and starts no external process. With the delegation turned on, it sends the
fragment to `POST /api/v1/scan/content` of the Controller server with the token of the agent: the
Controller server applies its rules, then its OpenGrep rules when the engine is enabled, and stores
nothing. The answer tells the engines that ran (`engines`: `rules`, `opengrep`). While the
delegation is off, the Controller server answers `404` on this route: an `mcp` token cannot
make it run OpenGrep for a feature that is not in use.

The Controller server decides, and stores its choice in the database where the MCP server reads
it at each call. `SECREVIEW_SCANCODE_DELEGATED`, set on the Controller server, gives `true` (to its
public URL), the root URL of the Controller server as seen by the MCP server (for example
`http://controller:8080` inside Compose: the fragments then stay on the internal network), or
`false`. Without the variable, an administrator can turn on the delegation in the web interface: on the
**Activity** page, the **The MCP server delegates code analysis to the Controller server** switch (section **Delegation of code scans**) sends the fragments to the public address set
on the **General** page, under **Controller server address** (the MCP server must reach it). The
same switch gives
[`scan_codebase`](scan-codebase.md#scan-started-by-the-agent-scan_codebase) its scan
ticket: while it is off, that tool is refused. It is off by default, needs a known address, applies at the next `scan_code` call, and is turned off when the address
changes (turn it on again for the new address: the tokens never follow a changed address). Each
change is recorded in the audit log (`mcp_scan_delegation.changed`). When the variable is set, the
switch is locked.

- The token of the agent is relayed as is: besides this route, an `mcp` token only reaches the
  scan ticket and the [test of a proposed rule](#test-of-a-proposed-rule), not the rest of the
  REST API.
- Without a caller token (stdio, open server), or when the Controller server does not answer
  (unreachable, busy OpenGrep, `SECREVIEW_MCP_SCAN_TIMEOUT_SECONDS` exceeded), `scan_code` scans with
  the rules of the MCP server and gives the reason in `controller_error`. A busy OpenGrep (`503`
  with `Retry-After`) is first retried: `SECREVIEW_MCP_SCAN_BUSY_RETRIES` times (2 by default),
  `SECREVIEW_MCP_SCAN_BUSY_WAIT_SECONDS` apart (3 s), as a fragment scan frees its slot within
  seconds; agents that call `scan_code` several times at once then get the OpenGrep rules too.
- The call goes to the configured URL only, without proxy nor redirect, with a bounded answer; use an
  `https://` URL when the Controller server is not on the same private network.
- The fragments have their own OpenGrep slots (`SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`):
  agents that call `scan_code` many times never make the codebase scans of the pipelines wait.
  The two pools add up: size the host for
  (`SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` + `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`)
  scans at once: a codebase scan with `SECREVIEW_OPENGREP_JOBS` cores and
  `SECREVIEW_OPENGREP_MAX_MEMORY_MB` MiB, a fragment (one small file) with one core and
  `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` MiB (keep a memory limit). By default:
  2 GiB + 4 × 512 MiB = 4 GiB.

## Docker image

The [Docker image](../../advanced/deployment/docker.md#published-images) ships a pinned OpenGrep
release (2.2.0) in `/usr/local/bin/opengrep`, checked against its SHA-256 digest at build time: a
single static executable, read-only for the service user. It is **disabled by default**, to keep
the memory of the Controller server low: set `SECREVIEW_OPENGREP_ENABLED=true` on the Controller
server (and on the [scan engines](../../advanced/architecture/scan-engine.md)) to run it. The
[default rules](#default-rules) are installed and kept up to date at each start, enabled or not.
With an installation from the PyPI package, install OpenGrep yourself, set
`SECREVIEW_OPENGREP_ENABLED=true` and set `SECREVIEW_OPENGREP_BINARY` if it is not in
`/usr/local/bin`.

## Configuration

The engine is disabled by default; set `SECREVIEW_OPENGREP_ENABLED=true` to turn it on. Once enabled, it only runs once at least one YAML rule is installed:
without any rule, `scan-codebase` runs the built-in scanner only. Environment variables of the Controller server:

| Variable | Default | Description |
| --- | --- | --- |
| `SECREVIEW_OPENGREP_ENABLED` | `false` | Enable OpenGrep for whole-codebase scans |
| `SECREVIEW_OPENGREP_BINARY` | `/usr/local/bin/opengrep` | OpenGrep executable |
| `SECREVIEW_OPENGREP_RULES_DIR` | `/var/lib/secreview/rules/opengrep` | Working directory where the Controller server and the scan engines copy the OpenGrep rules of the database for OpenGrep (a cache: an `emptyDir` is enough, never shared between replicas); the rule files left there by a previous version are imported once into the database |
| `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` | `600` | Maximum duration of one OpenGrep scan |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` | `1` | OpenGrep scans running at the same time in one Controller server process; a scan beyond is refused with `503` and `Retry-After` |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS` | `4` | Fragments of [`scan_code`](#fragment-scans-scan_code) scanned with OpenGrep at the same time, in their own slots so that the agents never take those of the codebase scans (`503` beyond: the MCP server scans with its rules); `0`: fragments are scanned with the rules only |
| `SECREVIEW_OPENGREP_JOBS` | `2` | Cores used by one OpenGrep scan (`--jobs`) |
| `SECREVIEW_OPENGREP_MAX_MEMORY_MB` | `2048` | Memory in MiB of one OpenGrep scan (`--max-memory`, `0`: no limit) |
| `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` | `512` | Memory in MiB of one [`scan_code`](#fragment-scans-scan_code) fragment, scanned on a single core (`--max-memory`, `0`: no limit) |
| `SECREVIEW_OPENGREP_TAINT_INTRAFILE` | `true` | Follow the data flow through the functions of a same file (`--taint-intrafile`, about 10 to 30 % longer); `false` for an older OpenGrep executable that lacks the option |
| `SECREVIEW_OPENGREP_INTERFILE` | `true` | Follow the data flow from one file to another in a codebase scan (`--enable-interfile`, OpenGrep 2.0 or later), see [cross-file analysis](#cross-file-analysis) |
| `SECREVIEW_OPENGREP_INTERFILE_DEPTH` | `3` | Longest chain of calls followed from one file to another (`--interfile-depth`, 1 to 10); it also bounds the `taint_interfile_depth` of every rule |
| `SECREVIEW_OPENGREP_INTERFILE_TIMEOUT_SECONDS` | `300` | Maximum duration of the cross-file analysis of one rule (`--interfile-timeout`), within `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` |

The [default rules](#default-rules) are installed in the database at start-up, or by
`security-review-controller opengrep install`; add your own rules on the
[**OpenGrep rules** tab](#managing-rules-from-the-web-interface). Rules are never downloaded.
`SECREVIEW_OPENGREP_RULES_DIR` only holds the copy written for OpenGrep: a file put there by hand
is not read.

When enabled, the controller writes the source files already received from the CI client into a
private temporary directory, invokes OpenGrep without a shell, parses its JSON output, and removes
the workspace. Findings are normalized into the existing report format and are included in the
same report and SARIF export as built-in findings. OpenGrep rule IDs are prefixed with
`OPENGREP:` (`OPENGREP:secreview.python.taint-sql`). OpenGrep skips the paths of its default
ignore list (test directories such as `tests/`, `node_modules/`...).

A weakness is reported once. A built-in rule match on the same line as an OpenGrep match, with
the same CWE, is dropped: OpenGrep, which follows the data flow, is the more precise of the two
(`PY-005` disappears behind `OPENGREP:secreview.python.taint-sql`). Close CWEs count as the same:
CWE-94 and CWE-95 (code injection), CWE-326, CWE-327 and CWE-328 (weak cryptography). A rule
match with another CWE stays, as do all the rule matches when OpenGrep does not run. The
OpenGrep match takes the severity of the rule it replaces when it is higher, so that the gate
blocks as before. The
OpenGrep matches of a file are kept first, so that the built-in rules never push them out of
the 200 matches kept per file.

### Cross-file analysis

A codebase scan (`scan_codebase`, `scan-codebase`) follows a value from one file to another: a
request parameter read in a route, passed to a service, then used in a query of the data access
layer. The match is reported on the dangerous call, in the file where it is. A
[`scan_code` fragment](#fragment-scans-scan_code) and the scan of a file saved in the IDE hold one
file: they never use it. The [scan of a change](scan-codebase.md#scan-of-a-change-scan_changes-scan_diff)
(`scan_changes`, `scan-codebase --changed`) uses it on the changed files and the files around them.

Only the taint rules whose options set `taint_interfile: true` are concerned: every default taint
rule does. Add the option to your own rules to include them:

```yaml
    mode: taint
    options:
      taint_interfile: true
```

The cross-file analysis is enabled by default (`SECREVIEW_OPENGREP_INTERFILE`). Except on a very large
project, where OpenGrep [gives up rules for lack of
memory](../../advanced/architecture/scan-engine.md#how-long-a-scan-takes-and-how-much-memory), what it
cannot cover is scanned without it:

- a file that OpenGrep leaves out of its interfile graph (a TypeScript project of its own, for
  example) gets no interfile taint rule: a second pass without the cross-file analysis covers it,
  and the matches of both passes are merged;
- when the scan with the cross-file analysis fails (time limit, error, an OpenGrep older than 2.0
  that lacks the option), the scan runs again without it and the Controller server logs a warning.

With the second pass or the new scan, a scan may take up to twice
`SECREVIEW_OPENGREP_TIMEOUT_SECONDS`.

It costs time and memory: measured on the code of Security Review (450 files), a scan took 55 s
and 620 MiB instead of 14 s and 290 MiB. Raise `SECREVIEW_OPENGREP_MAX_MEMORY_MB` and
`SECREVIEW_OPENGREP_TIMEOUT_SECONDS` if needed, or set `SECREVIEW_OPENGREP_INTERFILE=false`. When
the analysis of a rule stops at its depth or time limit, its matches are kept, a longer flow may
be missed, and the Controller server logs the number of rules concerned. Results on open-source
projects: [detection benchmark](../../reference/detection-benchmark.md#cross-file-analysis).

## Default rules

Security Review ships 297 OpenGrep rules written for the project (Apache-2.0 license, like the
rest of the code): the community packs are not redistributed, because their licenses
(Semgrep Rules License, or LGPL with the Commons Clause for the `opengrep-rules` fork) forbid
their use in a product like this one. They complement the [built-in rules](../rules.md) with
what a line-by-line pattern cannot see:

- **taint analysis**: a value read from the request (Flask, Django, FastAPI, aiohttp, Tornado,
  Bottle, Pyramid, Azure Functions, Spring, servlets, Express, NestJS, Koa, Hono, ASP.NET Core
  controllers and Minimal APIs, PHP superglobals, Laravel, Symfony, Rails, `net/http`,
  Gin, Echo, Fiber, Ktor), including the parameters a framework fills in for the handler (Flask
  `<name>` segments, Django URL parameters, FastAPI query parameters and Pydantic models declared
  in the file or named like a request schema, such as `ItemCreate` or `UserIn`, Spring
  parameters without annotation), a socket, a websocket, an AWS Lambda event or an Android intent is followed through variables,
  string building, builders and collections (`StringBuilder.append`, `strings.Builder`,
  `list.add`, `push`, `<<`...) until it reaches a dangerous call (SQL, command, file path, outgoing URL,
  redirect, template, HTML, deserialization). A sanitizer on the way stops it: a
  number (`int()`), a file name (`secure_filename`, `path.basename`), an escape for the sink
  (`html.EscapeString`, `shlex.quote`, an SQL identifier quoted by the driver, a value encoded
  in a URL whose host is fixed), and for a Python log a boolean or numeric field
  (`body.enabled`), the field names of a Pydantic model (`sorted(body.model_dump())`), a status or
  severity (`body.status`) or a path parameter with a type other than `str`
  (`Annotated[ProjectName, Path()]`). A check
  in an `if` (`url.startswith("/")`, `Url.IsLocalUrl`)
  is not seen as one: the value stays reported. Local data (command line
  arguments, standard input, environment variables) is not a source: a command line tool that
  acts on what its own user asks crosses no trust boundary. Nor is a value read back from the
  database, a file or a cache: a value stored by a request and used by a later one (second-order
  injection) is not followed, and is left to the review. The value is followed within a
  file, across its functions (`SECREVIEW_OPENGREP_TAINT_INTRAFILE`), and, in a codebase scan,
  from one file to another ([cross-file analysis](#cross-file-analysis), enabled by default)
  ([detection benchmark](../../reference/detection-benchmark.md));
- **structure**: an option that is missing (an XML factory without
  `disallow-doctype-decl`, an archive extracted without a filter, an HTTP server without timeouts,
  a Dockerfile without `USER`) or a combination of arguments (CORS with any origin *and*
  credentials);
- **error handling** (OWASP A10:2025, mishandling of exceptional conditions): a function named
  like a security check (`has_permission`, `verifyToken`, `isAllowed`...) that answers yes in its
  error branch, a verification whose error is dropped while the code goes on, and the message or the
  stack of an unexpected error sent to the client. These rules rely on names: a check with
  another name is left to the review (checklist item `GEN-03`).

| Language (directory) | Rules | Main checks |
| --- | --- | --- |
| Python (`python`) | 42 | Taint: SQL, NoSQL, command, argument injection, unsafe reflection, view/template selection, `eval`, SSRF, path, redirect, template, HTML (Flask, Django and FastAPI responses), XPath, LDAP, session (trust boundary), deserialization, mass assignment, regular expression (ReDoS), `str.format` template, log (message or `%s` argument; `%r` is safe), Host header in e-mails (password reset links), mail headers; TLS, YAML, JWT, debug, CORS, archives, hashes, cookies, XXE, `random` for secrets, TLS 1.0/1.1, `requests` without timeout, `csrf_exempt`, secrets compared with `==`, FastAPI `SessionMiddleware` without `https_only`; security check that fails open on an error, ignored error of a security check, details of an unexpected error in the response |
| Java, Spring (`java`) | 43 | Taint: SQL/JPQL, command, argument injection, unsafe reflection, view/template selection, `ScriptEngine`/Groovy, path, SSRF, redirect, XSS, XPath, session (trust boundary), SpEL/OGNL, Velocity/FreeMarker, JNDI/LDAP, MongoDB queries, regular expression (ReDoS), response header (CRLF), log, Host header in e-mails (password reset links), mail headers; entity bound from the request and saved (mass assignment), deserialization, XXE (DOM, SAX, StAX), CSRF, trust-all TLS, host name, ciphers, hashes, cookies, Jackson, SnakeYAML, zip slip, `Random` for secrets, unverified JWT, TLS 1.0/1.1, `XMLDecoder`, XStream, CORS with any origin and credentials, secrets compared with `equals`; security check that fails open on an error, ignored error of a security check |
| JavaScript, TypeScript, Angular (`javascript`) | 35 | Taint: SQL, NoSQL, command, argument injection, unsafe reflection, view/template selection, deserialization, mass assignment, `eval`/`vm`, path, SSRF, redirect, XSS, RegExp, templates, prototype pollution, XPath, LDAP, log, DOM XSS from the URL or the route, Host header in e-mails (password reset links); `message` data read without checking its origin, `bypassSecurityTrust*`, TLS, CORS, JWT, cookies, crypto, XXE (`noent`), `Math.random` for secrets, `postMessage` to any origin, zip slip; security check that fails open on an error, ignored error of a security check, details of an unexpected error in the response |
| Go (`go`) | 26 | Taint: SQL, command, argument injection, unsafe reflection, path, SSRF, redirect, XSS, templates, LDAP, MongoDB, standard `log`, Host header in e-mails (password reset links); `InsecureSkipVerify`, zip slip, server timeouts, crypto, `math/rand` for secrets, unverified JWT, cookies, TLS 1.0/1.1, HTTP client without timeout, secrets compared with `==`; security check that fails open on an error, ignored error of a security check, details of an unexpected error in the response |
| C#, ASP.NET Core (`csharp`) | 34 | Taint: SQL (ADO.NET, EF Core, Dapper), process, Dynamic LINQ, argument injection, unsafe reflection, view/template selection, path, SSRF, redirect, XSS, XPath, LDAP, MongoDB, Roslyn scripts, templates (Razor, Scriban, DotLiquid), regular expression without a timeout (ReDoS), `ILogger` log, Host header in e-mails (password reset links); deserializers, certificate validation, JWT, crypto, DTD, HTML encoding, CORS, zip slip, `System.Random` for secrets, cookies, TLS 1.0/1.1, antiforgery disabled, secrets compared with `==`, entity bound from the request and saved or `TryUpdateModelAsync` without properties (overposting); security check that fails open on an error, ignored error of a security check |
| PHP: plain PHP, Laravel, Symfony (`php`) | 25 | Taint: SQL (mysqli, PDO, Laravel raw queries), MongoDB filters, command, argument injection, unsafe reflection, templates (Twig, Smarty, Blade), file inclusion, path, file upload under the client's name, XPath, LDAP, regular expression (ReDoS), log, mass assignment, SSRF (cURL, Guzzle, Laravel HTTP), XSS (`echo`), redirect, `unserialize`, response header injection, Host header in e-mails (password reset links), mail headers; security check that fails open on an error, ignored error of a security check, details of an unexpected error in the response |
| Ruby, Rails (`ruby`) | 21 | Taint: SQL fragments of Active Record, shell command, argument injection, unsafe reflection, templates (ERB, Haml, `render inline:`), view selection, XPath, LDAP, regular expression (ReDoS), log, mass assignment (`permit!`), `eval`/`send`/`constantize`, path and `send_file`, SSRF, `html_safe`/`raw`, redirect, `Marshal`/`YAML.unsafe_load`, Host header in e-mails (password reset links); hash conditions, route helpers and records found in the database are not tainted; zip slip; security check that fails open on an error, ignored error of a security check, details of an unexpected error in the response |
| Kotlin: Spring, Ktor, Android (`kotlin`) | 26 | Taint: SQL (JDBC, JdbcTemplate, JPA, Exposed, SQLite), MongoDB queries, command, script engines, SpEL/OGNL, Velocity/FreeMarker, JNDI/LDAP, XPath, session (trust boundary), Host header in e-mails, mail headers, Android intent redirection, argument injection, unsafe reflection, view/template selection, path, SSRF (RestTemplate, WebClient, OkHttp, Ktor client), redirect, XSS (Ktor, servlets, WebView), `ObjectInputStream`, regular expression (ReDoS), log; intent extras and URI parameters of an Android component are sources; entity bound from the request and saved (mass assignment), zip slip; security check that fails open on an error, ignored error of a security check |
| Rust (`rust`) | 16 | Taint: SQL (sqlx, diesel, drivers), command, argument injection, path, SSRF, redirect, HTML, templates (tera, handlebars, minijinja) from axum and actix-web extractors; SQL built with `format!`, shell, TLS, crypto, JWT, CORS, cookies, HTML |
| TypeScript: NestJS, Prisma, TypeORM (`typescript`) | 5 | `$queryRawUnsafe`/`$executeRawUnsafe` with a built string, TypeORM `query`/`where`/`orderBy` built with a template literal or `+`, `ValidationPipe` without `whitelist: true`, dynamic `eval`/`Function`, JWT `none` algorithm |
| Dockerfile (`dockerfile`) | 6 | No `USER` before `CMD`/`ENTRYPOINT`, last `USER` is root, `ADD` of a URL without `--checksum`, secret in `ENV`/`ARG`, `curl \| sh`, base image not pinned to a digest |
| GitHub Actions (`github-actions`) | 12 | Script injection with `${{ }}`, `pull_request_target` checking out the pull request, action not pinned on a SHA, `write-all`, `workflow_run` artifacts, self-hosted runner on pull requests, `secrets: inherit` to another repository, no `permissions`, `issue_comment` checking out a pull request, cache in `pull_request_target`, container images not pinned to digests, expressions written to environment files |
| Kubernetes (`kubernetes`) | 3 | Privileged containers, `hostPath` volumes and explicitly root or non-root-disabled workloads |
| Terraform (`terraform`) | 3 | Public security-group ingress, public S3 access settings and hard-coded AWS access-key identifiers |

Their ids follow `secreview.<language>.<check>` (`secreview.go.zip-slip`) and their metadata
give the CWE and the OWASP category, copied into the findings.

At each start, the Controller server copies the default rules into the database, like the
default TOML rules, whether OpenGrep runs on it or not (the scan engines get them from it): a new
rule is installed, a rule left as installed is updated with the new version, a rule edited or
deleted in the **OpenGrep rules** tab is left alone, and a default rule no longer shipped is
removed unless it was edited. The command installs the bundled defaults on demand on the
Controller server:

```bash
security-review-controller opengrep list                          # bundled rules by language
security-review-controller opengrep install                       # every language
security-review-controller opengrep install --language python --language javascript
security-review-controller opengrep install --overwrite           # after an upgrade
```

`install` writes the rules into the database and prints the installed, replaced and skipped ids
(JSON). A rule that already exists is kept, so that an edit made on the
**OpenGrep rules** tab survives; `--overwrite` replaces it with the version of the package
(after an upgrade, for instance). To drop a rule, delete it on that page. In a container, run
the command in the Controller server container
(`docker compose exec controller security-review-controller opengrep install`).

!!! note "Upgrading from a version that kept the rules in files"

    Before, the rules were files of `SECREVIEW_OPENGREP_RULES_DIR`. At its first start after the
    upgrade (`db upgrade` creates the table), the Controller server imports once the rule files
    of that directory (`<id>.yaml` or `<id>.yml`, one rule each) into the database, with the
    default rules recorded in its `.secreview-default-rules.json` manifest: an edited default rule
    stays edited, a deleted one is not installed again. Start a single replica first, with the
    directory mounted as before. The files are no longer read afterwards and may be deleted.

## Operational security

- Run the controller as the existing unprivileged `secreview` user.
- Keep rule packs administrator-controlled; treat rule updates as security-sensitive changes.
- Use container-level CPU, memory and process limits for the controller. The scan timeout, the
  number of concurrent scans and the cores and memory of a scan are enforced by the adapter (on
  timeout, OpenGrep and its workers are killed); they are not a substitute for container
  resource limits.
- If OpenGrep is busy with other scans or unavailable, `scan-codebase` gets a `503` answer: retry
  later.
- Do not mount application secrets or unrelated host paths into the scan workspace.
- The controller does not execute scanned source files. It does write the received source payload
  to a temporary directory for OpenGrep to read.
- If rules are installed but the OpenGrep binary is missing, or the scan fails, the code scan
  fails rather than silently reporting a successful built-in-only scan.
- When OpenGrep gives up some rules for lack of memory or time, the scan succeeds without their
  findings, and says so: warning of `security-review-ci`, `incomplete_rules` of the answer and of the
  report, log of the process that runs OpenGrep (`OpenGrep scan incomplete, findings may be missing`). A
  policy can [block the gate](../policies.md#incomplete-code-scans). See
  [very large projects](../../advanced/architecture/scan-engine.md#how-long-a-scan-takes-and-how-much-memory).

## Managing rules from the web interface

The Controller server manages these rules in the **OpenGrep rules** tab of the **Rules** page
(`/ui/rules/opengrep`, authenticated). Users with `rules.read` can inspect the YAML rules stored in the
database; users with `rules.manage` can create, edit, validate and delete them. Each rule holds
exactly one OpenGrep rule, whose YAML id must match the rule identifier. Writes are validated
with `opengrep validate` first, so creating or editing a rule needs the OpenGrep executable on
the Controller server (shipped in the Docker image, enabled or not); the default rules do not.
The Controller server does not download rule packs or follow remote rule sources on behalf of
the administrator.

The rules are listed in a table: identifier, message, CWE, language, severity of the findings
(`ERROR` gives **High**, `WARNING` **Medium**, `INFO` **Low**) and date of the last change,
read from the YAML of each file (a field written otherwise shows `—`). The search field looks
in the identifier, the message and the CWE; the filters keep one or several languages and
severities, and every column but the message sorts the table. The pencil (the eye with
`rules.read` only) opens the YAML of the rule in a dialog, with **Validate**, **Save rule**
and **Delete rule**.

## Rules proposed by agents

During a review, when a confirmed issue follows a vulnerable pattern the scan missed and that
may recur, the agent can propose an OpenGrep rule with the MCP tool `propose_opengrep_rule`
([tools](../../reference/prompts-tools.md#tools)): the YAML rule, its reason and test code (`ruleid:` and
`ok:` cases). **The rule is not installed**: the MCP server only stores the proposal in the
database, and the review prompts tell the agent to propose a rule only after saving the report.

- The rule must hold exactly one rule whose `id` is the proposed identifier (the YAML is
  parsed: a second rule, a rule in flow style or a repeated key is refused); the `secreview.`
  prefix is kept for the default rules. A rule that looks like it holds a secret, or with
  invisible characters, is refused. The reason is masked and bounded like the reason of a
  status proposal.
- The token must reach the project and hold `reports.write` on it (as for
  `save_security_report`). A new proposal with the identifier of a pending one of the same
  project replaces it (from another project, it is refused); at most
  `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS` proposals wait at the same time.
- Duplicates are refused: a rule whose identifier is already installed, or that detects the
  same code as an installed rule, a default rule or another pending proposal. Two rules detect
  the same code when they differ only by their `id`, `message`, `metadata`, `severity` or
  `fix`, their comments, indentation, spacing or the quotes around a value. The refusal names
  the existing rule, or the proposal when it belongs to the same project; to correct a pending
  proposal, the agent proposes it again with its identifier.
- Pending proposals are listed at the top of the **OpenGrep rules** tab for the users with
  `rules.manage`; their number is shown next to **Rules** in the menu and on the tab while some
  wait. **Review** opens one in the editor with its project, author, reason, test
  result (**Passed** or **Not tested**) and test code: the approver may correct the YAML (not its identifier), validate it with OpenGrep, then
  **Approve and install** it or **Reject** it with an optional reason.
- Only a person logged in to the web interface decides: a bearer token, which an agent may
  hold, gets `403`. An approval validates the rule with `opengrep validate` and creates its file;
  it never replaces an installed rule (`409`). The proposal, the approval and the rejection are
  written to the [audit log](../../advanced/audit-log.md).

### Test of a proposed rule

Before it stores the proposal, the MCP server sends the rule and its test code to the
Controller server (`POST /api/v1/scan/rule-tests`), which runs OpenGrep on them. A
`ruleid: <id>` or `ok: <id>` comment applies to the next line of code:

```python
# ruleid: acme.python.unsafe-template
render_template_string(request.args.get("t"))
# ok: acme.python.unsafe-template
render_template("page.html")
```

| Result | When | Effect |
|---|---|---|
| Passed | Every `ruleid:` line matches and no `ok:` line does | Proposal stored, shown as **Passed** |
| Failed | A case fails, OpenGrep refuses the rule, or one of the two kinds of case is missing | **Proposal refused**: the agent gets the line numbers, corrects the rule and proposes it again |
| Not tested | The test cannot run | Proposal stored, shown as **Not tested**; the reason is in `test` |

- The test needs the [delegation of `scan_code`](#fragment-scans-scan_code) and OpenGrep on the
  Controller server itself (`SECREVIEW_OPENGREP_ENABLED`): the scan engines do not run it. In
  stdio, without test code, or when OpenGrep is busy, the rule is not tested.
- No person has read the rule yet: only the `search` and `taint` modes run, without YAML
  aliases, one rule at a time and within the limits of a fragment scan. The `paths` of the rule
  are ignored. The route stores and installs nothing.
- A passed test does not approve the rule: a person still decides. It covers the proposed YAML
  only: a rule corrected by the approver is shown as not tested.

### Routes

| Route | Permission | Role |
|---|---|---|
| `GET /api/v1/opengrep/proposals?status=pending` | `rules.manage` | Proposals of a status (`pending` by default, `approved`, `rejected`), newest first, with their `total` |
| `POST /api/v1/opengrep/proposals/{id}/approve` | `rules.manage`, web session | Body `{"content": null}` (or the corrected YAML): validates and installs the rule |
| `POST /api/v1/opengrep/proposals/{id}/reject` | `rules.manage`, web session | Body `{"reason": null}`: the rule is not installed |
