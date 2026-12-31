# OpenGrep in detail

This page is for those who operate or tune the [OpenGrep engine](../review/analysis/opengrep.md):
storage of the rules, delegation of fragment scans, memory, cross-file analysis, test of proposed
rules and API routes.

## How a scan runs

- The Controller server writes the source files received from the CI client into a private
  temporary directory.
- It runs OpenGrep without a shell, parses its JSON output, then removes the directory.
- The findings are normalized into the usual report format.
- OpenGrep skips the paths of its default ignore list (test directories such as `tests/`,
  `node_modules/`...).

The source files are never executed. Do not mount application secrets or unrelated host paths into
the scan workspace.

The scan timeout, the number of concurrent scans, and the cores and memory of a scan are enforced
by Security Review: on timeout, OpenGrep and its workers are killed. Keep container resource limits
anyway.

With [scan engines](architecture/scan-engine.md), the engines run OpenGrep instead of the
Controller server.

### One finding per weakness

A built-in rule match is dropped when an OpenGrep match is on the same line with the same CWE.
OpenGrep follows the data flow, so it is the more precise one (`PY-005` disappears behind
`OPENGREP:secreview.python.taint-sql`).

- Close CWEs count as the same: CWE-94 and CWE-95 (code injection), CWE-326, CWE-327 and CWE-328
  (weak cryptography).
- A rule match with another CWE stays, as do all rule matches when OpenGrep does not run.
- The OpenGrep match takes the severity of the rule it replaces when it is higher, so the gate
  blocks as before.
- The OpenGrep matches of a file are kept first: the built-in rules never push them out of the 200
  matches kept per file.

## Rule storage and validation

The rules are stored in the database, like the internal rules. Every replica of the Controller
server sees the same rules, and none is lost when a container restarts.

OpenGrep only reads files. Each process that runs it (the Controller server, a
[scan engine](architecture/scan-engine.md#rules)) copies the rules into
`SECREVIEW_OPENGREP_RULES_DIR`, and updates that copy before a scan when a rule changed. The
directory is a cache: it needs no persistent or shared volume. A file put there by hand is not
read.

Writes from the web interface are validated with `opengrep validate` first. Creating or editing a
rule therefore needs the OpenGrep executable on the Controller server (shipped in the Docker image,
enabled or not). Installing the default rules does not.

The search field of the **OpenGrep rules** tab looks in the identifier, the message and the CWE.
The columns are read from the YAML of each rule: a field written otherwise shows `—`.

### Upgrading from rule files

Earlier versions kept the rules as files of `SECREVIEW_OPENGREP_RULES_DIR`. At its first start after
the upgrade (`db upgrade` creates the table), the Controller server imports them once:

- the rule files of that directory (`<id>.yaml` or `<id>.yml`, one rule each);
- the default rules recorded in its `.secreview-default-rules.json` manifest: an edited default rule
  stays edited, a deleted one is not installed again.

Start a single replica first, with the directory mounted as before. The files are no longer read
afterwards and may be deleted.

## Delegation of fragment scans

With the delegation on, the MCP server sends the `scan_code` fragment to
`POST /api/v1/scan/content` of the Controller server, with the token of the agent. The Controller
server applies its rules, then its OpenGrep rules when the engine is enabled, and stores nothing.

The answer tells which engines ran (`engines`: `rules`, `opengrep`). While the delegation is off,
the route answers `404`: an `mcp` token cannot make the server run OpenGrep for a feature that is
not in use.

### Turning it on

The Controller server decides, and stores its choice in the database, where the MCP server reads it
at each call.

`SECREVIEW_SCANCODE_DELEGATED`, set on the Controller server, takes:

| Value | Meaning |
|---|---|
| `true` | Use the public URL of the Controller server |
| a root URL | Address seen by the MCP server, such as `http://controller:8080` in Compose: fragments stay on the internal network |
| `false` | No delegation |

Without the variable, the switch of the **Activity** page sends the fragments to the public address
set on the **General** page (**Controller server address**). The MCP server must reach it.

The switch also gives [`scan_codebase`](../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase)
its scan ticket. It:

- is off by default and needs a known address;
- applies at the next `scan_code` call;
- turns off when the address changes: turn it on again for the new address, so that tokens never
  follow a changed address;
- records each change in the audit log (`mcp_scan_delegation.changed`);
- is locked when the variable is set.

### Token, fallback and network

- The token of the agent is relayed as is. An `mcp` token reaches only this route, the scan ticket
  and the [test of a proposed rule](#test-of-a-proposed-rule), not the rest of the REST API.
- The call goes to the configured URL only, without proxy or redirect, with a bounded answer. Use
  an `https://` URL when the Controller server is not on the same private network.

`scan_code` scans with the rules of the MCP server, and gives the reason in `controller_error`,
when:

- there is no caller token (stdio, open server);
- the Controller server is unreachable;
- OpenGrep stays busy;
- `SECREVIEW_MCP_SCAN_TIMEOUT_SECONDS` is exceeded.

A busy OpenGrep (`503` with `Retry-After`) is retried first: `SECREVIEW_MCP_SCAN_BUSY_RETRIES`
times (2 by default), `SECREVIEW_MCP_SCAN_BUSY_WAIT_SECONDS` apart (3 s). A fragment scan frees its
slot within seconds, so agents calling `scan_code` several times at once still get the OpenGrep
rules.

## Concurrency and memory

Fragments have their own OpenGrep slots
(`SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`). Agents calling `scan_code` many times never
make the codebase scans of the pipelines wait.

The two pools add up. Size the host for
`SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` + `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS`
scans at once:

| Scan | Cores | Memory |
|---|---|---|
| Codebase scan | `SECREVIEW_OPENGREP_JOBS` | `SECREVIEW_OPENGREP_MAX_MEMORY_MB` MiB |
| Fragment (one small file) | 1 | `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` MiB |

By default this is 2 GiB + 4 × 512 MiB = 4 GiB. Keep a memory limit.

For the durations and the number of engines, see
[sizing the scan engines](architecture/scan-engine.md#sizing).

## Tuning variables

Set them on the Controller server, or on the scan engines when you use some.

| Variable | Default | Effect |
|---|---|---|
| `SECREVIEW_OPENGREP_ENABLED` | `false` | Enables OpenGrep for whole-codebase scans |
| `SECREVIEW_OPENGREP_BINARY` | `/usr/local/bin/opengrep` | OpenGrep executable |
| `SECREVIEW_OPENGREP_RULES_DIR` | `/var/lib/secreview/rules/opengrep` | Working copy of the rules of the database |
| `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` | `600` | Maximum duration of one scan |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` | `1` | Scans running at once in one process |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS` | `4` | [Fragments](#delegation-of-fragment-scans) scanned at once; `0`: rules only |
| `SECREVIEW_OPENGREP_JOBS` | `2` | Cores of one scan (`--jobs`) |
| `SECREVIEW_OPENGREP_MAX_MEMORY_MB` | `2048` | Memory of one scan, MiB (`--max-memory`, `0`: no limit) |
| `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` | `512` | Memory of one fragment, MiB, single core (`0`: no limit) |
| `SECREVIEW_OPENGREP_TAINT_INTRAFILE` | `true` | Follows the data through the functions of a file |
| `SECREVIEW_OPENGREP_INTERFILE` | `true` | Follows the data [from one file to another](#cross-file-analysis) |
| `SECREVIEW_OPENGREP_INTERFILE_DEPTH` | `3` | Longest chain of calls between files (1 to 10) |
| `SECREVIEW_OPENGREP_INTERFILE_TIMEOUT_SECONDS` | `300` | Maximum duration of the cross-file analysis of one rule |

- `SECREVIEW_OPENGREP_RULES_DIR`: an `emptyDir` is enough, never shared between replicas. Rule files
  left there by a previous version are imported once into the database.
- `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS`: a scan beyond the limit is refused with `503` and
  `Retry-After`. For fragments, a `503` makes the MCP server scan with its own rules.
- `SECREVIEW_OPENGREP_TAINT_INTRAFILE` (`--taint-intrafile`): about 10 to 30 % longer. Set `false`
  for an older OpenGrep executable that lacks the option.
- `SECREVIEW_OPENGREP_INTERFILE` (`--enable-interfile`) needs OpenGrep 2.0 or later.
- `SECREVIEW_OPENGREP_INTERFILE_DEPTH` (`--interfile-depth`) also bounds the
  `taint_interfile_depth` of every rule.
- `SECREVIEW_OPENGREP_INTERFILE_TIMEOUT_SECONDS` (`--interfile-timeout`) stays within
  `SECREVIEW_OPENGREP_TIMEOUT_SECONDS`.

The [Docker image](deployment/docker.md#published-images) ships a pinned OpenGrep release (2.2.0) in
`/usr/local/bin/opengrep`. It is checked against its SHA-256 digest at build time: a single static
executable, read-only for the service user.

## Cross-file analysis

Only the taint rules whose options set `taint_interfile: true` are concerned: every default taint
rule does.

A [`scan_code` fragment](#delegation-of-fragment-scans) and a file saved in the IDE hold one file,
so they never use it. A [scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff)
(`scan_changes`, `scan-codebase --changed`) uses it on the changed files and the files around them.

### Fallbacks

Except on a very large project, where OpenGrep
[gives up rules for lack of memory](architecture/scan-engine.md#how-long-a-scan-takes-and-how-much-memory),
what the analysis cannot cover is scanned without it:

- A file left out of the interfile graph (a TypeScript project of its own, for example) gets no
  interfile taint rule. A second pass without the analysis covers it, and both sets of matches are
  merged.
- When the scan with the analysis fails (time limit, error, OpenGrep older than 2.0), it runs again
  without it and the Controller server logs a warning.

With the second pass or the new scan, a scan may take up to twice
`SECREVIEW_OPENGREP_TIMEOUT_SECONDS`.

### Cost

Measured on the code of Security Review (450 files):

| Analysis | Duration | Memory |
|---|---|---|
| Without | 14 s | 290 MiB |
| With | 55 s | 620 MiB |

When the analysis of a rule stops at its depth or time limit, its matches are kept, a longer flow
may be missed, and the Controller server logs the number of rules concerned. Results on open-source
projects: [detection benchmark](../reference/detection-benchmark.md#cross-file-analysis).

## What the default rules follow

The community packs are not redistributed: their licenses (Semgrep Rules License, or LGPL with the
Commons Clause for the `opengrep-rules` fork) forbid their use in a product like this one.

### Sources

A value is tainted when it comes from:

- the request: Flask, Django, FastAPI, aiohttp, Tornado, Bottle, Pyramid, Azure Functions, Spring,
  servlets, Express, NestJS, Koa, Hono, ASP.NET Core controllers and Minimal APIs, PHP
  superglobals, Laravel, Symfony, Rails, `net/http`, Gin, Echo, Fiber, Ktor;
- the parameters a framework fills in for the handler: Flask `<name>` segments, Django URL
  parameters, FastAPI query parameters, Pydantic models declared in the file or named like a
  request schema (`ItemCreate`, `UserIn`), Spring parameters without annotation;
- a socket, a websocket, an AWS Lambda event or an Android intent.

It is followed through variables, string building, builders and collections
(`StringBuilder.append`, `strings.Builder`, `list.add`, `push`, `<<`...) until it reaches a
dangerous call: SQL, command, file path, outgoing URL, redirect, template, HTML, deserialization.

### Sanitizers

A sanitizer on the way stops it:

- a number (`int()`);
- a file name (`secure_filename`, `path.basename`);
- an escape for the sink (`html.EscapeString`, `shlex.quote`, an SQL identifier quoted by the
  driver, a value encoded in a URL whose host is fixed);
- for a Python log: a boolean or numeric field (`body.enabled`), the field names of a Pydantic model
  (`sorted(body.model_dump())`), a status or severity (`body.status`), or a path parameter with a
  type other than `str` (`Annotated[ProjectName, Path()]`).

A check in an `if` (`url.startswith("/")`, `Url.IsLocalUrl`) is not seen as a sanitizer: the value
stays reported.

### What is not followed

- Local data (command line arguments, standard input, environment variables) is not a source: a
  command line tool that acts on what its own user asks crosses no trust boundary.
- A value read back from the database, a file or a cache is not a source either. A value stored by
  a request and used by a later one (second-order injection) is left to the review.
- The value is followed within a file, across its functions
  (`SECREVIEW_OPENGREP_TAINT_INTRAFILE`), and, in a codebase scan, from one file to another
  ([cross-file analysis](#cross-file-analysis)). See the
  [detection benchmark](../reference/detection-benchmark.md).

### Structure and error handling

- **Structure**: a missing option (XML factory without `disallow-doctype-decl`, archive extracted
  without a filter, HTTP server without timeouts, Dockerfile without `USER`) or a combination of
  arguments (CORS with any origin *and* credentials).
- **Error handling** (OWASP A10:2025): a function named like a security check (`has_permission`,
  `verifyToken`, `isAllowed`...) that answers yes in its error branch, a verification whose error is
  dropped, the message or stack of an unexpected error sent to the client.

The error handling rules rely on names: a check with another name is left to the review (checklist
item `GEN-03`).

## Default rules by language

Rule ids follow `secreview.<language>.<check>` (`secreview.go.zip-slip`). Their metadata give the
CWE and the OWASP category, copied into the findings.

### Python (`python`): 42 rules

**Data flow (taint):**

- SQL, NoSQL, command, argument injection, unsafe reflection, view/template selection, `eval`, SSRF, path, redirect, template, HTML (Flask, Django and FastAPI responses), XPath, LDAP, session (trust boundary), deserialization, mass assignment
- regular expression (ReDoS), `str.format` template, log (message or `%s` argument; `%r` is safe), Host header in e-mails (password reset links), mail headers

**Other checks:**

- TLS, YAML, JWT, debug, CORS, archives, hashes, cookies, XXE, `random` for secrets, TLS 1.0/1.1, `requests` without timeout, `csrf_exempt`, secrets compared with `==`, FastAPI `SessionMiddleware` without `https_only`

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check
- Details of an unexpected error in the response

### Java, Spring (`java`): 43 rules

**Data flow (taint):**

- SQL/JPQL, command, argument injection, unsafe reflection, view/template selection, `ScriptEngine`/Groovy, path, SSRF, redirect, XSS, XPath, session (trust boundary), SpEL/OGNL, Velocity/FreeMarker, JNDI/LDAP, MongoDB queries, regular expression (ReDoS), response header (CRLF)
- log, Host header in e-mails (password reset links), mail headers

**Other checks:**

- Entity bound from the request and saved (mass assignment), deserialization, XXE (DOM, SAX, StAX), CSRF, trust-all TLS, host name, ciphers, hashes, cookies, Jackson, SnakeYAML, zip slip
- `Random` for secrets, unverified JWT, TLS 1.0/1.1, `XMLDecoder`, XStream, CORS with any origin and credentials, secrets compared with `equals`

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check

### JavaScript, TypeScript, Angular (`javascript`): 35 rules

**Data flow (taint):**

- SQL, NoSQL, command, argument injection, unsafe reflection, view/template selection, deserialization, mass assignment, `eval`/`vm`, path, SSRF, redirect, XSS, RegExp, templates, prototype pollution, XPath, LDAP, log
- DOM XSS from the URL or the route, Host header in e-mails (password reset links)

**Other checks:**

- `message` data read without checking its origin, `bypassSecurityTrust*`, TLS, CORS, JWT, cookies, crypto, XXE (`noent`), `Math.random` for secrets, `postMessage` to any origin, zip slip

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check
- Details of an unexpected error in the response

### Go (`go`): 26 rules

**Data flow (taint):**

- SQL, command, argument injection, unsafe reflection, path, SSRF, redirect, XSS, templates, LDAP, MongoDB, standard `log`, Host header in e-mails (password reset links)

**Other checks:**

- `InsecureSkipVerify`, zip slip, server timeouts, crypto, `math/rand` for secrets, unverified JWT, cookies, TLS 1.0/1.1, HTTP client without timeout, secrets compared with `==`

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check
- Details of an unexpected error in the response

### C#, ASP.NET Core (`csharp`): 34 rules

**Data flow (taint):**

- SQL (ADO.NET, EF Core, Dapper), process, Dynamic LINQ, argument injection, unsafe reflection, view/template selection, path, SSRF, redirect, XSS, XPath, LDAP, MongoDB, Roslyn scripts, templates (Razor, Scriban, DotLiquid)
- regular expression without a timeout (ReDoS), `ILogger` log, Host header in e-mails (password reset links)

**Other checks:**

- Deserializers, certificate validation, JWT, crypto, DTD, HTML encoding, CORS, zip slip, `System.Random` for secrets, cookies, TLS 1.0/1.1, antiforgery disabled, secrets compared with `==`
- Entity bound from the request and saved or `TryUpdateModelAsync` without properties (overposting)

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check

### PHP: plain PHP, Laravel, Symfony (`php`): 25 rules

**Data flow (taint):**

- SQL (mysqli, PDO, Laravel raw queries), MongoDB filters, command, argument injection, unsafe reflection, templates (Twig, Smarty, Blade), file inclusion, path, file upload under the client's name, XPath, LDAP
- regular expression (ReDoS), log, mass assignment, SSRF (cURL, Guzzle, Laravel HTTP), XSS (`echo`), redirect, `unserialize`, response header injection, Host header in e-mails (password reset links), mail headers

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check
- Details of an unexpected error in the response

### Ruby, Rails (`ruby`): 21 rules

**Data flow (taint):**

- SQL fragments of Active Record, shell command, argument injection, unsafe reflection, templates (ERB, Haml, `render inline:`), view selection, XPath, LDAP, regular expression (ReDoS), log, mass assignment (`permit!`), `eval`/`send`/`constantize`
- path and `send_file`, SSRF, `html_safe`/`raw`, redirect, `Marshal`/`YAML.unsafe_load`, Host header in e-mails (password reset links)

**Other checks:**

- Zip slip

Hash conditions, route helpers and records found in the database are not tainted.

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check
- Details of an unexpected error in the response

### Kotlin: Spring, Ktor, Android (`kotlin`): 26 rules

**Data flow (taint):**

- SQL (JDBC, JdbcTemplate, JPA, Exposed, SQLite), MongoDB queries, command, script engines, SpEL/OGNL, Velocity/FreeMarker, JNDI/LDAP, XPath, session (trust boundary), Host header in e-mails, mail headers, Android intent redirection
- argument injection, unsafe reflection, view/template selection, path, SSRF (RestTemplate, WebClient, OkHttp, Ktor client), redirect, XSS (Ktor, servlets, WebView), `ObjectInputStream`, regular expression (ReDoS), log

**Other checks:**

- Entity bound from the request and saved (mass assignment), zip slip

**Error handling:**

- Security check that fails open on an error
- Ignored error of a security check

Intent extras and URI parameters of an Android component are sources.

### Rust (`rust`): 16 rules

**Data flow (taint):**

- SQL (sqlx, diesel, drivers), command, argument injection, path, SSRF, redirect, HTML, templates (tera, handlebars, minijinja) from axum and actix-web extractors

**Other checks:**

- SQL built with `format!`, shell, TLS, crypto, JWT, CORS, cookies, HTML

### TypeScript: NestJS, Prisma, TypeORM (`typescript`): 5 rules

**Other checks:**

- `$queryRawUnsafe`/`$executeRawUnsafe` with a built string, TypeORM `query`/`where`/`orderBy` built with a template literal or `+`, `ValidationPipe` without `whitelist: true`, dynamic `eval`/`Function`, JWT `none` algorithm

### Dockerfile (`dockerfile`): 6 rules

**Other checks:**

- No `USER` before `CMD`/`ENTRYPOINT`, last `USER` is root, `ADD` of a URL without `--checksum`, secret in `ENV`/`ARG`, `curl \| sh`, base image not pinned to a digest

### GitHub Actions (`github-actions`): 12 rules

**Other checks:**

- Script injection with `${{ }}`, `pull_request_target` checking out the pull request, action not pinned on a SHA, `write-all`, `workflow_run` artifacts, self-hosted runner on pull requests
- `secrets: inherit` to another repository, no `permissions`, `issue_comment` checking out a pull request, cache in `pull_request_target`, container images not pinned to digests, expressions written to environment files

### Kubernetes (`kubernetes`): 3 rules

**Other checks:**

- Privileged containers, `hostPath` volumes and explicitly root or non-root-disabled workloads

### Terraform (`terraform`): 3 rules

**Other checks:**

- Public security-group ingress, public S3 access settings and hard-coded AWS access-key identifiers

## Updates of the default rules

At each start, the Controller server copies the default rules into the database, whether OpenGrep
runs on it or not (the scan engines get them from it):

| Rule | What happens |
|---|---|
| New | Installed |
| Left as installed | Updated with the new version |
| Edited or deleted in the **OpenGrep rules** tab | Left alone |
| No longer shipped | Removed, unless it was edited |

## Rules proposed by agents

The MCP server only stores the proposal in the database. The review prompts tell the agent to
propose a rule only after saving the report.

### What is refused

- A YAML that does not hold exactly one rule with the proposed `id` (the YAML is parsed: a second
  rule, a rule in flow style or a repeated key is refused).
- The `secreview.` prefix, kept for the default rules.
- A rule that looks like it holds a secret, or with invisible characters.
- A duplicate: an identifier already installed, or a rule that detects the same code as an installed
  rule, a default rule or another pending proposal.

Two rules detect the same code when they differ only by their `id`, `message`, `metadata`,
`severity` or `fix`, their comments, indentation, spacing or the quotes around a value. The refusal
names the existing rule, or the proposal when it belongs to the same project.

### Limits

- The token must reach the project and hold `reports.write` on it, as for `save_security_report`.
- A new proposal with the identifier of a pending one of the same project replaces it (from another
  project, it is refused). This is how an agent corrects a pending proposal.
- At most `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS` proposals wait at the same time.
- The reason is masked and bounded like the reason of a status proposal.

### Decision

Only a person logged in to the web interface decides: a bearer token, which an agent may hold, gets
`403`. An approval validates the rule with `opengrep validate` and installs it. It never replaces
an installed rule (`409`). Proposal, approval and rejection are written to the
[audit log](audit-log.md).

## Test of a proposed rule

Before storing the proposal, the MCP server sends the rule and its test code to the Controller
server (`POST /api/v1/scan/rule-tests`), which runs OpenGrep on them.

| Result | When |
|---|---|
| Passed | Every `ruleid:` line matches and no `ok:` line does |
| Failed | A case fails, OpenGrep refuses the rule, or one of the two kinds of case is missing |
| Not tested | The test cannot run; the reason is in `test` |

A failed rule is refused: the agent gets the line numbers, corrects it and proposes it again.

- The test needs the [delegation of `scan_code`](#delegation-of-fragment-scans) and OpenGrep on the
  Controller server itself (`SECREVIEW_OPENGREP_ENABLED`): the scan engines do not run it.
- In stdio, without test code, or when OpenGrep is busy, the rule is not tested.
- No person has read the rule yet: only the `search` and `taint` modes run, without YAML aliases,
  one rule at a time and within the limits of a fragment scan. The `paths` of the rule are ignored.
- The route stores and installs nothing.
- A passed test covers the proposed YAML only: a rule corrected by the approver is shown as not
  tested.

## API routes

| Route | Permission | Role |
|---|---|---|
| `GET /api/v1/opengrep/proposals?status=pending` | `rules.manage` | Proposals of a status, newest first, with their `total` |
| `POST /api/v1/opengrep/proposals/{id}/approve` | `rules.manage`, web session | Validates and installs the rule |
| `POST /api/v1/opengrep/proposals/{id}/reject` | `rules.manage`, web session | The rule is not installed |

- `status` is `pending` (default), `approved` or `rejected`.
- Body of `approve`: `{"content": null}`, or the corrected YAML.
- Body of `reject`: `{"reason": null}`.
