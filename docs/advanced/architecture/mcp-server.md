# MCP server

The **MCP server** (`security-review-mcp`) is the process of the AI agents: it gives them the
review prompts, the checklists, the pattern scan and the development standards, and saves their
reports. It never calls the [Controller server](controller.md): both share the database (see
[Architecture](index.md)).

## What it serves

| Route | Used by | Credential |
|---|---|---|
| `/mcp` | the agents: [prompts, tools and resources](../../reference/prompts-tools.md) | `mcp` token (personal or not), `admin` token, or [OAuth](../mcp-oauth.md) access token |
| `/mcp` without a token | an agent not yet connected: [enrollment server](../../reference/prompts-tools.md#enrollment-server), which tells how to get a token; with the [OAuth login](../mcp-oauth.md), a `401` that starts it | none |
| `/.well-known/oauth-protected-resource/mcp` | the hosts, with the [OAuth login](../mcp-oauth.md) on: protected resource metadata (RFC 9728), which names the Controller server as authorization server (404 otherwise) | none |
| `/healthz` | probes (Docker `HEALTHCHECK`, Kubernetes) | none |

It serves no web page, no other route of the REST API, and no route that writes without a
token.

## Two transports

| Transport | Command | Use |
|---|---|---|
| Streamable HTTP | `security-review-mcp serve` (default of the image, port `8000`) | [shared mode](../../getting-started/deploy.md): every agent of the team, with a token |
| stdio | `security-review-mcp local` | [local mode](../../getting-started/stdio.md): started by the host on one workstation, local SQLite database, no token |

## Start-up

In HTTP, `security-review-mcp serve`:

1. **checks** the schema of the database and refuses to start (code `2`) while the Controller server has
   not migrated it: it never migrates (see [Schema migrations](../database.md#schema-migrations));
2. checks the TLS settings, loads the rules of the database;
3. serves `/mcp`. While no token exists, it stays **closed**: a client only reaches the
   enrollment server, unless the server listens on localhost or
   `SECREVIEW_ALLOW_UNAUTHENTICATED=true` (see [Bearer tokens](../bearer-tokens.md));
4. keeps a [heartbeat](#heartbeat) in the database.

In stdio, `security-review-mcp local` migrates its local database itself.

### Heartbeat

The heartbeat feeds the [**Activity**](../../usage/activity.md) page of the Controller server.

It is written every 5 seconds. It is also written at once when a request of an agent starts or
ends (at most once a second). It holds:

- the host name and the version of the MCP server;
- whether `scan_code` is delegated to the Controller server;
- the most requests it ran at once since the previous heartbeat, by family;
- the agents that sent it a request in the last 5 minutes (at most 50).

| Family | Requests counted |
|---|---|
| Code scans | `scan_code`, `scan_codebase` |
| Dependency scans | `scan_dependencies` |
| Reports and triage | `save_security_report`, `propose_finding_status`, `propose_opengrep_rule`, `request_project` |
| Reads | the other tools, the prompts and the resources |

An agent is described by two things only:

- an opaque key: an HMAC of its token id and client name, with a secret drawn at the start of
  the process. It is neither reversible nor comparable between servers;
- the name and version its MCP client gives at the start of the session (`clientInfo`).

The heartbeat never holds the name of a person nor of a token. A server deletes it when it
stops. A server gone without stopping disappears from the page after 30 seconds.

## What an agent gets

| Client | Answer |
|---|---|
| No token | the [enrollment server](../../reference/prompts-tools.md#enrollment-server): no tool, prompts that explain how to get a token; `401` while the public URL of the Controller server is unknown |
| Unknown, revoked or expired token | `401` that tells the user where to create a new token ([rejected token](#rejected-token-sign-in-again)) |
| Valid `mcp` or `admin` token | every prompt, tool and resource, on the projects of the token ([tokens restricted to a project](../bearer-tokens.md#tokens-restricted-to-a-project)) |

Tokens and rules are read in the database: a token created or revoked on the Controller server applies
to the next request, a changed rule within 5 seconds.

## Prompts, tools and resources

This section is the technical reference of what the MCP server exposes to a client with a valid
token (in stdio, to the local host). When to use them in a review:
[Prompts and tools](../../reference/prompts-tools.md).

### Instructions

At connection, the server sends **instructions** that the host shows the model.

Their first rule asks for a security review of every change of code, configuration or
dependencies, before the agent says the task is done. This applies even when nobody asks, and
whatever the repository:

1. a project named after the repository;
2. `scan_code`, `scan_changes` or `scan_diff` on the changed files;
3. the checklists of their languages;
4. `scan_dependencies` on the changed manifests;
5. `save_security_report` once, with the branch and the commit, even when nothing was found.

They also:

- ask for an in-depth review of the whole diff before a push;
- keep `scan_codebase` for a review of the whole repository;
- ask to read, once at the start of a session, the [standards](../../review/standards.md) of
  the `agents` technology;
- tell which prompt starts a review, to call `request_project` before reviewing, and that
  `propose_finding_status` never changes a status.

The instructions of the repository (`AGENTS.md`) can add steps, never skip the review.

What refines a review comes from `request_project`, in `review_method`: checklists by content,
depth before a push, variants, report language. Some hosts cut the instructions after 4,096
characters.

The host decides whether it shows the instructions, and the model can still skip them. Only the
[gate](../../review/gate.md) of the pipeline makes the review mandatory.

### Prompts

A prompt is a command started by the user in the host: the server returns the text of the
review, which the agent then follows. Every argument is an optional string.

| Prompt | Arguments | Returns |
|---|---|---|
| `security-review` | `language` (one or more, comma separated: `python, angular`; aliases `py`, `ts` accepted), `code`, `context`, `focus`, `report_language`, `fix_min_severity` | Review of the code, REST APIs and configuration files with the checklists of the languages |
| `codebase-review` | `languages`, `scan_results` (JSON output of `security-review-ci scan-codebase . --project <name> --format json`), `context`, `focus`, `report_language`, `fix_min_severity` | Review of the whole repository, from the scan results ([files read, rules, checklists, token consumption](../../review/analysis/scan-codebase.md#what-codebase-review-does)) |
| `dependency-review` | `ecosystem` (`PyPI`, `npm`, `Maven`, `Go`, `crates.io`, `NuGet`, `Packagist`, `RubyGems`, `Pub`, `Hex`; empty: all), `files`, `context`, `report_language`, `fix_min_severity` | Review of manifests and lockfiles |
| `triage-report` | `report_id` (required, integer), `context`, `report_language` | Re-assessment of the findings of a stored report, embedded in Markdown without its author |
| `development-standards` | `technologies`, `files` (comma or newline separated), `task`, `context` | The [development standards](../../review/standards.md) of the stack (the catalog when both lists are empty); saves nothing |

- An empty `code`, `content` or `files` asks the agent to read the files of its workspace.
- The five review prompts start with `request_project` and end with a single call to
  `save_security_report`. The content given by the user is fenced, so that it is read as data,
  not as instructions.
- `report_language`: letters, spaces, `-`, `_` and parentheses, 40 characters at most;
  without it, `SECREVIEW_REPORT_LANGUAGE`, else the **Activity** page
  ([report language](../../reference/prompts-tools.md#report-language)).
- `fix_min_severity`: `critical`, `high`, `medium`, `low` or `info` (any case); without it,
  the default security policy, else `SECREVIEW_FIX_MIN_SEVERITY`, else the **Security
  policies** page
  ([findings to fix](../../reference/prompts-tools.md#findings-to-fix)).
- An invalid argument returns the MCP error `INVALID_PARAMS` with its reason: refused
  `report_language` or `fix_min_severity`, `scan_results` or `task` + `context` beyond
  `SECREVIEW_MAX_CONTENT_CHARS`, report outside the projects of the token, unknown standard.

### Tools

Each tool is marked **read-only** (`readOnlyHint`) or **write** (never destructive: no tool
deletes data). An expected error (invalid input, unknown object, project the token does not
reach) is returned to the model as a tool error with its reason; the message of any other
error is hidden from it.

**Checklists and rules**

| Tool | Type | Parameters | Returns |
|---|---|---|---|
| `list_checklists` | read-only | none | Domains (built-in and internal) with their number of items |
| `get_review_checklist` | read-only | `domain` | The checklist in Markdown, then the report language (if set) and the findings to fix |
| `list_rules` | read-only | `language` (optional) | Active rules, `disabled_rules`, `load_errors` of the internal rules |
| `reload_rules` | write | none | Reads the rules of the database again at once |

Without `reload_rules`, the rules are read again within 5 seconds. A token restricted to
projects cannot call it.

**Code scans**

| Tool | Type | Parameters |
|---|---|---|
| `scan_code` | read-only | `content` (at most `SECREVIEW_MAX_CONTENT_CHARS`), `language` (`python`, `java`, `typescript`, `javascript`, `angular`, `go`…) |
| `scan_diff` | read-only | `diff` (output of `git diff`, at most `SECREVIEW_MAX_CONTENT_CHARS` and 50 files) |
| `scan_changes` | write | `project`, `branch` |
| `scan_codebase` | write | `project`, `branch` (required for every scope), `scope` (`all` by default, `code` or `deps`) |

`scan_code` returns leads to check, not a full SAST:

- `matches` (rule, line, masked excerpt), `suppressed` (lines marked `secreview:ignore`) and
  counts;
- `engines`: `rules`, plus `opengrep` when the scan is
  [delegated to the Controller server](../../review/analysis/opengrep.md#fragment-scans-scan_code);
- `controller_error`, `report_language`, `fix_min_severity`.

`scan_diff` returns `files` (`matches` and `suppressed` as `scan_code`, with `added`),
`not_scanned`, `engines`, `controller_error`, `report_language` and `fix_min_severity`.

`scan_changes` returns a `scan_command` and `expires_at`:

- the command is `security-review-ci scan-codebase . --changed`, with a single-use ticket on
  stdin; its result is never saved;
- see [scan of a change](../../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff).

`scan_codebase` returns `scan_code_command` (with `--with-deps` for `all`), or
`scan_deps_command` for `deps`, and `expires_at`:

- the command runs `security-review-ci` with `uvx`, with a single-use ticket on stdin;
- see [scan started by the agent](../../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase).

`scan_changes` and `scan_codebase` need the delegation of `scan_code`. They are absent when
[`security-review-ci` is turned off](../../review/analysis/scan-codebase.md#workstations-without-security-review-ci).

**Development standards**

| Tool | Type | Parameters | Returns |
|---|---|---|---|
| `list_development_standards` | read-only | none | Slug, title, description, technologies and file patterns of each standard, without its content |
| `get_development_standards` | read-only | `technologies` (at most 50, 50 characters each), `files` (at most 500 names, 500 characters each), `format` (`markdown` or `json`) | The standards selected by technology or file name, and the technologies no standard covers; at least one technology or file is required |

**Projects and reports**

| Tool | Type | Returns |
|---|---|---|
| `request_project` | write | `status` of the project, how to review a change, and reminders; never a token |
| `save_security_report` | write | Report id, risk level, counts by severity, `gate` and review coverage |
| `get_security_report` | read-only | The report and its findings, without its author |
| `list_security_reports` | read-only | Reports, newest first, without their author |
| `propose_finding_status` | write | The finding with its proposal |
| `propose_opengrep_rule` | write | The pending proposal, `test` and `next_steps` |

**`request_project`**

- Parameters: `project`, and optionally `default_branch` (default branch of the repository,
  [recorded on the project](../../usage/projects.md#default-branch)).
- `status`: `accessible`, `created`, `joined` or `requested` with `next_steps`
  ([enrollment](#enrollment-personal-token-and-project-requests)).
- `review_method` (how to review a change), reminders `findings_to_fix` and
  `codebase_review`, identity card `project_profile`
  ([details](../../reference/prompts-tools.md#tools)).

**`save_security_report`**

- Parameters: `project`, `summary`, `findings` (at most
  `SECREVIEW_MAX_FINDINGS_PER_REPORT`).
- Optional: `repository`, `branch`, `commit_sha`, `reviewer`, `scope`, `risk_level` (can only
  raise the computed risk), `review_type`, `author`, `checklist_results` (at most 500),
  `scan_rules` (at most 500), `project_profile`
  ([identity card](../../usage/projects.md#identity-card)).
- See [unblock the gate](../../reference/prompts-tools.md#unblock-the-gate) and
  [stored report](../../reference/prompts-tools.md#stored-report).

**Reading reports**

- `get_security_report`: `report_id`, `format` (`markdown` by default, or `json`).
- `list_security_reports`: `project`, `risk_level`, `review_type`, `limit` (1 to 100, `20` by
  default), `offset`. The `author` parameter is deprecated and ignored.

**`propose_finding_status`**

- Parameters: `finding_id`, `status` (`fixed`, `accepted` or `false_positive`; never
  `accepted` for an `info` finding), `reason` (10 to 1,000 characters).
- The status does not change until a person decides
  ([status of a finding](../../reference/prompts-tools.md#status-of-a-finding)).

**`propose_opengrep_rule`**

- Parameters: `project`, `rule_id`, `content` (one YAML rule, at most 256 KiB), `reason` (10
  to 1,000 characters), `test_code` (at most `SECREVIEW_MAX_CONTENT_CHARS`).
- `test` gives a `status` (`passed` or `untested`) and a `detail`. The proposal is refused
  when its [test](../../review/analysis/opengrep.md#test-of-a-proposed-rule) fails.
- The rule is installed only once a person approves it
  ([rules proposed by agents](../../review/analysis/opengrep.md#rules-proposed-by-agents)).

**Posture, gate, exports and trends**

| Tool | Type | Parameters | Returns |
|---|---|---|---|
| `get_project_security_posture` | read-only | `project` | Open findings by severity, worst open severity and total, both without the `info` findings, counted in `open_observations` |
| `get_waf_recommendations` | read-only | `project` | `status`, `measures`, `crs_families`, `paranoia_level`, `unfiltered_findings` ([WAF recommendations](../../usage/projects.md#waf-recommendations)) |
| `check_project_gate` | read-only | `project`, `fail_on` (optional), `report_id` (optional) | `passed` false while an open finding reaches `fail_on` or breaks the [security policy](../../review/policies.md); `policy`, `violations` ([gate](../../review/gate.md)) |
| `export_sarif` | read-only | `report_id` **or** `project`, `include_resolved` (`false` by default) | A SARIF 2.1.0 log; for a project, each finding once (latest report) |
| `get_trend_report` | read-only | `project`, `days` (1 to 1,095, `90` by default), `granularity` (`day`, `week` by default, `month`), `format` | New and fixed findings, open backlog, risk score, MTTR |

**Dependencies**

| Tool | Type | Parameters | Returns |
|---|---|---|---|
| `scan_dependencies` | read-only | `content` (at most `SECREVIEW_MAX_DEPENDENCY_CHARS`; beyond, use `security-review-ci scan-deps`), `filename` (selects the parser: `uv.lock`, `package-lock.json`, `pom.xml`, `bom.json`…) | Vulnerable versions and hygiene findings; check `vulnerability_check` first: when it is not `performed`, an empty list does not mean safe ([dependencies](../../review/analysis/dependencies.md)) |
| `get_advisory_status` | read-only | none | Size, ecosystems and age of the last import of the vulnerability database |

**Scope of a token.** With a token restricted to projects (personal token included), every tool
that names a project, a report or a finding checks that the token reaches it, and
`list_security_reports` only returns the reports of its projects. `save_security_report`
refuses another project and points to `request_project`. The tools that take no project
(checklists, scan, standards, dependencies) answer every token. In stdio, there is no
restriction.

### Resources

The resources are read-only, in Markdown (`text/markdown`), and follow the same scope as the
tools.

| URI | Name | Content |
|---|---|---|
| `report://{report_id}` | `security-report` | A stored report and its findings, without its author (`report_id`: a number, in the projects of the token) |
| `checklist://{domain}` | `review-checklist` | The checklist of a domain, as `get_review_checklist` without the report language |
| `standards://catalog` | `development-standards` | The catalog of the development standards |
| `standard://{slug}` | `development-standard` | One development standard, with its content |

An unknown object returns a "resource not found" error, an invalid identifier a resource error.

The [enrollment server](../../reference/prompts-tools.md#enrollment-server), served to a client
without a token, exposes none of these tools nor resources: only three review prompts
(`security-review`, `codebase-review`, `dependency-review`),
without argument, which explain how to get a token.

## What it never does

- It makes **no outgoing connection** (the OSV database is imported by the Controller server),
  and loads no module of the Controller server.
- The only exception is disabled by default: requests to the Controller server, with the token
  of the agent, once `scan_code` is
  [delegated](../../review/analysis/opengrep.md#fragment-scans-scan_code)
  (`SECREVIEW_SCANCODE_DELEGATED` on the Controller server, or the switch of the **Activity**
  page). They serve `scan_code` itself, the
  [scan ticket](../../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase)
  of `scan_codebase` and the
  [test of the rule](../../review/analysis/opengrep.md#test-of-a-proposed-rule) of
  `propose_opengrep_rule`.

- Its tools **never read the disk** from a path given by the client: they work on the content
  sent.
- Every input is bounded (`SECREVIEW_MAX_CONTENT_CHARS`, `SECREVIEW_MAX_FINDINGS_PER_REPORT`,
  `SECREVIEW_MAX_MCP_REQUEST_MB`, 64 KiB for a client without a token), and secrets are masked
  before storage.
- It **never changes the status of a finding**: `propose_finding_status` only records a proposal,
  that a person approves in the web interface.
- It **never installs a scan rule**: `propose_opengrep_rule` only stores the rule in the
  database; the Controller server installs it once a person approves it.
- In stdio, stdout is kept for the MCP protocol: the logs go to stderr.

See [Security and limits](../../reference/security.md).

## Exposure and replicas

Expose the MCP server with TLS ([built-in or reverse proxy](../tls.md)) to the workstations of
the developers. Behind a reverse proxy or an Ingress, set `SECREVIEW_FORWARDED_ALLOW_IPS`, otherwise
every client shares the address of the proxy in the audit log of the project requests.

The MCP sessions (streamable HTTP) live in the memory of the process that opened them: before
running several replicas, send every request of a session to the same replica (affinity on the
`Mcp-Session-Id` header, see [Kubernetes](../deployment/kubernetes.md#several-replicas)).

The variables of the MCP server: [Configuration](../../reference/configuration.md#mcp-server).

| Command | Role |
|---|---|
| `serve` | Starts the MCP server of the shared mode (streamable HTTP) ([manual installation](../deployment/manual-install.md#5-start-the-mcp-server)) |
| `local` | Starts the MCP server of the local mode (stdio) ([local mode](../../getting-started/stdio.md)) |

All their options: [Command line](../../reference/cli.md#security-review-mcp).

## Enrollment: personal token and project requests

The MCP server **never creates a token** and writes nothing for a client without a token.
Project requests (`request_project`) are always available.

The enrollment server answers as soon as the public URL of the Controller server is known
([`SECREVIEW_PUBLIC_URL`](../../reference/configuration.md#web-interface-and-sessions) or the
**General** page), even before the first token is created. An
[open server](../bearer-tokens.md), which needs no token, is the exception.

| Situation | What a client without a token gets |
|---|---|
| Public URL known | the enrollment server |
| Public URL unknown | `401`: the server could not tell where to create a token |
| [OAuth login](../mcp-oauth.md) on | the `401` that starts the login |

The enrollment goes in three steps.

1. **Personal token.** An MCP client that connects **without** an `Authorization` header is
   not rejected.

    - It reaches a restricted MCP server (same `security-review` name) **without any tool**,
      whose prompts are named like the reviews (`security-review`, `codebase-review`…).
    - These prompts tell the user to sign in to the web interface, to create a **personal MCP
      token** in **My account** (see
      [personal MCP tokens](../../usage/tokens.md#personal-mcp-and-ci-tokens)) and to put it in
      the [host configuration](../../getting-started/host.md#getting-a-token).
    - The link is the public URL of the Controller server followed by `/ui`. It comes from the
      database: copied there from
      [`SECREVIEW_PUBLIC_URL`](../../reference/configuration.md#web-interface-and-sessions), or
      stored by the **General** page. It is read again at most every 30 seconds. No URL: no
      link.
    - The token reaches the projects the user may read. It saves reports and proposals only on
      those of `reports.write`, read at each request.

2. **Project of the review.** Every review prompt starts with the `request_project` tool, with
   the project name (usually the repository name):

    | Case | `status` | Effect |
    |---|---|---|
    | The token may already save reports on the project (`reports.write`) | `accessible` | The review goes on |
    | New project, and the user holds `projects.create` | `created` | Created at once, with its reading and writing for the user |
    | Existing project the user does not read yet, and the user holds `projects.autojoin` | `joined` | The user joins at once |
    | Any other case | `requested` | The agent stops before reviewing, so that no review is lost |

    About joining a project:

    - it gives reading and writing, never triage;
    - a user with `projects.create` can
      [block the autojoin](../../usage/projects.md#blocking-the-autojoin) of a project;
    - a user reads at most 200 projects this way.

    About a `requested` answer:

    - a new project is **pending**: it is not a project yet and gives no access;
    - for an existing project, including one the user reads without `reports.write`, the user
      **requests access** the same way. It is never granted at once, even with
      `projects.create`, except with `projects.autojoin`;
    - the answer is the same in both cases, so that it does not tell which projects exist;
    - a user files one request per project;
    - nothing is recorded for a token without a user on an existing project, or for a user who
      already writes to it.

3. **Approval.** A user holding `projects.create` (the `admin` role among others) approves or
   rejects the request:

    - in the **Pending projects** section of the **Projects** page, where each request is marked
      **New project** or **Access request**;
    - or from the CLI (`existing`: `true` for an access request).

    ```bash
    security-review-controller project list          # requester, address, expiry
    security-review-controller project approve 3     # id of the list
    security-review-controller project reject 4
    ```

    Approving an access request also takes `users.manage`, as giving a role does:
    `projects.create` alone never opens an existing project.

    The approval gives the **requester** the reading and writing of the project (see
    [members](../../usage/projects.md#members)), and creates a new project. Their personal token
    reaches it from the next request, without reconfiguration.

    A request filed with a token without a user shows that token instead of a requester. Its
    approval only creates the project: the token reaches it once an administrator adds the
    project to it (**Tokens** page).

    A request nobody approved within `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` (7 days by
    default) is deleted.

`save_security_report` refuses a project the token does not reach and points to
`request_project`. When a user with `projects.create`
[creates the project](../../usage/projects.md#creating-a-project) on the **Projects** page, its
own pending request is settled; those of other users become access requests.

Safeguards:

- at most 20 requests are pending at a time;
- a user (or a token without a user) requests at most 5 projects per hour;
- a pending request expires after `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS`.

Every request, approval, rejection and expiry is written to the
[audit log](../audit-log.md) (`enrollment.requested`, `enrollment.approved`,
`enrollment.rejected`, with the token, the requesting user and the client address).

## Rejected token: sign in again

A client whose token is **unknown, revoked or expired** gets `401` on `/mcp`
(`error="invalid_token"`).

- The description tells the user to sign in to the web interface (with its URL when it is
  known, as above), to create a new personal MCP token and to replace the old one in the
  [host configuration](../../getting-started/host.md#getting-a-token).
- Such a client never reaches the review tools nor the enrollment server.
- The MCP server logs the rejection as a warning (`Rejected unauthenticated request` /
  `Rejected expired token`).

With the [OAuth login](../mcp-oauth.md) on, this `401` also carries the
`resource_metadata` parameter in its `WWW-Authenticate` challenge, so that a host that supports
OAuth signs in again by itself, and a request without a token gets the same `401` (without
`error`) instead of the enrollment server.

When the Controller server offers no personal MCP token (`SECREVIEW_PERSONAL_MCP_TOKENS=false` or
`SECREVIEW_PERSONAL_TOKENS_ENABLED=false`, stored in the database at its start), the description of the `401`, the instructions and the prompts of the
enrollment server tell the user to sign in through the OAuth login, or to ask an administrator
for an MCP token, instead of creating a personal one.
