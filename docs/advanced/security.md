# Security guarantees in detail

This page lists every security guarantee of Security Review, theme by theme. For the summary
and what you have to do, see [Security and limits](../reference/security.md).

## Processes and transport

### Two separate processes

The MCP server (exposed to the agents) and the Controller server (REST API, web interface,
administration) run separately and only share the database (see
[Architecture](architecture/index.md)).

| Process | Accepts |
|---|---|
| MCP server | `mcp` and `admin` tokens |
| Controller server | Web sessions, `admin` and `api` tokens |
| Controller server, pipeline routes (`/api/v1/ci/`) | Also `ci` tokens |

On `/api/v1/ci/`, a `ci` token reads the gate, SARIF and trend, and runs scans that store reports
of its projects. It reaches nowhere else.

The Controller server exposes no write route without a token. Compromising the exposed MCP server
gives no access to the administration interface.

### HTTP transport

Bearer token authentication and TLS are built in (see [Bearer tokens](bearer-tokens.md) and
[TLS](tls.md)).

- While no token exists, the MCP server stays closed (fail closed). Only the enrollment server,
  which has no tool, is reachable.
- It opens without a token only if it listens on localhost or with
  `SECREVIEW_ALLOW_UNAUTHENTICATED=true`, and the [OAuth login](mcp-oauth.md) is off.
- If it does not listen on localhost, a warning is logged when authentication or TLS is missing.
- The server never generates a TLS certificate. HTTPS uses the certificate given by the operator,
  signed by a [certificate authority](tls.md#certificate-authority).
- The MCP server has no rate limiting. The Controller server limits its REST API (see
  [Accounts](#limits-on-attempts-and-requests)).

### Request body sizes

On the **Controller server**, every body is bounded before it is parsed (`413` beyond):

| Routes | Limit |
|---|---|
| JSON routes, public ones included (login, SSO) | 512 KiB |
| Pack imports | 8 MiB |
| Pipeline scans | `SECREVIEW_MAX_SCAN_REQUEST_MB` |

The declared `Content-Length` is checked first, a chunked body as it is read.

On the **MCP server**, a body on `/mcp` is read only after the token check (`413` beyond):

| Client | Limit |
|---|---|
| Authenticated | `SECREVIEW_MAX_MCP_REQUEST_MB` |
| Without a token, served by the enrollment server | 64 KiB |

A rejected token gets its `401` before its body is read.

## Tokens and roles

### Storage and revocation

Tokens are stored in the database and only their SHA-256 digests are kept. Every request looks up
the digest of the presented token, which reveals nothing usable without a preimage. It then checks
it in constant time.

A revocation is therefore immediate on every instance.

### Roles

Every token has a [role](../usage/tokens.md): `mcp`, `api`, `admin`, `ci` or `metrics`. A token
never creates another personal token.

A token created with `--project` is limited to that project in the MCP tools and the pipeline
routes. Any other project, report or finding is handled as missing (see
[tokens restricted to a project](bearer-tokens.md#tokens-restricted-to-a-project)).

A web user holds at most `SECREVIEW_PERSONAL_TOKENS_PER_USER` personal tokens of each role (1 by
default).

### `mcp` tokens

- An `mcp` token without a project reaches every MCP tool and every project.
- A personal `mcp` token reaches the projects its user may read now. When the user has none, it
  reaches none: never every project by default.
- It saves reports or proposes a status only on the projects of `reports.write`. Reading a project
  never lets an agent write to it.
- It stops when the user is deleted, or must change a password set by an administrator.

### `api` tokens

An `api` token only holds rights of the access control, read at each request:

- **Personal token**: the rights of its user. It is deleted with the user, and never rotated by
  someone else, whose new secret would carry the rights of the user.
- **Role token**: the permissions of its role and its per-project permissions on its projects. Its
  creator must hold each permission.

### `ci` pipeline tokens

- Always restricted to projects. A `ci` token without a project cannot be created, and one found
  without a project reaches none.
- A personal `ci` token reaches the projects its user may read now, and saves scans only on those
  of `reports.write`, like a personal `mcp` token.
- A personal `mcp` token never reaches the pipeline routes (one usage per token).
- It only reads the gate, the SARIF log and the trend of its projects. The other routes of the
  Controller server, `/mcp` and the web interface answer `403`, the other projects `404`.

The pipeline client ([`security-review-ci`](architecture/ci.md)):

- opens no database;
- reads the token from the environment or stdin only;
- refuses plain HTTP outside localhost, credentials in the URL and redirects;
- bounds the answers.

### The `ide` role

The `ide` role is never stored: it marks the OAuth access token of an editor
([`ide` scope](mcp-oauth.md#editors-ide-scope), off by default).

It reaches only `/api/v1/ide/*`, never the MCP server nor another route:

- reading the open findings and the gate of the projects its user reads;
- a stream that says when a project changed, whose token is checked again at most 5 minutes later;
- scanning a file without saving it.

An `mcp` or `ci` token never reaches `/api/v1/ide/*`.

### Expiry and rotation

- An expired token authenticates nothing (`401`).
- `SECREVIEW_TOKEN_MAX_DAYS` bounds the validity of every token created or rotated.
- Expired tokens still count as configured: a server whose tokens have all expired stays closed.
- A rotation stores the digest of the new secret only. The previous digest is kept during the grace
  period (at most 168 hours), compared in constant time like the current one.
- The previous secret of an expired token never comes back.

See [expiry and rotation](bearer-tokens.md#expiry-and-rotation-of-tokens).

### Rejected tokens on `/mcp`

An unknown, revoked or expired token gets a `401`. Its description tells the user to sign in to
the web interface and create a new personal MCP token (see
[rejected token](architecture/mcp-server.md#rejected-token-sign-in-again)). It never reaches the
enrollment server.

The MCP server logs each rejection as a warning, with the client address:
`Rejected unauthenticated request` or `Rejected expired token`. The
`secreview_auth_rejections_total` [metric](../reference/metrics.md) only counts the rejections of
the Controller server.

The address of the web interface given in that description (`SECREVIEW_PUBLIC_URL` + `/ui`) is a
public URL. It holds no credentials: they are refused at start-up and in the web interface, where
each change is audited.

### Metrics

`/metrics` exists on the Controller server only (the MCP server keeps `/mcp` and `/healthz`). It
needs a `metrics` or `admin` token, and a `metrics` token reaches nothing else.

The answer holds counts and project names, never a finding, a token label or a secret. Every label
value is escaped (see [Prometheus metrics](../reference/metrics.md)).

## OAuth login of the MCP clients

`SECREVIEW_MCP_OAUTH_ENABLED` is off by default. The Controller server is the authorization
server; the MCP server only checks the tokens in the database. See
[OAuth login of MCP clients](mcp-oauth.md).

### Clients and codes

- Every client is public: PKCE `S256`, no client secret kept.
- Redirect URIs point to the loopback interface, unless an https host or a scheme is listed by the
  operator. No other site receives a code.
- At most 10,000 requests are pending at once.
- Codes are single use (60 seconds).

### Tokens and grants

- Only the SHA-256 digests of the tokens are stored.
- A refresh rotates both tokens, and a reused refresh token revokes the grant.
- `ide` scope: in the 10 seconds after a refresh, a reused token is only refused, without a
  revocation, as the windows of an editor share the grant.
- A token acts as a personal `mcp` token of its user, on the MCP server only, and is deleted with
  the user.
- A grant only works for the URL of the MCP endpoint it was issued for (RFC 8707 resource). After
  a change of this URL, its tokens are refused and the client logs in again.

### Turning it off

Approving a client needs a web session. It is refused, like every grant and personal `mcp` or `ci`
token, while `SECREVIEW_PERSONAL_TOKENS_ENABLED=false`.

While the login is off, the grants are kept but their tokens are refused.

## Accounts and sessions

### Initial administrator

The Controller server creates it at its first start with a random password that nobody knows,
never logged nor passed through a variable.

The only way to a password is `security-review-controller user reset-password`, run by an
operator, which prints it once.

The password of the initial `admin` account appears once in the logs of the Controller server:
protect them and change it at the first login.

With `SECREVIEW_OIDC_ONLY=true` and OIDC enabled, the password login of the local accounts is
refused (`403`). A disabled or invalid OIDC configuration never locks the local accounts out.

### Passwords

See [user accounts](../usage/user-accounts.md).

- Only a salted **scrypt** digest is stored (N=2¹⁴, r=8, p=5, random 16-byte salt). A stored
  digest with out-of-bounds parameters is refused instead of exhausting the memory.
- 12 to 256 characters, with a lowercase letter, an uppercase letter, a digit and a character that
  is neither. The Controller server checks it, generated passwords included.
- A password set by someone else (first administrator, creation or reset by an administrator) must
  be changed at the first login. Until then the session only reaches **My account** (`403`
  elsewhere).
- User names are limited to `[A-Za-z0-9._@-]`. Only valid user names are logged, never passwords.
- The check takes the same time whether the user name exists or not (dummy digest), and a failure
  always returns the same `401`.

### Limits on attempts and requests

Both are counted in the database, shared by every replica, then answered with `429`:

| What | Limit |
|---|---|
| Login failures, per user name and address | 5 over 15 minutes |
| Login failures, per address | 20 over 15 minutes |
| Requests of an address to the REST API | `SECREVIEW_RATE_LIMIT_*` |

- Requests are counted before the token is checked, so guessing tokens is limited too.
- The counters store SHA-256 digests, never the addresses.

On the routes of the scan engines (`/api/v1/engine/`), which only their access token reaches, only
the refused requests count, against `SECREVIEW_RATE_LIMIT_AUTH_MAX_REQUESTS`. An authenticated
engine is thus never limited. Each request takes a place before it is served and gives it back
unless it is refused, so requests sent at the same time cannot get round the limit.

!!! warning "Behind a reverse proxy"
    The client address is only read from `X-Forwarded-For` for the proxies listed in
    `SECREVIEW_FORWARDED_ALLOW_IPS`. `*` lets any client choose its address and get round the
    limits.

### Sessions

The session is a token signed with `SECREVIEW_SECRET_KEY`, like the OIDC one. The account is
**read again from the database at every request**:

- deletion, a new role or new projects apply immediately;
- a password change draws a new random session version that invalidates every previous session;
- the session must also carry the identifier of the account: it never opens an account created
  again under the same internal number.

The last administrator, local or OIDC (by its roles or an OIDC mapping), can be neither deleted
nor demoted, not even by an OIDC login that no longer names its group.

Without `SECREVIEW_SECRET_KEY`, the Controller server draws a random session secret at every
start, kept in memory only (a warning is logged): sessions end at restart.

## OIDC login (OpenID Connect)

This login is optional. See [OIDC](oidc.md).

### Protocol checks

- *Authorization code* flow with `S256` PKCE and a nonce.
- State bound to the browser by a signed `HttpOnly` / `SameSite=Lax` cookie of 10 minutes.
- Verified ID token: signature by the JWKS keys of the provider, asymmetric algorithms only, never
  `none` nor HMAC; issuer, audience, `azp`, expiry.
- The return URL after login is limited to local paths.

### Accounts

- The account is identified by the issuer and the `sub` of its first login (unique in the
  database), never by a name: a name changed at the provider keeps the account.
- Another `sub` or another issuer is refused.
- An OIDC login never opens a local account of the same name.
- By default (`SECREVIEW_OIDC_AUTO_CREATE_USERS=false`), only an OIDC account created by an
  administrator can log in.

The account is named at its creation by the exact identifier of the
`SECREVIEW_OIDC_USERNAME_CLAIM` claim. There is no fallback to `email` or `sub`, and a value that
is not a valid user name is refused. The claim also binds an account created beforehand by an
administrator: choose one that the user cannot change at the provider.

A deleted OIDC account is revoked, by its name and by its issuer and `sub`. The automatic creation
does not create it again, until an administrator creates it again or allows it again.

### Permissions

The permissions come from the [roles](../usage/access-control.md#roles) of the account:

- those given by an administrator;
- those of the OIDC mappings whose value is exactly a value of the roles claim (other values are
  ignored).

The per-project permissions of the roles apply to the projects of the account only. A project of a
mapping must exist and is never created.

The approval of a requested project gives its requester read access to it: check who asked before
approving.

A session restricted to projects is restricted like a `--project` token. An OIDC session never
opens `/mcp`.

### Session and secrets

- The session is a signed token (HMAC-SHA256, key derived from `SECREVIEW_SECRET_KEY`) that names
  the account, read again at every request: the deletion of the account cuts it at once.
- It is accepted by the Controller server only, never by the MCP server.
- Codes, tokens and secrets are never logged by the Controller server.
- The authorization code does appear in the access logs of a reverse proxy or of uvicorn. This is
  harmless: it is single-use and useless without the PKCE verifier of the cookie.

The secret settings (`SECREVIEW_SECRET_KEY`, `SECREVIEW_OIDC_CLIENT_SECRET`,
`SECREVIEW_TLS_KEYFILE_PASSWORD`, `SECREVIEW_DATABASE_URL`) are typed as secrets: they never
appear in a dump of the settings.

## Web interface and REST API

### Authentication

The REST API always requires a session, or an `admin` or `api` token. Without a user or a token,
it answers `503` instead of granting anonymous rights.

The check is made twice: by the Bearer middleware, then by every route of the API, which refuses
(`401`) any request without an authenticated identity. The API thus never grants rights by
default, even if it is served without the middleware.

### Who decides on a finding

| Action | Who |
|---|---|
| Change a status | Session or `api` token with `findings.triage`, or `admin` token |
| Accept a risk, mark a false positive | Only a person logged in (session) |
| Comment, raise a severity | Only a session with `findings.triage` |

A change of status is logged with the user or the label of the token. A bearer token that tries to
accept a risk or mark a false positive is refused (`403`), even `admin`.

- **Acceptance**: needs a reason and an expiry date (at most `SECREVIEW_MAX_DISMISSAL_DAYS` days).
  The approver is the logged-in user. The finding counts as open again once the date has passed.
- **No expiry date**: allowed, unless `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false`. Set it to
  force a periodic review of every accepted risk.
- **Low risks**: below `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` (`medium` by default), no reason
  nor date is needed, still by a logged-in person recorded as approver. Leave the variable empty to
  require them for every acceptance.
- **False positive**: needs neither (its reason is optional) and records the logged-in user as
  approver.
- **Comments** are append-only: no route edits or deletes one.
- **Raising a severity**: with a justification, logged, never below the severity of the report.
  Lowering a finding goes through a risk acceptance.

A decision carried to the same issue raised by a later report (same project, rule, file and title:
[finding reported again](../usage/triage.md#finding-reported-again)) keeps its approver and its
expiry date: a new report never extends it. Nor does a review lower the severity of an issue raised
again: only the scans of the Controller server do.

### Protected permissions

Only an administrator gives and takes away these two permissions:

- `users.manage`: who holds which permission;
- `settings.manage`: among others, the address of the Controller server to which the MCP servers
  send the tokens of the agents, and from which `scan_codebase` installs `security-review-ci`.

A holder of `users.manage` who is not an administrator cannot change:

- a role or an OIDC mapping that gives one of them;
- the OIDC settings;
- the account or the password of a holder of one.

They get a `403` and an `access.denied` audit event (see
[Protected permissions](../usage/access-control.md#protected-permissions)).

### Browser protections

Pages are served with a strict CSP and the anti-clickjacking headers. Every answer of the
Controller server (API, refusals included) carries:

- `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`;
- a closed CSP when the route sets none;
- over HTTPS, `Strict-Transport-Security: max-age=31536000`. HTTPS means the TLS of the Controller
  server, or `X-Forwarded-Proto` of a proxy listed in `SECREVIEW_FORWARDED_ALLOW_IPS`.

The token is kept in the `sessionStorage` of the tab. Every JSON answer goes through its declared
response model: a field a service would add by mistake (a digest, a secret) is dropped. The answers
that hold a secret (session, new or rotated token, generated password) are sent with
`Cache-Control: no-store`.

### Public downloads

- **Swagger** documentation and OpenAPI schema: disabled by default
  (`SECREVIEW_SWAGGER_ENABLED`). Once enabled they are public, served from local files only with a
  strict CSP, and the data routes stay protected.
- **Pipeline client** (`/api/ci-client/`, `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED`): enabled by
  default (`false` disables it). It is public and read-only, serves only the wheel built from the
  code of the Controller server, with its SHA-256, and tells the version of the Controller server.

## Agents and reviewed code

### Agents never close a finding

The MCP server only offers `propose_finding_status`. It stores a proposal (reason masked and
bounded, author taken from the token) without changing the status nor the gate.

A justified `secreview:ignore` comment does the same when a scan is saved: it hides the match from
the scan but only proposes a status. The reviewed code is untrusted: a prompt injection cannot
dismiss a finding.

Only exception, in local mode (stdio, no web interface): `decide_finding_status` applies a decision
the developer stated, once the developer confirms it through the host (MCP elicitation), which the
model cannot answer. It does not exist over HTTP (see
[decision of the developer in local mode](../reference/prompts-tools.md#decision-of-the-developer-in-local-mode)).

### Agents never install a scan rule

`propose_opengrep_rule` only stores a proposal:

- one rule, reserved `secreview.` prefix refused;
- no secret nor invisible character, reason masked;
- pending proposals bounded by `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS`.

A person logged in with `rules.manage` approves it, which validates it with OpenGrep and never
replaces an installed rule. A bearer token cannot decide.

The Controller server may first run the rule on its test code, before anyone has read it: `search`
and `taint` modes only, no YAML alias, one at a time, within the time and memory limits of a
fragment scan (see
[rules proposed by agents](../review/analysis/opengrep.md#rules-proposed-by-agents)).

### Identity card of a project

- What an agent reports never lowers an exposure nor replaces what a person confirmed (session of
  the web interface with `findings.triage`, never a Bearer token).
- The URLs are neither contacted nor resolved. Credentials, queries and free text are refused in
  them, as they reach other agents.
- The description, free text, is never given to an agent.
- A WAF recommendation never changes a status, a severity or the gate.

### Prompt injection through the reviewed code

The content that the server hands back to a model is marked as data:

- The code of the prompts and the stored evidence of a finding are wrapped in a code fence longer
  than any backtick run they contain, so they cannot close their block.
- Invisible characters (zero-width, bidirectional controls, Unicode tags and supplementary
  variation selectors) are replaced with a visible `<U+XXXX>` marker. Nothing is removed: the
  hidden text becomes readable.

The marker applies to those blocks, to the excerpts of `scan_code`, and to the summary,
description, evidence and recommendation stored in a report (then cut again at
`SECREVIEW_MAX_CONTENT_CHARS`).

The [`AI-*` rules](../review/rules.md#default-rules-by-platform) report hidden characters and text
addressed to an AI agent, so the gate can block them.

The server only sees what the agent sends: it cannot filter the files that the host reads with its
own tools. The [read guard](../review/analysis/read-guard.md), a host-side hook, checks them before
the agent reads them.

### Development standards and Agent Skill

The content of the development standards is handed as is to the AI agent as instructions:

- only the administrators of the Controller server write them (validated and bounded fields, 200
  standards of 50,000 characters at most);
- the MCP server only reads them;
- the task given to the `development-standards` prompt is fenced so that it cannot escape;
- the prompt reminds that a standard never prevails over security (see
  [Development standards](../review/standards.md)).

The Agent Skill export of the review, for agents without MCP, needs `rules.manage`. It is built in
memory and holds no URL nor secret (its script reads them in the environment of the agent). See
[Agent Skill](agent-skill.md#security).

## Projects and enrollment

Enrollment works while the public URL of the Controller server is known; otherwise a client without
a token gets `401`.

A client without a token reaches a restricted MCP server **without any tool**, whose prompts tell
the user to log in to the web interface and create a personal MCP token. Nothing is written without
a token, and no token is ever created for a client. The MCP server serves no other public route
than `/healthz`.

With a token, `request_project`:

- creates a new project only for a user holding `projects.create` (never an existing project);
- otherwise leaves the request **pending** until a user with `projects.create` approves it on the
  Controller server.

The approval gives the requesting user (authenticated by the token, never declared) the reading and
writing of the project, created when new.

For an existing project, the request is an access request, never granted at once, and only approved
by a user who also holds `users.manage`. Exception: a user holding `projects.autojoin` joins it at
once (reading and writing), unless their autojoin is blocked or they already read it. This user
learns which projects exist. For the others, the answer is the same whether the project existed or
not.

The requests are bounded: 20 pending requests, one per user and project, 5 per user or token and
per hour. A request nobody approved within `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` is deleted:
check the requester before approving. Every request is audited.

See [enrollment](architecture/mcp-server.md#enrollment-personal-token-and-project-requests).

## Scans

### No disk access on the MCP side

`scan_code` only works on the given content: the server reads no file from the disk, which avoids
path traversals.

For the whole repository, the pipeline client (`security-review-ci scan-codebase`), run by the
operator on a folder they choose, reads the files without following symbolic links (nor a linked
directory): a file outside that folder is never read. It sends their content to the Controller
server, which scans it without reading its own disk.

### Pipeline scans

`POST /api/v1/ci/scan/code` and `/scan/deps`:

- need a `ci` or `admin` token (a web session is refused) and stay within the projects of the
  token;
- store a report only with `save`;
- bound the request body (`SECREVIEW_MAX_SCAN_REQUEST_MB`, `413` beyond, read after the token
  check), the number of files (`SECREVIEW_MAX_SCAN_FILES`) and their size;
- mask secrets in the excerpts and in the stored report.

The dependency scan never echoes the credentials of a repository URL (`user:password@`) in its
messages or its list of components.

### Dependency files

A file is parsed as data, never executed. An XML file with a `DOCTYPE` or an `ENTITY` is refused.
The expansion of the properties of a `pom.xml` is bounded: a version or property longer than 256
characters, before or after expansion, is reported as unresolved.

### Files already scanned

To [reuse the result of a recent scan](../review/analysis/scan-codebase.md#files-already-scanned),
the Controller server keeps in memory the matches, secrets masked in the excerpts, under a SHA-256
of the files and the rules. It never keeps the content of a file.

The number, size and lifetime of the results are bounded. A result is found only by sending the
same files, after the usual checks of the token and the project.

### Queue of the code scans

`POST /api/v1/ci/scan/queue` needs the same tokens and holds no file, only who waits for which
project.

The id of a place is not a credential: it only works with the token or ticket and the project that
took it. The queue is bounded (500 places, 100 per token), and the rights are checked again when
the files arrive.

### Reviews of the agents without MCP

`POST /api/v1/ci/reports` (`security-review-ci report`) stores a review with the checks of a scan
that saves:

- a `ci` or `admin` token, never a web session nor a scan ticket;
- a personal token only on the projects of `reports.write` of its user, who is the author;
- the bounds and secret masking of `save_security_report`.

### Scan tickets

Tickets serve `scan_codebase` and `scan_changes`, and need the delegation of `scan_code`. See
[scan started by the agent](../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase).

**Issue**

- The Controller server issues a ticket only to an `mcp` or `admin` token that may save reports on
  the project (`reports.write`), at most 20 valid ones per token.
- Only its SHA-256 digest is stored.
- Every issue is audited (`scan_ticket.issued`).

**Use**

- It reaches the code scan and the dependency scan of its project only, **once each**. Only the
  scan asked for with `scope` `code` or `deps`; a scan that fails before storing anything gives it
  back.
- It lasts until it expires (`SECREVIEW_SCAN_TICKET_TTL_SECONDS`, 10 minutes by default). It is
  renewed while its code scan waits for its turn, one hour at most after its issue.
- The rights of the token or user that asked for it are read again at each use.

A ticket is invalidated by a revoked token, or by a user who lost `reports.write`. A ticket asked
with an OAuth access token is also invalidated by a revoked OAuth client, or by the OAuth login
turned off.

The ticket passes through the context of the model, which copies it into the command. It is given
to `security-review-ci` on stdin, never as an argument.

## Outgoing network calls

The MCP server makes none, and does not even load the modules of the Controller server that make
them (advisory download, OIDC, syslog, connectors, version check): a test checks it.

Every connection below is off by default.

### Scan delegation (only exception of the MCP server)

It is turned on by `SECREVIEW_SCANCODE_DELEGATED` on the Controller server, or by an administrator
on the **Activity** page (audited and stored in the database).

- `scan_code` sends its fragment to the Controller server with the token of the agent, to that URL
  only, without proxy nor redirect, answer bounded, token never logged (see
  [fragment scans](../review/analysis/opengrep.md#fragment-scans-scan_code)).
- `scan_codebase` asks the same way for a scan ticket (`POST /api/v1/scan/tickets`).
- `propose_opengrep_rule` asks for the test of its rule (`POST /api/v1/scan/rule-tests`).

An `mcp` token reaches these three routes only on the Controller server. The scan and test routes
answer `404` while the delegation is off.

### OSV advisories

The Controller server downloads them only if an administrator enables it:
`SECREVIEW_OSV_AUTO_UPDATE`, the **OSV database** page (audited), or `advisories update`.

- Only from `SECREVIEW_OSV_URL`, over HTTPS with certificate verification.
- Redirects limited to HTTPS, bounded size (`SECREVIEW_OSV_MAX_DOWNLOAD_MB`).
- With the exploitation data turned on (`SECREVIEW_EXPLOIT_DATA_ENABLED` or the same page, off by
  default), the KEV and EPSS files too, from their own
  addresses, under the same rules, 50 MiB at most each.
- Optional proxy whose credentials are never logged.
- The **Update** button of the web interface (`settings.manage`) is only accepted while the
  download is turned on.

See the
[automatic update](../review/analysis/dependencies.md#automatic-update-by-the-controller-server).

### Outgoing proxy

The proxy (`HTTPS_PROXY` / `NO_PROXY`, or the **General** page) serves the OSV download and the
OIDC provider. Only the name of the changed settings is logged.

!!! warning "Proxy credentials are stored in clear"
    A proxy set in the web interface is stored in the database **with its credentials, in clear**.
    The API never returns them (password replaced by `***`) and the error messages of the history
    are scrubbed of them. Prefer `HTTPS_PROXY` (Kubernetes secret) if the database is not
    protected like a secret.

### OIDC provider

With the [OIDC login](oidc.md) (`SECREVIEW_OIDC_ENABLED`), the Controller server contacts the
configured identity provider: HTTPS only (HTTP only on localhost), redirects limited to HTTPS,
answers bounded to 1 MiB, 10 second timeout.

An administrator can also
[change this configuration in the interface](oidc.md#configuring-oidc-in-the-interface), with the
same checks (an invalid configuration is refused). The **Test the connection** button contacts the
entered issuer, under the same conditions.

The **client secret** entered in the interface is stored in the database **in clear**. The API
never returns it (`***`) and the logs only name the changed settings. Prefer
`SECREVIEW_OIDC_CLIENT_SECRET` (Kubernetes secret) if the database is not protected like a secret.

### Version check

With `SECREVIEW_UPDATE_CHECK_ENABLED=true`, the **About** page asks `api.github.com` for the latest
release of the repository:

- HTTPS only, through the outgoing proxy, redirects limited to HTTPS;
- answer bounded to 512 KiB, 10 second timeout;
- at most one request per Controller server process every 6 hours (15 minutes after a failure).

Only the version and the link of the release are kept (a link outside the releases of the
repository is replaced), and the page only gets a short error code.

When this release is newer, the published security advisories of the repository are read under the
same conditions (answer bounded to 4 MiB). A `critical` or `high` one that affects the running
version and not the latest release shows a banner, only to the users with `settings.manage`.
Nothing about the server is sent, apart from its version in the `User-Agent`.

### Connectors

Every connector is off by default and switched on on the **Connectors** page. All are locked off by
`SECREVIEW_CONNECTORS_ENABLED=false`. See [connectors](connectors.md#security).

The Controller server then sends the findings through it (tickets in the configured Jira,
ServiceNow, GitHub, GitLab and Azure DevOps, records of a third-party connector):

- HTTPS only, through the outgoing proxy, **no redirect**;
- answer bounded to 1 MiB, 15 second timeout;
- texts sent are masked again;
- in Jira they are never read as wiki markup, in GitHub and GitLab never as Markdown (mentions,
  images, links, quick actions), in Azure DevOps never as HTML.

A closed ticket never changes a status: when the connection asks for it (off by default), it only stores
a [proposal](connectors.md#closed-records) that a person approves or rejects.

The secrets entered on the **Connectors** page are stored in clear, never returned (`***`), and
stay bound to the host of their URL. A third-party connector is only loaded when
`SECREVIEW_CONNECTORS_PLUGINS` names it, and only reaches its configured URL through the client of
the Controller server.

The [notification connectors](connectors.md#notifications) (Slack, Teams, e-mail, webhook) send no finding: a title, a
number, project names and a link, never a vulnerability identifier nor code. A webhook address is a
secret: only its host is shown. That of a project may be on any host, set by an administrator only. E-mails only leave over
TLS (STARTTLS or `smtps://`), directly to the configured SMTP server, without the outgoing proxy.

The [Artifactory](connectors.md#artifactory) and [Harbor](connectors.md#harbor) connectors, off by
default too, only read: the SBOMs
of the versions delivered, in the listed repositories, answers bounded to 20 MiB, 60 second
timeout. Only an administrator searches them; a member of a project only sees the applications
linked to it.

### Syslog forwarding

It is enabled by `SECREVIEW_AUDIT_SYSLOG_ADDRESS`, or by a server set on the **Audit log** page
(`settings.manage`; `udp://`, `tcp://` or `tls://` only, the change audited).

The Controller server sends the [audit events](audit-log.md#forwarding-to-syslog) to that server:
UDP or TCP in clear, TLS with the certificate and host name of the server verified, or Unix socket;
no proxy. The events hold no secret (masked details), and the MCP server still connects nowhere.

### Scan engines

With `SECREVIEW_SCAN_ENGINE_TOKEN` (unset by default), the Controller server sends the files of the
code scans to the enrolled [scan engines](architecture/scan-engine.md#security):

- with a shared secret, to the URL each one gave at its enrollment only;
- this URL is an IP address of `SECREVIEW_SCAN_ENGINE_NETWORKS` (private networks by default);
- without proxy nor redirect, answer bounded and validated.

An engine refuses any request without the secret before reading it, reads no database, and writes
nothing but its copy of the OpenGrep rules.

Its only outgoing connection goes to `SECREVIEW_CONTROLLER_URL`, without proxy nor redirect,
answers bounded and validated. It enrolls there with the same secret and gets its own OAuth client
(`client_credentials`, SHA-256 digests only kept, revocable on the **Activity** page). It reads the
rules with a short-lived access token of the `engine` role, which reaches `/api/v1/engine/*` only.

## Data, logs and local mode

### Audit log

Triage decisions, agent proposals, creations, rotations and revocations of tokens and project
requests are written in the same transaction as the change, with their actor (`user:`, `token:`,
`cli`, `anonymous`).

The details are bounded and masked, and never hold a token or a password. No tool nor route edits
an event: only the purge of `SECREVIEW_AUDIT_RETENTION_DAYS` deletes them (see
[audit log](audit-log.md)).

### Application logs

- Each message stays on one line, its line breaks written as escapes (`\n`, `\r`...): a value sent
  by a client, such as a token label or a user name, cannot forge a log entry. Only a traceback
  keeps its lines.
- A token label, written in every log line of the token, is refused when it holds a control
  character (escape sequence, invisible character).
- Logs go to stderr (stdout is reserved for the protocol with stdio).

### Database

- SQL queries go through the ORM (bound parameters). Input sizes, the number of findings and the
  pagination are bounded.
- Every project name is [normalized](../reference/prompts-tools.md#project-name) before use: only
  letters, digits and single dashes reach the database, the logs, the metric labels and the file
  names.
- The schema is migrated by Alembic. The HTTP MCP server never changes it and refuses to serve a
  database that is not at the expected revision.

### Scan rules

The default rules (`default_rules.toml`) are copied into the database at first start. If the
database cannot be reached or was never initialized, the server applies this file directly: the
scan never runs without rules. An administrator can edit or disable a default rule, but not delete
it (see [Rules](../review/rules.md#default-rules)).

### Local mode (stdio)

Local mode runs on SQLite only. It has no token, so it refuses a shared database (PostgreSQL...)
where it would bypass the permissions of the projects and migrate the schema of the team (see
[Local mode](../getting-started/stdio.md)).

## Limits in detail

### Static analysis

With the [OpenGrep engine](../review/analysis/opengrep.md), the scan is a static analysis (SAST).
It follows the data flow within a file, across its functions, and, in a codebase scan, from one
file to another
([cross-file analysis](../review/analysis/opengrep.md#cross-file-analysis), enabled by default,
chains of at most `SECREVIEW_OPENGREP_INTERFILE_DEPTH` calls). It is
[measured on the OWASP Benchmark](../reference/detection-benchmark.md).

It does not build a full semantic model of the program (complete call graph, dependency injection,
reflection), does not follow a value stored then read back (second-order injection), and has no
rules for C and C++.

Data flows (taint analysis) are only followed by this engine, on the Controller server, during a
scan of the codebase, or for `scan_code` when it is
[delegated to the Controller server](../review/analysis/opengrep.md#fragment-scans-scan_code).
Otherwise `scan_code` only applies the line-by-line patterns.

### Author of a report

The `author` of a report (developer username) is the user of the personal token that saved it, set
by the server whatever the client passes. With a token without a user (created by an
administrator), it is declared by the client: anyone holding such a token of the project can name
someone else.

`submitted_by`, the label of the token that saved the report, is always set by the server (see
[author of a report](../reference/prompts-tools.md#author-of-a-report)).

An `author` is often an email address, that is personal data, kept as long as the report. In the
web interface and the REST API, only a holder of `users.manage` or `tokens.manage` sees it (the
others cannot find it by the filter, the search or the sort either). The MCP tools, resources and
prompts never return it, nor filter by it.
