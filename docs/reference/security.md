# Security and limits

## Security of the server itself

- **Two processes**: the MCP server (exposed to the agents) and the Controller server (REST API, web
  interface, administration) run separately and only share the database (see
  [Architecture](../advanced/architecture/index.md)). The MCP server only accepts
  the `mcp` and `admin` tokens, the Controller server only web sessions and `admin` and `api` tokens, plus `ci`
  on its pipeline routes (`/api/v1/ci/`: gate, SARIF and trend in read only, scans that store
  reports of its projects) and nowhere else. The
  Controller server exposes no write route without a token: and the
  compromise of the exposed MCP server gives no access to the administration interface.
- **HTTP transport**: Bearer token authentication and TLS are built in (see
  [Bearer tokens](../advanced/bearer-tokens.md) and [TLS](../advanced/tls.md)). Tokens are stored in the
  database and only their SHA-256 digests are kept. Every request looks up the digest of the
  presented token, which reveals nothing usable without a preimage, then checks it in constant
  time: a revocation is therefore immediate on every instance. A token created with `--project`
  is limited to that project in the MCP tools and the pipeline routes: any other project, report
  or finding is handled as missing (see
  [tokens restricted to a project](../advanced/bearer-tokens.md#tokens-restricted-to-a-project)).
  While no token exists, the MCP server stays closed (fail closed: only the enrollment server,
  which has no tool, is reachable),
  unless it listens on localhost or `SECREVIEW_ALLOW_UNAUTHENTICATED=true` and the
  [OAuth login](../advanced/mcp-oauth.md) is off.
  If it does not listen on localhost, a warning is logged when authentication or TLS is missing.
  The server never generates a TLS certificate: HTTPS uses the certificate given by the
  operator, signed by a [certificate authority](../advanced/tls.md#certificate-authority).
  There is no rate limiting.
  Every token has a [role](../usage/tokens.md) (`mcp`, `api`, `admin`, `ci`,
  `metrics`). The `ide` role is never stored: it marks the OAuth access token of an editor
  ([`ide` scope](../advanced/mcp-oauth.md#editors-ide-scope), off by default), which reaches
  only `/api/v1/ide/*` (reading the open findings and the gate of the projects its user reads,
  a stream that says when a project changed, whose token is checked again at most 5 minutes later,
  scanning a file without saving it), never the MCP server nor another route; an `mcp` or `ci`
  token never reaches `/api/v1/ide/*`. An `api` token only holds rights of the access control, read at each request: those
  of its user (personal token, deleted with the user, never rotated by someone else, whose new
  secret would carry the rights of the user) or of its role and its per-project permissions on its
  projects (role token, whose creator must hold each permission). A token never creates another personal token. An `mcp`
  token without a project reaches every MCP tool and every project; a personal `mcp` token
  reaches the projects its user may read now, none when the user has none (never every project
  by default), and saves reports or proposes a status only on those of `reports.write`: reading
  a project never lets an agent write to it, and stops when the user is deleted or must change a password set by an
  administrator. A web user holds at most
  `SECREVIEW_PERSONAL_TOKENS_PER_USER` personal tokens of each role (1 by default).
- **Expiry and rotation of tokens**: an expired token authenticates nothing (`401`), and
  `SECREVIEW_TOKEN_MAX_DAYS` bounds the validity of every token created or rotated. Expired
  tokens still count as configured: a server whose tokens have all expired stays closed. A
  rotation stores the digest of the new secret only; the previous digest is kept during the grace
  period (at most 168 hours), compared in constant time like the current one, and the previous
  secret of an expired token never comes back (see
  [expiry and rotation](../advanced/bearer-tokens.md#expiry-and-rotation-of-tokens)).
- **Rejected tokens on `/mcp`**: an unknown, revoked or expired token gets a `401` whose
  description tells the user to sign in to the web interface and create a new personal MCP
  token (see [rejected token](../advanced/architecture/mcp-server.md#rejected-token-sign-in-again)); it never
  reaches the enrollment server. Each rejection is also logged as a warning by the MCP server
  (`Rejected unauthenticated request` / `Rejected expired token`, with the client address); the
  `secreview_auth_rejections_total` [metric](metrics.md) only counts the
  rejections of the Controller server. The address of the web interface given in that description
  (`SECREVIEW_PUBLIC_URL` + `/ui`) is a public URL:
  it holds no credentials (refused at start-up and in the web interface, where each change is
  audited).
- **OAuth login of the MCP clients** (`SECREVIEW_MCP_OAUTH_ENABLED`, off by default): the
  Controller server is the authorization server, the MCP server only checks the tokens in the
  database. Every client is public (PKCE `S256`, no client secret kept), its redirect URIs point
  to the loopback interface unless an https host or a scheme is listed by the operator (no
  other site receives a code); at most 10,000 requests are pending at once; codes are single use (60 seconds), only the SHA-256
  digests of the tokens are stored, a refresh rotates both tokens and a reused refresh token
  revokes the grant (`ide` scope: refused only, without a revocation, in the 10 seconds after a
  refresh, as the windows of an editor share the grant). Approving a client needs a web session and is refused, like every grant and
  personal `mcp` or `ci` token, while `SECREVIEW_PERSONAL_TOKENS_ENABLED=false`; a token
  acts as a personal `mcp` token of its user, on the MCP server only, and is deleted with the
  user; a grant only works for the URL of the MCP endpoint it was issued for (RFC 8707
  resource): after a change of this URL, its tokens are refused and the client logs in again;
  while the login is off, the grants are kept but their tokens are refused (see
  [OAuth login of MCP clients](../advanced/mcp-oauth.md)).
- **Audit log**: triage decisions, agent proposals, creations, rotations and revocations of
  tokens and project requests are written in the same transaction as the change,
  with their actor (`user:`, `token:`, `cli`, `anonymous`). The details are bounded and masked,
  and never hold a token or a password; no tool nor route edits an event, only the purge of
  `SECREVIEW_AUDIT_RETENTION_DAYS` deletes them (see [audit log](../advanced/audit-log.md)).
- **Application logs**: each message stays on one line, its line breaks written as escapes
  (`\n`, `\r`...): a value sent by a client, such as a token label or a user name, cannot forge
  a log entry. Only a traceback keeps its lines. A token label, written in every log line of
  the token, is refused when it holds a control character (escape sequence, invisible
  character).
- **Metrics**: `/metrics` exists on the Controller server only (the MCP server keeps `/mcp`
  and `/healthz`), behind a `metrics` or `admin` token; a `metrics` token
  reaches nothing else. The answer holds counts and project names, never a finding, a token
  label or a secret, and every label value is escaped (see
  [Prometheus metrics](metrics.md)).
- **Pipeline tokens** (`ci`): always restricted to projects (a `ci` token without a project
  cannot be created, and one found without a project reaches none); a personal `ci` token
  reaches the projects its user may read now and saves scans only on those of `reports.write`,
  like a personal `mcp` token, which never reaches the pipeline routes (one usage per token). It only reads the gate, the
  SARIF log and the trend of its projects; the other routes of the Controller server, `/mcp` and the
  web interface answer `403`, the other projects `404`. The pipeline client
  ([`security-review-ci`](../advanced/architecture/ci.md)) opens no
  database, reads the token from the environment or stdin only, refuses plain HTTP outside
  localhost, credentials in the URL and redirects, and bounds the answers.
- **Enrollment** (while the public URL of the Controller server is known; otherwise `401`): a
  client without a token reaches a restricted MCP server **without any tool**, whose prompts tell the user to create a personal
  MCP token in the web interface, after logging in: nothing is written without a token, and the
  MCP server serves no other public route than `/healthz`. No token is ever created for a
  client. With a token, `request_project` creates a new project only for a user holding
  `projects.create` (never an existing project); otherwise the request is **pending** until a
  user with `projects.create` approves it on the Controller server, which gives the requesting user
  (authenticated by the token, never declared) the reading and writing of the project, created
  when new.
  For an existing project, the request is an access request, never granted at once, and only
  approved by a user who also holds `users.manage`, except for a user holding
  `projects.autojoin`, who joins it at once (reading and writing) unless its autojoin is blocked
  or the user already reads it (this user learns which projects exist). For the others, the
  answer is the same whether the project existed or not. The requests are bounded (20 pending
  requests, one per user and project, 5 per user or token and per hour), and a request nobody approved within
  `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` is deleted: check the requester before approving.
  Every request is audited. See
  [enrollment](../advanced/architecture/mcp-server.md#enrollment-personal-token-and-project-requests).
- **Outgoing network calls**: the MCP server makes none, and does not even load the modules
  of the Controller server that make them (advisory download, OIDC, syslog, connectors, version check):
  a test checks it. Only exception, disabled by default: with `SECREVIEW_SCANCODE_DELEGATED` set
  on the Controller server (or the delegation turned on by an administrator on the **Activity**
  page), audited and stored in the database,
  `scan_code` sends its fragment to the Controller server with the token of the agent, to that URL
  only, without proxy nor redirect, answer bounded, token never logged (see
  [fragment scans](../review/analysis/opengrep.md#fragment-scans-scan_code)); `scan_codebase`
  asks the same way for a scan ticket (`POST /api/v1/scan/tickets`), and `propose_opengrep_rule` for
  the test of its rule (`POST /api/v1/scan/rule-tests`). An `mcp` token reaches these three routes
  only, and the scan and test routes answer `404` while the delegation is off. The Controller server only downloads the OSV advisories if an administrator enables it
  (`SECREVIEW_OSV_AUTO_UPDATE`, the **OSV database** page, audited, or `advisories update`): only from `SECREVIEW_OSV_URL` over
  HTTPS with certificate verification, redirects limited to HTTPS, bounded size
  (`SECREVIEW_OSV_MAX_DOWNLOAD_MB`), optional proxy whose credentials are never logged. The
  **Update** button of the web interface (`settings.manage` permission) is only accepted while
  the download is turned on. The outgoing proxy (`HTTPS_PROXY` / `NO_PROXY`, or the **General**
  page) serves the OSV download and the OIDC provider; only the name of the changed settings
  is logged. A proxy set in the web interface is stored in the database **with its credentials,
  in clear**: the API never returns them (password replaced by `***`) and the error messages of
  the history are scrubbed of them, but prefer `HTTPS_PROXY` (Kubernetes secret) if the
  database is not protected like a secret. See the
  [automatic update](../review/analysis/dependencies.md#automatic-update-by-the-controller-server). With the
  [OIDC login](../advanced/oidc.md) (`SECREVIEW_OIDC_ENABLED`,
  disabled by default), the Controller server also contacts the configured identity provider: HTTPS
  only (HTTP only on localhost), redirects limited to HTTPS, answers bounded to 1 MiB, 10 second
  timeout. This configuration can also be
  [changed in the interface](../advanced/oidc.md#configuring-oidc-in-the-interface) by an
  administrator, with the same checks (an invalid configuration is refused); the **Test the
  connection** button contacts the entered issuer, under the same conditions. The **client
  secret** entered in the interface is stored in the database **in clear**: the API never
  returns it (`***`) and the logs only name the changed settings; prefer
  `SECREVIEW_OIDC_CLIENT_SECRET` (Kubernetes secret) if the database is not protected like a
  secret. With `SECREVIEW_UPDATE_CHECK_ENABLED=true` (disabled by default), the **About** page
  asks `api.github.com` for the latest release of the repository: HTTPS only, through the
  outgoing proxy, redirects limited to HTTPS, answer bounded to 512 KiB, 10 second timeout, at
  most one request per Controller server process every 6 hours (15 minutes after a failure); only the
  version and the link of the release are kept (a link outside the releases of the repository
  is replaced), and the page only gets a short error code. When this release is newer, the
  published security advisories of the repository are read under the same conditions (answer
  bounded to 4 MiB): a `critical` or `high` one that affects the running version and not the
  latest release shows a banner, only to the users with `settings.manage`. Nothing about the
  server is sent, apart from its version in the `User-Agent`. Once a
  connector is switched on on the **Connectors** page (every one off by default, all locked
  off by `SECREVIEW_CONNECTORS_ENABLED=false`), the Controller server sends the findings through it
  (tickets in the configured Jira, ServiceNow, GitHub and GitLab, records of a third-party connector): HTTPS
  only, through the outgoing proxy, **no redirect**, answer bounded to 1 MiB, 15 second timeout; the texts sent are masked again and, in Jira,
  never read as wiki markup, in GitHub and GitLab never read as Markdown (mentions, images, links,
  quick actions); the secrets entered on the **Connectors** page are stored in clear
  and never returned (`***`) and stay bound to the host of their URL; a third-party connector
  is only loaded when `SECREVIEW_CONNECTORS_PLUGINS` names it and only reaches its configured
  URL through the client of the Controller server, see [connectors](../advanced/connectors.md#security).
  The [Artifactory](../advanced/connectors.md#artifactory) connector, off by default too, only reads: the
  SBOMs of the versions delivered, in the listed repositories, answers bounded to 20 MiB, 60 second
  timeout; only an administrator searches them, a member of a project only sees the applications linked
  to it. With
  `SECREVIEW_AUDIT_SYSLOG_ADDRESS` or a server set on the **Audit log** page (disabled by
  default; `settings.manage` permission, `udp://`, `tcp://` or `tls://` only, the change
  audited), the Controller server sends the
  [audit events](../advanced/audit-log.md#forwarding-to-syslog) to that syslog server (UDP
  or TCP in clear, TLS with the certificate and host name of the server verified, or Unix
  socket; no proxy); the events hold no secret (masked details), and the MCP server still
  connects nowhere. With `SECREVIEW_SCAN_ENGINE_TOKEN` (unset by default), the Controller server
  sends the files of the code scans to the enrolled
  [scan engines](../advanced/architecture/scan-engine.md#security) with a shared secret, to the
  URL each one gave at its enrollment only, an IP address of `SECREVIEW_SCAN_ENGINE_NETWORKS`
  (private networks by default), without proxy nor redirect, answer bounded and validated; an engine refuses any
  request without the secret before reading it and writes nothing but its copy of the OpenGrep
  rules. An engine reads no database: it enrolls with the Controller server at
  `SECREVIEW_CONTROLLER_URL` with the same secret, gets its own OAuth client
  (`client_credentials`, SHA-256 digests only kept, revocable on the **Activity** page) and
  reads the rules with a short-lived access token of the `engine` role, which reaches
  `/api/v1/engine/*` only; to that URL only, without proxy nor redirect, answers bounded and
  validated: its only outgoing connection.
- **Initial administrator**: created by the Controller server at its first start with a random
  password that nobody knows, never logged nor passed through a variable; the only way to a
  password is `security-review-controller user reset-password`, run by an operator, which
  prints it once. With `SECREVIEW_OIDC_ONLY=true` and OIDC enabled, the
  password login of the local accounts is refused (`403`); a disabled or invalid OIDC
  configuration never locks the local accounts out.
- **Web interface** (Controller server): the REST API always requires a session or an `admin` or `api`
  token;
  without a user or a token, it answers `503` instead of granting anonymous rights. Only a
  session or an `api` token with the `findings.triage` permission, or an `admin` token, changes the status of a
  finding (action logged with the user or the label of the token), and only a person logged in to the interface (session) accepts a risk or marks a false
  positive: a bearer token is refused (`403`), even `admin`. An acceptance needs a reason and
  an expiry date (at most `SECREVIEW_MAX_DISMISSAL_DAYS` days); the approver is the logged-in
  user, and the finding counts as open again once the date has passed. A false positive needs
  neither (its reason is optional) and still records the logged-in user as approver. An
  acceptance may have no expiry date, unless `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false`:
  set it to force a periodic review of every accepted risk. A risk less severe than
  `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` (`medium` by default) is accepted with no reason nor
  date, still by a logged-in person who is recorded as approver; leave the variable empty to
  require them for every acceptance. Comments on a finding follow the
  same rule (session with `findings.triage`) and are append-only: no route edits or deletes one.
  So does raising the severity of a finding: with a justification, logged, never below the
  severity of the report (lowering a finding goes through a risk acceptance).
- **Protected permissions**: `users.manage` (who holds which permission) and `settings.manage`
  (among others, the address of the Controller server to which the MCP servers send the tokens
  of the agents and from which `scan_codebase` installs `security-review-ci`) are given
  and taken away by an administrator only. A holder of `users.manage` who is not an
  administrator can neither change a role or an OIDC mapping that gives one of them, nor the
  OIDC settings, nor the account or the password of a holder of one: `403` and an
  `access.denied` audit event (see
  [Protected permissions](../usage/access-control.md#protected-permissions)).
- **Identity card of a project**: what an agent reports never lowers an exposure nor replaces what a person
  confirmed (session of the web interface with `findings.triage`, never a Bearer token). The URLs are
  neither contacted nor resolved; credentials, queries and free text are refused in them, as they reach other
  agents. The description, free text, is never given to an agent. A WAF recommendation never changes a status, a severity or the gate.
- **Agents never install a scan rule**: `propose_opengrep_rule` only stores a proposal (one
  rule, reserved `secreview.` prefix refused, no secret nor invisible character, reason masked,
  pending proposals bounded by `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS`). A person logged in
  with `rules.manage` approves it, which validates it with OpenGrep and never replaces an
  installed rule; a bearer token cannot decide. The Controller server may first run the rule on
  its test code, before anyone has read it: `search` and `taint` modes only, no YAML alias, one
  at a time, within the time and memory limits of a fragment scan ([rules proposed by
  agents](../review/analysis/opengrep.md#rules-proposed-by-agents)).
- **Agents never close a finding**: the MCP server only offers `propose_finding_status`, which
  stores a proposal (reason masked and bounded, author taken from the token) without changing
  the status nor the gate. A justified `secreview:ignore` comment does the same when a scan is
  saved: it hides the match from the scan but only proposes a status. The reviewed code is untrusted: a prompt injection cannot dismiss a
  finding. Only exception, in local mode (stdio, no web interface): `decide_finding_status`
  applies a decision the developer stated, once the developer confirms it through the host
  (MCP elicitation), which the model cannot answer; it does not exist over HTTP ([decision of
  the developer in local mode](prompts-tools.md#decision-of-the-developer-in-local-mode)).
  A decision carried to the same issue raised by a later report (same project, rule,
  file and title: [finding reported again](../usage/triage.md#finding-reported-again))
  keeps its approver and its expiry date: a new report never extends it. Nor does a review lower
  the severity of an issue raised again: only the scans of the Controller server do. Pages are served with a strict CSP and the anti-clickjacking headers, and every
  answer of the Controller server (API, refusals included) carries `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, a closed CSP when the route sets
  none and, over HTTPS (TLS of the Controller server, or `X-Forwarded-Proto` of a proxy listed in
  `SECREVIEW_FORWARDED_ALLOW_IPS`), `Strict-Transport-Security: max-age=31536000`; the token is
  kept in the `sessionStorage` of the tab. The Swagger documentation and its OpenAPI schema
  are disabled by default (`SECREVIEW_SWAGGER_ENABLED`); once enabled they are public, served
  from local files only with a strict CSP, and the data routes stay protected. The download of
  the pipeline client (`/api/ci-client/`, `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED`) is enabled
  by default (`false` disables it): it is public and read-only, serves only the wheel built from the
  code of the Controller server, with its SHA-256, and tells the version of the Controller server. The check is made twice: by the Bearer
  middleware, then by every route of the API, which refuses (`401`) any request without an
  authenticated identity. The API thus never grants rights by default, even if it is served
  without the middleware. Every JSON answer goes through its declared response model: a field
  a service would add by mistake (a digest, a secret) is dropped instead of being returned. The
  answers that hold a secret (session, new or rotated token, generated password) are sent with
  `Cache-Control: no-store`.
- **Prompt injection through the reviewed code**: the content that the server hands back to a
  model is marked as data. The code of the prompts and the stored evidence of a finding are
  wrapped in a code fence longer than any backtick run they contain, so they cannot close their
  block. Invisible characters (zero-width, bidirectional controls, Unicode tags and supplementary
  variation selectors) are replaced with a visible `<U+XXXX>` marker in these blocks, in the
  excerpts of `scan_code` and in the summary, description, evidence and recommendation stored
  in a report (then cut again at `SECREVIEW_MAX_CONTENT_CHARS`): nothing is removed, the hidden
  text becomes readable. The
  [`AI-*` rules](../review/rules.md#default-rules-by-platform) report hidden characters and
  text addressed to an AI assistant, so the gate can block them. The server only sees what the
  agent sends: it cannot filter the files that the host reads with its own tools; the
  [read guard](../review/analysis/read-guard.md), a host-side hook, checks them before the assistant
  reads them.
- **User accounts** ([user name and password](../usage/user-accounts.md)): only
  a salted **scrypt** digest (N=2¹⁴, r=8, p=5, random 16-byte salt) is stored; a stored digest
  with out-of-bounds parameters is refused instead of exhausting the memory. Passwords of 12 to
  256 characters, with a lowercase letter, an uppercase letter, a digit and a character that is
  neither (checked by the Controller server, generated passwords included); a password set by someone
  else (first administrator, creation or reset by an administrator) must be changed at the first
  login: until then the session only reaches **My account** (`403` elsewhere), user names limited to `[A-Za-z0-9._@-]`. The check takes the same time
  whether the user name exists or not (dummy digest), and a failure always returns the same
  `401`. Failures are limited in the database, shared by every replica (5 per user name and
  address, 20 per address, over 15 minutes, then `429`), and so are the requests of an address
  to the REST API (`SECREVIEW_RATE_LIMIT_*`, counted before the token is checked, so that
  guessing tokens is limited too; on the routes of the scan engines, `/api/v1/engine/`, which
  only their access token reaches, only the refused requests count, against
  `SECREVIEW_RATE_LIMIT_AUTH_MAX_REQUESTS`, so that an authenticated engine is never limited (each
  request takes a place before it is served and gives it back unless it is refused: requests
  sent at the same time cannot get round the limit); the counters store SHA-256 digests, never the addresses); behind a reverse proxy, the client address is only read from
  `X-Forwarded-For` for the proxies listed in `SECREVIEW_FORWARDED_ALLOW_IPS` (`*` lets any
  client choose its address and get round the limits). Only valid user names are logged, never passwords. The session is a
  token signed with `SECREVIEW_SECRET_KEY`, like the OIDC one, but the account is **read
  again from the database at every request**: deletion, new role or new projects apply
  immediately, and a password change draws a new random session version that invalidates every
  previous session. The session must also carry the identifier of the account: it never opens
  an account created again under the same internal number. The last administrator, local or
  OIDC (by its roles or an OIDC mapping), can be neither deleted nor demoted, not even by an OIDC
  login that no longer names its group. The password
  of the initial `admin` account appears once in the logs of the Controller server: protect them and
  change it at the first login.
- **OIDC login (OpenID Connect)**, optional: *authorization code* flow with `S256` PKCE, state
  bound to the browser by a signed `HttpOnly` / `SameSite=Lax` cookie of 10 minutes, nonce,
  verified ID token (signature by the JWKS keys of the provider, asymmetric algorithms only,
  never `none` nor HMAC; issuer, audience, `azp`, expiry). The permissions come from the
  [roles](../usage/access-control.md#roles) of the account: those given by an administrator and those
  of the OIDC mappings whose value is exactly a value of the roles claim (other values are
  ignored; the per-project permissions of the roles apply to the projects of the account only,
  a project of a mapping must exist and is never created); an OIDC session never
  opens `/mcp`. The account is identified by the issuer and the `sub` of its first login (unique
  in the database), never by a name: a name changed at the provider keeps the account. It is
  named at its creation by the exact identifier of the `SECREVIEW_OIDC_USERNAME_CLAIM` claim (no
  fallback to `email` or `sub`, value refused if it is not a valid user name), which also binds
  an account created beforehand by an administrator: choose a claim that the user cannot change
  at the provider. By
  default (`SECREVIEW_OIDC_AUTO_CREATE_USERS=false`), only an OIDC account created by an
  administrator can log in. An OIDC login never opens a local account of the same name, and the
  account is bound to the issuer and the `sub` of its first login: another `sub` or another
  issuer is refused. A deleted OIDC
  account is revoked, by its name and its issuer and `sub`: the automatic creation does not create it again, until an administrator
  creates it again or allows it again. The approval of a requested project gives its requester
  read access to it: check who asked before approving. A session restricted to projects is
  restricted like a `--project` token. The session is a signed token (HMAC-SHA256, key derived
  from `SECREVIEW_SECRET_KEY`) that names the account, read again at every request: the
  deletion of the account cuts it at once. It is accepted by the Controller server only, never by the
  MCP server. The return URL after login is limited to local paths. Codes, tokens and secrets
  are never logged by the Controller server; the authorization code does appear in the access logs of
  a reverse proxy or of uvicorn, which is harmless: it is single-use and useless without the
  PKCE verifier of the cookie. The secret settings (`SECREVIEW_SECRET_KEY`,
  `SECREVIEW_OIDC_CLIENT_SECRET`, `SECREVIEW_TLS_KEYFILE_PASSWORD`, `SECREVIEW_DATABASE_URL`)
  are typed as secrets: they never appear in a dump of the settings. Without
  `SECREVIEW_SECRET_KEY`, the Controller server draws a random session secret at every start, kept in
  memory only (a warning is logged): sessions end at restart.
- **No disk access on the MCP side**: `scan_code` only works on the given content; the server
  reads no file from the disk, which avoids path traversals. For the whole repository scan,
  the pipeline client (`security-review-ci scan-codebase`), run by the operator on a folder they
  choose, reads the files without following symbolic links (nor a linked directory: a file
  outside that folder is never read) and sends their content to the
  Controller server, which scans it without reading its own disk.
- **Pipeline scans**: `POST /api/v1/ci/scan/code` and `/scan/deps` need a `ci` or `admin`
  token (a web session is refused) and stay within the projects
  of the token; they store a report only with `save`. The request body is bounded
  (`SECREVIEW_MAX_SCAN_REQUEST_MB`, `413` beyond, read after the token check), as are the
  number of files (`SECREVIEW_MAX_SCAN_FILES`) and their size; secrets are masked in the
  excerpts and in the stored report, and the dependency scan never echoes the credentials of a
  repository URL (`user:password@`) in its messages or its list of components.
- **Files already scanned**: to [reuse the result of a recent
  scan](../review/analysis/scan-codebase.md#files-already-scanned), the Controller server keeps in memory
  the matches, secrets masked in the excerpts, under a SHA-256 of the files and the rules, never the
  content of a file. The number, size and lifetime of the results are bounded. A result is found only by
  sending the same files, after the usual checks of the token and the project.
- **Queue of the code scans**: `POST /api/v1/ci/scan/queue` needs the same tokens and holds no file,
  only who waits for which project. The id of a place is not a credential: it only works with the
  token or ticket and the project that took it. The queue is bounded (500 places, 100 per token), and
  the rights are checked again when the files arrive.
- **Reviews of the agents without MCP**: `POST /api/v1/ci/reports` (`security-review-ci
  report`) stores a review with the checks of a scan that saves: a `ci` or `admin` token, never
  a web session nor a scan ticket, a personal token only on the projects of `reports.write` of
  its user (who is the author), and the bounds and secret masking of `save_security_report`.
- **Scan tickets** (`scan_codebase` and `scan_changes`, needs the delegation of `scan_code`): the Controller
  server issues a ticket only to an `mcp` or `admin` token that may save reports on the project
  (`reports.write`), at most 20 valid ones per token. Only its SHA-256 digest is stored; it
  reaches the code scan and the dependency scan of its project only, **once each** (only the scan
  asked for with `scope` `code` or `deps`; a scan that fails before storing anything gives it
  back), until it expires
  (`SECREVIEW_SCAN_TICKET_TTL_SECONDS`, 10 minutes by default, renewed while its code scan waits
  for its turn, one hour at most after its issue), with the rights of the token or
  user that asked for it read again at each use (a revoked token, a revoked OAuth client or
  the OAuth login turned off for a ticket asked with an OAuth access token, or a user who lost
  `reports.write`, invalidates it). The ticket passes through the context of the model, which
  copies it into the command, and gives it to `security-review-ci` on stdin, never as an
  argument. Every issue is audited (`scan_ticket.issued`). See
  [scan started by the agent](../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase).
- **Request bodies of the Controller server**: every body is bounded before it is parsed, `413`
  beyond: 512 KiB for the JSON routes, public ones included (login, SSO), 8 MiB for the
  pack imports and `SECREVIEW_MAX_SCAN_REQUEST_MB` for the pipeline scans. The declared
  `Content-Length` is checked first, a chunked body as it is read.
- **Dependency files**: a file is parsed as data, never executed. An XML file with a `DOCTYPE` or
  an `ENTITY` is refused, and the expansion of the properties of a `pom.xml` is bounded: a version
  or property longer than 256 characters, before or after expansion, is reported as unresolved.
- **Request bodies of the MCP server**: a body on `/mcp` is read only after the token check
  and bounded (`413` beyond): `SECREVIEW_MAX_MCP_REQUEST_MB` for an authenticated client,
  64 KiB for a client without a token served by the enrollment server. A rejected token gets
  its `401` before its body is read.
- **Database**: SQL queries go through the ORM (bound parameters); input sizes, the number of
  findings and the pagination are bounded. Every project name is
  [normalized](prompts-tools.md#project-name) before use: only letters, digits and
  single dashes reach the database, the logs, the metric labels and the file names. The schema is migrated by Alembic; the HTTP MCP
  server never changes it and refuses to serve a database that is not at the expected
  revision.
- **Scan rules**: the default rules (`default_rules.toml`) are copied into the database at first
  start. If the database cannot be reached or was never initialized, the server applies this
  file directly: the scan never runs without rules. A default rule can be edited or disabled by
  an administrator, but not deleted (see [Rules](../review/rules.md#default-rules)).
- **Development standards**: their content is handed as is to the AI assistant as instructions;
  only the administrators of the Controller server write them (validated and bounded fields, 200
  standards of 50,000 characters at most). The MCP server only reads them, and the task given to
  the `development-standards` prompt is fenced so that it cannot escape. The prompt reminds that
  a standard never prevails over security (see
  [Development standards](../review/standards.md)).
- **Agent Skill**: the export of the review for agents without MCP needs `rules.manage`, is
  built in memory and holds no URL nor secret (its script reads them in the environment of the
  agent); see [Agent Skill](../advanced/agent-skill.md#security).
- **Logs** on stderr (stdout is reserved for the protocol with stdio).
- **Local mode (stdio) on SQLite only**: it has no token, so it refuses a shared database
  (PostgreSQL...) where it would bypass the permissions of the projects and migrate the schema
  of the team (see [Local mode](../getting-started/stdio.md)).

!!! warning "Protect the database"
    The reports hold sensitive information about your vulnerabilities: protect the database
    (file permissions, dedicated PostgreSQL account, encrypted backups).

## Known limits

- The pattern scan produces leads and false positives. With the
  [OpenGrep engine](../review/analysis/opengrep.md), the scan is a static analysis (SAST) that
  follows the data flow within a file, across its functions, and, in a codebase scan, from one
  file to another ([cross-file analysis](../review/analysis/opengrep.md#cross-file-analysis),
  enabled by default, chains of at most `SECREVIEW_OPENGREP_INTERFILE_DEPTH` calls)
  ([measured on the OWASP Benchmark](detection-benchmark.md)). It does not build a full semantic
  model of the program (complete call graph, dependency injection, reflection), does not follow
  a value stored then read back (second-order injection), and has no rules for C and C++.
  Neither replaces a full SCA analysis (no transitive resolution of the manifests, database to
  keep up to date) nor a human review.
- The built-in rules are line-by-line patterns: they see neither the data flow nor the missing
  checks (missing authorization, for example). The missing checks and the business logic remain
  the work of the agent, guided by the checklists, and of a human reviewer.
- Data flows (taint analysis) are only followed by the [OpenGrep engine](../review/analysis/opengrep.md),
  on the Controller server, during a scan of the codebase, or for `scan_code` when it is
  [delegated to the Controller server](../review/analysis/opengrep.md#fragment-scans-scan_code);
  otherwise the `scan_code` tool only applies the line-by-line patterns.
- The [coverage of a review](prompts-tools.md#review-coverage) (checklist results,
  rules of the scan leads) is declared by the agent: the server only keeps the ids it knows and
  marks the skipped items `not_covered`, it cannot check that the agent really read the code.
- The `author` of a report (developer username) is the user of the personal token that saved
  it, set by the server whatever the client passes. With a token without a user (token created
  by an administrator), it is declared by the client: anyone holding such
  a token of the project can name someone else. `submitted_by`, the label of the token that
  saved the report, is always set by the server (see
  [author of a report](prompts-tools.md#author-of-a-report)). An `author` is often an
  email address, that is personal data, kept as long as the report: in the web interface and
  the REST API, only a holder of `users.manage` or `tokens.manage` sees it (nor can the others
  find it by the filter, the search or the sort); the MCP tools, resources and prompts never
  return it, nor filter by it.
