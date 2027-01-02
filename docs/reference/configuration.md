# Configuration

This page lists the settings of Security Review. Set them as environment variables prefixed with
`SECREVIEW_`, or in a `.env` file in the current directory (see `.env.example`).

**The ones you set most often:**

| To... | Set |
|---|---|
| Choose the database | [`SECREVIEW_DATABASE_URL`](#database-and-logs) |
| Publish the Controller server | [`SECREVIEW_PUBLIC_URL`, `SECREVIEW_SECRET_KEY`](#web-interface-and-sessions) |
| Serve HTTPS or sit behind a proxy | [TLS variables](#listening-tls-and-reverse-proxy) |
| Run scans in a pipeline | [`SECREVIEW_CONTROLLER_URL`, `SECREVIEW_CI_TOKEN`](#clients) |

Variables are grouped by the process that reads them: [both](#both-processes), the
[MCP server](#mcp-server), the [Controller server](#controller-server), the
[scan engines](#scan-engines-security-review-scan-engine) and the [clients](#clients).

Some settings also exist in the [web interface](../usage/index.md#pages): report language,
findings to fix, outgoing proxy, OIDC login and syslog server. **A variable that is set always
wins**; the page then locks the field.

## Both processes

Read by the MCP server and by the Controller server.

### Database and logs

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_DATABASE_URL` | SQLite file of the user (see [Database](../advanced/database.md)) | SQLAlchemy URL of the database, **shared** by both processes |
| `SECREVIEW_DATABASE_ECHO` | `false` | Logs the SQL queries |
| `SECREVIEW_DB_AUTO_UPGRADE` | `true` | Migrates the schema at start-up |
| `SECREVIEW_LOG_LEVEL` | `INFO` | Logging level (on stderr) |

- `SECREVIEW_DATABASE_URL` is a SQLAlchemy URL, **shared** by both processes.
- `SECREVIEW_DB_AUTO_UPGRADE` applies to the Controller server, the stdio MCP server and CLI
  commands. Set `false` only when a [dedicated job](../advanced/database.md#dedicated-migration-job)
  runs the migrations: they then only check the schema. The HTTP MCP server never migrates.
- `SECREVIEW_LOG_LEVEL` logs go to stderr.

### Listening, TLS and reverse proxy

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_HOST` | `127.0.0.1` (`0.0.0.0` in the Docker image) | Listening address (HTTP) of the process |
| `SECREVIEW_PORT` | `8000` | Listening port (HTTP) |
| `SECREVIEW_TLS_CERTFILE` | — | Certificate: enables TLS |
| `SECREVIEW_TLS_KEYFILE` | — | Private key |
| `SECREVIEW_TLS_KEYFILE_PASSWORD` | — | Password of the private key |
| `SECREVIEW_TLS_CLIENT_CA` | — | Client CA: enables mutual TLS |
| `SECREVIEW_FORWARDED_ALLOW_IPS` | — | Reverse proxies trusted for the client address (`X-Forwarded-For`) |

- With Docker, keep the `SECREVIEW_HOST` of the image and choose the host address in the
  [published ports](../advanced/deployment/docker.md#docker-compose-with-postgresql).
- `SECREVIEW_FORWARDED_ALLOW_IPS` takes IP addresses or CIDR ranges, comma separated (`*` for
  any). It serves the login throttling, the audit log and the logs.
- Unset, the uvicorn default applies (`FORWARDED_ALLOW_IPS`, else `127.0.0.1`).
- **Set it behind an Ingress or a reverse proxy**, or every client shares the address of the proxy.

### Shared limits

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` | `7` | Days a requested project waits for an approval (1 to 365) |
| `SECREVIEW_MAX_FINDINGS_PER_REPORT` | `500` | Maximum number of findings per report |
| `SECREVIEW_MAX_DEPENDENCY_CHARS` | `1000000` | Maximum size of a manifest passed to `scan_dependencies` or sent by `security-review-ci scan-deps` |
| `SECREVIEW_MAX_LIST_LIMIT` | `100` | Maximum size of a page of results |

- A project is requested by the MCP agent of a user (`request_project`), then deleted if nobody
  approves it in time.
- `SECREVIEW_MAX_DEPENDENCY_CHARS` bounds a manifest passed to `scan_dependencies` or sent by
  `security-review-ci scan-deps`.

## MCP server

Read by `security-review-mcp` only.

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_TRANSPORT` | `streamable-http` | Shared mode (`streamable-http`, `http`) or local mode (`stdio`) |
| `SECREVIEW_REPORT_LANGUAGE` | — | [Report language](prompts-tools.md#report-language) of the reviews |
| `SECREVIEW_FIX_MIN_SEVERITY` | — | Lowest severity of the [findings to fix](prompts-tools.md#findings-to-fix) |
| `SECREVIEW_SCAN_CODE_MAX_LINES` | `300` | Largest single file, in lines, scanned with `scan_code` |
| `SECREVIEW_AGENT_CI_CLIENT_ENABLED` | `true` | `false`: workstations cannot run `security-review-ci` |
| `SECREVIEW_ALLOW_UNAUTHENTICATED` | `false` | Opens `/mcp` while no token exists; tests only |
| `SECREVIEW_MAX_CONTENT_CHARS` | `200000` | Maximum size of the content passed to `scan_code`, and of each text of a report (`summary`, `scope`, `description`, `evidence`, `recommendation`) |
| `SECREVIEW_MAX_MCP_REQUEST_MB` | `16` | Maximum size of a request on `/mcp` (`413` beyond) |
| `SECREVIEW_MCP_SCAN_TIMEOUT_SECONDS` | `120` | Maximum duration of a delegated scan (1 to 7200) |
| `SECREVIEW_MCP_SCAN_BUSY_RETRIES` | `2` | Retries while the Controller server is busy (0 to 10) |
| `SECREVIEW_MCP_SCAN_BUSY_WAIT_SECONDS` | `3` | Wait before each retry, in seconds (0 to 60) |

**Mode and access**

- `SECREVIEW_TRANSPORT` ignores case; it is also the mode of the `mcp` command of the
  [Docker image](../advanced/deployment/docker.md#choosing-the-process).
- `SECREVIEW_ALLOW_UNAUTHENTICATED` accepts every request on `/mcp`, even when not listening on
  localhost. By default the server [stays closed](../advanced/bearer-tokens.md). Use it only for
  tests on an isolated network.
- A client without a token, sent to the enrollment server, is bounded to 64 KiB.

**Reviews**

- `SECREVIEW_REPORT_LANGUAGE` (`French`, `fr`...) applies when the prompt has no
  `report_language`. Set, even empty (the agent chooses), it wins over the
  [**Activity**](../usage/activity.md#settings-of-the-agents) page.
- `SECREVIEW_FIX_MIN_SEVERITY` (`critical`, `high`, `medium`, `low`, `info`): details in
  [findings to fix](../advanced/mcp-tools.md#report-language-and-findings-to-fix).
    - Empty: only the critical and high findings of the change, and what
      [blocks the gate](prompts-tools.md#unblock-the-gate).
    - It only applies to projects without a [security policy](../review/policies.md#findings-to-fix)
      (with a default policy: never). For them it is also the lowest severity that fails the
      [gate](../review/gate.md) (`high` when empty).
    - Set, even empty, it wins over the [**Security policies**](../usage/index.md#pages) page.
- `SECREVIEW_MAX_CONTENT_CHARS` bounds the content of `scan_code` and each report text
  (`summary`, `scope`, `description`, `evidence`, `recommendation`).

**Scans of a change**

- `SECREVIEW_SCAN_CODE_MAX_LINES`: with several files or a larger one, the agent uses
  `scan_changes`, else `scan_diff`
  ([scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff)).
    - It is guidance: a longer content is still scanned, with a reminder.
    - `0`: `scan_code` only when the other two cannot scan the file.
- `SECREVIEW_AGENT_CI_CLIENT_ENABLED` set to `false` removes `scan_changes` and `scan_codebase`;
  agents use `scan_code` or `scan_diff`. Pipelines keep the client
  ([details](../review/analysis/scan-codebase.md#workstations-without-security-review-ci)).
- For these two, unset means the choice of the
  [**Activity**](../usage/activity.md#settings-of-the-agents) page. **Set them on both servers**:
  the MCP server applies them, the Controller server locks the page.

**Delegated scans**

- A delegated scan includes OpenGrep. Past the timeout, `scan_code` uses the rules of the MCP
  server.
- It is retried while every OpenGrep fragment slot is taken (`503` with `Retry-After`). `0`
  retries: the MCP server rules apply at once.
- The wait is shorter when `Retry-After` asks for less.

## Controller server

Read by `security-review-controller` only.

### Web interface and sessions

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_PUBLIC_URL` | — | Public root URL of the Controller server (`https://…`, without `/ui`) |
| `SECREVIEW_SECRET_KEY` | — | Signs the web sessions; 32 characters at least, same on every replica |
| `SECREVIEW_ADMIN_USERNAME` | `admin` | Name of the [first administrator](../advanced/architecture/controller.md#first-administrator) |
| `SECREVIEW_SESSION_HOURS` | `8` | Lifetime of a web interface session (1 to 24 hours) |
| `SECREVIEW_WEB_UI` | `true` | Serves the [web interface](../usage/index.md) on `/ui`; when `false`, only the REST API |
| `SECREVIEW_WEB_UI_DIR` | — | Folder of another build of the web interface |
| `SECREVIEW_SWAGGER_ENABLED` | `false` | Serve the Swagger documentation (`/api/docs`) and the OpenAPI schema (`/api/openapi.json`), from the files of the web interface build |
| `SECREVIEW_SCANCODE_DELEGATED` | — | [Delegates `scan_code`](../review/analysis/opengrep.md#fragment-scans-scan_code) to the Controller server |
| `SECREVIEW_SCAN_TICKET_TTL_SECONDS` | `600` | Validity of the single-use ticket of `scan_codebase` (60 to 3600) |
| `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED` | `true` | Serves the pipeline client on `/api/ci-client/` (public) |
| `SECREVIEW_UPDATE_CHECK_ENABLED` | `false` | Looks for a newer release on GitHub |

**Public address and accounts**

- `SECREVIEW_PUBLIC_URL` is often the same address as `SECREVIEW_CONTROLLER_URL` of
  [`security-review-ci`](#clients).
    - It is copied to the database at each start. The MCP server reads it there and ignores its
      own variable.
    - It gives the web interface address (`/ui`) to clients without a valid token (enrollment
      instructions and prompts, `401` of `/mcp`), and the links of the connectors.
    - Unset, set it on the [**General**](../usage/index.md#pages) page; without any, no link.
    - Its former name, `SECREVIEW_CONTROLLER_URL`, is still read by the Controller server when
      it is not set, with a warning.
- Without `SECREVIEW_SECRET_KEY`, a random secret is drawn at every start: sessions end at
  restart.
- `SECREVIEW_SESSION_HOURS` goes from 1 to 24.
- The first administrator is created at first start while no account exists (`admin` role,
  read, write and triage of every project). Its random password is never logged: set it with
  `security-review-controller user reset-password`.
- `SECREVIEW_WEB_UI=false` keeps only the REST API.

**Delegation of `scan_code`**

`SECREVIEW_SCANCODE_DELEGATED` lets the MCP server send scans to the Controller server, with the
token of the agent, to apply its rules and OpenGrep rules.

| Value | Effect |
|---|---|
| `true` | Uses the public URL (`SECREVIEW_PUBLIC_URL`, required) |
| A root URL | That address, as seen by the MCP server (`http://controller:8080` in Compose) |
| `false` | Off |
| Unset | The switch of the **Activity** page decides (off by default: no outgoing connection) |

It is copied to the database at each start, where the MCP server reads it (no variable needed
there). Set, the **Activity** page cannot change it. Removing a variable that gave an address
turns delegation off.

**Other**

- The scan ticket is renewed while its scan waits in the
  [queue](../advanced/architecture/ci.md#queue-of-the-code-scans)
  ([`scan_codebase`](../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase)).
- The client download lets developers install with `uv --find-links`, without PyPI
  ([details](../advanced/architecture/ci.md#from-the-controller-server)).
- `SECREVIEW_SWAGGER_ENABLED` serves `/api/docs` and `/api/openapi.json`, from the web build.
- The update check adds a banner for administrators when a release fixes a critical or high
  vulnerability. It uses HTTPS through the proxy, cached 6 hours
  ([security](security.md#security-of-the-server-itself)).

### Findings, reports and tokens

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_PERSONAL_TOKENS_ENABLED` | `true` | Web users may create personal MCP and CI tokens |
| `SECREVIEW_PERSONAL_MCP_TOKENS` | `true` | A web user may create a personal MCP token |
| `SECREVIEW_PERSONAL_TOKENS_PER_USER` | `1` | Personal tokens per user and per role (`1` to `10`) |
| `SECREVIEW_TOKEN_MAX_DAYS` | `0` | Longest and default validity of a token, in days; `0`: no expiry |
| `SECREVIEW_MAX_DISMISSAL_DAYS` | `365` | Longest validity in days of an `accepted` or `false_positive` [decision](../usage/triage.md) |
| `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED` | `true` | Allows a risk acceptance with **No expiry** |
| `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` | `medium` | Lowest severity whose acceptance needs a reason and a date |
| `SECREVIEW_NEW_CODE_RETENTION_DAYS` | `90` | Age in days beyond which `serve` deletes the [New Code evaluations](../advanced/database.md#retention-of-new-code-evaluations) of the diff-aware gate; `0` keeps every evaluation |
| `SECREVIEW_EMPTY_REPORT_RETENTION_DAYS` | `90` | Age in days beyond which `serve` deletes the [reports without findings](../advanced/database.md#retention-of-reports-without-findings); `0` keeps every report |

**Tokens**

- `SECREVIEW_PERSONAL_TOKENS_ENABLED=false`: no [personal token](../usage/tokens.md#personal-mcp-and-ci-tokens)
  is created, no [OAuth login](../advanced/mcp-oauth.md) approved.
    - Existing personal MCP and CI tokens and OAuth grants are refused by both servers. They are
      kept: `true` allows them again. REST API tokens stay.
    - The Controller server stores it in the database, where the MCP server reads it: either one
      set to `false` refuses them.
- `SECREVIEW_PERSONAL_MCP_TOKENS=false` with the OAuth login: no personal MCP token is offered
  in **My account**, and those left are revoked at start (audited). CI and REST API tokens stay.
  Clients without a valid token are told to ask an administrator or use OAuth.
- `SECREVIEW_PERSONAL_TOKENS_PER_USER` covers [REST API](../usage/tokens.md#api-tokens), MCP and
  CI tokens: revoke one to create another.
- `SECREVIEW_TOKEN_MAX_DAYS` applies to tokens created or
  [rotated](../advanced/bearer-tokens.md#expiry-and-rotation-of-tokens) (CLI, web).

**Risk decisions** ([triage](../usage/triage.md))

- With permanent acceptance, the risk is accepted until someone reopens the finding. `false`:
  every acceptance needs an expiry date. A false positive never needs one.
- Below `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY`, a plain validation accepts the finding, with
  no reason nor date. Empty: every acceptance needs them.

**Retention** (`0` keeps everything): [New Code evaluations](../advanced/database.md#retention-of-new-code-evaluations)
of the diff-aware gate, and [reports without findings](../advanced/database.md#retention-of-reports-without-findings).

### OIDC login

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_OIDC_ENABLED` | `false` | Enables the [OpenID Connect login](../advanced/oidc.md) |
| `SECREVIEW_OIDC_ISSUER` | — | URL of the issuer (HTTPS; HTTP only on localhost), whose `/.well-known/openid-configuration` is read |
| `SECREVIEW_OIDC_CLIENT_ID` | — | Identifier of the client declared at the provider |
| `SECREVIEW_OIDC_CLIENT_SECRET` | — | Secret of the client; empty for a public client (PKCE only) |
| `SECREVIEW_OIDC_REDIRECT_URI` | — | Public URL of `/api/v1/auth/oidc/callback`, declared at the provider |
| `SECREVIEW_OIDC_SCOPE` | `openid profile email` | Requested scopes (must contain `openid`) |
| `SECREVIEW_OIDC_ROLES_CLAIM` | `groups` | Claim of the groups or roles, for the [OIDC mappings](../advanced/oidc.md#oidc-mappings) |
| `SECREVIEW_OIDC_ADMIN_GROUPS` | — | Claim values mapped to `admin` (first administrator) |
| `SECREVIEW_OIDC_USERNAME_CLAIM` | `preferred_username` | Claim that names the [OIDC account](../advanced/oidc.md#oidc-accounts) |
| `SECREVIEW_OIDC_AUTO_CREATE_USERS` | `false` | Creates the account at its first login |
| `SECREVIEW_OIDC_DISPLAY_NAME` | `OIDC` | Name shown on the login button (40 characters at most) |
| `SECREVIEW_OIDC_CAFILE` | — | CA bundle to reach the provider (internal CA); the proxy is the one of `HTTPS_PROXY` |
| `SECREVIEW_OIDC_ONLY` | `false` | Refuses password login of local accounts ([OIDC only](../advanced/oidc.md#oidc-only)) |

- Every `SECREVIEW_OIDC_*` variable, except `SECREVIEW_OIDC_CAFILE` and `SECREVIEW_OIDC_ONLY`,
  can also be set on the **Sign-in** page
  ([details](../advanced/oidc.md#configuring-oidc-in-the-interface)).
- The issuer must be HTTPS (HTTP only on localhost); its `/.well-known/openid-configuration` is
  read. An empty secret means a public client (PKCE only).
- The redirect URI is the public URL of `/api/v1/auth/oidc/callback`. The scope must contain
  `openid`.
- The roles claim accepts a dotted path (`realm_access.roles`).
- `SECREVIEW_OIDC_ADMIN_GROUPS` (comma separated) gives `admin` with read, write and triage of
  every project, when no mapping names these values. A deleted mapping comes back at the next
  such login.
- The username claim is compared exactly, without fallback; the session label is `oidc:<value>`.
- Auto-creation needs OIDC mappings that give a permission; otherwise an administrator creates
  each account in **Users**.
- The button name is 40 characters at most. The proxy is the one of `HTTPS_PROXY`.
- `SECREVIEW_OIDC_ONLY` is a variable only, never changed in the interface.

### OAuth login of MCP clients

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_MCP_OAUTH_ENABLED` | `false` | Enables the [OAuth login of MCP clients](../advanced/mcp-oauth.md) |
| `SECREVIEW_MCP_URL` | — | Public URL of the MCP endpoint (`https://…/mcp`), required with OAuth |
| `SECREVIEW_MCP_OAUTH_ACCESS_MINUTES` | `60` | Lifetime of an access token (5 to 1440 minutes) |
| `SECREVIEW_MCP_OAUTH_REFRESH_DAYS` | `30` | Lifetime of a refresh token (1 to 365 days) |
| `SECREVIEW_MCP_OAUTH_MAX_CLIENTS` | `1000` | Clients registered at once; a client nobody approved within a day is deleted |
| `SECREVIEW_MCP_OAUTH_REDIRECT_HOSTS` | — | https hosts accepted as redirect URI; empty: loopback only |
| `SECREVIEW_MCP_OAUTH_REDIRECT_SCHEMES` | — | Custom URI schemes accepted as redirect URI, comma separated (`cursor`); empty: none |

- The Controller server becomes their authorization server (`/authorize`, `/token`, `/register`,
  `/revoke` at the root of `SECREVIEW_PUBLIC_URL`, required, https outside localhost). The MCP
  server sends a client without a token to it.
- Unset, an administrator may turn it on (**MCP clients** page).
- `SECREVIEW_MCP_URL` is the resource of the tokens. ASCII only (punycode for a non-ASCII host);
  without it the login stays suspended. Unset, enter it on the **MCP clients** page.
- A refresh token is extended at each refresh; `SECREVIEW_TOKEN_MAX_DAYS`, when set, bounds the
  whole grant from its approval.
- A registered client that nobody approves within a day is deleted.
- Redirect hosts: comma separated, **trusted hosts only** (every path is accepted). Redirect
  schemes such as `cursor`; empty: none.

### Outgoing proxy

| Variable | Default | Role |
|---|---|---|
| `HTTPS_PROXY` (else `HTTP_PROXY`) | — | HTTP proxy of the outgoing connections of the Controller server |
| `NO_PROXY` | — | [Hosts reached without the proxy](../review/analysis/dependencies.md#hosts-without-proxy) |

- Both are standard variables, **without** the `SECREVIEW_` prefix (lowercase accepted). The
  proxy serves the OSV download and the OIDC provider.
- Proxy format: `http://[user:password@]host:port`; `host:port` means `http://host:port`.
- Without it: direct, or the proxy of the [**General**](../usage/index.md#pages) page.
- `NO_PROXY`: domains (subdomains included), IP addresses, `*`, comma separated; no CIDR ranges.
  The loopback is always direct.
- A non-empty variable wins over the page.

### OSV database

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_OSV_AUTO_UPDATE` | `false` | [Daily update](../review/analysis/dependencies.md#automatic-update-by-the-controller-server) of the OSV database by `serve`; unset, it can be turned on on the **OSV database** page |
| `SECREVIEW_OSV_UPDATE_INTERVAL_HOURS` | `24` | Age of the database beyond which `serve` updates it (minimum `1`); unset, it can be set on the **OSV database** page |
| `SECREVIEW_OSV_URL` | `https://osv-vulnerabilities.storage.googleapis.com` | Source of the `<URL>/<ecosystem>/all.zip` exports (HTTPS only, mirror possible) |
| `SECREVIEW_OSV_ECOSYSTEMS` | `PyPI,npm,Maven,Go,crates.io,NuGet` | Downloaded ecosystems, comma separated |
| `SECREVIEW_OSV_CAFILE` | — | CA bundle used instead of the system one (internal mirror, proxy that inspects TLS) |
| `SECREVIEW_OSV_MAX_DOWNLOAD_MB` | `1024` | Maximum size of a downloaded archive |
| `SECREVIEW_EXPLOIT_DATA_ENABLED` | `false` | Downloads the [exploitation data](../advanced/scans.md#exploitation-data-kev-and-epss) (CISA KEV, EPSS) with each OSV update; unset, it can be turned on on the **OSV database** page |
| `SECREVIEW_EXPLOIT_KEV_URL` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | KEV catalog (HTTPS only, mirror possible) |
| `SECREVIEW_EXPLOIT_EPSS_URL` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | EPSS scores (HTTPS only, mirror possible) |

- Auto update is [daily](../review/analysis/dependencies.md#automatic-update-by-the-controller-server),
  done by `serve`; the interval is at least `1` hour.
- Unset, the update, interval and ecosystems are chosen on the **OSV database** page.
- Ecosystems accepted: the default ones and `Packagist`, `RubyGems`, `Pub`, `Hex`.
- The source is HTTPS only, exports `<URL>/<ecosystem>/all.zip`; a mirror is possible.
- The CA bundle replaces the system one (internal mirror, TLS-inspecting proxy).

### Audit and metrics

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_AUDIT_RETENTION_DAYS` | `365` | Age in days beyond which `serve` deletes the events of the [audit log](../advanced/audit-log.md); `0` keeps every event |
| `SECREVIEW_AUDIT_MAX_EVENTS` | `0` | Number of [audit events](../advanced/audit-log.md#retention) kept at most by the same daily purge (the oldest are deleted); `0`: no limit |
| `SECREVIEW_AUDIT_SYSLOG_ADDRESS` | — | [Forwards audit events to syslog](../advanced/audit-log.md#forwarding-to-syslog); unset: off |
| `SECREVIEW_AUDIT_SYSLOG_FACILITY` | `local0` | Syslog facility of these messages |
| `SECREVIEW_AUDIT_SYSLOG_CAFILE` | — | CA bundle of a `tls://` syslog server |
| `SECREVIEW_METRICS_ENABLED` | `true` | Serves the [Prometheus metrics](metrics.md) on `/metrics` (`metrics` or `admin` token); when `false`, `/metrics` answers 404 |

- The daily purge of `serve` applies both [retention](../advanced/audit-log.md#retention) limits
  (the oldest events go first). `0`: keep every event, or no limit.
- Syslog addresses: `udp://host:port`, `tcp://host:port`, `tls://host:port` (RFC 5425, port 6514
  by default), `unix:///dev/log`. No proxy.
- Unset, the **Audit log** page applies; a non-empty variable wins. Same for the facility
  (`local0` to `local7`, `auth`, `authpriv`, `daemon`...).
- The CA bundle of `tls://` defaults to the system one; variable only.
- [Metrics](metrics.md) need a `metrics` or `admin` token; `false` answers 404.

### Connectors

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_CONNECTORS_ENABLED` | `true` | `false` locks every [connector](../advanced/connectors.md#enabling) off |
| `SECREVIEW_CONNECTORS_INTERVAL_SECONDS` | `300` | Period of the [automatic sending](../usage/connectors/index.md#sending-a-finding) (30 to 86400) |
| `SECREVIEW_CONNECTORS_CAFILE` | — | CA bundle used instead of the system one (internal authority) |
| `SECREVIEW_CONNECTORS_PLUGINS` | — | [Third-party connectors](../usage/connectors/third-party.md) allowed, comma separated |
| `SECREVIEW_JIRA_URL`, `SECREVIEW_JIRA_USERNAME`, `SECREVIEW_JIRA_API_TOKEN`, `SECREVIEW_JIRA_ISSUE_TYPE` (`Bug`) | — | [Jira connection](../advanced/connectors.md#jira); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_SERVICENOW_URL`, `SECREVIEW_SERVICENOW_USERNAME`, `SECREVIEW_SERVICENOW_PASSWORD`, `SECREVIEW_SERVICENOW_TABLE` (`incident`) | — | [ServiceNow connection](../advanced/connectors.md#servicenow); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_GITHUB_URL`, `SECREVIEW_GITHUB_TOKEN` | — | [GitHub connection](../advanced/connectors.md#github); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_GITLAB_URL`, `SECREVIEW_GITLAB_TOKEN`, `SECREVIEW_GITLAB_CONFIDENTIAL` (`true`) | — | [GitLab connection](../advanced/connectors.md#gitlab); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_AZURE_DEVOPS_URL`, `SECREVIEW_AZURE_DEVOPS_TOKEN`, `SECREVIEW_AZURE_DEVOPS_WORK_ITEM_TYPE` (`Bug`) | — | [Azure DevOps connection](../advanced/connectors.md#azure-devops); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_JIRA_CLOSED_RECORDS`, `SECREVIEW_SERVICENOW_CLOSED_RECORDS`, `SECREVIEW_GITHUB_CLOSED_RECORDS`, `SECREVIEW_GITLAB_CLOSED_RECORDS`, `SECREVIEW_AZURE_DEVOPS_CLOSED_RECORDS` | `ignore` | `propose`: a [closed ticket](../advanced/connectors.md#closed-records) proposes its finding as fixed |
| `SECREVIEW_SLACK_URL`, `SECREVIEW_SLACK_MIN_LEVEL` (`danger`), `SECREVIEW_TEAMS_URL`, `SECREVIEW_TEAMS_MIN_LEVEL` (`danger`), `SECREVIEW_EMAIL_URL`, `SECREVIEW_EMAIL_USERNAME`, `SECREVIEW_EMAIL_PASSWORD`, `SECREVIEW_EMAIL_SENDER`, `SECREVIEW_EMAIL_RECIPIENTS`, `SECREVIEW_EMAIL_MIN_LEVEL` (`danger`), `SECREVIEW_WEBHOOK_URL`, `SECREVIEW_WEBHOOK_SIGNING_SECRET`, `SECREVIEW_WEBHOOK_MIN_LEVEL` (`danger`) | — | [Notification webhooks](../advanced/connectors.md#notifications); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_ARTIFACTORY_URL`, `SECREVIEW_ARTIFACTORY_TOKEN`, `SECREVIEW_ARTIFACTORY_REPOSITORIES` | — | [Artifactory connection](../advanced/connectors.md#artifactory) (import); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_HARBOR_URL`, `SECREVIEW_HARBOR_USERNAME`, `SECREVIEW_HARBOR_PASSWORD`, `SECREVIEW_HARBOR_PROJECTS` | — | [Harbor connection](../advanced/connectors.md#harbor) (import); when set, takes precedence over the **Connectors** page |
| `SECREVIEW_<KIND>_<FIELD>` | — | Field of the connection of a [third-party connector](../usage/connectors/third-party.md) (`SECREVIEW_ACME_API_KEY`) |

- With `true`, each connector is switched on on the **Connectors** page (all off by default).
- The interval of the [automatic sending](../usage/connectors/index.md#sending-a-finding) goes
  from 30 to 86400. The CA bundle replaces the system one.
- A third-party connector is named by its entry point; installed but not listed, it is never
  loaded. Its fields use `SECREVIEW_<KIND>_<FIELD>` (`SECREVIEW_ACME_API_KEY`).

**Connections.** Set, these variables win over the **Connectors** page:

| Connector | Variables (default) |
|---|---|
| [Jira](../advanced/connectors.md#jira) | `SECREVIEW_JIRA_URL`, `SECREVIEW_JIRA_USERNAME`, `SECREVIEW_JIRA_API_TOKEN`, `SECREVIEW_JIRA_ISSUE_TYPE` (`Bug`) |
| [ServiceNow](../advanced/connectors.md#servicenow) | `SECREVIEW_SERVICENOW_URL`, `SECREVIEW_SERVICENOW_USERNAME`, `SECREVIEW_SERVICENOW_PASSWORD`, `SECREVIEW_SERVICENOW_TABLE` (`incident`) |
| [GitHub](../advanced/connectors.md#github) | `SECREVIEW_GITHUB_URL`, `SECREVIEW_GITHUB_TOKEN` |
| [GitLab](../advanced/connectors.md#gitlab) | `SECREVIEW_GITLAB_URL`, `SECREVIEW_GITLAB_TOKEN`, `SECREVIEW_GITLAB_CONFIDENTIAL` (`true`) |
| [Azure DevOps](../advanced/connectors.md#azure-devops) | `SECREVIEW_AZURE_DEVOPS_URL`, `SECREVIEW_AZURE_DEVOPS_TOKEN`, `SECREVIEW_AZURE_DEVOPS_WORK_ITEM_TYPE` (`Bug`) |
| [Slack / Mattermost](../advanced/connectors.md#notifications) | `SECREVIEW_SLACK_URL`, `SECREVIEW_SLACK_MIN_LEVEL` (`danger`) |
| [Microsoft Teams](../advanced/connectors.md#notifications) | `SECREVIEW_TEAMS_URL`, `SECREVIEW_TEAMS_MIN_LEVEL` (`danger`) |
| [E-mail](../advanced/connectors.md#notifications) | `SECREVIEW_EMAIL_URL`, `SECREVIEW_EMAIL_USERNAME`, `SECREVIEW_EMAIL_PASSWORD`, `SECREVIEW_EMAIL_SENDER`, `SECREVIEW_EMAIL_RECIPIENTS`, `SECREVIEW_EMAIL_MIN_LEVEL` (`danger`) |
| [Webhook](../advanced/connectors.md#notifications) | `SECREVIEW_WEBHOOK_URL`, `SECREVIEW_WEBHOOK_SIGNING_SECRET`, `SECREVIEW_WEBHOOK_MIN_LEVEL` (`danger`) |
| [Artifactory](../advanced/connectors.md#artifactory) (import) | `SECREVIEW_ARTIFACTORY_URL`, `SECREVIEW_ARTIFACTORY_TOKEN`, `SECREVIEW_ARTIFACTORY_REPOSITORIES` |
| [Harbor](../advanced/connectors.md#harbor) (import) | `SECREVIEW_HARBOR_URL`, `SECREVIEW_HARBOR_USERNAME`, `SECREVIEW_HARBOR_PASSWORD`, `SECREVIEW_HARBOR_PROJECTS` |

### Rate limiting

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_RATE_LIMIT_ENABLED` | `true` | Limits REST API requests per client address (`429` over) |
| `SECREVIEW_RATE_LIMIT_WINDOW_SECONDS` | `60` | Window of the limits, in seconds (1 to 3600) |
| `SECREVIEW_RATE_LIMIT_MAX_REQUESTS` | `600` | Requests to `/api/` per window |
| `SECREVIEW_RATE_LIMIT_AUTH_MAX_REQUESTS` | `30` | Requests to the login routes per window |
| `SECREVIEW_IDE_EVENTS_MAX_STREAMS` | `500` | Editor [event streams](../advanced/ide.md#live-updates) kept open per process (0 to 10000) |

- Counters are in the database, shared by every replica.
- The scan engine routes (`/api/v1/engine/`) are not counted in the general limit.
- The login limit also counts refused requests (`401`, `403`) of an address to
  `/api/v1/engine/`; beyond, all its requests there get `429`. An authenticated scan engine is
  never limited. Login routes are `/api/v1/auth/`.
- One event stream exists per editor window and folder. Over the limit, or with `0` (disabled),
  editors only refresh periodically.

### Pipeline scan limits

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_MAX_SCAN_REQUEST_MB` | `64` | Maximum size of a request of [`security-review-ci scan-codebase` or `scan-deps`](../review/analysis/scan-codebase.md#limits-of-the-controller-server) (`413` beyond) |
| `SECREVIEW_MAX_SCAN_FILES` | `10000` | Maximum number of files of a scan request (`422` beyond) |
| `SECREVIEW_MAX_SCAN_FILE_CHARS` | `1048576` | Size beyond which a file sent by `scan-codebase` is not scanned (listed as skipped) |
| `SECREVIEW_SCAN_CACHE_TTL_SECONDS` | `86400` | Reuse of [files already scanned](../review/analysis/scan-codebase.md#files-already-scanned), in seconds; `0`: off |
| `SECREVIEW_MAX_DEPENDENCY_INVENTORY` | `50000` | Components kept per dependency scan, for the [diff-aware gate](../review/gate.md) |

- These bound [`security-review-ci scan-codebase` and `scan-deps`](../review/analysis/scan-codebase.md#limits-of-the-controller-server):
  request size (`413` beyond), number of files (`422` beyond), and file size (a larger file is
  listed as skipped).
- The scan cache reuses the matches of identical files, rules and settings. It is kept in memory,
  without file content (0 to 604800).
- The dependency components come from `scan-deps --save`. Above the limit, none is kept and the
  gate treats the snapshot as incomplete.

### OpenGrep engine

[OpenGrep](../review/analysis/opengrep.md) runs in the Controller server for `scan-codebase`. It
is off by default and skipped while no rule is installed (binary shipped in the Docker image).

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_OPENGREP_ENABLED` | `false` | Also run OpenGrep on the files of `scan-codebase` |
| `SECREVIEW_OPENGREP_BINARY` | `/usr/local/bin/opengrep` | OpenGrep executable |
| `SECREVIEW_OPENGREP_RULES_DIR` | `/var/lib/secreview/rules/opengrep` | Local copy of the OpenGrep rules (a cache) |
| `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` | `600` | Maximum duration of one scan (1 to 7200) |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` | `1` | Scans running at the same time in one Controller server process (`503` beyond) |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS` | `4` | `scan_code` fragments scanned at once (`503` beyond); `0`: rules only |
| `SECREVIEW_OPENGREP_JOBS` | `2` | Cores used by one scan |
| `SECREVIEW_OPENGREP_MAX_MEMORY_MB` | `2048` | Memory in MiB of one scan (`0`: no limit) |
| `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` | `512` | Memory in MiB of one `scan_code` fragment, scanned on a single core (`0`: no limit) |
| `SECREVIEW_OPENGREP_TAINT_INTRAFILE` | `true` | Follows data through the functions of a file |
| `SECREVIEW_OPENGREP_INTERFILE` | `true` | [Cross-file analysis](../review/analysis/opengrep.md#cross-file-analysis) of codebase scans |
| `SECREVIEW_OPENGREP_INTERFILE_DEPTH` | `3` | Longest chain of calls followed across files (1 to 10) |
| `SECREVIEW_OPENGREP_INTERFILE_TIMEOUT_SECONDS` | `300` | Maximum duration of the cross-file analysis of one rule (1 to 7200) |
| `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS` | `100` | MCP server: rules proposed by agents waiting at once |

- Timeouts go from 1 to 7200 seconds. The concurrency limits are per process (`503` beyond).
- Memory is in MiB (`0`: no limit). A `scan_code` fragment runs on a single core, in its own
  slots ([delegated scans](../review/analysis/opengrep.md#fragment-scans-scan_code)).
- The rules directory is shared by nothing: an `emptyDir` is enough. Rule files left there by a
  previous version are imported once into the database.
- Set `SECREVIEW_OPENGREP_TAINT_INTRAFILE` to `false` (`--taint-intrafile`) only for an older
  OpenGrep that lacks it.
- Cross-file analysis needs OpenGrep 2.0 or later, never runs on a `scan_code` fragment, and is
  redone without it if it fails. The depth also bounds what a rule asks; its timeout is per rule.
- A new `propose_opengrep_rule` proposal is refused beyond the pending limit.

### Scan engines

Optional [scan engines](../advanced/architecture/scan-engine.md) run the rules and OpenGrep of
code scans instead of the Controller server. `SECREVIEW_OPENGREP_*` then applies to the engines.
Their own variables are [below](#scan-engines-security-review-scan-engine).

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_SCAN_ENGINE_TOKEN` | — | Shared secret (32 characters at least); turns the engines on |
| `SECREVIEW_SCAN_ENGINE_NETWORKS` | private and loopback networks | Networks (CIDRs) where engines may [advertise their address](../advanced/architecture/scan-engine.md#how-the-scans-reach-the-engines) |
| `SECREVIEW_SCAN_ENGINE_TIMEOUT_SECONDS` | `660` | Controller server: time limit of a scan by an engine (1 to 7200) |
| `SECREVIEW_SCAN_ENGINE_FALLBACK` | `refuse` | No engine answers: `refuse` the scan or scan `local`ly |
| `SECREVIEW_SCAN_ENGINE_ACCESS_TOKEN_MINUTES` | `15` | Validity of the access token of an engine (1 to 1440) |
| `SECREVIEW_SCAN_ENGINE_RETENTION_DAYS` | `7` | An engine not seen for this many days is deleted (1 to 365) |

- The token is required on both sides. Set on the Controller server, engines enroll with their
  own address and code scans go to the active ones. Unset: the Controller server scans itself.
- Networks are comma-separated CIDRs (default: private and loopback); an engine advertises an IP
  address only.
- With `refuse`, the scan gets `503` with `Retry-After`. Unset, choose on the
  [**Activity**](../usage/activity.md#scan-engines) page.
- The token is an OAuth access token of an
  [enrolled engine](../advanced/architecture/scan-engine.md#enrollment-and-access-tokens). The
  timeout goes from 1 to 7200.

## Scan engines (`security-review-scan-engine`)

Read by the optional [scan engines](../advanced/architecture/scan-engine.md). An engine opens no
database: it gets its rules from the Controller server.

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_SCAN_ENGINE_TOKEN` | — | Required: the same secret as on the Controller server |
| `SECREVIEW_CONTROLLER_URL` | — | Required: internal address of the Controller server |
| `SECREVIEW_SCAN_ENGINE_ADVERTISE_URL` | IP of the host name, listening port | Root URL where the Controller server sends the scans |

- `SECREVIEW_CONTROLLER_URL` (e.g. `http://controller:8000`) is where engines
  [enroll](../advanced/architecture/scan-engine.md#enrollment-and-access-tokens) and
  [read the rules](../advanced/architecture/scan-engine.md#rules) before each scan.
    - OpenGrep rules are copied into their own `SECREVIEW_OPENGREP_RULES_DIR`.
    - Read from the environment only, never from `.env`.
    - `SECREVIEW_PUBLIC_URL`, when set on an engine, takes precedence.
- The advertised URL is given at enrollment (e.g. `http://10.42.0.17:8000`, the pod IP).

An engine also reads:

- the [listening and TLS](#listening-tls-and-reverse-proxy) variables and `SECREVIEW_LOG_LEVEL`;
- the [OpenGrep engine](#opengrep-engine) variables;
- the [pipeline scan limits](#pipeline-scan-limits) (`SECREVIEW_MAX_SCAN_*`).

## Clients

Read by the pipeline client [`security-review-ci`](../advanced/architecture/ci.md).

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_CI_TOKEN` | — | Bearer token of `security-review-ci` (`ci` role) |
| `SECREVIEW_CONTROLLER_URL` | — | URL of the Controller server (default of `--url`) |

- The token is a `ci` token, personal or not. The servers never use it.
- `SECREVIEW_CONTROLLER_URL` is read from the environment only, never from `.env`. The Controller
  server has its own variable for [its public URL](#web-interface-and-sessions),
  `SECREVIEW_PUBLIC_URL`.

Some things are not configured by variables:

- bearer tokens: stored in the database, managed with `security-review-controller token`
  ([Authentication and TLS](../advanced/bearer-tokens.md));
- internal rules: stored in the database, managed with `security-review-controller rules`
  ([Rules](../review/rules.md#rules-command)).

## Database

SQLite or PostgreSQL, schema migrations, retention of the reports without findings, backup and
upgrade: see [Database](../advanced/database.md).
