# Controller server

The **Controller server** (`security-review-controller`) is the process of the people and of the
pipelines: it serves the web interface, the REST API and the pipeline routes, owns the database
schema and runs the background tasks. It never calls the MCP server: both share the database
(see [Architecture](index.md)).

## What it serves

| Route | Used by | Credential |
|---|---|---|
| `/ui/` | the people (browser): [web interface](../../usage/index.md) | none for the static files; the data come from the API |
| `/api/v1/auth/` | the login page: password and [OIDC](../oidc.md) login | none |
| `/api/v1/` | the web interface, scripts, Swagger | web session, `admin` or `api` token |
| `/api/v1/ci/` | [`security-review-ci`](ci.md): gate, SARIF, trend, code and dependency scans, reviews of the agents without MCP | `ci` token (personal or not) |
| `/api/v1/ide/` | editors (LSP server of `security-review-ci`): [editor routes](#editor-routes) | `ide` token or web role; never `mcp` nor `ci` |

| `/api/v1/scan/content` | the MCP server: `scan_code` [delegated to the Controller server](../../review/analysis/opengrep.md#fragment-scans-scan_code) (reads and stores nothing; `404` while the delegation is off) | `mcp` or `admin` token of the agent, relayed |
| `/api/v1/scan/tickets` | the MCP server: single-use ticket of `scan_codebase` ([scan started by the agent](../../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase)), then used by `security-review-ci` on `/api/v1/ci/scan/code` and `/scan/deps` | `mcp` or `admin` token of the agent, relayed |
| `/engine/v1/enroll`, `/engine/v1/token` | the [scan engines](scan-engine.md#enrollment-and-access-tokens): enrollment, then OAuth access token (`client_credentials`); served only with `SECREVIEW_SCAN_ENGINE_TOKEN` | shared secret of the engines, then the client of each engine |
| `/api/v1/scan/rule-tests` | the MCP server: [test of a rule](../../review/analysis/opengrep.md#test-of-a-proposed-rule) proposed with `propose_opengrep_rule` (reads and stores nothing; `404` while the delegation is off) | `mcp` or `admin` token of the agent, relayed |
| `/api/v1/engine/` | the scan engines: their rules and OpenGrep rules ([rules](scan-engine.md#rules)) | access token of an enrolled engine only |
| `/metrics` | Prometheus ([metrics](../../reference/metrics.md)) | `metrics` or `admin` token |
| `/api/docs` | Swagger: OpenAPI documentation of the REST API, without data, only with `SECREVIEW_SWAGGER_ENABLED=true` | none (the calls need an [API token](../../usage/tokens.md#api-tokens)) |
| `/api/ci-client/` | uv: [download of `security-review-ci`](ci.md#from-the-controller-server), unless `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false` | none |
| `/api/health` | the web interface, which checks the liveness of the API at load (tells nothing about the version or the settings) | none |
| `/api/favicon.svg` | icon of the web interface and of Swagger | none |
| `/.well-known/oauth-authorization-server`, `/authorize`, `/token`, `/register`, `/revoke` | the MCP hosts: [OAuth login](../mcp-oauth.md), only with `SECREVIEW_MCP_OAUTH_ENABLED=true`; they also serve the editors (`ide` scope) | none (PKCE; the approval goes through a web session) |
| `/healthz` | probes (Docker `HEALTHCHECK`, Kubernetes) | none |

The roles of the tokens are described in [Roles](../../usage/tokens.md), their
management in [Bearer tokens](../bearer-tokens.md).

### Editor routes

The routes under `/api/v1/ide/` accept an `ide` token
([OAuth login of the editors](../mcp-oauth.md#editors-ide-scope)) or a web role (session, `api`
or `admin` token).

| Route | Content |
|---|---|
| `GET findings` | Open findings of a project, by branch and file, paginated, with the address of each finding |
| `GET gate` | Gate by branch |
| `GET branches` | Branches of the reports and commit of their latest report, to find the base branch of the editor |
| `GET events` | [Event stream](../ide.md#live-updates): the project changed, without any finding |
| `POST scan` | Scan of one file, never saved |

## Start-up

`security-review-controller serve` (port `8000` in the image, `--host` and `--port` otherwise):

1. migrates the schema (see [Schema migrations](#schema-migrations));
2. checks the settings (TLS, OIDC, OSV, syslog, connectors): an invalid value stops it with
   code `2`;
3. creates the [first administrator](#first-administrator) while no account exists;
4. installs or updates the
   [default OpenGrep rules](../../review/analysis/opengrep.md#default-rules) in the database, with
   or without OpenGrep, after importing once the rule files of a previous version (a failure is
   logged and does not stop it);
5. starts the background tasks, then serves the routes.

## Schema migrations

The Controller server migrates the schema when it starts; the HTTP MCP server never does. Commands,
locks between replicas and dedicated migration job: see
[Database](../database.md#schema-migrations).

## Background tasks

| Task | Enabled by | Details |
|---|---|---|
| Daily update of the OSV advisories | `SECREVIEW_OSV_AUTO_UPDATE=true` or the **OSV database** page (off by default) | [Automatic update by the Controller server](../../review/analysis/dependencies.md#automatic-update-by-the-controller-server) |
| Purge of the reports without findings and of the audit log | `SECREVIEW_EMPTY_REPORT_RETENTION_DAYS` (90), `SECREVIEW_AUDIT_RETENTION_DAYS` (365), `SECREVIEW_AUDIT_MAX_EVENTS` | [Retention](../database.md#retention-of-reports-without-findings), [audit retention](../audit-log.md#retention) |
| Forwarding of the audit log to syslog | a syslog server set in the environment or in the interface | [Forwarding to syslog](../audit-log.md#forwarding-to-syslog) |
| Automatic sending of the findings by the connectors | a connector switched on, a severity threshold on the project; `SECREVIEW_CONNECTORS_ENABLED=false` locks everything | [Connectors](../../usage/connectors/index.md) |
| Reading of the tickets, to propose the findings of the closed ones as fixed | **When a ticket is closed** on the connection of a connector switched on | [Connectors](../../usage/connectors/index.md#when-a-ticket-is-closed) |
| Sending of the notifications to Slack, Teams, a webhook or by e-mail | a notification connector switched on; `SECREVIEW_CONNECTORS_ENABLED=false` locks everything | [Notifications](../../usage/connectors/notifications.md) |

The MCP server runs none of them.

## Outgoing connections

The Controller server is the only process that may connect outside, and every connection is
**off by default**:

- the OSV download, and the exploitation data (KEV, EPSS) downloaded with it;
- the [OIDC](../oidc.md) provider;
- the search for a newer release and its security advisories
  (`SECREVIEW_UPDATE_CHECK_ENABLED`);
- the syslog server;
- the connectors (the Artifactory and Harbor imports included).

They use HTTPS (syslog: UDP, TCP or TLS), through the outgoing proxy (`HTTPS_PROXY`,
`NO_PROXY`, or the **General** page). See
[Security and limits](../../reference/security.md).

## Exposure

Expose the Controller server with TLS ([built-in or reverse proxy](../tls.md)) to the people (web
interface, personal tokens) and to the pipeline runners. Behind a reverse proxy or an Ingress:

- set `SECREVIEW_FORWARDED_ALLOW_IPS` to the address of the proxy, otherwise every client shares
  its address for the login throttling and the rate limit;
- set `SECREVIEW_PUBLIC_URL` to the public root URL of the Controller server, without `/ui` (or
  fill it on the **General** page).

The Controller server copies this URL to the database at start. The MCP server reads it there,
so that an agent without a valid token knows where to create one. While it is unknown, a banner
at the top of the web interface tells the administrators (permission `settings.manage`) and
links to the field.

## Several replicas

The Controller server can run several replicas on the same PostgreSQL database:

- the migrations wait for each other (advisory lock);
- the sessions are shared through `SECREVIEW_SECRET_KEY`: set the same value on every replica;
- the login and rate limit counters are kept in the database;
- only one replica downloads the OSV advisories at a time;
- a syslog batch is sent once.

To take the scans off the Controller server rather than adding replicas, use the
[scan engines](scan-engine.md).

Behind a load balancer:

- No session affinity is needed: the sessions and the
  [queue of the code scans](ci.md#queue-of-the-code-scans) are in the database.
- Set the body size, the read timeout (15 minutes) and `SECREVIEW_FORWARDED_ALLOW_IPS` as behind a
  [reverse proxy](../reverse-proxy.md).
- Synchronize the clocks of the replicas (NTP): a place in the queue expires after 20 seconds
  without news of its client.
- Prefer the scan engines: without them, a scan may reach a replica whose slots are all taken, and
  its files are sent again until a slot is free.

## Administration commands

The other commands of `security-review-controller` run where the Controller server runs (same
`SECREVIEW_DATABASE_URL`), for example `docker compose exec controller …` or
`kubectl exec deploy/secreview-controller -c controller -- …`:

| Command | Purpose |
|---|---|
| `db` | migrate the schema, show its revision, purge reports |
| `token` | create, list, rotate and revoke the tokens ([Bearer tokens](../bearer-tokens.md)) |
| `user`, `role` | accounts of the web interface and their roles, roles and OIDC mappings ([Managing the accounts](#managing-the-accounts)) |
| `project` | approve or reject the projects requested by the MCP agents of users ([enrollment](mcp-server.md#enrollment-personal-token-and-project-requests)) |
| `rules` | import and export the internal [rules](../../review/rules.md) and checklists |
| `advisories` | import or download the [OSV database](../../review/analysis/dependencies.md#offline-vulnerability-database-osv-format) |
| `audit` | read or purge the [audit log](../audit-log.md) |

All their options: [Command line](../../reference/cli.md#security-review-controller). The
variables of the Controller server: [Configuration](../../reference/configuration.md#controller-server).

## Managing the accounts

The [user accounts](../../usage/user-accounts.md) are managed:

- on the **Users** page;
- through the `/api/v1/users` REST API (`users.manage` permission);
- or with the [CLI](../../reference/cli.md#security-review-controller).

A user name holds letters, digits and `. _ @ -`, 64 characters at most. The type of an account
is its `auth_source` (`local` or `oidc`).

```bash
security-review-controller user create alice --project shop=reports.read,findings.triage
# {"id": 2, "username": "alice", "auth_source": "local", "roles": [], "all_projects_permissions": [], "projects": [{"project": "shop", "permissions": ["findings.triage", "reports.read"]}], "oidc": [], "permissions": {…}, …, "password": "q3V…"}
printf '%s\n' "$PASSWORD" | security-review-controller user create bob --password-stdin
security-review-controller user create carol@example.com --sso   # OIDC mappings only
security-review-controller user list
security-review-controller user set-access alice --role Auditor --project shop --project crm=reports.read,findings.triage
security-review-controller user set-access alice --role admin --all-projects   # restores an administrator
security-review-controller user reset-password alice   # local account: new password, sessions closed
security-review-controller user delete alice
security-review-controller role list       # roles and their permissions
security-review-controller role mappings   # OIDC mappings
```

### OIDC accounts

Through the API, an OIDC account is created with `"auth_source": "oidc"`, without `password`.
Three fields give its rights:

- `role_ids`: its roles;
- `all_projects_permissions`: its per-project permissions on every project;
- `projects`: its projects, with their permissions.

```bash
curl -X POST https://secreview.example.com/api/v1/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"username": "carol@example.com", "auth_source": "oidc", "projects": [{"project": "shop"}]}'
```

An OIDC account is also created at its first login with `SECREVIEW_OIDC_AUTO_CREATE_USERS=true`
([OIDC accounts](../oidc.md#oidc-accounts)).

### Passwords

For a local account, without `--password-stdin` (or without a password in the interface), a
random 24-character password is generated and shown **only once**.

A chosen password follows the **password policy**:

- 12 to 256 characters;
- at least a lowercase letter, an uppercase letter, a digit and a character that is neither a
  letter nor a digit.

The policy applies to new passwords: a password set before keeps working until it is changed.

An OIDC account never has a password: the user name and password login, the reset and **My
account** refuse it.

!!! warning "Authentication required for the web UI"
    While no user and no token exist, the API of the interface refuses the requests (`503`):
    the login form says that authentication must be configured.

This only happens before the first start of `security-review-controller serve`, which creates
the [first administrator](#first-administrator). An account can also be created with
`security-review-controller user create`.

- This restriction concerns the web UI. MCP authentication stays independent: a user account
  never opens `/mcp`.
- With the [OIDC login](../oidc.md), the API asks for a login (`401`) even without any user or
  token in the database.

The variables of the interface are in the
[Configuration](../../reference/configuration.md#web-interface-and-sessions).

## First administrator

At its first start, while no account exists, the Controller server creates the local account
**`admin`** (`SECREVIEW_ADMIN_USERNAME`):

- with the `admin` role, and the reading and the triage of every project;
- with a random password that nobody knows and that is never written to the logs.

The only way to a password is the CLI, which sets a new one and prints it once:

```bash
security-review-controller user reset-password admin
# {"id": 1, "username": "admin", …, "must_change_password": true, "password": "q3V…"}
```

```
WARNING security_review.controller: Initial Web UI administrator 'admin' created: set its password with `security-review-controller user reset-password admin`
```

Handle this password as a secret and log in with `admin`. The interface then **requires a new
password** before anything else: it opens **My account**, and the API refuses every other route
(`403`) until the password is changed. If it is lost, see [lost password](#lost-password).

The same applies to every password set by someone else: a local account created or reset by an
administrator (page or CLI) changes its password at its first login. The **Users** page shows
**password to change** until then.

### Lost password

The password is stored as a scrypt digest: it cannot be read back. Replace it with the CLI of the
Controller server, on the same database:

```bash
security-review-controller user reset-password admin
```

The command prints the account as JSON, with a generated password in the `password` field
(`| jq -r .password` to keep only it). Then:

- the old password is invalidated at once;
- the open sessions of the account end;
- the new password must be changed at the next login.

To choose the password, give it on the first line of stdin. It then stays out of the shell
history and of the process list, and the JSON has no `password` field:

```bash
printf '%s\n' "$NEW_PASSWORD" | security-review-controller user reset-password admin --password-stdin
```

Run it where the Controller server runs:

```bash
# Docker Compose
docker compose exec controller security-review-controller user reset-password admin
# Kubernetes
kubectl -n secreview exec deploy/secreview-controller -c controller -- \
    security-review-controller user reset-password admin
```

An OIDC account has no password (exit code `2`). If no administrator is left, create one with
`security-review-controller user create NAME --role admin --all-projects` (generated password, printed
the same way): the `admin` account is only created at start-up while no account exists.

## Login and sessions

The login page offers the user name and password of a local account and, with the
[OIDC login](../oidc.md), the button of the identity provider. It does not accept a token.

`POST /api/v1/auth/login` checks the password of a local account and returns a signed
**session token**, valid `SECREVIEW_SESSION_HOURS` hours (8 by default), that the tab uses like
a Bearer token:

```bash
curl -s -X POST https://secreview.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' -d '{"username": "alice", "password": "…"}'
# {"session": "eyJ…", "expires_in": 28800, "username": "alice"}
```

### When a session ends

Every session names an account (local or OIDC). At every request, the Controller server reads
it again from the database:

- a change of its **roles** or **projects**, of a role or of the OIDC mappings applies
  immediately to the open sessions;
- a **deletion** or a **new password** (changed by the user or reset by an administrator)
  closes every session of the account. `PUT /api/v1/me/password` hands a new session to the tab
  that changed the password;
- a **logout** (`POST /api/v1/me/logout`) also closes every session of the account, in every
  tab and browser: a stolen session token stops working when its user logs out.

When the session is no longer accepted while you browse (session expired, password changed in
another tab, account deleted), a **Session expired** dialog opens. **Log in again** opens the
login page and comes back to the same page afterwards.

### Session secret

Sessions are signed with `SECREVIEW_SECRET_KEY` (at least 32 characters), shared by every
replica of the Controller server. Set it in production (in Kubernetes, from a `Secret`: see
[Kubernetes](../deployment/kubernetes.md#secrets)).

Without it, a random secret is drawn at every start and a warning is logged: sessions end when
the Controller server restarts and are not shared between replicas.

### Login throttling

| Failures in 15 minutes | Effect |
|---|---|
| **5 failures** for a user name from the same address | Login refused (`429`, `Retry-After` header) |
| **20 failures** from an address, all user names together | Login refused (`429`, `Retry-After` header) |

- A refused login stays refused even with the right password.
- An attempt counts before its password is checked, so that simultaneous attempts cannot exceed
  the limit.
- The counters are kept in the database: every worker and replica shares them.
- Every address is also limited on the whole REST API: by default 600 requests a minute, 30 on
  the login routes (see
  [`SECREVIEW_RATE_LIMIT_*`](../../reference/configuration.md#rate-limiting)).

Behind a reverse proxy, the address seen is the proxy's, and the limit would then apply to
every client of the proxy. List the proxy in
[`SECREVIEW_FORWARDED_ALLOW_IPS`](../../reference/configuration.md#listening-tls-and-reverse-proxy)
so that the address of the client is read from `X-Forwarded-For`.

Every login and every failure is logged, without the password:

```
INFO security_review.web: Web login of alice (role triager) from 10.0.0.12
WARNING security_review.web: Failed web login of alice from 10.0.0.12
```

## Settings stored in the database

Some settings are stored in the database, shared by the MCP server and the Controller server
(`settings.manage` permission). They are set in the
[web interface](../../usage/index.md):

| Page | Settings |
|---|---|
| **General** | Controller server address, outgoing proxy |
| **Activity** | Delegation of the code scans, settings of the agents |
| **OSV database** | Downloaded ecosystems |
| **Users**, **OIDC sign-in** tab | OIDC configuration |

The former `/ui/settings` and `/ui/settings/proxy` addresses open **General**,
`/ui/settings/language` opens **Activity**.

**An environment variable that is set (environment or `.env` file, not empty) always takes
precedence.** Its field is then locked and shows the variable. A value stored before the
variable was set is marked as ignored, with a **Delete** button.

A change applies without restart:

- the MCP server reads the Controller server address within a minute (the change is recorded in
  the audit log, `controller_url.changed`);
- the proxy and the ecosystems apply to the next OSV download;
- the proxy also applies to the next OIDC login.

**Use the current address** fills in the address of this Controller server.

### Settings routes

| Route | Effect |
|---|---|
| `GET /api/v1/settings` | For each setting: the stored `value`, the variable `env`, `env_set` (the variable is set and takes precedence) and the effective value |
| `PUT /api/v1/settings/controller-url` | `value` (`null` deletes it) |
| `PUT /api/v1/settings/mcp-scan-delegation` | `enabled`: delegate `scan_code` of the MCP server to the Controller server address (`422` while the address is unknown or while `SECREVIEW_SCANCODE_DELEGATED` is set; audited, `mcp_scan_delegation.changed`) |
| `PUT /api/v1/settings/agent-scans` | `ci_client_enabled` and `scan_code_max_lines`: [scans run by the agents](../../usage/activity.md#settings-of-the-agents) (details below) |

| `PUT /api/v1/settings/proxy` | `url` and `no_proxy` of the outgoing proxy (details below) |

| `PUT /api/v1/settings/osv-download` | `enabled`, `update_interval_hours` and `exploit_data` of the OSV download (details below) |

| `PUT /api/v1/settings/osv-ecosystems` | `ecosystems` to download, among `supported` of `GET /api/v1/settings`; `null` deletes the stored list |

**`agent-scans`**

- `ci_client_enabled` (boolean) and `scan_code_max_lines` (`0` to `100000`), each optional;
  `null` deletes the stored value.
- `422` when the variable of a given field is set. Audited, `agent_scans.changed`.

**`proxy`**

- `null` deletes the stored value, `"url": ""` forces the direct connection, a missing field is
  unchanged.
- Passwords are never shown again (`***`): sending `***` back keeps the stored one.

**`osv-ecosystems`**

- `422` for an empty list or an unknown ecosystem.
- Once deleted, `SECREVIEW_OSV_ECOSYSTEMS` or its default applies again.

**`osv-download`**

- `enabled` (boolean), `update_interval_hours` (`1` to `8760`) and `exploit_data` (boolean), each
  optional. It turns the OSV download on or off, sets its interval, and adds the
  [exploitation data](../scans.md#exploitation-data-kev-and-epss) to it, applied within 15 minutes.
- `422` when the variable of a given field is set or the download settings are invalid.
  Audited, `osv_download.changed`.

A value whose variable is set is refused with `422`. The OIDC settings have their own routes
([OIDC configuration](../oidc.md#configuring-oidc-in-the-interface)). The theme chosen by a
logged-in user is kept in their account (`GET` and `PUT /api/v1/me/preferences`), for every
browser they use.

## Security of the web interface

### Access

- The static files of `/ui/` are public (they hold no data).
- The `/api/v1/` API requires a session or an `admin` or `api` token. The pipeline routes
  `/api/v1/ci/` take `ci` tokens and the editor routes `/api/v1/ide/` `ide` tokens (see
  [What it serves](#what-it-serves)).
- Only the login routes (`/api/v1/auth/…`) are public, and the download of the pipeline client
  (`/api/ci-client/`) unless disabled.
- The Controller server exposes no write route without a token.
- A project is requested by an agent with a token, through the `request_project` tool of the
  **MCP server**
  ([enrollment](mcp-server.md#enrollment-personal-token-and-project-requests)). The Controller
  server lists and handles the requests (`GET /api/v1/projects/pending`,
  `POST /api/v1/projects/pending/{id}/approve`, `DELETE /api/v1/projects/pending/{id}`,
  `projects.create` permission).

### Passwords

- Account passwords are never stored: only a salted **scrypt** digest (N=2¹⁴, r=8, p=5) is
  stored, and no API answer returns it.
- The check takes the same time whether the user name exists or not, and the failure answer is
  identical.

### Tokens and cookies

- The token is sent in the `Authorization` header: no cookie, hence no CSRF.
- Only the [OIDC login](../oidc.md) sets a cookie: `HttpOnly`, `SameSite=Lax`, `Secure` over
  HTTPS, limited to the return URL and valid 10 minutes. It binds the return from the provider
  to the browser that started the login (protection against *login CSRF*).
- The session token is handed in the URL fragment (`#session=...`), never sent to a server, and
  the interface clears it at once from the address bar and the history.
- It is kept in the `sessionStorage` of the tab and disappears when the tab closes.

### Headers and HTTPS

- Pages are served with a strict CSP (`script-src 'self'`, no external resource),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`.
- Serve the interface over HTTPS ([built-in TLS or reverse proxy](../tls.md)) as soon as it no
  longer listens on localhost: the token travels with every request.

### Swagger

- The Swagger documentation (`/api/docs`) and its schema (`/api/openapi.json`) are **disabled
  by default** (`SECREVIEW_SWAGGER_ENABLED=true` serves them).
- Once enabled, they are public and give access to no data.
- Their files come with the web interface build: nothing is loaded from the Internet, and
  Swagger never sends the schema to the online validator.
- The padlock of a route says that it requires a token. It stays **open** while you have not
  entered a token with **Authorize**: it does not mean that the route can be reached without a
  token. Enter an [API token](../../usage/tokens.md#api-tokens) there.

The published package and the Docker image contain the application already built. If you
install from source without building it, the Controller server only serves the REST API and a warning
is logged. See [Contributing](../../contributing/web-ui.md) to build it.
