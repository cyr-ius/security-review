# Connectors in detail

The [connectors](../usage/connectors/index.md) page describes the connectors in the web interface.
This page gives the variables, the automatic sending, the content sent, the guarantees and the
REST API.

## Enabling

The **Connectors** page (Administration, `settings.manage` permission) shows every available
connector as a card: its state, the number of projects that use it, a **switch** and a **gear**
that opens its settings (**Connection** and **Projects** tabs).

Every connector is **disabled by default**: nothing is sent through it until an administrator
switches it on. A connector can only be switched on once its connection is configured; switching
it off stops the sending by hand and the automatic sending at once. Each change is recorded in
the audit log (`connector.changed`, `{"enabled": true}`).

`SECREVIEW_CONNECTORS_ENABLED` is the lock of the operator:

| Value | Effect |
|---|---|
| `true` (default) | The switches of the page decide; every connector is off until switched on |
| `false` | Every connector is locked off: nothing is sent, the switches cannot be turned on, **Test the connection** is refused |

```bash
SECREVIEW_CONNECTORS_INTERVAL_SECONDS=300   # period of the automatic sending
SECREVIEW_CONNECTORS_CAFILE=/etc/ssl/corp-ca.pem   # optional: internal certificate authority
```

## Sending a finding

A user who may triage the project (`findings.triage` permission) sees a **Send to**
button (one per connector) on each finding card whose project has a destination.
Once the record exists, the card shows its key, linked to the record. A failure is
shown on the card with its reason (refused credentials, unknown project key...).

The automatic sending runs every `SECREVIEW_CONNECTORS_INTERVAL_SECONDS` (300 by default), at
most 20 findings per connector and round, the most severe first. A failed finding is retried at
most 5 times, 15 minutes after the first failure, then with a doubled delay.

### One record per issue

A finding found again by a later report (same project, rule, file and title: the
[SARIF fingerprint](reports/sarif.md)) reuses the record of the first occurrence: no new
record is created. Sending a finding that already has its record returns it.

### Content sent

Every connector receives the same content:

- a title (`[HIGH] shop-api: SQL injection`);
- project, severity, location, rule, CWE, OWASP, branch and commit;
- a link to the report (with `SECREVIEW_PUBLIC_URL`);
- description, evidence and recommendation, and the fingerprint of the issue.

The texts of the report are masked again (secrets) before they leave. The page of each connector says
where each field lands.

### Closed records

With `SECREVIEW_<CONNECTOR>_CLOSED_RECORDS=propose` (`SECREVIEW_JIRA_CLOSED_RECORDS`..., or **When a ticket
is closed** on the page; `ignore` by default), the Controller server reads each record whose finding is
still open, at most once an hour and 50 records per connector and round. A record that is done stores a
`fixed` proposal on the latest occurrence of the finding, signed with the name of the connector:

| Connector | Done when |
|---|---|
| Jira | The status is in the *Done* category; the reason of the proposal quotes the resolution (*Won't do* is done too) |
| ServiceNow | The record is no longer active, or the incident is *Resolved*; a *Canceled* incident is not done |
| GitHub | The issue is closed as completed, not as *not planned* nor as a duplicate |
| GitLab | The issue is closed |
| Azure DevOps | The state is in the *Completed* category, not *Removed*; the reason of the proposal quotes the one of the state |

- The status, the gate and the posture do not change: a person decides.
- One proposal per closing; a pending proposal is never replaced.
- The account also needs to **read** the records.
- A record that is no longer on the configured system is not read: changing the URL never matches the
  ticket of the same number elsewhere.

## Security

- Outgoing connections of the **Controller server** only, every connector disabled by default (switched
  on by an administrator, or locked off by `SECREVIEW_CONNECTORS_ENABLED=false`), over **HTTPS**
  with certificate verification (`SECREVIEW_CONNECTORS_CAFILE` for an internal authority), through
  the [outgoing proxy](../reference/configuration.md#outgoing-proxy).
- **Redirects are refused**: they would carry the credentials elsewhere. Timeout 15 seconds,
  answer bounded to 1 MiB.
- Secrets entered on the page are stored in the database **in clear**, like the OIDC client
  secret: the API never returns them (`***`), the logs only name the changed settings, the audit
  event masks them. Prefer the variables (Kubernetes secret) if the database is not protected
  like a secret.
- A failure keeps a short code and a bounded excerpt of the error message of the system, masked
  and without the credentials.
- A secret is bound to the host of its URL: a new URL requires its secrets again, even after the
  URL was deleted, and a secret set by a variable needs its URL set by a variable, so that a
  stored token never reaches another host.
- A third-party connector is loaded only when `SECREVIEW_CONNECTORS_PLUGINS` names it, and runs
  with the rights of the Controller server: install only code you trust.
- Audit events: `connector.changed` (connection or switch), `connector.target_changed`
  (destination of a project), `finding.exported` (record created or reused, with its key; actor
  `auto` for the automatic sending).

## REST API

| Route | Permission | Role |
|---|---|---|
| `GET /api/v1/settings/connectors` | `settings.manage` | Every connector with its fields and connection (secrets `***`) and its switch (`enabled`), allowed plugins, `SECREVIEW_CONNECTORS_ENABLED` (`enabled`) |
| `GET /api/v1/connectors` | any | Available connectors (`kind`, `name`) |
| `PUT /api/v1/settings/connectors/{kind}` | `settings.manage` | Changes fields of a connection (`{"url": ..., "api_token": ...}`); `null` or `""` deletes the stored value; `404` for an unknown connector |
| `PUT /api/v1/settings/connectors/{kind}/enabled` | `settings.manage` | Switches a connector on or off (`{"enabled": true}`); `422` while its connection is not configured or when `SECREVIEW_CONNECTORS_ENABLED=false` |
| `POST /api/v1/settings/connectors/{kind}/test` | `settings.manage` | Tests the stored values and those of the body, not saved, the connector switched on or not; sends a test message through a notification connector |
| `GET /api/v1/connectors/targets` | `settings.manage` | Destinations of the projects |
| `PUT /api/v1/projects/{project}/connector-targets/{kind}` | `settings.manage` | `{"destination": "SEC", "auto_min_severity": "high"}` (`null`: by hand only, always so for a notification connector, whose destination is a webhook) |
| `DELETE /api/v1/projects/{project}/connector-targets/{kind}` | `settings.manage` | Deletes a destination (the records are kept) |
| `GET /api/v1/connectors/destinations` | any | Projects and connectors the caller may send findings through now |
| `POST /api/v1/findings/{id}/exports/{kind}` | `findings.triage` | Sends a finding: `201` with its export; `409` when the connector is switched off, or the connection or the destination is missing; `502` when the system refuses it |

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://secreview.example.com/api/v1/findings/42/exports/jira
# {"kind": "jira", "state": "sent", "external_key": "SEC-12", "url": "https://acme.atlassian.net/browse/SEC-12", …}
```

The exports of a finding are also in its `exports` list, in the reports and lists of findings
(REST API and MCP tools).

Import from [Artifactory](../usage/connectors/artifactory.md) and [Harbor](../usage/connectors/harbor.md):

| Route | Permission | Role |
|---|---|---|
| `GET /api/v1/artifacts/applications?search=` | `settings.manage` | Applications of the listed repositories whose path contains the text (50 at most) |
| `GET /api/v1/artifacts/links` | `settings.manage` | Applications linked to every project |
| `POST /api/v1/projects/{project}/artifacts` | `settings.manage` | Links an application: `{"application": "docker-prod-local/acme/orders"}`; `404` when the project does not exist (`POST /api/v1/projects` creates it) |
| `PUT /api/v1/projects/{project}/artifacts/{id}` | `settings.manage` | How the version in production is recognized: `{"production_rule": "env=prod"}`, `"latest"`, or `null` (by hand) |
| `GET /api/v1/artifacts/unlinked` | `settings.manage` | Applications linked to no project, with a suggested project name (500 at most, `truncated` when there are more) |
| `POST /api/v1/artifacts/repository-names` | `settings.manage` | `{"versions": [...]}` (20 at most): name of the Git repository of each one, from its build-info |
| `GET /api/v1/artifacts/requests` | `settings.manage` | Applications requested by the members |
| `POST /api/v1/artifacts/requests/{id}/approve`, `DELETE /api/v1/artifacts/requests/{id}` | `settings.manage` | Approves (`422` when the application has no version) or rejects a request |
| `POST /api/v1/projects/{project}/artifacts/requests` | `reports.write` on the project | Requests an application: `{"application": "docker-prod-local/acme/orders"}`, 10 pending requests at most |
| `DELETE /api/v1/projects/{project}/artifacts/{id}` | `settings.manage` | Unlinks an application (the reports are kept) |
| `GET /api/v1/projects/{project}/artifacts` | `reports.read` on the project | Its applications, their last import, and whether the caller may import now (`importable`) |
| `GET /api/v1/projects/{project}/artifacts/status` | `reports.read` on the project | Last version and version in production of each application, and whether another one was imported (`outdated`) |
| `GET /api/v1/projects/{project}/artifacts/{id}/versions` | `reports.write` on the project | Versions delivered, the most recent first (100 at most) |
| `POST /api/v1/projects/{project}/artifacts/import` | `reports.write` on the project | Imports one version of each application (see below) |

The import takes `{"versions": ["docker-prod-local/acme/orders/1.4.2/manifest.json"]}` and answers:

| Code | Meaning |
|---|---|
| `201` | Imported: `report_id`, `components` and `vulnerabilities` |
| `409` | The connector is off, or another import runs |
| `422` | A version has no dependency to import |
| `502` | Artifactory, Xray or Harbor fails |

## Jira

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_JIRA_URL` | — | Jira address, `https://` only (`https://acme.atlassian.net`, or the base URL of a Data Center) |
| `SECREVIEW_JIRA_USERNAME` | — | Jira Cloud: e-mail address of the account, used with an API token. Empty: the token is a Data Center personal access token, sent as a bearer token |
| `SECREVIEW_JIRA_API_TOKEN` | — | API token (Cloud) or personal access token (Data Center) |
| `SECREVIEW_JIRA_ISSUE_TYPE` | `Bug` | Issue type of the issues created |

The account only needs to create issues: the *Browse projects* and *Create issues* permissions
on the projects used.

The texts of the report are put in `{noformat}` blocks: written by an agent, they are never read
as wiki markup (links, images loaded from another site).

## ServiceNow

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_SERVICENOW_URL` | — | Address of the instance, `https://` only |
| `SECREVIEW_SERVICENOW_USERNAME` | — | Account (basic authentication) |
| `SECREVIEW_SERVICENOW_PASSWORD` | — | Its password |
| `SECREVIEW_SERVICENOW_TABLE` | `incident` | Table of the records |

The account only needs the right to create records in the table (the `itil` role for
`incident`).

## GitHub

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_GITHUB_URL` | — | Address of the GitHub API, `https://` only: `https://api.github.com`, or `https://<host>/api/v3` for GitHub Enterprise Server |
| `SECREVIEW_GITHUB_TOKEN` | — | Fine-grained personal access token (*Issues: read and write* on the repositories used) or classic token (`repo` scope), sent as a bearer token |

The destination of a project is a repository, `owner/repository`. **Test** reads the rate limit
of the token (`GET /rate_limit`), which GitHub refuses for an invalid token. The link of an issue
is built from the address of the API (`https://github.com/...` for `api.github.com`).

GitHub issues have no confidential flag: send the findings to a private repository.

## GitLab

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_GITLAB_URL` | — | Address of GitLab, `https://` only (`https://gitlab.com`) |
| `SECREVIEW_GITLAB_TOKEN` | — | Personal, group or project access token with the `api` scope, sent in the `PRIVATE-TOKEN` header |
| `SECREVIEW_GITLAB_CONFIDENTIAL` | `true` | `false` creates issues visible to whoever reads the project |

The destination of a project is its numeric ID: its path would be sent encoded (`%2F`), which the
HTTP client of the connectors refuses. **Test** reads the user of the token (`GET /api/v4/user`).
The link of an issue must be on the configured address.

For GitHub and GitLab, the texts of the report are put in code spans and code blocks whose fence
is longer than any in the text: written by an agent, they never mention anyone, load an image,
add a link nor, in GitLab, run a quick action. The link to the report is the only active link.

## Azure DevOps

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_AZURE_DEVOPS_URL` | — | Address of the organization (`https://dev.azure.com/acme`) or of the collection of a server, `https://` only |
| `SECREVIEW_AZURE_DEVOPS_TOKEN` | — | Personal access token with the *Work Items (read and write)* scope, sent with basic authentication |
| `SECREVIEW_AZURE_DEVOPS_WORK_ITEM_TYPE` | `Bug` | Type of the work items created |

REST API 7.1: a server must be Azure DevOps Server 2022.1 or later. **Test** reads the types of links between work items (`GET /_apis/wit/workitemrelationtypes`).
An invalid or expired token is answered by a redirect to the login page, which is refused: the error
shows `HTTP 302`. Every text of the report is escaped in the HTML description.

## Notifications

The **Slack / Mattermost**, **Microsoft Teams**, **E-mail** and **Webhook** connectors send the
[notifications](../usage/connectors/notifications.md) of the bell, never a finding.

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_SLACK_URL` | — | Incoming webhook of Slack or Mattermost, `https://` only, secret |
| `SECREVIEW_SLACK_MIN_LEVEL` | `danger` | Lowest level sent: `danger`, `warning` or `info` |
| `SECREVIEW_TEAMS_URL` | — | Webhook of a Teams workflow, `https://` only, secret |
| `SECREVIEW_TEAMS_MIN_LEVEL` | `danger` | Lowest level sent: `danger`, `warning` or `info` |
| `SECREVIEW_EMAIL_URL` | — | SMTP server: `smtp://host[:587]` (STARTTLS) or `smtps://host[:465]` (TLS) |
| `SECREVIEW_EMAIL_USERNAME` | — | Account; empty with the password for a server without authentication |
| `SECREVIEW_EMAIL_PASSWORD` | — | Its password, secret |
| `SECREVIEW_EMAIL_SENDER` | — | Address of the sender |
| `SECREVIEW_EMAIL_RECIPIENTS` | — | Addresses separated by commas (500 characters at most) |
| `SECREVIEW_EMAIL_MIN_LEVEL` | `danger` | Lowest level sent: `danger`, `warning` or `info` |
| `SECREVIEW_WEBHOOK_URL` | — | Address that receives the JSON document (`POST`), `https://` only, secret |
| `SECREVIEW_WEBHOOK_SIGNING_SECRET` | — | Signs each document |
| `SECREVIEW_WEBHOOK_MIN_LEVEL` | `danger` | Lowest level sent: `danger`, `warning` or `info` |

- **Pace**: every `SECREVIEW_CONNECTORS_INTERVAL_SECONDS`. A failure is retried at most 5 times, 15
  minutes after the first one, then with a doubled delay.
- **Once**: each sending is a row in the database, shared by the replicas of the Controller server,
  deleted once the problem is settled.
- **New critical vulnerabilities**: one message per OSV update and per webhook, with 10 project names
  at most. Those revealed more than 24 hours ago are no longer sent.
- **Webhook of a project**: any `https://` address, set by an administrator. The API and the audit log
  only show its host (`https://hooks.slack.com/***`), and the next change asks for it again.
- **E-mail**: TLS is required (a server without STARTTLS is refused) and its certificate verified
  (`SECREVIEW_CONNECTORS_CAFILE`). The connection is direct: the outgoing HTTP proxy carries no e-mail.
  Every recipient sees the others. If the server refuses only some of them, the message still counts as
  sent and the log says how many were refused; the test message names them.
- **Answer** of a webhook: any `2xx` is a success, its content is ignored.

The **Webhook** connector sends:

```json
{
  "id": "0f6c1f4f2c0b4c0e8a3f5d1b7e9a2c44",
  "kind": "new_vulnerabilities",
  "level": "danger",
  "title": "New critical vulnerabilities in shop-api: 2",
  "project": "shop-api",
  "count": 2,
  "url": "https://secreview.example.com/ui/vulnerabilities?severity=critical&project=shop-api"
}
```

`id` is the same when a document is sent again after a failure. `project` is only set for the webhook
of a project, and `url` needs the public address of the server.

With a signing secret, two headers authenticate the document: `X-Secreview-Timestamp` (Unix time) and
`X-Secreview-Signature`, the HMAC-SHA256 of the timestamp, a dot and the raw body. Refuse a wrong
signature or an old timestamp:

```python
expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
valid = (
    hmac.compare_digest(f"sha256={expected}", signature) and abs(time.time() - int(timestamp)) < 300
)
```

## Artifactory

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_ARTIFACTORY_URL` | — | Address of the JFrog platform, `https://` only, without `/artifactory` nor `/xray` |
| `SECREVIEW_ARTIFACTORY_TOKEN` | — | Access token with the *Read* permission on the repositories and the builds, sent as a bearer token |
| `SECREVIEW_ARTIFACTORY_REPOSITORIES` | — | Repositories it may read, separated by commas |

This connector only reads: no finding is ever sent to it, and it has no destination. Its connection,
switch and guarantees are those of the other connectors, except its bounds:

- answers of 20 MiB at most, unzipped SBOM of 50 MiB at most;
- timeout of 60 seconds;
- one import at a time per Controller server process;
- an archive is read in memory, nothing is written to disk.

- **Test** searches one file in the repositories, then reads the version of Xray.
- An import calls Xray (`summary/artifact`, then `component/exportDetails`) and, for an image
  without application dependency, the build-info of Artifactory.
- Requests, their decisions, changing the links and importing are recorded in the audit log (`project.artifacts_changed`).

## Harbor

| Variable | Default | Role |
|---|---|---|
| `SECREVIEW_HARBOR_URL` | — | Address of Harbor, `https://` only |
| `SECREVIEW_HARBOR_USERNAME` | — | Full name of the robot account (`robot$secreview`), sent with its secret by basic authentication |
| `SECREVIEW_HARBOR_PASSWORD` | — | Secret of the robot account |
| `SECREVIEW_HARBOR_PROJECTS` | — | Projects of Harbor it may read, separated by commas |

Same role, guarantees and bounds as [Artifactory](#artifactory), with an SBOM of 50 MiB at most. It reads
at most 1,000 repositories per project and the last 100 tagged images of an application.

- **Test** reads one repository of each project.
- An import reads the image, then its SPDX SBOM (`additions/sbom`). It never asks Harbor to generate one.
- The `source` parameter (`artifactory` by default, or `harbor`) tells which registry the routes search
  (`/artifacts/applications`, `/artifacts/unlinked`), and the same field of the body where an application is
  linked or requested. `/artifacts/repository-names` is for Artifactory only.
- The rule of the version in production is `latest` or `label=<name>`.

## Third-party connectors

A connector published by a Python package (entry point of the group
`security_review.connectors`) is installed next to the Controller server, then **allowed** by its
entry point name: installing a package is not enough.

```bash
uv pip install secreview-acme-connector         # in the image or the environment of the Controller server
SECREVIEW_CONNECTORS_PLUGINS=acme               # comma separated
SECREVIEW_ACME_URL=https://risk.acme.example/api
SECREVIEW_ACME_API_KEY=...
```

The Controller server loads the allowed connectors at start. It refuses to start if one:

- is missing;
- is written for another version of the API;
- declares a variable of the server itself (`SECREVIEW_<KIND>_<FIELD>` must not be an existing
  setting).

The **Connectors** page shows it as a card marked **Third-party**, off until switched on. A connector
runs in the Controller server with its rights: only install and allow code you trust, like any
dependency.
