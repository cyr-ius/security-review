# Audit log in detail

The [audit log](../usage/audit-metrics.md) page describes the log in the web interface. This
page gives every event, the API, the command line and the variables.

The Controller server keeps an **audit log** of the security-relevant changes. It reads the database
shared with the MCP server: every replica answers the same thing. The metrics of the Controller server
are in [Prometheus metrics](../reference/metrics.md).

Every change below writes an event in the same transaction as the change itself: an event
exists exactly when the change was committed.

| Action | Written when |
|---|---|
| `finding.status_changed` | A person records a triage decision in the web interface (`PATCH /api/v1/findings/{id}`): previous status, new status, reason, expiry date and agent proposal it settled |
| `finding.status_proposed` | An agent proposes a status with `propose_finding_status` (never applied), or a saved scan reads a justified [`secreview:ignore` comment](../review/rules.md#effect-on-a-finding-already-recorded) (`proposed_by` in the details) |
| `finding.proposal_rejected` | A triager rejects a proposal |
| `finding.commented` | A person comments a finding (`POST /api/v1/findings/{id}/comments`): the comment, secrets masked |
| `finding.severity_changed` | A security analyst raises the severity of a finding, or restores the report's one (`PATCH /api/v1/findings/{id}/severity`): previous, new and original severity, justification |
| `token.created` | A token is created (CLI `token create`, **Tokens** page) |
| `token.rotated` | The secret of a token is replaced (`token rotate`, **Rotate** button), with the grace period |
| `token.revoked` | A token is revoked |
| `token.projects_changed` | An administrator changes the projects of a token (**Projects** button of the **Tokens** page), with the previous projects (`null`: every project) |
| `enrollment.requested` | The agent of a user requests a project with `request_project` ([enrollment](architecture/mcp-server.md#enrollment-personal-token-and-project-requests)), with the token as actor, the requesting user, its address, whether a new request was filed (`requested`) and whether the project already existed (`existing`: an access request) |
| `enrollment.approved` | A user with `projects.create` approves a pending project (`granted_to`: the requester, in the details); the project is added to the requester with `reports.read` and `reports.write` (`user.projects_changed`) |
| `enrollment.rejected` | A user rejects a pending project, or it expires (actor `enrollment`, `reason`: `expired`) |
| `role.created`, `role.updated`, `role.deleted` | An administrator creates, changes (with the previous permissions) or deletes a [role](../usage/access-control.md#roles) |
| `group.*`, `user.groups_changed` | Changes of the groups of web users, removed in version 10: kept in the history |
| `oidc.mappings_changed` | An administrator replaces the [OIDC mappings](../usage/sso.md#oidc-mappings) (claims added and removed), a login maps a value of `SECREVIEW_OIDC_ADMIN_GROUPS` (actor `oidc`), or the deletion of a project changes them |
| `access.denied` | A caller that is not an administrator tried to give or take away a [protected permission](../usage/access-control.md#protected-permissions) (`users.manage`, `settings.manage`), to change the OIDC settings or the account of a holder of one: refused (`403`), the attempt in the details |
| `project.created` | A user with `projects.create` [creates a project](../usage/projects.md#creating-a-project), or its agent with `request_project` (actor: the token) (the user id and its `reports.read` and `reports.write` permissions in the details) |
| `project.joined` | A user with `projects.autojoin` joins an existing project through `request_project` (actor: the token) (the user id and its `reports.read` and `reports.write` permissions in the details) |
| `project.codebase_review_changed` | A user with `findings.triage` on the project [asks the agent for a full codebase review](../usage/projects.md#full-codebase-review), or changes its interval (`requested` and `interval_days` in the details) |
| `project.default_branch_changed` | The [default branch](../usage/projects.md#default-branch) of a project changes: reported by the agent of a user with `request_project` (actor: the token), or pinned or unpinned by a user with `findings.triage` on the project (`branch`, `previous` and `pinned` in the details) |
| `project.profile_changed` | The [identity card](../usage/projects.md#identity-card) of a project changes: reported by an agent with `save_security_report` (`source`: `agent`), or confirmed by a user with `findings.triage` on the project (`person`); `fields` names the changed fields, without their values |
| `project.artifacts_changed` | An administrator links an application of [Artifactory](../usage/connectors/artifactory.md) to a project (`application`) or unlinks it (`deleted`), or a member imports its versions in production (`imported`: their paths). Also the requests of the members (`requested`, `rejected`) and the way to recognize the version in production (`production_rule`) |
| `project.autojoin_changed` | A user with `users.manage` [blocks or allows again the autojoin](../usage/projects.md#blocking-the-autojoin) of a project (`blocked` in the details) |
| `project.renamed` | A user with `projects.delete` [renames a project](../usage/projects.md#renaming-a-project) (previous name, counts of reports, findings and tokens, OIDC mappings changed in the details); the events of the old name keep it |
| `project.deleted` | A user with `projects.delete` [deletes a project](../usage/projects.md#deleting-a-project) (counts of reports, findings, members and tokens, OIDC mappings changed in the details) |
| `policy.created`, `policy.updated`, `policy.deleted` | A user with `policies.manage` creates, changes (the rules before and after in the details) or deletes a [security policy](../review/policies.md) |
| `project.policy_changed` | A user with `policies.manage` assigns a security policy to a project, or goes back to the default policy ([policy of a project](../usage/projects.md#security-policy)) |
| `project.policy_overridden` | A user with `policies.manage` overrides the rules of the policy of a project for that project alone, or goes back to the rules of the policy, with the rules before and after ([policy of a project](../usage/projects.md#security-policy)) |
| `user.roles_changed` | An administrator replaces the roles of an account (added and removed role ids); a login keeps the OIDC claims of the last holder of `users.manage` (actor `oidc`). Events of older versions (`roles`: `role` or `role:project,project`, former direct roles) stay in the history |
| `user.projects_changed` | An administrator replaces the projects of an account (or its permissions on every project), or the [members](../usage/projects.md#members) of a project, or a project request adds a project with its reading and writing (`project=permissions` of each project, projects removed) |
| `user.login` | A web user logs in (method `password` or `oidc`, address) |
| `user.login_failed` | A login fails: wrong password, refused OIDC login (method, address, and the user name only when it is valid) |
| `user.logout` | A web user logs out with **Log out** (address) |
| `audit_syslog.changed` | The [syslog server](#forwarding-to-syslog) is changed on the **Audit log** page (address and facility set, `null`: stored value deleted) |
| `fix_severity.changed` | The findings to fix of the projects without a security policy are changed on the **Security policies** page ([findings to fix](../review/policies.md#findings-to-fix)); `null`: stored value deleted |
| `controller_url.changed` | The public URL of the Controller server, whose web interface is given to the agents without a token, is changed on the **General** page, or copied from `SECREVIEW_PUBLIC_URL` by the Controller server at start (actor `environment`); `null`: stored value deleted |
| `scan_engine_fallback.changed` | The fallback of the [scan engines](architecture/scan-engine.md) (`refuse` or `local`) is changed on the **Activity** page (`fallback`) |
| `agent_scans.changed` | The [scans run by the agents](../usage/activity.md#settings-of-the-agents) are changed on the **Activity** page (`ci_client_enabled`, `scan_code_max_lines`; `null`: stored value deleted) |
| `mcp_scan_delegation.changed` | The [delegation of `scan_code`](../review/analysis/opengrep.md#fragment-scans-scan_code) to the Controller server address is turned on or off on the **Activity** page, or turned off by a change of that address (`enabled`) |
| `osv_download.changed` | The [OSV download](../review/analysis/dependencies.md#automatic-update-by-the-controller-server) is turned on or off, or its interval changed, on the **OSV database** page (`enabled`, `interval_hours`) |
| `osv_ecosystems.changed` | The ecosystems of the [OSV download](../review/analysis/dependencies.md#automatic-update-by-the-controller-server) are changed on the **OSV database** page, or their stored choice removed (`before`, `after`) |
| `oauth.client_registered` | An MCP client registers itself for the [OAuth login](mcp-oauth.md) (actor `anonymous`, client name) |
| `oauth.grant_approved` / `oauth.grant_denied` | A web user approves or denies an MCP client on the **Connect an MCP client** page |
| `oauth.grant_revoked` | An OAuth grant is revoked: in **My account**, on the **MCP clients** page (one or all), by the client (`/revoke`), or with its user |
| `oauth.refresh_reused` | A refresh token already replaced is presented again: the grant is revoked (`ide` scope: not recorded in the 10 seconds after the refresh) |
| `mcp_oauth.changed` | The [OAuth login](mcp-oauth.md) is turned on or off, or its MCP endpoint changed, in the web interface |
| `opengrep_rule.proposed` | An agent proposes an OpenGrep rule with `propose_opengrep_rule` (never installed by it), or replaces its pending proposal (`replaced`) |
| `scan_engine.enrolled` / `scan_engine.revoked` / `scan_engine.left` / `scan_engine.expired` | A [scan engine](architecture/scan-engine.md#administration) enrolls with the shared secret (the actor is `engine:<name>`), is revoked by an administrator, leaves the Controller server when it stops (actor `engine:<name>`), or is deleted after `SECREVIEW_SCAN_ENGINE_RETENTION_DAYS` without being seen (actor `system`) |
| `scan_ticket.issued` | The Controller server issues the single-use ticket of a [codebase scan started by an agent](../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase) (`scan_codebase`); the actor is the token of the agent |
| `opengrep_rule.approved` / `opengrep_rule.rejected` | A person logged in with `rules.manage` approves a [proposed rule](../review/analysis/opengrep.md#rules-proposed-by-agents) (the rule is installed; `edited` when the YAML was corrected) or rejects it |

Each event holds its date, its **actor**, its target (`finding` and its id, `token` and its id,
`project` and its name), the project when there is one, and details as JSON. The actor
is:

- `user:<name>`: a person logged in to the web interface (local or OIDC account);
- `token:<label>`: a bearer token (agent, API client, administrator token);
- `cli`: a `security-review-controller` command;
- `anonymous`: a failed login;
- `stdio`: an agent connected to the MCP server in stdio.

The details never hold a secret: no token, no password, and the free text (reasons,
requester) is masked like the reports. Nobody edits an event: neither MCP tool nor route
changes them.

## Reading the log

Administrators read it on the **Audit log** page of the web interface (filters by event and
project), with `GET /api/v1/audit` (`audit.read` permission; `action`, `project`, `actor`, `since`,
`limit`, `offset` parameters, `action` repeatable: any of the events matches; newest first) or on
the command line:

```bash
security-review-controller audit list --action token.rotated --since 2026-10-01
security-review-controller audit list --project shop-api --actor user:alice --limit 20
# {"total": 1, "events": [{"id": 12, "created_at": "…", "action": "finding.status_changed",
#   "actor": "user:alice", "target_type": "finding", "target_id": "42", "project": "shop-api",
#   "details": {"previous_status": "open", "status": "accepted", "reason": "…", …}}]}
```

`--limit` (and the `limit` parameter) is capped by `SECREVIEW_MAX_LIST_LIMIT`.

## Retention

`serve` deletes the events older than `SECREVIEW_AUDIT_RETENTION_DAYS` days (default `365`), at
start then every day; `0` keeps every event. With `SECREVIEW_AUDIT_MAX_EVENTS` (default `0`, no
limit), the same purge then keeps at most that many events, deleting the oldest. The same purge
runs on demand:

```bash
security-review-controller audit prune              # SECREVIEW_AUDIT_RETENTION_DAYS and SECREVIEW_AUDIT_MAX_EVENTS
security-review-controller audit prune --days 730   # another retention, for this run only
# {"retention_days": 730, "max_events": 0, "deleted": 0}
security-review-controller audit prune --max-events 100000
```

## Forwarding to syslog

The Controller server can also send each event to a syslog server, to keep it outside the database
(SIEM, central log). Disabled by default:

```bash
SECREVIEW_AUDIT_SYSLOG_ADDRESS=udp://syslog.example.com:514   # or tcp://host:port, tls://host:port, unix:///dev/log
SECREVIEW_AUDIT_SYSLOG_FACILITY=local0                        # default
```

To encrypt the events, use `tls://host:port` (syslog over TLS, RFC 5425, port 6514 by default):
the Controller server verifies the certificate of the server and its host name with the system CA
bundle, or with `SECREVIEW_AUDIT_SYSLOG_CAFILE` (internal certificate authority, a variable
only). Each message is then framed by its length (octet counting), as RFC 5425 requires: on
rsyslog, `imtcp` with `StreamDriver.Mode="1"`; on syslog-ng, the `syslog()` source with
`transport("tls")`.

Administrators (`settings.manage` permission) can also set it on the **Audit log** page of the
web interface, with the **Syslog** button next to **Refresh** (a send icon checked when the
events are forwarded, crossed out when they are not; its tooltip gives the server). It opens the
**Syslog forwarding** dialog: **No forwarding** or **Set here** (`udp://host:port`,
`tcp://host:port` or `tls://host:port`), and the facility. **A variable that is set takes
precedence**: its field is then locked, and a value set there before is ignored (**Delete**
removes it); an empty `SECREVIEW_AUDIT_SYSLOG_ADDRESS` counts as unset. A value set there
applies within about ten seconds, without restart; the change itself is written to the audit log
(`audit_syslog.changed`). When the forwarding is stopped, the pending events, this change
included, are first sent to the previous server: the SIEM sees who stopped it. A Unix socket is a
file of the deployment: it is set with the variable only, as the CA file of TLS. Through the API: `GET` and
`PUT /api/v1/settings/audit-syslog` with `address` and `facility` (`null` deletes the stored
value, a missing field is unchanged, a field whose variable is set is refused with 422).

Each event is one message with the `info` severity, tagged `secreview-audit`, its body the event
as JSON, the same fields as `audit list`:

```
<134>secreview-audit: {"action":"user.login","actor":"user:alice","created_at":"…","details":{"address":"10.0.0.8","method":"password"},"id":12,"project":null,"target_id":"2","target_type":"user"}
```

- The Controller server forwards the events of **every** process, MCP server and CLI included, from the
  database: the MCP server keeps making no outgoing connection. An event leaves about 5 to 15
  seconds after it is written; the history before the forwarding is enabled (at start or in
  the web interface) is not sent.
- Each event is sent **once**, even with several replicas of the Controller server: the id of the last
  forwarded event is kept in the database, and a replica moves it forward before sending. A batch
  whose sending fails is logged and not sent again (at most once).
- `udp://` and `tcp://` send the events in clear: use them on a trusted network or towards a
  local relay, and `tls://` otherwise. No proxy. A certificate that is refused is logged as a
  failed sending (the batch is not sent again). An invalid variable, or a missing CA file, stops
  `serve` at start; an invalid address is refused by the web interface.
