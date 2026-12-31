# Access control through the REST API

The [roles and permissions](../usage/access-control.md) and the
[projects](../usage/projects.md) pages describe the model in the web interface. This page gives
the limits, the detailed rules and the REST API calls (`users.manage` permission for the roles,
the roles and projects of the users, the members of the projects and the OIDC mappings).

## Limits

| Element | Limit |
|---|---|
| Roles created by the administrators | 100 at most |
| Roles of a user | 100 at most |
| Projects of a user | 200 at most; beyond that (with the OIDC mappings), the account has no access |
| Members set at once on a project | 500 at most |
| OIDC mappings | 500 at most, one per value of the claim (200 characters at most), each with 100 roles and 50 projects at most |

A role only holds permissions on the whole Controller server: a role with `reports.read`,
`reports.write` or `findings.triage` is refused (`422`). These per-project permissions are given with each project
of a user (`projects[].permissions`, at least one) and with every project
(`all_projects_permissions`). Only a known project may be given (`404` otherwise).

`users.manage` also covers the OIDC settings, since they decide who gets which role.

A mapping can give the `admin` role without an administrator. At the login of a user holding a
value of `SECREVIEW_OIDC_ADMIN_GROUPS` ([OIDC](oidc.md)) that no mapping names, a mapping to
`admin` is created, with the reading, the writing and the triage of every project. A mapping
already naming the value is left as changed; a deleted one is created again. Claim values that no
mapping names are ignored.

## Roles and users

```bash
# A role, then a user with it, who reads "billing" and reads and triages "crm"
curl -X POST https://secreview.example.com/api/v1/roles \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Auditor", "description": "", "permissions": ["audit.read"]}'
curl -X POST https://secreview.example.com/api/v1/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"username": "alice", "role_ids": [2], "projects": [{"project": "billing"}, {"project": "crm", "permissions": ["reports.read", "findings.triage"]}]}'
# The reading of every project for account 7 (its roles and its projects are kept)
curl -X PUT https://secreview.example.com/api/v1/users/7 \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"all_projects_permissions": ["reports.read"]}'
```

| Route | Effect |
|---|---|
| `GET /api/v1/permissions` | Permissions a role may hold, and whether they apply per project |
| `GET`, `POST /api/v1/roles`; `PUT`, `DELETE /api/v1/roles/{id}` | Roles, with the number of users and OIDC mappings that give each one |
| `POST /api/v1/users` | Creates a user with its roles (`role_ids`), its per-project permissions on every project (`all_projects_permissions`) and its projects (`projects`, each with its `permissions`, reading by default) |
| `PUT /api/v1/users/{id}` | Replaces the roles, the per-project permissions on every project or the projects of a user; a missing field is left unchanged, those of its OIDC mappings are kept |
| `GET /api/v1/access/projects?search=&limit=` | Known projects whose name contains `search` (every project, also those the caller does not read), 200 at most |
| `GET`, `PUT /api/v1/access/projects/{project}/members` | Users who have a project, with their permissions (see below) |
| `GET`, `PUT /api/v1/oidc/mappings` | OIDC mappings, replaced all at once ([OIDC](oidc.md#oidc-mappings)) |



Each member of a project comes with:

- `permissions`: those given on this project;
- `all_projects_permissions`: those held on every project, by the user or its OIDC mappings
  (read only).

A user who only has every project has empty `permissions`. It counts neither in the version of
the list nor in the `PUT`.

An unknown field (such as the former `group_ids`) is refused (`422`). The built-in role `admin`
can be neither changed nor deleted. Deleting another role removes it from the users and the OIDC
mappings that give it. A role used by a token cannot be deleted.

```bash
curl -X PUT https://secreview.example.com/api/v1/access/projects/billing/members \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"members": [{"user_id": 7}, {"user_id": 9, "permissions": ["reports.read", "findings.triage"]}]}'
```

The `GET` of project members and of OIDC mappings returns the version of the list in the `ETag`
header. Send it back in `If-Match` with the `PUT`:

- if another administrator changed the list since, the `PUT` is refused (`412`): reload and try
  again;
- without `If-Match` (or with `*`), the list is replaced whatever it holds.

The web interface always sends it.

```bash
etag=$(curl -s -o /dev/null -D - https://secreview.example.com/api/v1/oidc/mappings \
  -H "Authorization: Bearer $ADMIN_TOKEN" | awk 'tolower($1) == "etag:" {print $2}' | tr -d '\r')
curl -X PUT https://secreview.example.com/api/v1/oidc/mappings \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -H "If-Match: $etag" -d '{"mappings": [{"claim": "secops", "role_ids": [2]}]}'
```

Every change is written to the [audit log](audit-log.md) (`role.*`, `user.roles_changed`,
`user.projects_changed`, `oidc.mappings_changed`). From the CLI,
`security-review-controller user set-access` changes the roles and projects of an account, and
`security-review-controller role list` / `role mappings` lists the roles and the OIDC mappings
(see [CLI](../reference/cli.md#security-review-controller)).

## Permissions of the caller

`GET /api/v1/me` returns the permissions of the caller, each with its projects (`null`: every
project). `role` is always `user` for a web session, else the role of the token.

- A user who only manages tokens and standards reads no project.
- A permission also gives those it includes: `rules.manage` gives `rules.read`,
  `standards.manage` gives `standards.read`.
- A web session never passes for an `admin` token, even with every permission: the token-only
  routes (`/metrics`, the pipeline scans) refuse it.

```json
{"client": "alice", "role": "user", "projects": null,
 "permissions": {"reports.read": null, "findings.triage": ["crm"]}, …}
```

An account without any permission cannot log in, and its open sessions stop. Removing the last
holder of `users.manage` (deleting its account, its role, the permission of its role or the
OIDC mapping that gives it) is refused with `409` or `422`. An OIDC login never removes it: the
values of the claim that gave it are kept, with a warning in the logs and a
`user.roles_changed` event.

`users.manage` and `settings.manage` are
[protected](../usage/access-control.md#protected-permissions). An administrator holds every
permission of the whole Controller server: the `admin` role, an `admin` token, or an `api` token
of the `admin` role. Any other caller gets `403` and an `access.denied` audit event when it:

| Action | Routes |
|---|---|
| Creates, changes or deletes a role holding one of them | `/roles` |
| Gives or takes away such a role | `POST /users`, `PUT /users/{id}`, `PUT /oidc/mappings` |
| Changes or tests the OIDC settings | `PUT /oidc/settings`, `POST /oidc/settings/test` |
| Changes, deletes or resets the password of such an account | `PUT` and `DELETE /users/{id}`, `POST /users/{id}/password` |
| Lets a deleted OIDC account be created again | `DELETE /users/revoked/{username}` |

The CLI, run by the operator of the server, is not limited.

## Projects

### Known projects

A project is known once it has a row in the database: created by its first report, a token that
reaches it, an approval or a creation in the web interface. A pending request does not make a
project known.

### Reading of a requested project

The approval of a project requested by an agent
([enrollment](architecture/mcp-server.md#enrollment-personal-token-and-project-requests)) adds
it to the projects of the requesting user with `reports.read` and `reports.write`, never more (creating the project when new; for an
existing project, the request is an access request, which only a user holding `users.manage`
approves), and creating a project adds it to its creator the same way. See also
[project read access](../usage/sso.md#project-read-access).

### Creating a project

`POST /api/v1/projects` creates a project, from a session of the web interface only. The only
token that creates a project is the personal MCP token of a user holding `projects.create`,
through the `request_project` tool of its agent. The Controller server adds the project to the
account with `reports.read` and `reports.write`.

```bash
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects -d '{"project": "mobile-app"}'
# {"project": "mobile-app", "reports_total": 0, "last_report_at": null, …}
```

A known project is refused (`409`). A project still pending is not known yet: creating it
settles the creator's own request (the requests of other users become access requests). Each
creation is written to the audit log (`project.created`).

### Autojoin of a project

A user holding `projects.autojoin` joins an existing project through the `request_project` tool
of its agent. The Controller server:

- adds the project to the account with `reports.read` and `reports.write`;
- settles its pending request of the project;
- writes `project.joined` to the audit log.

A user who already reads 200 projects is refused.

`PUT /api/v1/projects/{project}/autojoin` blocks (`true`) or allows again (`false`) the
autojoin. It needs `users.manage`, a session of the web interface and a project the caller reads
(another one is `404`). A blocked project shows `"autojoin_blocked": true` in
`GET /api/v1/projects`; users who already joined keep their access. Each change is audited
(`project.autojoin_changed`).

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/autojoin -d '{"blocked": true}'
# {"project": "mobile-app", "autojoin_blocked": true}
```

### Full codebase review of a project

`GET /api/v1/projects/{project}/codebase-review` gives the
[full codebase review](../usage/projects.md#full-codebase-review) asked of the MCP agent on a
project the caller reads:

| Field | Meaning |
|---|---|
| `requested`, `requested_at` | Pending request and its date |
| `interval_days` | Interval set on the project |
| `policy_interval_days` | Interval of its [security policy](../review/policies.md#periodic-full-codebase-review) |
| `effective_interval_days` | The shorter one, which applies |
| `last_review_at`, `next_due_at`, `due` | Latest review, next one, and whether it is late |
| `reasons` | `requested`, `interval` |
| `default_branch`, `default_branch_pinned` | Branch that counts, and whether a person pinned it |

`PUT` on the same route needs `findings.triage` on the project and a session of the web
interface. `requested` asks for a review (`false` withdraws a pending one). `interval_days` sets
the project interval (1 to 3650, `null` for none). `GET /api/v1/projects` shows
`"codebase_review_due": true` when a review is due. Each change is audited
(`project.codebase_review_changed`).

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/codebase-review \
  -d '{"requested": true, "interval_days": 90}'
```

`PUT /api/v1/projects/{project}/default-branch` pins the
[default branch](../usage/projects.md#default-branch) (`{"branch": "main"}`): the agent never
changes it then. `{"branch": null}` unpins it, and it is kept until the agent reports another.

It needs `findings.triage` on the project and a session of the web interface (a Bearer token gets
`403`). A project outside the scope of the caller gives `404`, an invalid name `422`. A change is
audited (`project.default_branch_changed`).

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/default-branch \
  -d '{"branch": "main"}'
```

### Identity card of a project

`GET /api/v1/projects/{project}/profile` gives the
[identity card](../usage/projects.md#identity-card) of a project the caller reads:

- `fields`: for each known field, `value`, `source` (`person` or `agent`), `evidence`, and
  `reported_value` when the agent reports another value;
- `internet_exposed`, `to_confirm` (some values come from the agent alone), `missing` (what the
  agent is asked to report), `reported_at`, `confirmed_at`.

`PUT` on the same route confirms the whole card; a field left out or `null` is no longer
confirmed. It needs `findings.triage` on the project and a session of the web interface (a Bearer
token gets `403`). A project outside the scope gives `404`, an invalid value `422`. A change is
audited (`project.profile_changed`).

| Field | Values |
|---|---|
| `reference` | Internal reference, by a person only: at most 64 letters, digits and `. _ / : # -`, no spaces |
| `description` | 500 characters at most, stored as one paragraph, secrets masked |
| `kinds` | `api`, `web_app`, `library`, `cli`, `worker`, `mobile`, `infrastructure` |
| `exposure` | `internet`, `partner`, `internal`, `not_deployed` |
| `urls` | At most 20, without credentials, query nor fragment |
| `authentication` | `none`, `session`, `oidc`, `api_key`, `mtls` |
| `sensitive_data` | `none`, `personal`, `payment`, `health` |
| `business_criticality` | By a person only: `low`, `moderate`, `high`, `critical` |
| `protections` | `none`, `waf`, `cdn`, `api_gateway` |

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/profile \
  -d '{"kinds": ["api"], "exposure": "internet", "urls": ["https://api.example.com"]}'
```

`GET /api/v1/projects/{project}/waf` gives its [WAF recommendations](../usage/projects.md#waf-recommendations), and
`GET /api/v1/projects` shows `"internet_exposed": true` for an exposed project and
`"profile_to_confirm": true` while its card has values to confirm.

### Security frameworks of a project

`GET /api/v1/projects/{project}/frameworks` gives the
[summary by framework](../usage/projects.md#security-frameworks) of a project the caller reads. A
project outside its scope gives `404`.

| Field | Content |
|---|---|
| `branch` | Default branch, `null` when unknown |
| `last_codebase_review_at`, `last_dependency_scan_at` | Latest checks |
| `frameworks` | `owasp-top10-2025`, `cra-annex-1` |
| `risk` | [Estimated risk](../usage/projects.md#estimated-risk) |

Each framework has `unclassified_findings` and `requirements`: `id`, `status` (`findings`,
`reviewed`, `partial`, `not_assessed`, `manual`), `open_findings`, `worst_severity`,
`accepted_findings`, `top_cwes`, `checks_done`, `checks_total`.

`risk` holds:

- `inherent` and `residual` (`low`, `moderate`, `high`, `critical`, `null` while the fields named
  by `missing` are to confirm);
- `serious_findings` (critical and high, open or accepted);
- `proofs`: `id` (`code_review`, `dependency_scan`, `no_serious_finding`, `authentication`,
  `waf`) and `state` (`met`, `missing`, `stale`, `incomplete`, `unconfirmed`).

```bash
curl -H "Authorization: Bearer $TOKEN" \
  https://secreview.example.com/api/v1/projects/mobile-app/frameworks
```

`GET /api/v1/projects/{project}/frameworks/report` adds the content of the
[PDF report](../usage/projects.md#pdf-report-for-an-external-auditor):

- `generated_at`, `last_codebase_review_commit`, `open_findings_by_severity`,
  `accepted_findings_total`;
- `findings`: open then accepted, at most 500, with neither code, location, reason nor person;
- `checks`: the checklist items of the latest full review.

The `component` of a dependency finding gives `package`, `version`, `ecosystem`, `advisory_id`,
`cves`, `cvss_score` (CVSS v3, `null` when the advisory has none) and `fixed_version`. It is
`null` for other findings.

### Renaming a project

`POST /api/v1/projects/{project}/rename` renames a project (`projects.delete`), from a session of
the web interface only: a token never renames a project. The new `name` is normalized; a name
already known gives `409`, an unknown project `404`. The renaming runs in one transaction:

- its reports, and the fingerprints of their findings and of their connector exports, recomputed
  so that a later report under the new name finds the same issues and keeps their triage;
- its connector destinations, OpenGrep rule proposals, scan tickets and pending requests;
- the project in the OIDC mappings and in the tokens; its members keep their permissions.

A name that an OIDC mapping already gives (a project not created yet) is refused with `409`:
the renaming would open the project to the users of that mapping, which takes `users.manage`.

```bash
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/rename -d '{"name": "mobile"}'
# {"project": "mobile", "previous_name": "mobile-app", "reports": 3, "findings": 12, "tokens_changed": 1, "mappings_changed": []}
```

The audit log keeps the events of the old name and records `project.renamed`; the tokens and the
OIDC mappings changed have their own events (`token.projects_changed`, `oidc.mappings_changed`).
The SARIF fingerprints of the findings change with the name.

### Deleting a project

`DELETE /api/v1/projects/{project}` deletes a project, from a session of the web interface only:
a token never deletes a project. The deletion runs in one transaction:

- its reports, with their findings and the comments of those findings;
- the project in the projects of the users;
- the project in the OIDC mappings: a mapping left without project is deleted (never left
  reaching every project);
- the project in the tokens: a token that reaches no other project is revoked (never left
  reaching every project), the others keep their other projects.

```bash
curl -X DELETE -H "Authorization: Bearer $SESSION" \
  https://secreview.example.com/api/v1/projects/mobile-app
# {"project": "mobile-app", "reports": 3, "findings": 12, "members_removed": 2, "mappings_changed": [], …}
```

The audit log keeps the events of the project and records `project.deleted`, with the counts in
its details; the OIDC mappings and the tokens changed or deleted have their own events
(`oidc.mappings_changed`, `token.revoked`, `token.projects_changed`). An unknown project gives
`404`.
