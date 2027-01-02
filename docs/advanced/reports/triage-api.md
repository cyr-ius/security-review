# Triage through the REST API

The [triage](../../usage/triage.md) page describes the decisions in the web interface. This page
gives the limits, the settings and the REST API calls.

## Who may decide

Only a **session** (local or OIDC account, see [user accounts](../../usage/user-accounts.md))
with the `findings.triage` permission may change a status, raise a severity or comment: a
bearer token, even `admin`, gets `403`. An agent only proposes a status with the MCP tool
`propose_finding_status` (see [status of a finding](../../reference/prompts-tools.md#status-of-a-finding)).

## Limits and settings

| Element | Limit | Setting |
|---|---|---|
| **Reason** of an acceptance | 10 to 1000 characters; optional for a false positive (10 to 1000 when given) | — |
| **Expiry date** | 90 days by default, at most `SECREVIEW_MAX_DISMISSAL_DAYS` (`365`) | [configuration](../../reference/configuration.md) |
| **No expiry** | Allowed for an acceptance unless `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false`; a false positive never expires | [configuration](../../reference/configuration.md) |
| Plain validation | Below `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` (`medium` by default), an acceptance needs no reason and no date; empty variable: every acceptance needs them | [configuration](../../reference/configuration.md) |
| **Justification** of a severity | 10 to 1000 characters | — |
| Comment | At most 2000 characters, secrets masked | — |

## Status of a finding

```bash
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42 \
  -d '{"status": "accepted", "reason": "Internal tool, not exposed to the Internet", "expires_on": "2027-01-31"}'
# {"id": 42, "status": "accepted", "status_approver": "alice", "status_expires_at": "2027-01-31T00:00:00Z", …}
curl -X DELETE -H "Authorization: Bearer $SESSION" \
  https://secreview.example.com/api/v1/findings/42/proposal    # reject the agent proposal
```

The rules of `PATCH`:

- `open`, `fixed` and `acknowledged` (**Read**) take an optional reason and no expiry date.
- `acknowledged` is for an `info` finding only (`422` for a risk, `403` with a bearer token). An
  `info` finding cannot be `accepted` (`422`).
- `422` also covers a missing or too short reason, an expiry date past or too far, or one given
  for `open` / `fixed`.
- Without `expires_on`, a false positive never expires, nor does an acceptance, unless
  `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false` (`422`).
- Below `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY`, `{"status": "accepted"}` is enough.

`GET /api/v1/me` returns `permanent_acceptance` (may the caller accept without expiry) and
`risk_acceptance_min_severity` (`null`: every acceptance needs a reason and a date).

## Several findings at once

```bash
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings \
  -d '{"finding_ids": [42, 43, 57], "status": "false_positive", "reason": "Test fixtures, never deployed"}'
# [{"id": 42, "status": "false_positive", "status_approver": "alice", …}, {"id": 43, …}, {"id": 57, …}]
```

`PATCH /api/v1/findings` applies one decision (`status`, `reason`, `expires_on`, same rules) to
every finding of `finding_ids`:

- at most 1000 findings, whatever the page size `SECREVIEW_MAX_LIST_LIMIT`;
- all or nothing: nothing is saved when one is refused (`422`, the message names it) or out of
  the caller's scope (`404`);
- a reason and expiry date are needed as soon as one finding is at or above
  `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY`;
- each finding gets its own `finding.status_changed` audit event.

## Code findings and dependency vulnerabilities

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/findings?project=shop-api&dimension=dependencies"
# {"project": "shop-api", "total": 4, "dimension_totals": {"code": 12, "dependencies": 4}, "findings": […]}
```

`GET /api/v1/findings` parameters:

| Parameter | Effect |
|---|---|
| `dimension` | `code` or `dependencies`; without it, both |
| `project` | May be repeated; `project` in the answer is then `null` |
| `sort_by` | `severity` (default), `title`, `project`, `location` or `reported` |
| `sort_direction` | `desc` (default) or `asc` |
| `proposed` | `true`: findings with a status proposed by an agent |
| `proposed_status` | `fixed`, `accepted`, `false_positive`, may be repeated |

`dependencies` are the findings of category `dependency` (case and spaces aside). Older reports
saved `dependencies`, `deps` or `sca`, which count too, as for the gate. `dimension_totals`
counts the matches of each dimension with the other filters, whatever `dimension`: the counts of
the type filter of the **Findings** page.

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/finding-counts?project=shop-api"
# {"code": 12, "dependencies": 4, "proposed": 3, "acceptances": 5, "acceptances_expired": 0, "acceptances_due": 1}
```

`GET /api/v1/finding-counts` counts what waits for a person:

- open risks of the code and of the dependencies;
- findings with a proposal;
- accepted risks with an expiry date, those expired, and those expired or expiring within 14
  days.

`project` may be repeated; without it, every readable project is counted.

## Finding reported again

The server recognizes an issue by its fingerprint: project, rule or CWE, file and title, without
the line number, as in [SARIF](sarif.md).

For a finding of category `dependency` with a `rule_id`, the title is ignored:

- an advisory (`GHSA-`, `CVE-`, `PYSEC-`...) is matched by its id alone, whatever the file (a
  scan reports it on the lockfile, a review on the manifest);
- a hygiene rule (`DEP-*`) is matched by its id and the file name.

When a rule matches several lines of a file, occurrences are paired in line order if their number
is unchanged (the code moved), else only on the same line. A new occurrence never inherits
another's decision: it is open.

A new occurrence keeps, from the previous one:

- a still valid acceptance or false positive, with its reason, approver and expiry date, so the
  gate, `scan-codebase` and `scan-deps` do not block again;
- the comments and a raised severity;
- a pending agent proposal of an acceptance or a false positive.

A **fixed** finding that comes back is **open** again.

A paired finding of a review reported with a lower severity keeps the previous one (before any
raise by a person). Only the Controller server scans (pipeline code and dependency scans) may
lower it. The `review_type` is declared by the client and does not tell them apart.

The previous occurrence stays in its report, marked **Reported again: see finding FN**. It can
no longer be triaged (`422`) nor sent through a connector (`409`). Lists, counters, gate and
trend only count the latest one; the trend and time to remediate start at the first
(`first_seen_at`). A finding that a later report no longer raises is not closed.

`save_security_report` and the pipeline scans return:

| Field | Findings |
|---|---|
| `recurring_findings` | Already raised by a previous report |
| `carried_decisions` | Decisions carried to them |
| `kept_severities` | Reported lower, previous severity kept |
| `dismissed_findings` | Still accepted or false positive: stored, not in `risk_level` or `findings_by_severity` |

## Severity of a finding

```bash
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42/severity \
  -d '{"severity": "critical", "reason": "Endpoint reachable without authentication"}'
# {"id": 42, "severity": "critical", "original_severity": "medium", "severity_changed_by": "alice", …}
```

A lower or unchanged severity, or a missing justification, gets `422`. The Markdown export and
`get_security_report` show the severity of the report, the analyst, the date and the
justification; the change is written to the audit log (`finding.severity_changed`).

## Risk acceptances and comments

```bash
curl -H "Authorization: Bearer $SESSION" \
  "https://secreview.example.com/api/v1/risk-acceptances?project=shop-api"
# {"project": "shop-api", "total": 1, "acceptances": [{"id": 42, "status": "accepted", "expired": false, "comments_total": 1, …}]}
curl -H "Authorization: Bearer $SESSION" https://secreview.example.com/api/v1/findings/42/comments
# [{"id": 7, "finding_id": 42, "author": "alice", "body": "Renew it after the audit", "created_at": "…"}]
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42/comments -d '{"body": "Renew it after the audit"}'
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42 -d '{"status": "open"}'    # remove the acceptance
```

`GET /api/v1/risk-acceptances` parameters:

| Parameter | Effect |
|---|---|
| `limit`, `offset` | Paging, `limit` capped by `SECREVIEW_MAX_LIST_LIMIT` |
| `project` | May be repeated (answer `project` then `null`); without it, every readable project |
| `state` | `active`, `expiring`, `expired`, may be repeated |
| `severity` | May be repeated |
| `search` | Looks in title, rule, file, project, approver and reason |
| `dated` | `true` or `false`: with or without an expiry date |

`total` counts the matching acceptances. The view opens at `/ui/findings?view=acceptances` (the
former `/ui/risk-acceptances` leads to it).

No route of the API edits or deletes a comment. Anyone who reads the project sees the comments;
each one is written to the audit log (`finding.commented`). Accepting a risk, or accepting it
again with another reason, adds the reason to the comments; changing the expiry date adds none.

## Vulnerabilities API

`GET /api/v1/vulnerabilities` returns the same data, for example from a script that watches the new
advisories, with an [API token](../../usage/tokens.md):

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/vulnerabilities?search=CVE-2021-44228"
```

| Parameter | Value |
|---|---|
| `search` | Package, `package@version` or advisory id; left out: what affects the projects |
| `project` | Only what affects this project, may be repeated |
| `severity` | `critical`, `high`, `medium` or `low`, may be repeated |
| `exploited` | `true`: only the vulnerabilities known to be exploited |
| `sort_by`, `sort_direction` | `published` (default), `severity` or `epss`; `desc` (default) or `asc` |
| `limit`, `offset` | Page (50 by default, at most `SECREVIEW_MAX_LIST_LIMIT`) |

Each advisory has its `cvss_score` (CVSS v3, `null` when unknown), its `exploited_since` (CISA KEV), its `epss` (0 to 1) and its `impacts` (project,
package, version, file, `recommended_upgrade`, `report_id`). `projects_unchecked` names the
projects not checked, to handle as "unknown".

`GET /api/v1/vulnerabilities/csv` takes the same search, filter and sort and returns the CSV
export. Its `X-Export-Truncated` header is `true` when it was cut.

`GET /api/v1/vulnerabilities/packages` returns the **Packages** view, and
`GET /api/v1/vulnerabilities/packages/csv` its export, with the same parameters except:

- `sort_by` is `severity` (default, the exploited ones first), `epss`, `package` or `projects`;
- `search` only looks among the packages used by the projects.

Each package has its `version`, its worst `severity`, the version to upgrade to (`upgrade`, `null` without
a known fix), the number of advisories that still affect it (`unresolved`), its `advisories` and its `uses`
(project, file, `report_id`).

## Notifications API

`GET /api/v1/notifications` returns the lines of the [bell](../../usage/index.md#notifications),
the most urgent first, according to the permissions of the caller:

```bash
curl -H "Authorization: Bearer $TOKEN" https://secreview.example.com/api/v1/notifications
# [{"kind": "advisories_failed", "level": "danger", "count": 1, "at": "2027-01-01T03:00:12", "version": null, "project": null}]
```

`level` is `danger`, `warning` or `info`, and `count` the number of items. `at` is the date it
refers to (failed update, last import, first expiry) and `version` the version available.

`exploited_vulnerabilities` and `new_vulnerabilities` have one line per `project`, or a single one with `project` at `null` above 5
projects. A web session marks them as read with the `at` of the latest one (`403` for a token,
which always gets those that still apply):

```bash
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/notifications/read -d '{"until": "2027-01-01T03:04:10.120000+00:00"}'
```
