# Security policies through the REST API

The [security policies](../review/policies.md) are managed by the Controller server REST API
(`/api/v1`). Reading and writing a policy needs the `policies.manage` permission, and a write
only works for a user logged in to the web interface, never with a Bearer token.

## Limits

| Element | Limit |
|---|---|
| Policies | 100 |
| Name | 100 characters, unique (case-insensitive: `409` when taken) |
| Description | 500 characters |
| `blocked_categories`, `blocked_cwes`, `blocked_rule_ids` | 100 entries of 60 characters each |
| `max_age_days` | 1 to 3650 |

A CWE is written `CWE-89`; `89` and `cwe-89` are accepted. At most one policy is the default
(`is_default`): marking another one replaces it.

## Policies

| Call | Does |
|---|---|
| `GET /api/v1/policies` | Lists the policies |
| `POST /api/v1/policies` | Creates a policy |
| `GET /api/v1/policies/{id}` | Reads a policy |
| `PUT /api/v1/policies/{id}` | Replaces a policy |
| `DELETE /api/v1/policies/{id}` | Deletes a policy: its projects go back to the default policy |
| `GET /api/v1/policies/fix-severity` | [Findings to fix](../review/policies.md#findings-to-fix) of the projects without a policy: `value`, `env`, `env_set`, `effective` and `default_policy` (name of the default policy, which makes it unused) |
| `PUT /api/v1/policies/fix-severity` | Sets it: body `{"value": "high"}`, `""` for no severity, `null` to delete the stored value (422 when `SECREVIEW_FIX_MIN_SEVERITY` is set); same setting as `PUT /api/v1/settings/fix-severity` |

```bash
curl -X POST https://secreview.example.com/api/v1/policies \
  -H 'Content-Type: application/json' -b cookies.txt -d '{
  "name": "Production",
  "description": "Internet-facing services",
  "is_default": false,
  "rules": {
    "code": {"max_open": {"critical": 0, "high": 0, "medium": 10}, "max_age_days": {"medium": 90}},
    "dependencies": {"max_open": {"critical": 0}, "max_age_days": {"high": 30}},
    "blocked_categories": ["secret"],
    "blocked_cwes": ["CWE-89"],
    "blocked_rule_ids": [],
    "fix_min_severity": "high",
    "codebase_review_interval_days": 90,
    "block_incomplete_scans": true
  }
}'
```

A policy returned by the API also holds:

- `projects`: the projects it judges (those given it and, for the default policy, those given none);
- `unblocked`: the critical or high findings it lets stay open without failing its gate (see
  [Policy of a project](../review/policies.md#policy-of-a-project)), for example
  `[{"dimension": "dependencies", "severity": "high"}]`.

`unblocked` is `[]` when the policy lets none through, as the policy above, whose findings to fix
are `high`.

The database holds one default policy at most. A concurrent change that would make a second one is
refused (`422`), and can be sent again.

## Policy of a project

| Call | Does |
|---|---|
| `GET /api/v1/projects/{project}/policy` | Reads the policy of a project (any reader of the project) ([fields](#fields-of-the-project-policy)) |
| `PUT /api/v1/projects/{project}/policy` | Assigns a policy: body `{"policy_id": 3}`, or `{"policy_id": null}` for the default policy; a change drops the override of the project |
| `PUT /api/v1/projects/{project}/policy/override` | Overrides the rules of the policy for this project alone: body `{"rules": {...}}` (same rules as a policy); `422` when no policy applies to the project |
| `DELETE /api/v1/projects/{project}/policy/override` | Goes back to the rules of the policy |
| `GET /api/v1/projects/{project}/gate` | Gate of a project, for any reader of the project: the answer of the [pipeline gate](../review/gate.md#answer-of-the-gate) without `fail_on` (`passed`, `policy`, `violations`...) |
| `GET /api/v1/projects/{project}/gate/findings` | Findings that block that gate, the worst first (`limit`, capped by `SECREVIEW_MAX_LIST_LIMIT`; `total` counts all of them) |

### Fields of the project policy

`GET …/policy` answers `{"project", "assigned", "policy", "override"}`:

- `assigned` is false when the project follows the default policy;
- `override` holds the rules overridden for the project (`null`: those of the policy).

### Override rules

- The override and its removal need `policies.manage` and a web session, like the assignment.
- The gate then answers `"policy": {"id", "name", "overridden": true}`.
- An override is ignored while no policy applies to the project (no default policy and none
  assigned).

An override is also dropped when the policy it was written for stops judging the project:

- that policy is deleted;
- or, for a project that follows the default policy, another policy becomes the default one.

The audit event of the policy lists these projects in `overrides_dropped`.

### Gate state in the project list

`GET /api/v1/projects` gives each project these fields, without the violations:

| Field | Content |
|---|---|
| `gate_passed` | Verdict of the gate |
| `gate_blocking_findings` | Findings that block it |
| `gate_policy` | Name of the policy, `null` without one |
| `gate_fail_on` | Severity threshold of the gate |

`gate_fail_on` is the findings to fix of the policy, `null` when they are empty. Without a policy,
it is that of the projects without a policy, else `high`.

## Audit and database

These events are recorded in the [audit log](audit-log.md):

- `policy.created`, `policy.updated` (with the rules before and after), `policy.deleted`;
- `project.policy_changed`, `project.policy_overridden` (with the rules before and after).

In the [database](database.md):

| Object | Content | Alembic revision |
|---|---|---|
| Table `securitypolicy`, column `project.policy_id` | Policies | `0060` |
| Column `project.policy_rules` | Overrides | `0061` |
| Unique index `ix_securitypolicy_default` | A single default policy | `0062` |
