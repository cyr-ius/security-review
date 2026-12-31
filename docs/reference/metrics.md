# Prometheus metrics

Follow the activity of Security Review with Prometheus.

`GET /metrics` on the **Controller server** answers in the Prometheus text format (`0.0.4`). The MCP
server has no metrics endpoint. It needs a token of role `metrics`, which reaches nothing else
(neither the REST API nor MCP), or `admin`:

```bash
security-review-controller token create --label prometheus --role metrics --expires-in-days 365
curl -H "Authorization: Bearer $TOKEN" https://secreview.example.com/metrics
```

```yaml
# prometheus.yml
scrape_configs:
  - job_name: security-review
    scheme: https
    authorization:
      credentials_file: /etc/prometheus/secreview-token
    static_configs:
      - targets: ["secreview.example.com"]
```

| Metric | Labels | Value |
|---|---|---|
| `secreview_build_info` | `version` | `1` |
| `secreview_projects` | | Projects with reports |
| `secreview_reports` | | Stored reports |
| `secreview_findings` | `status` | Findings by effective status (an expired dismissal counts as `open`) |
| `secreview_open_findings` | `severity` | Open findings by severity, `info` excluded |
| `secreview_open_observations` | | Open `info` findings (observations, not counted as open findings) |
| `secreview_project_open_findings` | `project`, `severity` | Open findings of each project, `info` excluded |
| `secreview_finding_proposals_pending` | | Agent proposals waiting for a person |
| `secreview_tokens` | `role`, `state` | Tokens by role and state (`active`, `expired`) |
| `secreview_tokens_expiring_soon` | | Active tokens that expire within 14 days |
| `secreview_acceptances_expiring_soon` | | Accepted risks and false positives whose decision expires within 14 days (the findings count as open then) |
| `secreview_project_enrollments_pending` | | Projects requested by the MCP agents of users, waiting for an approval |
| `secreview_web_users` | `auth_source` | Web accounts (`local`, `oidc`) |
| `secreview_advisories` | | Advisories in the database |
| `secreview_advisory_last_update_timestamp_seconds` | | End of the latest successful OSV download (absent before the first one) |
| `secreview_new_code_evaluations` | `outcome` | Stored [New Code evaluations](../review/gate.md#diff-aware-new-code-gate) by outcome: `passed`, `blocked`, `incomplete` (a code or dependency snapshot is missing or incomplete); kept `SECREVIEW_NEW_CODE_RETENTION_DAYS` days |
| `secreview_new_code_indeterminate_findings` | | Indeterminate findings in the stored New Code evaluations |
| `secreview_new_code_dependency_findings` | `classification` | Dependency findings in the stored New Code evaluations: `new` (brought by the change), `existing`, `indeterminate` |
| `secreview_auth_rejections_total` | `reason` | Requests rejected by the authentication of the process that answers, since its start: `invalid_token`, `token_expired`, `insufficient_scope` |
| `secreview_scan_engine_requests_total` | `outcome` | Scans sent to the [scan engines](../advanced/architecture/scan-engine.md) by the process that answers, since its start: `scanned`, `busy`, `unavailable` (refused), `fallback` (scanned by the Controller server), `refused` (files above the bounds of the engine) |
| `secreview_scan_queue_places` | `state` | Code scans in the [queue](../advanced/architecture/ci.md#queue-of-the-code-scans): `waiting`, `turn` (a slot is kept for the client), `scanning`. Many `waiting` for a long time: add scan engines |

Every value except `secreview_auth_rejections_total` and `secreview_scan_engine_requests_total`
comes from the database, shared with the MCP server: every replica of the Controller server answers
the same thing (see also the [audit log](../advanced/audit-log.md)).

The metrics hold counts and project names, never a finding, a token label or a secret; label values
are escaped, so a project name cannot add lines to the answer. `SECREVIEW_METRICS_ENABLED=false`
turns the endpoint off (`404`).

## Example alerts

- `secreview_tokens_expiring_soon > 0`
- `secreview_acceptances_expiring_soon > 0`
- `secreview_open_findings{severity="critical"} > 0`
- `time() - secreview_advisory_last_update_timestamp_seconds > 2 * 86400`
- `rate(secreview_auth_rejections_total{reason="invalid_token"}[5m]) > 1`
