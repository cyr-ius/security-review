# Prompts and tools

This page lists what you and your agent can ask the MCP server: prompts, tools and what a saved
report contains. To know when the rules, checklists and standards apply, see
[How a review works](../review/index.md). Full behaviour:
[MCP tools in detail](../advanced/mcp-tools.md).

## Prompts

| Prompt | Use | Arguments |
|---|---|---|
| `security-review` | Review of code, a REST API or configuration files | `language`, `code`, `context`, `focus`, `branch`, `report_language`, `fix_min_severity` |
| `codebase-review` | Review of the **whole repository** ([how it works and its cost](../review/analysis/scan-codebase.md#what-codebase-review-does)) | `languages`, `scan_results`, `context`, `focus`, `branch`, `report_language`, `fix_min_severity` |
| `dependency-review` | Manifests and lockfiles (supply chain) | `ecosystem`, `files`, `context`, `branch`, `report_language`, `fix_min_severity` |
| `triage-report` | Re-qualify the findings of a stored report | `report_id`, `context`, `report_language` |
| `development-standards` | Gives the [development standards](../review/standards.md) of your stack **before writing code** | `technologies`, `files`, `task`, `context` |

`language` takes one or more values (`python, angular`), a framework (`django`), or `docker`,
`yaml`, `gitlab-ci`, `jenkins`, `config`. Languages covered: Python, Java, Go, C#, Rust, PHP,
Ruby, Kotlin, TypeScript/Node.js and Angular.

**What a review prompt does:**

1. It calls `request_project`. The agent stops when the project is only requested.
2. It reviews your `code` or diff; when `code` is empty, the files of your workspace.
3. It ends with **one** call to `save_security_report`, even when nothing is found. The review is
   not done until you get a report id.

Give `branch` to the three review prompts: without it, the agent asks you and saves nothing until
it has it. `development-standards` saves nothing.

### Report language

`report_language` sets the language of the reply and of the written fields of the report
(`French`, `fr`, `pt-BR`...). Without it, the agent uses, in this order:

1. [`SECREVIEW_REPORT_LANGUAGE`](configuration.md#mcp-server), when set;
2. the language chosen on the [**Activity**](../usage/activity.md#settings-of-the-agents) page;
3. its own choice, usually the language of the conversation.

Code, paths, rule ids, CWE / OWASP references and fixed values (severity, category, status) are
not translated, so the gate, SARIF and trends work in any language.

### Findings to fix

`fix_min_severity` tells the agent what to fix once the report is saved: every confirmed finding
of that severity or above (`high` means critical and high), most severe first.

- It adds a test when the project has tests.
- It proposes `fixed` for each one; a person still approves.
- Less severe findings stay in the report, unless you ask.

Without the argument, the severity comes from the
[security policy](../review/policies.md#findings-to-fix), else from
[your settings](../advanced/mcp-tools.md#where-the-severity-comes-from). You no longer need a
"fix critical and high findings" rule in each `AGENTS.md`.

Whatever the setting, the agent fixes the **critical and high findings its own change brings**.
You can still ask for a review only.

#### Unblock the gate

The [security gate](../review/gate.md) of the project also decides what to fix: every rule of the
[security policy](../review/policies.md) counts, not only the severity.

- `save_security_report` and `request_project` tell the agent when the gate is blocked.
- The agent fixes what its change brings, and offers to fix the rest. It never does so without
  your agreement.
- It unblocks the gate by **fixing the code only**, then proposes `fixed`.
- The gate stays blocked until a person approves.

This is the gate of the whole project. For the verdict of a change in the pipeline, see
`get_new_code_evaluation`. [Fields returned](../advanced/mcp-tools.md#gate-fields).

## Tools

Parameters, returned fields and limits:
[MCP tools in detail](../advanced/mcp-tools.md).

**Scan**

| Tool | Role |
|---|---|
| `scan_code` | Quick pattern scan of code: leads to check, not a full SAST; saves nothing |
| `scan_changes` | Command that scans your changed files and their neighbours ([scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff)) |
| `scan_diff` | Scans the output of `git diff`, when `security-review-ci` cannot run |
| `scan_codebase` | Command that scans the **whole repository**; never for a change ([details](../advanced/mcp-tools.md#scan_codebase)) |
| `scan_dependencies` | Vulnerable versions and hygiene of a manifest, lockfile or CycloneDX SBOM |
| `get_advisory_status` | Size and age of the vulnerability database |

`scan_changes` and `scan_codebase` need the HTTP server with
[delegation of `scan_code`](../review/analysis/opengrep.md#fragment-scans-scan_code). They are
absent when
[`security-review-ci` is turned off](../review/analysis/scan-codebase.md#workstations-without-security-review-ci).

**Review and report**

| Tool | Role |
|---|---|
| `request_project` | Called before a review: gives access to the project, or requests it |
| `list_checklists` / `get_review_checklist` | Checklists by domain ([list](../review/checklists.md#domains), [frameworks](../review/checklists.md#frameworks)) |
| `list_development_standards` / `get_development_standards` | [Development standards](../review/standards.md), by technology or file name |
| `save_security_report` | **Stores the report and its findings**; returns the gate |
| `get_security_report` | Reads a report back (Markdown or JSON) |
| `list_security_reports` | Lists reports, by project, risk level or review type |

**Findings and gate**

| Tool | Role |
|---|---|
| `propose_finding_status` | **Proposes** `fixed`, `accepted` or `false_positive`; [never changes the status](#status-of-a-finding) |
| `decide_finding_status` | **Local mode only**: applies [your decision](#decision-of-the-developer-in-local-mode) once you confirm it |
| `propose_opengrep_rule` | **Proposes** a [rule](../review/analysis/opengrep.md#rules-proposed-by-agents) for a missed pattern; a person approves it |
| `get_project_security_posture` | Open findings by severity; `info` counted apart |
| `check_project_gate` | Gate of the whole project: passed or blocked, and why |
| `get_new_code_evaluation` | Verdict of the pipeline for a commit ([diff-aware gate](../review/gate.md#diff-aware-new-code-gate)) |
| `get_waf_recommendations` | [WAF recommendations](../usage/projects.md#waf-recommendations) for a project exposed on the Internet |
| `get_trend_report` | New and fixed findings, backlog, risk score, MTTR |

**Exports and rules**

| Tool | Role |
|---|---|
| `export_sarif` | SARIF 2.1.0 of a report or a project |
| `export_findings_report` | All current findings of a project in one Markdown document |
| `list_rules` / `reload_rules` | [Active rules](../review/rules.md), loading errors, immediate reload |

### What your token reaches

On the HTTP transport:

- A [token restricted to projects](../advanced/bearer-tokens.md#tokens-restricted-to-a-project)
  can use the report tools on each of them only, and cannot call `reload_rules`.
- A [personal MCP token](../usage/tokens.md#personal-mcp-and-ci-tokens) reaches the projects of
  its user. Saving or proposing needs `reports.write`.
- For another project, `request_project` creates or requests it.

### Enrollment server

Without a token, you reach a restricted server with the same name and **no tool**. It only
offers these prompts, which explain how to get a token:

| Prompt | What you get |
|---|---|
| `security-review`, `codebase-review`, `dependency-review` | How to create a token, instead of a review |

An unknown, revoked or expired token gets a `401` instead
([rejected token](../advanced/architecture/mcp-server.md#rejected-token-sign-in-again)). See
[enrollment](../advanced/architecture/mcp-server.md#enrollment-personal-token-and-project-requests).

## Resources

- `report://{report_id}`: a stored report;
- `checklist://{domain}`: the checklist of a domain;
- `standards://catalog`: the catalog of the [development standards](../review/standards.md);
- `standard://{slug}`: a development standard.

## Agent Skills

The server also serves standards and checklists as [Agent Skills](https://agentskills.io/), for
hosts that support them. They load one only when the task needs it:

- `skill://secreview/<slug>-standard/SKILL.md`: a development standard;
- `skill://secreview/<domain>-checklist/SKILL.md`: the checklist of a domain
  (`all-languages-checklist` for `*`).

This MCP extension is in Beta; other hosts keep the prompts, tools and resources
([details](../advanced/mcp-tools.md#agent-skills)).

## Stored report

A report holds what your agent sends to `save_security_report`:

| Field | Content |
|---|---|
| `project`, `summary` | [Project name](#project-name) and summary |
| `findings` | `title`, `severity`, `description`; optionally `cwe`, `owasp`, `file_path`, `line_start`, `line_end`, `evidence`, `recommendation`, `category` |
| `repository`, `branch`, `commit_sha`, `reviewer`, `scope` | What was reviewed |
| `review_type` | [Kind of review](#review-type) |
| `checklist_results`, `scan_rules`, `files_reviewed` | [Review coverage](#review-coverage) |
| `review_group` | From `scan_codebase`: links the report to its scans |
| `review_started_at` | From `request_project`: gives the [duration](#duration-of-a-report) |

- `category` is `code` by default. `dependency` (also `dependencies`, `deps`, `sca`) files the
  finding under [**Dependencies (SCA)**](../usage/triage.md#code-and-dependencies).
- `author` is not needed: see [author of a report](#author-of-a-report).
- The **risk level** is the highest severity found. `risk_level` can only raise it.
- A finding seen again keeps its decision
  ([finding reported again](../usage/triage.md#finding-reported-again)).
- Each field is bounded: [limits](../advanced/mcp-tools.md#field-limits).

### Project name

Reports, tokens, roles and gates are grouped by project name. The server **normalizes** it, so
that teammates who name a repository differently reach the same project.

| Given name | Stored project |
|---|---|
| `security-review-mcp`, `Security Review MCP`, `security_review_mcp` | `security-review-mcp` |
| `cyr-ius/security-review-mcp`, `https://github.com/cyr-ius/security-review-mcp.git` | `security-review-mcp` |
| `git@github.com:cyr-ius/Security_Review_MCP.git` | `security-review-mcp` |

Only the repository name is kept: two repositories with the same name in different organizations
share one project. Give one of them a distinct name.
[Exact rules](../advanced/mcp-tools.md#project-name-normalization).

### Review type

Use it to filter reports in the [web interface](../usage/index.md) and `list_security_reports`.

| `review_type` | Set by |
|---|---|
| `security-review` | prompt `security-review` |
| `dependency-review` | prompt `dependency-review` |
| `codebase-review` | prompt `codebase-review` |
| `scan-codebase` | `security-review-ci scan-codebase --save` |
| `dependency-scan` | `security-review-ci scan-deps --save` |
| `other` | any other review (manual, without a prompt) |

It is optional and only labels the report: it grants no right and changes no gate. Any other
value is refused.

### Duration of a report

The report page and the Markdown export show how long the review or scan took. For a review by an
agent, it includes the time it waited for you: it is an indication, not a proof
([details](../advanced/mcp-tools.md#duration)).

### Author of a report

You do not need to give it: the author is the user of the personal token that saved the report.
The report also keeps the label of the token (`submitted_by`).

Only holders of `users.manage` or `tokens.manage` see the author. The MCP tools never return it
([details](../advanced/mcp-tools.md#author)).

### Review coverage

The agent declares what it really checked, so that you can tell a clean review from one that
skipped the checklist.

| Field | Content |
|---|---|
| `checklist_results` | Each item walked through: `ok`, `issue`, `not_applicable` or `not_verifiable` |
| `scan_rules` | Rule id of every lead of a scan, confirmed or dismissed |
| `files_reviewed` | Every file the agent read (`codebase-review` prompt) |

- Items skipped are stored as `not_covered`.
- This is **what the agent says it did**, not a proof.
- The report page and the Markdown export show it. CLI scans declare none.

[Server checks and limits](../advanced/mcp-tools.md#coverage-checks).

### Status of a finding

A finding is `open` when saved. **An agent never closes it**: a comment in the reviewed code could
otherwise trick it into dismissing its own findings and unblocking the [gate](../review/gate.md)
([prompt injection](security.md#security-of-the-server-itself)).

1. The agent calls `propose_finding_status` with a reason. Nothing changes yet.
2. A person with `findings.triage` applies or rejects it in the
   [web interface](../usage/triage.md).

`accepted` and `false_positive` need a reason, an approver (the logged-in user) and an expiry
date; after that date the finding is open again. Over HTTP, no MCP tool changes a status,
whatever the token role, `admin` included.

#### Decision of the developer in local mode

In [local mode (stdio)](../getting-started/stdio.md) there is no web interface.

1. Tell the agent your decision, for example *"line 12 of app/db.py is a false positive, the
   query is bound"*.
2. The agent calls `decide_finding_status`.
3. The host asks you to confirm. Nothing changes without your confirmation.

A host that cannot ask gets an error: the agent can only propose.
[Details](../advanced/mcp-tools.md#local-mode-decision).

!!! info "Secret masking"
    Passwords, tokens, keys and credentials in URLs found in `summary`, `description`, `evidence`
    and `recommendation` are masked before storage. Permission levels (`read`, `write`, `none`,
    as in `id-token: write`) are kept. It is a safety net: the agent must not copy secrets.

    Masked: `SECRET_KEY`, AWS keys, GitHub, GitLab, Slack, Google, Stripe and npm tokens, JWT,
    private keys.
