# MCP tools in detail

This page details how the prompts and tools of the MCP server behave. For daily use, see
[Prompts and tools](../reference/prompts-tools.md). The parameters of each tool are listed in
[MCP server](architecture/mcp-server.md#prompts-tools-and-resources).

## Review prompts

### Which scan `security-review` runs

| What you give in `code` | Scan |
|---|---|
| Code | `scan_code` |
| A diff | `scan_diff` |
| Nothing | The change of the workspace, see below |

With an empty `code`, the agent reviews the change of its workspace:

- with `scan_code` for one file of at most `SECREVIEW_SCAN_CODE_MAX_LINES` lines;
- else with `scan_changes`, else with `scan_diff`.

See [scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff).

### Branch of the review

The supplied `branch` is used for the report and, for a dependency scan, for `scan_codebase`.
The agent does not guess it, nor reuse metadata from another checkout.

### Variants of a confirmed issue

For each confirmed issue of severity medium or above, `security-review` and `codebase-review` ask
the agent to:

- search the whole repository for its **variants** (same dangerous call, same missing check);
- read each occurrence before reporting it, about 20 per issue at most.

In `security-review`, a variant outside the change is a separate finding:

- its description starts with "Outside the reviewed change", in the report language, so that it
  is not read as introduced by the change;
- the agent proposes its fix instead of making it.

### HTTP endpoints and configuration

For each HTTP endpoint the code exposes, `security-review` asks (OWASP API Security Top 10):

- who may call it;
- how object ownership is verified;
- which fields are accepted and returned;
- which limits apply.

With a configuration `language`, it adds the `config` checklist, and `cicd` when the files look
like a pipeline.

### Checklists and dependency files

Each review prompt embeds:

- the checklists of its domain (by language for `security-review` and `codebase-review`, aliases
  such as `py` or `ts` accepted);
- the `*` (every language) and `company` checklists.

It then names the other available checklists, internal domains included. The agent fetches those
that apply with `get_review_checklist` ([details](../review/checklists.md#checklists-in-review-prompts)).

When the code, diff or workspace includes dependency files (manifests, lockfiles, SBOMs), the
agent is asked to:

- call `scan_dependencies` on each complete file;
- walk through the `dependencies` checklist, embedded when the code names such a file.

## Report language and findings to fix

### Without a prompt

An agent often reviews with the tools only: an MCP prompt is a command started by the user, the
agent cannot call it itself. It still gets the configured values:

| Setting | In `get_review_checklist` | In `scan_code` |
|---|---|---|
| Report language (variable, else **Activity** page) | "Report language" section | `report_language` field, `null` if the agent chooses |
| Findings to fix | "Findings to fix" section | `fix_min_severity` field, `null` without a severity |

These tools always give the configured severity. During a review started with a prompt, the
"Findings to fix" section of the prompt takes precedence, including a severity given with the
`fix_min_severity` argument.

### Accepted values

- `report_language`: letters, spaces, `-`, `_` and parentheses only, 40 characters at most, so
  that it cannot carry instructions. Otherwise the prompt is refused.
- `fix_min_severity`: `critical`, `high`, `medium`, `low` or `info`. Any other value is refused.

### Where the severity comes from

Without the `fix_min_severity` argument, in this order:

1. The [security policy](../review/policies.md#findings-to-fix): that of the project for
   `request_project`, that of the default policy for the prompts, `get_review_checklist` and
   `scan_code`, which do not know the project.
2. Without a policy, [`SECREVIEW_FIX_MIN_SEVERITY`](../reference/configuration.md#mcp-server)
   when it is set.
3. Else the severity chosen on the [**Security policies**](../usage/index.md#pages) page for the
   projects without a policy.

### Gate fields

- `save_security_report` returns `gate`: `passed`, `policy`, `violations` (the broken rules), and
  the blocking findings still to fix (`total`, `by_severity`, `finding_ids`: the 50 worst). When
  it is blocked, its `next_steps` ask the agent to fix the findings its change brings, and to
  offer the developer to fix the others.
- `request_project` returns the same fields in `findings_to_fix` when the gate is already
  blocked. The agent tells the developer and offers to fix them once the current task is done,
  never without their agreement.
- To unblock the gate, the agent is told never to lower a severity nor to propose `accepted` or
  `false_positive`. Proposed fixes are counted in `proposed`, and the gate stays blocked until a
  person approves.

## Scan tools

### `scan_code`

- Quick line-by-line pattern scan: leads to check, **not** a full SAST.
- Data flows are followed by OpenGrep during a scan of the codebase, or by `scan_code` when it is
  [delegated to the Controller server](../review/analysis/opengrep.md#fragment-scans-scan_code).
- Excerpts are masked, invisible characters shown as `<U+XXXX>`.
- Saves nothing: the review ends with `save_security_report`, once for all the files, even
  without any lead.

### `scan_changes` and `scan_diff`

| Tool | What it does |
|---|---|
| `scan_changes` | Gives the command that scans the changed files and the nearest files around them, to follow the data between files; never saved |
| `scan_diff` | Scans the output of `git diff` in one call, when `security-review-ci` cannot run |

- `scan_diff` returns leads with the line numbers of the files, and `added` on the lines the
  change adds.
- `scan_changes` exists only on the HTTP MCP server with the delegation of `scan_code`. It is
  absent when [`security-review-ci` is turned off](../review/analysis/scan-codebase.md#workstations-without-security-review-ci).
- See [scan of a change](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff).

### `scan_codebase`

Only for a review of the whole repository or of all its dependencies, never for a change. It
gives the agent a command that has the Controller server scan the whole repository:
`security-review-ci`, run with `uvx` and a single-use ticket. The agent does not read the files,
and the developer creates no `ci` token.

- `branch` is required for every scope, and added to the returned command.
- By default the command scans the code and the dependencies (`--with-deps`).
- `scope` `code` gives the code scan only, `deps` the dependency scan only (`dependency-review`
  prompt).
- Its `review_group` links the reports of the scans and of the review.
- The agent adds `--commit` only on a clean working tree: the scan of a modified tree is saved as
  [not exact](architecture/ci.md#exact-snapshots).
- It exists only on the HTTP MCP server with the delegation of `scan_code`, and is absent when
  [`security-review-ci` is turned off](../review/analysis/scan-codebase.md#workstations-without-security-review-ci).

See [scan started by the agent](../review/analysis/scan-codebase.md#scan-started-by-the-agent-scan_codebase).

## Report, project and gate tools

### `save_security_report`

It stores the report and its findings, and returns:

- `gate`, the security gate of the project after this report
  ([unblock it](../reference/prompts-tools.md#unblock-the-gate));
- `codebase_review`, as `request_project` does, while a
  [full codebase review](../usage/projects.md#full-codebase-review) is still due.

Its optional `project_profile` fills the [identity card](../usage/projects.md#identity-card):
`description`, `kinds`, `exposure`, `urls`, `authentication`, `sensitive_data`, `protections`,
and `evidence` (a file path, with an optional line, by field). `profile_ignored` names the fields
not recorded, as only a person lowers an exposure.

### `request_project`

Called before a review with `project` and, optionally, `default_branch`. It never returns a token.

| Status | When |
|---|---|
| `accessible` | The token may save reports on the project |
| `created` | New project and the user holds `projects.create`; the user becomes its member |
| `joined` | Existing project the user does not read yet, and holds `projects.autojoin`; the user reads and writes it |
| `requested` | Otherwise, with `next_steps` |

A `requested` project must be approved by an administrator, which gives the user access to it
([enrollment](architecture/mcp-server.md#enrollment-personal-token-and-project-requests)).

With a project the token reaches, it also returns:

| Field | Content |
|---|---|
| `review_method` | What completes the instructions of the server for the review of a change |
| `review_started_at` | Start of the review, to pass to `save_security_report` |
| `scan_code_max_lines` | [Size of the single file](../review/analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff) to scan with `scan_code` |
| `findings_to_fix` | When open findings [block the gate](#gate-fields): `policy`, `violations`, `total`, `by_severity`, `finding_ids`, `proposed`, `next_steps` |
| `codebase_review` | When a full review is due: `reasons`, `last_review_at`, `default_branch`, `next_steps` |
| `project_profile` | Identity card (`values`, `confirmed`, `next_steps`) |

- `review_method` covers: checklists by content, depth before a push, variants, report, fixes.
  The method of a review prompt takes precedence.
- The `next_steps` of `codebase_review` ask the agent to run the
  [full review](../usage/projects.md#full-codebase-review) on the
  [default branch](../usage/projects.md#default-branch), checked out up to date with its remote.
- `project_profile` leaves out the internal reference and the description of the project. Its
  `next_steps` say what the agent is asked to complete.

#### `default_branch`

It is the default branch of the repository as git reports it, not the branch under review:

```bash
git symbolic-ref --short refs/remotes/origin/HEAD   # a leading "origin/" is removed
```

- It is recorded on a project the token reaches, unless a person pinned another one.
- Accepted: letters, digits, `.`, `_`, `-`, `/`, starting with a letter or digit, no `..`, 200
  characters at most. An invalid name makes the tool fail.

### Gate and export tools

| Tool | What to know |
|---|---|
| `check_project_gate` | Gate of the **whole project**, existing findings included; returns `policy` and `violations` |
| `get_new_code_evaluation` | Latest New Code evaluation for a `branch` and its `head_commit` (full SHA) |
| `export_findings_report` | `detail`: `compact` (default, one line per finding) or `full` |
| `get_waf_recommendations` | See the fields below |

- `check_project_gate`: `passed` is false while an **open** finding reaches the optional
  `fail_on` threshold or breaks the [security policy](../review/policies.md). For the verdict of a
  change, use `get_new_code_evaluation`.
- `get_new_code_evaluation` gives the verdict the pipeline applied
  ([diff-aware gate](../review/gate.md#diff-aware-new-code-gate)) and classifies each open
  finding `new`, `existing` or `indeterminate`, with its reason. An error means no evaluation
  exists.
- When that gate blocked, the agent fixes the `new` and `indeterminate` findings first
  (`existing` ones do not come from the change). A dependency finding (`kind` `dependency`) also
  names its package, version, advisory and the versions of the base.
- `export_findings_report` is shown to the developer, or written by the agent to
  `SECURITY_REPORT.md` ([findings report](../getting-started/stdio.md#findings-report-security_reportmd)).
- [`get_waf_recommendations`](../usage/projects.md#waf-recommendations) returns `status`
  (`recommended`, `not_exposed`, `no_http`, `unknown`), `measures`, `crs_families` (OWASP Core
  Rule Set families that filter attacks on the open findings), `paranoia_level` and
  `unfiltered_findings`.

## Stored report

### Field limits

| Field | Limit |
|---|---|
| `repository` | 500 characters |
| `branch`, `reviewer` | 200 characters |
| `commit_sha` | 64 characters |
| `summary`, `scope`, and `description`, `evidence`, `recommendation` of a finding | `SECREVIEW_MAX_CONTENT_CHARS` each |

A longer value refuses the report.

### Findings that confirm a lead

A finding that confirms a lead of a scan (`scan_code`, `scan_changes`, `scan_diff`...) keeps the
`rule_id` and the `title` of the lead: the review prompts and the server instructions ask for it.

A code finding is identified by its rule, file and title. So:

- the report and the scans of the pipeline name the same issue alike;
- a triage decision carries over to it;
- the [gate of a pull request](../review/gate.md#judging-a-pull-request-new-findings-only) does
  not count it as new when the target branch already has it.

### Findings reported again

A finding already raised by a previous report of the project replaces it and keeps its decision.

- Reported with a lower severity, it keeps the severity of the previous report.
- Still accepted or marked as a false positive, it counts neither in the risk level nor in
  `findings_by_severity`.
- The result gives `recurring_findings`, `carried_decisions`, `kept_severities` and
  `dismissed_findings` ([finding reported again](../usage/triage.md#finding-reported-again)).

### Project name normalization

The server normalizes every project name it receives (MCP tools, REST API, pipeline client, CLI):

1. Unicode NFKC normalization, then lowercase.
2. A git remote URL or a path keeps its last segment, without `.git`.
3. Every run of characters other than letters and digits (spaces, dots, underscores, dashes,
   punctuation) becomes a single `-`, removed at both ends.

A name with no letter or digit, or longer than 200 characters once normalized, is refused.

### Duration

The duration is `duration_ms` in the JSON.

| Report | Measured |
|---|---|
| Code or dependency scan (`security-review-ci`) | By the Controller server, from the start of the analysis to the report; sending the files is not included |
| Review by an agent | From `request_project` to `save_security_report`, waits for the developer included |

- The agent passes back the start time it was given: the value is an indication, not a proof.
- It is absent when unknown: reports saved before this feature or with
  `security-review-ci report`, or agent that did not pass `review_started_at`.
- A start in the future or more than 24 hours ago is ignored, with a warning; the report is still
  saved.

### Author

| Field | Filled by | Value |
|---|---|---|
| `author` | the server | Owner of the personal token that saved the report |
| `submitted_by` | the server | Label of the bearer token that saved the report |

- `author` is the username of the web user who owns the personal token (`mcp` or `ci`), whatever
  the client passes.
- Only for a token without a user (created by an administrator) is it the value declared by the
  client (`author` of `save_security_report`, `--author` of the CLI scans), if any. The review
  prompts ask the agent not to pass it.
- `submitted_by` is empty with stdio and the CLI. The client cannot change it.
- `author` is at most 200 characters: letters, digits, spaces and `. @ _ + - ' ,` only (no
  Markdown nor HTML, as it is copied into the Markdown export). A blank value is not stored.
- With a personal token it is **authenticated**. Declared by the client of a token without a
  user, it is not, and only says who to talk to.
- Only a holder of `users.manage` or `tokens.manage` sees the `author`, in the web interface and
  the REST API; the others see the token label.
- Once stored, the MCP tools, resources and prompts never return it: `author` is `null` in
  `list_security_reports` and `get_security_report`, and absent from the Markdown.
- The `author` argument of `list_security_reports` is ignored.

### Coverage checks

The server checks the declared coverage against the active rules and checklists:

- an unknown checklist item or rule is **not stored** and is named in the `warnings` of the
  answer; the report is never refused for it;
- in `scan_rules`, an internal rule (`PY-004`) is case-insensitive; an OpenGrep rule is written as
  `scan_code` returns it (`OPENGREP:<id>`, the id keeps its case);
- the title and domain of each item come from the server, not from the agent;
- every item of a checklist domain the review used but did not report is stored as
  `not_covered`, and listed in `coverage.not_covered` of the answer;
- a finding `rule_id` that looks like a rule or checklist id (`PY-004`, `ACME-CL-01`) but matches
  neither gets a warning; advisory ids (`GHSA-...`, `CVE-...`) are not checked;
- a report without any checklist result gets a warning: its coverage is unknown.

**Unread leads.** With a `review_group` whose code scan is saved, a file with leads of that scan
that the agent neither declared in `files_reviewed` nor cited in a finding is stored as unread.

The answer gives their number and the first ones (`unreviewed_leads`), with a warning. Paths are
compared without a leading `./` and with `/` as separator.

At most 500 checklist results, 500 rules and 5,000 files read per report.

**Where it shows.** For a codebase review, the report page also shows the counts of the linked
scans (files scanned, with leads, not scanned), the files read and the unread leads, in
collapsible lists. `get_security_report` leaves these lists out of its JSON; the Markdown gives
their counts.

The coverage is **declared by the agent**: it shows what the agent says it did, not a proof. A
rule of `scan_rules` cited by no finding is a lead the agent dismissed. The CLI scans declare no
coverage.

## Status of a finding

### Proposals

`propose_finding_status` stores a proposal (`fixed`, `accepted` or `false_positive`) with:

- the reason of the agent (10 to 1000 characters, secrets masked);
- the label of its token.

The status, the posture and the gate do not change. A new proposal replaces the previous one. It
is written to the [audit log](../usage/audit-metrics.md), like the decision that follows.

An `info` finding is an observation, not a risk: `accepted` is refused for it (an error, like
with `decide_finding_status`). Only a person marks it `acknowledged` (read): an agent cannot
propose it.

### Local mode decision

`decide_finding_status` takes the findings (at most 50 at once), the status (`fixed`,
`accepted`, `false_positive`, or `acknowledged` for an `info` finding), the reason and, to accept
a risk, the expiry date the developer gave.

The status does not change yet. The server asks the developer to confirm through the host (MCP
**elicitation**), with a message that lists the findings, status, reason and expiry date.

- The answer comes from the developer through the host, not from the model: a prompt injection
  can make the agent call the tool, not confirm the decision.
- Declined or cancelled: nothing changes (`applied: false`).
- A host without elicitation gets an error and nothing changes: use `propose_finding_status`.
- Confirmed: same rules as in the web interface (reason and expiry date of an acceptance). The
  approver is `local:<user of the workstation>` and the decision is written to the audit log.

The tool is only registered by `security-review-mcp local` (and `serve --transport stdio`). Over
HTTP it does not exist.

## Agent Skills

The MCP server serves the enabled development standards and the checklists as
[Agent Skills](https://agentskills.io/), with the Skills extension of MCP (SEP-2640,
`io.modelcontextprotocol/skills`).

- A host that supports the extension lists them (`skills/list`) and loads one only when the task
  needs it.
- Each skill is one `SKILL.md`, built from the database at each request.
- Its SHA-256 digest changes when an administrator edits the standard or the checklist; the host
  can ask the user to approve the new content.
- A slug or domain that gives no valid skill name (64 characters at most), or the same name as
  another, is left out.
- The enrollment server serves no skill.
- The extension is in Beta and its SDK API is provisional: hosts that do not support it keep the
  prompts, tools and resources.

## Enrollment server instructions

The instructions the [enrollment server](../reference/prompts-tools.md#enrollment-server) sends at
connection, shown by the host, give the steps to get a token and the address of the web
interface. The address comes from the URL stored by the Controller server (its
`SECREVIEW_PUBLIC_URL`, or the [General](../usage/index.md#pages) page). Without it, no link is
given.
