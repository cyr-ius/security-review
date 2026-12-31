# How a review works

This page explains how the agent reviews the security of the code. It explains when each check
runs. It specifies how to guide the agent with an `AGENTS.md` file.

## The three building blocks

The server provides three kinds of content. The AI agent uses them. A person makes the final
decisions.

| Block | What it is | Who uses it | When |
|---|---|---|---|
| **Rules** | Patterns that spot suspicious lines (automatic scan) | The `scan_code` tool and the pipeline scan | **During** the review and in CI |
| **Checklists** | Points to check by hand, one by one | The agent | **During** the review |
| **Standards** | The coding conventions of your organization, by technology | The agent | **Before** writing the code |

The three blocks are stored in the database. Administrators edit them in the web interface. A
change applies to every agent, without a restart.

### Rules: leads, and a SAST with OpenGrep

- A rule is a regular expression. It has an id (`PY-004`), a severity and a CWE.
- A match is a **lead**, not a vulnerability. The agent must confirm it by reading the code.
- Following the path of a value (taint analysis), within a file and from one file to another,
  is the job of the [OpenGrep engine](analysis/opengrep.md): a static analysis (SAST) that runs
  during a scan of the codebase.
- No result does not mean "safe code", with or without OpenGrep.

Rule details: [Rules](rules.md).

### Checklists: the expert's eye

- A checklist covers a **domain**: `python`, `java`, `go`, `csharp`, `rust`, `angular`, `node`,
  `api`, `auth`, `internet-exposed`, `llm`, `privacy`, `config`, `cicd`, `dependencies`..., or a
  [framework](checklists.md#frameworks) (`django`, `spring`, `nextjs`, `laravel`...).
- Each item says what to look for. Example: "every query is filtered by the tenant of the
  token".
- Checklists cover what a pattern cannot see: business logic, access rights, flows across
  files.
- The `*` checklist holds the points that apply to every language, and the `company` checklist
  the requirements of your organization. Both are added to **every** review.

Checklist details: [Checklists](checklists.md).

### Standards: write it right from the start

- A standard describes how to code in a technology: naming, tests, errors, security.
- The agent reads it before coding. The code follows your conventions from the first version.
- A standard does not replace the review. It reduces the number of findings.

Standard details: [Development standards](standards.md).

## Steps of a review

Every review prompt gives the agent the same method, in five steps:

1. **Understand the code.** The agent finds the inputs (requests, files, messages) and the
   sensitive points (SQL, commands, HTML).
2. **Run the scan.** The agent calls the
   [scan that fits](analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff):
   `scan_code`, `scan_changes` or `scan_diff`. It gets leads. It checks them one by one in
   the code.
3. **Walk through the checklists.** The agent checks each item. It notes the outcome: `ok`,
   `issue`, `not_applicable` or `not_verifiable`.
4. **Describe the vulnerabilities.** For each confirmed one, it gives the severity, the CWE,
   the file, the line and a fix. It also searches the rest of the repository for the same
   mistake, and reports what is outside the change separately.
5. **Save the report.** The agent calls `save_security_report` **once**. It also declares what
   it checked (the [coverage](../reference/prompts-tools.md#review-coverage)). In return, it learns
   whether the gate is blocked, and [fixes what its change brings](../reference/prompts-tools.md#unblock-the-gate).

Then a person triages the findings in the [web interface](../usage/triage.md).
The agent can only **propose** a status. It never closes a finding.

## How the system picks the rules

The choice is **automatic**. It depends on the language of the scanned code.

- The agent passes the language to `scan_code`: `python`, `java`, `typescript`, `config`...
- The server keeps the rules of this language. It adds the rules valid everywhere (`GEN-*`,
  for example hard-coded secrets).
- Some languages inherit other rules. A `gitlab-ci` file also gets the `yaml` and `config`
  rules.
- A rule disabled by an administrator is never applied.
- A line marked `secreview:ignore` is not hidden. It comes back in `suppressed`, and the agent
  judges whether the exception is justified.

In CI, `security-review-ci scan-codebase` infers the language of each file from its name (`.py`,
`Dockerfile`, `Jenkinsfile`...). See [Whole codebase analysis](analysis/scan-codebase.md).

## How the system picks the checklists

The choice depends on the **prompt** you run, then on the agent's judgment.

| Prompt | Included checklists |
|---|---|
| `security-review` | Those of the language (`config` for a configuration, plus `cicd` if the files look like a pipeline), then `api` |
| `dependency-review` | `dependencies` |
| `codebase-review` | Those of the languages, then `api`, `config` and `cicd` |

- The `*` and `company` checklists are added to every prompt.
- The prompt then names the **other** available checklists, your internal domains included.
- The agent fetches with `get_review_checklist` those that apply to the code. Example: a Python
  project with a `Dockerfile` gets `python`, then the agent asks for `config`.
- The checklist of a **framework** is added when you name it (`python, django`) or when the code
  given to the prompt imports it; otherwise the agent fetches it.
- **Without a prompt**, nothing is included up front. The agent must call `list_checklists`
  then `get_review_checklist` itself. Your `AGENTS.md` must ask it to (see below).

When the report is saved, the server compares the declared coverage with the active
checklists. A forgotten item is marked `not_covered`. A person can thus see whether the review
skipped points.

## How the system picks the standards

- The agent gives its technologies (`python`, `angular`) or file names (`pyproject.toml`,
  `angular.json`).
- The server returns every active standard whose technology or file pattern matches.
- It also lists the technologies that no standard covers.

## The prompts

The prompts are available to the developer through the agent of their IDE.

| Prompt | What it does |
|---|---|
| `development-standards` | Gives the agent the development standards of its stack, before it writes code |
| `security-review` | General review of the code (Python, Java, Go, C#, Rust, PHP, Ruby, Kotlin, TypeScript/Node.js, Angular), of a REST API (OWASP API Top 10) or of a configuration (Dockerfile, CI/CD, YAML...) |
| `dependency-review` | Review of the manifests and lockfiles (supply chain) |
| `codebase-review` | Review of the whole repository, not only a diff ([asked of the agent](../usage/projects.md#full-codebase-review) once or periodically) |
| `triage-report` | Re-qualifies the findings of a stored report |

For an important review, prefer the prompt.

## The `AGENTS.md` file

!!! danger "Fill in the `AGENTS.md` file"
    It is the only way for the agent to run the security reviews **automatically**, without the
    developer having to start a prompt before each commit.

Its content and a full example: [The AGENTS.md file](../getting-started/agents-md.md).

## Which check, at which moment

| Moment | Check | Started by |
|---|---|---|
| Before coding | Standards (`development-standards`, `get_development_standards`) | The developer or the agent |
| While coding: review of a change | Rules (`scan_code`, `scan_changes` or `scan_diff` on the changed files) + checklists of the language + `*` and `company`, then a report | The developer (prompt) or the agent (tools) |
| Before a push | [`scan_changes`](analysis/scan-codebase.md#scan-of-a-change-scan_changes-scan_diff), then in-depth review of the whole diff to push (flows across files, callers, authorization), then a report on the pushed commit | The agent, when it pushes or prepares the push |
| Review of an API or a configuration | Rules + `api` checklist, or `config` and `cicd` | The developer (prompt) |
| Review of the dependencies | OSV vulnerability database (`scan_dependencies`) + `dependencies` checklist | The developer (prompt) or the agent (tool) |
| Review of the whole repository | Results of `security-review-ci scan-codebase` + every useful checklist | The developer (prompt), or the agent when [asked in the project](../usage/projects.md#full-codebase-review) |
| CI pipeline | Rules on the whole repository (`scan-codebase`), dependencies (`scan-deps`), [gate](gate.md) | The pipeline, without an agent |
| After the review | Triage, risk acceptance | A person, in the web interface |
