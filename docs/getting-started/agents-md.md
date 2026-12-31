# The AGENTS.md file

The agent reads `AGENTS.md`, at the root of the repository, at the start of every session. This
is where you ask it to run the security reviews and to follow the standards of your
organization.

!!! note "The server already asks for the review"
    At connection, the [instructions of the MCP server](../advanced/architecture/mcp-server.md#prompts-tools-and-resources)
    require a security review of every change of code, configuration or dependencies before the
    agent says the task is done, in every repository. The host decides whether it shows them to
    the model, and the model can still skip them: `AGENTS.md` repeats the rule and holds what is
    specific to the repository. Only the [gate](../review/gate.md) of the pipeline makes the
    review mandatory, since the developer controls the agent and this file.

## What it contains

| Section | Why |
|---|---|
| **The project name** | Every report lands in the same place: the gate, the trends and the posture work on this name. Without it, the agent uses the name of the repository, as the server instructions ask |
| **Before writing code** | The agent gets the [development standards](../review/standards.md) from the server |
| **Before finishing a task** | The agent runs the security review and saves the report |
| **What is specific to the repository** | Test commands, structure, local exceptions |

## Example

Copy this file to the root of the repository and only replace `<project-name>`. It suits every
language: the agent picks the standards and the checklists from the files it changes.

```markdown
# Instructions for AI agents

## Project
- Project name for the `security-review` MCP server: `<project-name>`.
- Always use this name in `save_security_report`.

## Before writing code
- Call `get_development_standards` with the files you are going to change
  (or the technologies of the change).
- Apply these standards. Report any deviation with its reason.
- Do not copy the standards here: the server provides them up to date.

## Before saying a task is done
1. Scan the changed files: `scan_code` for a single file within the `scan_code_max_lines` of
   `request_project`, else `scan_changes`, or `scan_diff` when its command cannot run. Never
   `scan_codebase` for a change. Check each lead in the code.
2. Call `list_checklists`, then `get_review_checklist` for:
   - the language of each changed file and `*`;
   - each framework the code uses (`django`, `spring`, `nextjs`...);
   - `api` if routes or endpoints change;
   - `auth` if sign-in, accounts, sessions or roles change;
   - `llm` if code that calls a language model, an agent or an MCP server changes;
   - `internet-exposed` if the project is exposed on the Internet and its routes, authentication or deployment change;
   - `privacy` if code that handles personal data changes;
   - `config` if a Dockerfile, a YAML or configuration file changes;
   - `cicd` if a CI/CD pipeline changes.
3. If a manifest, a lockfile or an SBOM changes, call `scan_dependencies` on each one
   and walk through the `dependencies` checklist.
4. Always end with `save_security_report`, once for all the files, even when the scan found
   nothing: project `<project-name>`,
   `review_type` `security-review`, branch and commit, `checklist_results` and `scan_rules` filled in.
5. Fix the `critical` and `high` findings of the change, and those of the severity given by
   `get_review_checklist` or `scan_code` (`fix_min_severity`). Then propose them as `fixed`, and
   follow the `next_steps` of the `gate` returned with the report.
6. Never change a status. Use `propose_finding_status` with a reason.

## Before a push
- Call `scan_changes` (else `scan_diff`), then review in depth the whole diff to push, all its commits together: data flows across files,
  callers of the changed code, authorization, checklists. Save the report on the commit to push.
- Skip it only if a saved report already covers this whole diff in depth on this commit.
- Call `scan_codebase` only for a review of the whole repository, asked for by the developer
  or by `request_project`.

If the `security-review` server does not answer, say so. Never claim the review was done.

## Specific to this repository
- Add your test commands and local exceptions here.
- In case of conflict with the standards of the server, this file wins.
```

Step 5 follows the [findings to fix](../reference/prompts-tools.md#findings-to-fix) set once
for all the repositories in the security policies, on the **Security policies** page (or
`SECREVIEW_FIX_MIN_SEVERITY` for the projects without a policy): change the severity there
rather than in each `AGENTS.md`.

## Other hosts

Some hosts read another file: `CLAUDE.md` for Claude Code, `.github/copilot-instructions.md`
for GitHub Copilot. Make them point to `AGENTS.md` to keep a single source. For example,
`CLAUDE.md`:

```markdown
The project instructions are in `AGENTS.md`. Follow them in full.

@AGENTS.md
```

## The standards stay in the server

Do not copy the standards into `AGENTS.md`: an administrator writes them once on the
**Standards** page, and an update applies at once to every agent. A standard can never weaken
security: in case of conflict, the agent keeps the safe behavior.

**Further reading:** [development standards](../review/standards.md),
[how a review works](../review/index.md).
