# Development standards

The **development standards** are the conventions of your organization for each technology
(Python, Angular, FastAPI, Spring…): naming, structure, typing, tests, error handling,
dependencies, security. Administrators write them in the
[web interface](../usage/index.md#pages); the MCP server hands them to the developer's AI
assistant **before it writes code**, so that the code it produces follows them from the start.

They complete the security review: the standards guide the writing, the review prompts check
the result.

## Why centralize them

- The standards are stored **in the database**, like the rules. They are not in your
  repository.
- An administrator writes them on the **Standards** page of the web interface. They can also
  be imported from a TOML file.
- Each standard lists its technologies and its file patterns (`*.py`, `angular.json`).
- Every project gets the same standards. An update applies at once to every agent.

The benefit: you write your conventions **once**, for the whole organization. No repository
needs to copy them anymore.

### No skill to maintain

Without the server, sharing conventions with the agents usually means writing **skills** or
instruction files: a Claude Code skill, Copilot instructions, Cursor rules... Each agent has its
own format, and each file has to be copied into every repository or workstation, then kept up to
date everywhere.

The centralized standards avoid this for the conventions:

| Skills or instruction files | Centralized standards |
|---|---|
| One format per agent | Any MCP agent (Claude Code, GitHub Copilot, Codex, Cursor...) reads them through the `security-review` server |
| Copied into each repository or workstation | Written once, on the **Standards** page |
| Updated by hand everywhere | An update applies at once to every agent |
| All loaded, or chosen by the agent | Selected by technology or by file (`*.py`, `angular.json`) |

A skill is still useful for what is not a convention: a procedure, a script, a workflow of the
team. The standards only replace the coding rules.

## Content of a standard

| Field | Role |
|---|---|
| Identifier (`slug`) | Short and stable name, in lower case: `python`, `angular`, `node.js`, `c++`. It is used in the URL of the `standard://<slug>` resource and cannot be changed |
| Title, description | Shown in the list and in the catalog handed to the assistant |
| Technologies | Recognized names and aliases, comma separated (`python, fastapi`). The identifier is always recognized |
| File patterns | Globs that reveal the technology (`*.py`, `pyproject.toml`, `angular.json`, `Dockerfile*`). Case insensitive; a pattern containing `/` (`.github/workflows/*`) is compared with the full path, the others with the file name |
| Content | The rules, in Markdown (50,000 characters at most) |
| Active | A disabled standard stays visible to administrators but is no longer served to the assistants |

Example content:

```markdown
### Style
- PEP 8, line length 100, `ruff format` formatting.
- Type annotations on every public function.

### Errors
- No silent `except Exception`: log then re-raise.

### Tests
- One `pytest` test per changed behavior; no network access.
```

Write **short, checkable and imperative** rules: the assistant receives the text as is. A
standard must never weaken security; the prompt also asks the assistant to keep the safe
behavior and to report the conflict if any.

## Developer side (MCP)

| Item | Role |
|---|---|
| `development-standards` prompt | Arguments `technologies` (e.g. `python, angular`), `files` (e.g. `pyproject.toml, angular.json`), `task`, `context`, all optional. With technologies or files, the prompt contains the matching standards; without an argument, it contains the catalog and asks the assistant to detect the stack of the workspace then to call `get_development_standards` |
| `list_development_standards` tool | Catalog of the active standards (without the content) |
| `get_development_standards` tool | Standards to apply for a list of `technologies` and/or `files` (Markdown by default, or JSON). Also gives the technologies that no standard covers |
| `standards://catalog` resource | Catalog, in Markdown |
| `standard://{slug}` resource | One standard, in Markdown |
| [Agent Skill](../reference/prompts-tools.md#agent-skills) `skill://secreview/<slug>-standard/SKILL.md` | One standard, for the hosts that read skills over MCP |

Example request to the assistant: "Apply the development standards (`development-standards`
prompt) then add the search endpoint."

The instructions of the MCP server ask the assistant to read, once at the start of each session, the
standards of the `agents` technology: put there the rules that apply to every repository (branches,
commits, exceptions of the team). Create this standard with `agents` in its technologies; without
it, the call returns no standard and the session goes on.

The standards are read from the database at every call: a change made in the web interface
applies immediately to every instance of the MCP server. They are not limited by project: any
client allowed on `/mcp` reads them.

## Management (web interface and REST API)

The **Standards** page of the web interface lists the standards with their technologies and
file patterns, and lets you search them, their content included, and read each one, rendered as
Markdown (permission
`standards.read`). The users with `standards.manage` create, edit, disable or delete them. The
content field opens in full screen next to its Markdown preview. The AI assistants get the
active standards through the MCP server (prompt and tools above), whatever the web role of the
user.

### Agent guidance

Before you write a standard, check that the agents are not already told so: the **Agent
guidance** button (also in the form of a standard) shows, read-only, what the MCP server gives
every agent:

- the **instructions** given at each connection, with the settings in force;
- the **review method** that the `request_project` tool returns before each review, which completes
  them;
- the **prompts** (`security-review`, `codebase-review`...), as an agent gets them without
  arguments.

The [checklists](checklists.md) and the [scan rules](rules.md) already cover many security
points: the panel links to their pages (permission `rules.read`) and does not repeat the
checklists that the review prompts include. Each text shows its number of characters, without
these checklists.

The panel uses the settings of the Controller server. If the MCP server is started with another
value of `SECREVIEW_SCAN_CODE_MAX_LINES`, `SECREVIEW_AGENT_CI_CLIENT_ENABLED`,
`SECREVIEW_REPORT_LANGUAGE` or `SECREVIEW_FIX_MIN_SEVERITY`, the agents get a slightly different
text. The `AGENTS.md` file of a repository and the instructions of the host are not shown.

### REST API

| Method | Route | Required role |
|---|---|---|
| `GET` | `/api/v1/agent-guidance` | `standards.read` (instructions and prompts given to the agents) |
| `GET` | `/api/v1/standards` | `standards.read` (disabled standards included) |
| `GET` | `/api/v1/standards/{slug}` | `standards.read` |
| `POST` | `/api/v1/standards` | `standards.manage` (`409` if the identifier already exists) |
| `PUT` | `/api/v1/standards/{slug}` | `standards.manage` (the identifier does not change) |
| `DELETE` | `/api/v1/standards/{slug}` | `standards.manage` |

```bash
curl -X POST https://secreview.example.com/api/v1/standards \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"slug": "python", "title": "Python standards", "technologies": ["python", "fastapi"],
       "file_patterns": ["*.py", "pyproject.toml"], "content": "- PEP 8, ruff, typing."}'
```

### Import and export

The **Export** button of the **Standards** page downloads every standard, disabled ones
included, in a TOML file (`security-review-standards.toml`), without the audit fields (author
and date of the last change). The **Import** button reads such a file, **all or nothing**: a
standard is created, or replaced when its identifier (`slug`) exists; the other standards are
kept. Use it to copy the standards from one server to another, or to version them in a
repository.

```toml
[[standards]]
slug = "python"
title = "Python standards"
description = "House conventions"
technologies = ["python", "fastapi"]
file_patterns = ["*.py", "pyproject.toml"]
enabled = true                     # optional (default true)
content = """
- PEP 8, ruff, typing.
"""
```

| Method | Route | Role |
|---|---|---|
| `GET` | `/api/v1/packs/standards` | `standards.read`: TOML file of every standard |
| `POST` | `/api/v1/packs/standards` | `standards.manage`: body `{"name": "standards.toml", "content": "<TOML>"}`; returns the identifiers `created` and `updated`, `422` with the errors if the file is invalid |

## Limits

- 200 standards at most; 32 technologies and 32 file patterns per standard.
- An imported file is limited to 4 MiB.
- Lookup by the tool or the prompt: 50 technologies and 500 file names at most, and
  `SECREVIEW_MAX_CONTENT_CHARS` characters in total.
- The content is text handed to the assistant: put neither secrets nor sensitive data in it.
