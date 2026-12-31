# Development standards

The **development standards** are the conventions of your organization for each technology
(Python, Angular, FastAPI, Spring…): naming, structure, typing, tests, error handling,
dependencies, security. Administrators write them in the
[web interface](../usage/index.md#pages); the MCP server hands them to the developer's AI
agent **before it writes code**, so that the code it produces follows them from the start.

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
| Title, description | Shown in the list and in the catalog handed to the agent |
| Technologies | Recognized names and aliases, comma separated (`python, fastapi`). The identifier is always recognized |
| File patterns | Globs that reveal the technology (`*.py`, `angular.json`, `Dockerfile*`) |
| Content | The rules, in Markdown (50,000 characters at most) |
| Active | A disabled standard stays visible to administrators but is no longer served to the agents |

File patterns ignore case. A pattern with `/` (`.github/workflows/*`) is compared with the full
path, the others (such as `pyproject.toml`) with the file name.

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

Write **short, checkable and imperative** rules: the agent receives the text as is. A
standard must never weaken security; the prompt also asks the agent to keep the safe
behavior and to report the conflict if any.

## Developer side (MCP)

Ask your agent, for example: "Apply the development standards (`development-standards`
prompt) then add the search endpoint."

| Item | Role |
|---|---|
| `development-standards` prompt | Gives the standards before writing code |
| `list_development_standards` tool | Catalog of the active standards, without content |
| `get_development_standards` tool | Standards for `technologies` and/or `files` (Markdown or JSON), and technologies not covered |
| `standards://catalog` resource | Catalog, in Markdown |
| `standard://{slug}` resource | One standard, in Markdown |
| [Agent Skill](../reference/prompts-tools.md#agent-skills) `skill://secreview/<slug>-standard/SKILL.md` | One standard, for hosts that read skills over MCP |

The prompt takes `technologies` (`python, angular`), `files` (`pyproject.toml, angular.json`),
`task` and `context`, all optional. Without technologies or files, it gives the catalog and asks
the agent to detect your stack.

**Rules for every repository.** Create a standard with `agents` in its technologies: the
agent reads it once at the start of each session. Put there branches, commits and team
exceptions. Without it, the session simply goes on.

Changes apply at once to every MCP server. Standards are not limited by project: any client
allowed on `/mcp` reads them.

## Management (web interface and REST API)

The **Standards** page lists standards with their technologies and file patterns. With
`standards.read`, you search them (content included) and read them. With `standards.manage`, you
create, edit, disable or delete them.

The content field opens in full screen next to its Markdown preview. Agents get the active
standards whatever your web role.

### Agent guidance

Before writing a standard, check that agents are not already told so. The **Agent guidance**
button shows, read-only:

- the **instructions** given at each connection, with the settings in force;
- the **review method** that `request_project` returns before each review;
- the **prompts** (`security-review`, `codebase-review`...), without arguments.

It links to the [checklists](checklists.md) and [scan rules](rules.md) pages (`rules.read`)
instead of repeating them. Each text shows its character count.
[Settings used](../advanced/rules.md#agent-guidance-settings).

### REST API

See [standards through the REST API](../advanced/rules.md#development-standards).

### Import and export

Use it to copy standards between servers, or to version them in a repository.

- **Export** (**Standards** page) downloads every standard, disabled ones included, as
  `security-review-standards.toml`, without the author and date of the last change.
- **Import** reads such a file, **all or nothing**: a standard is created, or replaced when its
  `slug` exists. The others are kept.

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

## Limits

- 200 standards at most; 32 technologies and 32 file patterns per standard.
- An imported file is limited to 4 MiB.
- Lookup by the tool or the prompt: 50 technologies and 500 file names at most, and
  `SECREVIEW_MAX_CONTENT_CHARS` characters in total.
- The content is text handed to the agent: put neither secrets nor sensitive data in it.
