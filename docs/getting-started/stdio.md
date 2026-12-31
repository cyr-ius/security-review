# Local mode (stdio)

In **local mode**, the host (VS Code, Claude…) starts `security-review-mcp local` itself on the
developer workstation and talks to it through stdin / stdout: no network, no token, no
Controller server.

```mermaid
flowchart LR
    dev(["Developer"]) --> agent
    subgraph ws["Developer workstation"]
        agent["AI agent<br/>VS Code, Claude"] -- "stdio" --> mcp["MCP server<br/>security-review-mcp<br/>(process started by the agent)"]
        mcp --> sqlite[("Local SQLite<br/>database")]
    end
```

## Configuring the host

This is the only step: with [uv](https://docs.astral.sh/uv/getting-started/installation/) on the
workstation, there is nothing to install and nothing to start by hand. At its first start, the
host downloads the `security-review` package from PyPI with `uvx` (Python 3.14 included if
needed), then starts the server itself each time it needs it.

VS Code, GitHub Copilot and Claude read the same `.mcp.json` file at the root of the
repository:

```json
{
  "mcpServers": {
    "security-review": {
      "type": "stdio",
      "command": "uvx",
      "args": ["--from", "security-review=={{ release_version }}", "security-review-mcp", "local"]
    }
  }
}
```

To change a setting, add `SECREVIEW_*` variables in an `env` object next to `args` (see
[Configuration](../reference/configuration.md#mcp-server)).

That's it! Your agent can now use the MCP server. Ask it for a security review, for example:

- *"Review the security of my changes"*
- *"Run a security review of the whole repository"*

!!! info "Rules, checklists and standards"
    The scan rules and the checklists come with the server and are used as they are: no change,
    addition or deletion in local mode. No development standard is provided. To customize them, move to
    the [shared mode](deploy.md).

Without `uvx` (installed package, offline workstation, sources, container): see
[Installation: other cases](../advanced/deployment/installation.md).

## Findings report (SECURITY_REPORT.md)

Ask the agent for the findings of the project, for example:

- *"Show me the security findings of this project"*
- *"Write the security findings to SECURITY_REPORT.md"*

The report lists the open findings, worst first, one line per finding. You can also ask for:

- **the details** of each finding (description, code excerpt, recommendation): the report is then
  much longer;
- **the resolved findings** (fixed, accepted, false positives).

The server never writes to disk: the agent writes `SECURITY_REPORT.md`, and the host asks you
to approve the write. The file holds code excerpts: add it to `.gitignore` if it should not be
committed.

## Triage in local mode

Triage the findings in the conversation.

1. Tell the agent your decision in your own words, for example:
    - *"Line 12 of app/db.py is a false positive: the query is bound"*
    - *"Accept the risk of #42 until June 30: internal tool"*
2. Your host shows a confirmation: findings, status, reason and expiry date.
3. The status changes only when you confirm. You are recorded as the approver.

!!! warning "Decline a confirmation you did not ask for."

The host must support MCP elicitation (Claude Code, VS Code). Otherwise, the agent can only
propose a status.

Details: [decision of the developer in local mode](../reference/prompts-tools.md#decision-of-the-developer-in-local-mode).

## Database

The server creates a SQLite database on the workstation
(`~/.local/share/security-review-mcp/security_reports.db`, or under `$XDG_DATA_HOME` when it is
set). This is the only file written by the server; delete it to remove all traces.
To put it elsewhere, add `--database-url` after `local` in `args` (SQLite only, absolute path
after `sqlite:///`):

```json
"args": ["--from", "security-review=={{ release_version }}", "security-review-mcp", "local",
         "--database-url", "sqlite:////home/me/data/security_reports.db"]
```

## Next step

Add an [AGENTS.md file](agents-md.md) to your repository, to reinforce the instructions given to
the agent. Then run your first review with the [prompts and tools](../reference/prompts-tools.md).
