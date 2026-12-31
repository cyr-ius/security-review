# How it works

**Security Review teaches your AI agent to review your code like a security expert.**

You keep the agent you already use (GitHub Copilot, Claude, Cursor...). The MCP server of
Security Review gives it the method of a security reviewer, then stores what it finds.

## Who does what during a review

| Who | Role |
|---|---|
| **You** | Ask for the review, then decide what happens to each flaw |
| **The AI agent** | Reads the code, thinks, confirms the flaws and fixes them |
| **The MCP server** | Gives the instructions, the points to check and the tools, then keeps the report |

```mermaid
sequenceDiagram
    actor D as Developer
    participant A as AI agent
    participant M as MCP server
    D->>A: Review the security of my changes
    A->>M: How should I do the review?
    M-->>A: The instructions and the points to check
    A->>M: Scan this code
    M-->>A: The suspicious lines
    Note over A: Reads the code, checks each lead,<br/>discards the false alarms
    A->>M: Here is my report
    M-->>A: Report stored
    A-->>D: The flaws found and their fix
```

An example:

1. You have just written a route that looks up a customer by name. You ask: *"Review the security of
   my changes"*.
2. The server tells the agent what to check: injections, access rights, secrets in the code...
   Its scan points at a suspicious SQL query.
3. The agent opens the file and confirms: the name typed by the user goes unchanged into the
   query.
4. It stores the flaw, explains it to you and fixes the code.

Once connected, the agent also receives these instructions when it writes code: it reviews its
own changes without being asked. The [AGENTS.md file](getting-started/agents-md.md) reinforces this
instruction. For each step in detail, see [How a review works](review/index.md).

## Choose your installation

The MCP server can be installed in two ways:

- **Locally** (local mode), right on the workstation of the developer: a few lines in the `.mcp.json`
  file are enough.
- **On a server or in a container** (shared mode), for the whole team and more advanced features: web
  interface, static analysis (SAST), custom rules and blocking of the pipelines.

The review goes the same way in both modes. The difference is who sees the results, and which
automatic checks come on top.

| | Local mode | Shared mode |
|---|---|---|
| For whom | One developer, to try it or work offline | A team (**recommended**) |
| To install | Only `uv`: the agent starts the MCP server | The MCP server, the Controller server and a database, in containers |
| Code review by the agent | ✅ | ✅ |
| Scan rules (more than 330) | ✅ | ✅ (customizable) |
| Checklists (more than 300 points to check) | ✅ | ✅ (customizable) |
| Development standards of your organization | — | ✅ (to write in the web interface) |
| Reports | On your workstation | Centralized, visible to the team |
| Deciding what happens to a flaw | In the conversation with the agent | In the web interface |
| Search for vulnerable dependencies | — | ✅ (with the advisory database imported) |
| SAST analysis (297 OpenGrep rules) | — | ✅ |
| Blocking a pipeline (gate) | — | ✅ |

!!! info "Rules and checklists come with the MCP server"
    They are ready to use in both modes. In local mode, you use them as they are: you cannot change,
    add or delete any. To adapt them to your organization, choose the shared mode.

### Local mode

Everything runs on your workstation, without a network, a token or a server to administer. The
agent starts the MCP server itself, and the reports stay in a local database.

```mermaid
flowchart LR
    dev(["Developer"]) --> agent
    subgraph ws["Developer workstation"]
        agent["AI agent<br/>VS Code, Claude"] -- "stdio" --> mcp["MCP server<br/>security-review-mcp<br/>(process started by the agent)"]
        mcp --> sqlite[("Local SQLite<br/>database")]
    end
```

!!! success "What you can do in local mode"
    - Have your changes, or the whole repository, reviewed by your agent.
    - Make it follow the checklists provided.
    - Spot the suspicious lines with the scan rules provided.
    - Keep the history of the reports and have it written to a `SECURITY_REPORT.md` file.
    - Triage the flaws by talking to the agent.

One-step installation: [Local mode (stdio)](getting-started/stdio.md).

### Shared mode

The agents of every workstation call the same MCP server. The security team reads and triages the
reports in the web interface of the Controller server, which the pipelines also call.

```mermaid
flowchart LR
    dev(["Developer"]) --> agent
    subgraph ws["Developer workstation"]
        agent["AI agent<br/>VS Code, Claude"]
    end
    analyst(["Security analyst<br/>(browser)"])
    ci(["CI/CD pipeline<br/>security-review-ci"])
    subgraph srv["Server or cluster (containers)"]
        mcp["MCP server container<br/>security-review-mcp"]
        ctl["Controller server container<br/>security-review-controller<br/>web interface, REST API"]
        pg[("PostgreSQL container<br/>reports, rules, tokens")]
        eng["Scan engines × N (optional)<br/>security-review-scan-engine"]
    end
    agent -- "HTTPS /mcp<br/>MCP token" --> mcp
    analyst -- "HTTPS /ui<br/>user account" --> ctl
    ci -- "HTTPS /api/v1/ci<br/>ci token" --> ctl
    mcp --> pg
    ctl --> pg
    ctl -. "code scans" .-> eng
    style eng stroke-dasharray: 5 5
```

Set-up: [Shared mode](getting-started/deploy.md).

## The four services

| Service | Who uses it | What it is for | Mode |
|---|---|---|---|
| [**MCP server**](advanced/architecture/mcp-server.md) | The AI agents | Guides the review and stores the reports | Local and shared |
| [**Controller server**](advanced/architecture/controller.md) | The people | Shows the reports, lets you decide and administer. It hosts the web interface and gives access to all the features described in the [**Application**](usage/index.md) menu | Shared |
| [**Pipeline client**](advanced/architecture/ci.md) | The CI/CD pipelines | Scans the repository and blocks a risky deployment | Shared |
| [**Scan engine**](advanced/architecture/scan-engine.md) | The Controller server | Takes over the code scans when there are many. Without it, the Controller server runs them | Shared, optional |

In short: **the agent talks to the MCP server; people and pipelines use the Controller server.**
For a team, deploy both: without the Controller server, nobody can read the reports in a browser,
decide on a flaw, nor create the tokens of the agents.

## What next?

- Try it alone, in a few minutes: [Local mode](getting-started/stdio.md).
- Install it for a team: [Shared mode](getting-started/deploy.md).
