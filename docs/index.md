# Security Review

**Security Review is an MCP server for AI-assisted security code review.**

Security Review turns the AI agents of your developers into security reviewers that follow your
rules. Your security team gets a central view of everything they find.

The agents your teams already use (GitHub Copilot, Claude, Cursor...) connect to the server through
**MCP** (Model Context Protocol). There they find the review method, your rules and a way to store
their reports.

Each change can then be reviewed **while the code is being written**. Every result is recorded in one
place, where your security team reads it, triages it and follows it up.

The MCP server comes ready to use, with **more than 300 [points to check](review/checklists.md)** and
**more than 330 [scan rules](review/rules.md)**, sorted by technology. The agent only uses those that
concern the code to review.

In shared mode, 297 [static analysis](review/analysis/opengrep.md) rules can be added.

## Why adopt it

### Find and follow flaws

- **From the first line of code.** The developer finds flaws in the editor, when fixing them costs
  the least.
- **The same requirements everywhere.** You manage the [scan rules](review/rules.md), the
  [review checklists](review/checklists.md) and the
  [development standards](review/standards.md) in one place. Every agent receives them.
- **A lasting view.** Reports are stored in SQLite or PostgreSQL. The [web interface](usage/index.md) shows, per project, the open findings, the
  security posture and its [trend](advanced/architecture/ci.md#trend-report).
- **People decide, not the AI.** An agent can only *propose* to close a finding. A signed-in
  person decides and is recorded as the approver. A risk acceptance also carries a reason and an
  expiry date, per your policy, for audits ([triage](usage/triage.md)).

### Fit into your tools

- **In your delivery chain.** A [gate](review/gate.md) blocks a deployment while serious findings
  remain open.
- **Exports and dependencies.** Results export to [SARIF](advanced/reports/sarif.md) (GitHub code scanning, Jenkins). The
  [dependencies](review/analysis/dependencies.md) are checked against OSV, even without Internet.
- **Company tools.** [Single sign-on (OIDC)](usage/sso.md),
  [roles and projects](usage/access-control.md), findings sent to
  [Jira, ServiceNow, GitHub, GitLab or Azure DevOps](usage/connectors/index.md),
  [syslog and Prometheus](usage/audit-metrics.md).

### Keep control

- **Your code stays with you.** Self-hosted, installable offline, open source (Apache 2.0). The MCP
  server makes no outgoing connection and secrets are masked before storage
  ([Security and limits](reference/security.md)).
- **Broad coverage.** Python (FastAPI), Java (Spring), TypeScript / Node.js, Angular, Go, C#, Rust,
  PHP, Ruby, Kotlin, Terraform, configuration files, CI pipelines, and hidden instructions aimed at AI
  agents. The optional [static analysis](review/analysis/opengrep.md) follows the data through the
  code.

## How it works, in three steps

1. **The developer asks for a review** ("review my changes for security"). The agent
   follows the review method of the server: prompts, checklists, pattern scan.
2. **The agent saves its report**: each finding with its severity, its file, its evidence
   and a recommendation.
3. **The security team triages** the findings in the web interface, and the pipeline checks
   with the gate that no serious finding remains open before deploying.

Who does what, an example, and the choice between local and shared mode:
[How it works](services.md).

## Where to go next

The documentation follows the order of a set-up. **Getting started**, **Security review** and
**Application** hold what you need to work; **Advanced** gathers the details and the optional features.

| Step | Page |
|---|---|
| 1. Deploy the Controller server and the MCP server (Docker Compose or Kubernetes), create the first accounts | [Server setup](getting-started/deploy.md) |
| 2. Connect VS Code or Claude, get a token | [Connecting the host](getting-started/host.md) |
| 3. Reinforce the instructions given to the agent (optional) | [The AGENTS.md file](getting-started/agents-md.md) |
| 4. Run a review | [How a review works](review/index.md) (rules, checklists), [Prompts and tools](reference/prompts-tools.md) |
| 5. Read and triage the reports | [Web interface](usage/index.md) |
| 6. Block a deployment on open findings | [Gate](review/gate.md) |

| Going further (Advanced) | Page |
|---|---|
| Docker, Kubernetes, PostgreSQL, without containers | [Architecture](advanced/architecture/index.md), [Docker](advanced/deployment/docker.md), [Kubernetes](advanced/deployment/kubernetes.md), [Manual installation](advanced/deployment/manual-install.md) |
| Tokens restricted to a project, enrollment, rotation, TLS | [Bearer tokens](advanced/bearer-tokens.md), [Enrollment](advanced/architecture/mcp-server.md#enrollment-personal-token-and-project-requests), [TLS](advanced/tls.md) |
| Log in with the company identity provider | [OIDC login](usage/sso.md) |
| Scan a whole repository, the dependencies, add my company's rules | [Whole codebase analysis](review/analysis/scan-codebase.md), [Dependency analysis](review/analysis/dependencies.md), [Rules](review/rules.md) |
| SARIF, trends, audit log, Prometheus | [SARIF export](advanced/reports/sarif.md), [Trend report](advanced/architecture/ci.md#trend-report), [Audit log](usage/audit-metrics.md), [Prometheus metrics](reference/metrics.md) |
