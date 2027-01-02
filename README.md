![Security Review: a finding reported in the code](https://raw.githubusercontent.com/sec-review/security-review/master/docs/assets/banner.svg)

# Security Review

![licence] ![Python] ![Angular] [![ci::status]][ci::github] [![pypi::version]][pypi::web] [![docker::pulls]][docker::hub] [![documentation::badge]][documentation::web]

[licence]: https://img.shields.io/github/license/sec-review/security-review?label=Licence&color=blue
[python]: https://img.shields.io/badge/Python-3.14%2B-blue?logo=python
[angular]: https://img.shields.io/badge/Angular-22-blue?logo=angular
[ci::status]: https://img.shields.io/github/actions/workflow/status/sec-review/security-review/tests.yml?branch=dev&label=Tests&color=blue&logo=github
[ci::github]: https://github.com/sec-review/security-review/actions
[pypi::version]: https://img.shields.io/pypi/v/security-review?color=blue&logo=pypi&logoColor=white
[pypi::web]: https://pypi.org/project/security-review/
[docker::pulls]: https://img.shields.io/docker/pulls/cyrius44/security-review.svg?logo=docker
[docker::hub]: https://hub.docker.com/r/cyrius44/security-review
[documentation::badge]: https://img.shields.io/badge/Documentation-MkDocs-green?logo=materialformkdocs
[documentation::web]: https://docs.security-review.net/

**Security Review is an MCP server for AI-assisted security code review.** It turns your AI
agent (GitHub Copilot, Claude, Codex...) into a security reviewer that follows your rules,
and keeps every finding until a person decides what to do with it.

📖 **Full documentation: <https://docs.security-review.net/>** · 🇫🇷 [Version française](README.fr.md)

## Why

AI agents write and review code fast, but on their own they forget checks, invent their
own criteria and leave no trace. Security Review gives them:

- **a method**: review prompts and checklists by technology, the same for the whole team;
- **tools**: a scan of the code and the dependencies, run by the server;
- **a memory**: every review is saved, every finding is tracked until it is fixed or accepted;
- **a safeguard**: an agent never closes a finding, a person does, in the web interface.

## How it works

1. In your editor, you ask the agent for a review: *"run a security review of my changes"*.
2. The agent follows the `security-review` prompt, scans the code and checks the checklist.
3. It saves its report on the server, with each finding (file, line, severity, fix).
4. Your team triages the findings in the web interface: fixed, accepted risk, false positive.
5. In CI/CD, the **gate** blocks the merge while serious findings stay open.

## What you get

| | |
|---|---|
| 🔍 **Detection** | 330+ rules and 300+ checklist items for about twenty languages and platforms (Python, Java, Go, C#, TypeScript, Docker, Kubernetes, Terraform, CI...) and [13 frameworks](https://docs.security-review.net/review/checklists/#frameworks) (Django, Spring, Next.js, Laravel...), and 297 [OpenGrep](https://docs.security-review.net/review/analysis/opengrep/) SAST rules (165 taint rules) |
| 📦 **Dependencies** | manifests, lockfiles and SBOMs checked against the [OSV database](https://docs.security-review.net/review/analysis/dependencies/), offline; [projects affected](https://docs.security-review.net/usage/vulnerabilities/) by a new CVE, without a new scan, the exploited ones first |
| 🛡️ **Prompt injection** | [detection of hidden instructions](https://docs.security-review.net/review/analysis/read-guard/) aimed at AI agents in the files they read |
| 📐 **Your standards** | your own [rules](https://docs.security-review.net/review/rules/), [checklists](https://docs.security-review.net/review/checklists/) and [development standards](https://docs.security-review.net/review/standards/), given to the agent before it codes |
| 🧩 **Agents without MCP** | the review exported as an [Agent Skill](https://docs.security-review.net/advanced/agent-skill/) (AWS Transform, Kiro...) from the **Rules** page or the CLI, recorded with `security-review-ci report` |
| 🖥️ **Web interface** | dashboard, [OWASP Top 10 and CRA summary](https://docs.security-review.net/usage/projects/#security-frameworks) of each project with a PDF report for auditors, [triage](https://docs.security-review.net/usage/triage/), projects, accounts and [roles](https://docs.security-review.net/usage/access-control/), [OIDC login](https://docs.security-review.net/usage/sso/); in English, French or Spanish |
| 📏 **Security policies** | acceptable risk per project (code and dependencies) enforced by the gate: [security policies](https://docs.security-review.net/review/policies/) |
| 🌍 **Identity card** | what the application is and whether it is exposed on the Internet, filled by the agent and confirmed by a person, with [WAF recommendations](https://docs.security-review.net/usage/projects/#identity-card) |
| 🚦 **CI/CD** | [`security-review-ci`](https://docs.security-review.net/advanced/architecture/ci/) client: [gate](https://docs.security-review.net/review/gate/) (whole project, new findings of a pull request, or New Code and Overall Code for a standalone branch, code and dependencies), [SARIF](https://docs.security-review.net/advanced/reports/sarif/), trends, scan of the whole repository |
| 💻 **Editors** | [VS Code extension and IntelliJ plugin](https://docs.security-review.net/getting-started/ide/): findings of your branch (with those inherited from the branch it was created from) and their report, updated when a review is saved, scan on save, hidden-text detection and agent review of your changes in the editor ([source](https://github.com/sec-review/security-review-ide)) |
| 🔗 **Connectors** | findings sent to [Jira, ServiceNow, GitHub, GitLab, Azure DevOps](https://docs.security-review.net/usage/connectors/) or your own tool; notifications sent to [Slack, Mattermost, Teams, e-mail or a webhook](https://docs.security-review.net/usage/connectors/notifications/); dependencies of delivered applications imported from [Artifactory](https://docs.security-review.net/usage/connectors/artifactory/) or [Harbor](https://docs.security-review.net/usage/connectors/harbor/) |
| 🔐 **Security** | [tokens](https://docs.security-review.net/usage/tokens/) with expiry, [OAuth login](https://docs.security-review.net/advanced/mcp-oauth/) of MCP clients, [TLS](https://docs.security-review.net/advanced/tls/), [audit log and Prometheus metrics](https://docs.security-review.net/usage/audit-metrics/) |

## Quick start

The product has two main parts sharing one database: the **MCP server**, used by the AI
agents, and the **Controller server**, used by people (web interface, REST API). See
[the services and their roles](https://docs.security-review.net/services/).

In an empty folder, start PostgreSQL, the Controller server and the MCP server with Docker
Compose, then get the password of the `admin` account:

```bash
mkdir secreview && cd secreview
curl -fsSLO https://raw.githubusercontent.com/sec-review/security-review/master/examples/docker/docker-compose.yml
(umask 077 && printf 'POSTGRES_PASSWORD=%s\nSECREVIEW_SECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env)
docker compose up -d --wait
docker compose exec controller security-review-controller user reset-password admin   # password shown once
# web interface: http://127.0.0.1:8080/ui/   MCP endpoint: http://127.0.0.1:8000/mcp
```

Then:

1. Log in to <http://127.0.0.1:8080/ui/> as `admin`.
2. On the **General** page, enter `http://127.0.0.1:8080` as **Public URL of the Controller server**.
3. On the **Tokens** page, enter `http://127.0.0.1:8000/mcp` as **MCP endpoint** and turn on
   **Enable OAuth login**.
4. Declare the server in `.mcp.json` at the root of your repository (VS Code, GitHub Copilot,
   Claude Code). No token needed: at the first connection, the host opens the browser to sign in.

```json
{
  "mcpServers": {
    "security-review": {
      "type": "http",
      "url": "http://127.0.0.1:8000/mcp"
    }
  }
}
```

> [!WARNING]
> These plain HTTP URLs are for a test on your own machine, but the ports are open on every
> interface. For a team, [enable HTTPS](https://docs.security-review.net/advanced/tls/).

Next steps: [server setup](https://docs.security-review.net/getting-started/deploy/) ·
[connecting the host](https://docs.security-review.net/getting-started/host/) ·
[local mode, without a server](https://docs.security-review.net/getting-started/stdio/) ·
[without containers](https://docs.security-review.net/advanced/deployment/manual-install/) ·
[Docker images](https://docs.security-review.net/advanced/deployment/docker/#published-images) ·
[architecture and Kubernetes](https://docs.security-review.net/advanced/architecture/) ·
[configuration](https://docs.security-review.net/reference/configuration/)

## At a glance

| | |
|---|---|
| **Prompts** | `security-review`, `codebase-review`, `dependency-review`, `triage-report`, `development-standards` |
| **Main tools** | `scan_code`, `scan_changes`, `scan_diff`, `scan_dependencies`, `scan_codebase`, `get_review_checklist`, `save_security_report`, `propose_finding_status`, `check_project_gate`, `export_sarif`, `export_findings_report` ([full list](https://docs.security-review.net/reference/prompts-tools/)) |
| **Agent Skills** | Development standards and checklists served as skills over MCP, for the hosts that read them ([details](https://docs.security-review.net/reference/prompts-tools/#agent-skills)) |
| **Commands** | `security-review-mcp` (MCP server), `security-review-controller` (Controller server and administration), `security-review-ci` (pipelines), `security-review-scan-engine` (optional [scan engines](https://docs.security-review.net/advanced/architecture/scan-engine/)) — [CLI reference](https://docs.security-review.net/reference/cli/) |

## Limits

With OpenGrep (shipped in the Docker image, enabled by `SECREVIEW_OPENGREP_ENABLED`), the scan
is a static analysis (SAST) that follows the data flow within a file and from one file to another
([OWASP Benchmark results](https://docs.security-review.net/reference/detection-benchmark/));
without it, the pattern scan only gives leads. The AI
review covers the rest. See [security and limits](https://docs.security-review.net/reference/security/).

## Contributing

```bash
uv sync --extra dev && uv run pytest && uv run ruff check .
```

Development happens on `dev`; versions are created by Release Please. See the
[contribution guide](https://docs.security-review.net/contributing/) and
[`AGENTS.md`](AGENTS.md) (instructions for AI agents).

## Security and license

Report a vulnerability privately, as described in [`SECURITY.md`](SECURITY.md). The project is
distributed under the [Apache 2.0 license](LICENSE).
