![Security Review: a finding reported in the code](https://raw.githubusercontent.com/sec-review/security-review/master/docs/assets/banner.svg)

# Security Review

**Security Review is an MCP server for AI-assisted security code review.** It turns your AI
agent (GitHub Copilot, Claude, Codex...) into a security reviewer that follows your rules, and
keeps every finding until a person decides what to do with it.

- 📖 Documentation: <https://docs.security-review.net/>
- 💻 Source: <https://github.com/sec-review/security-review>
- 🌐 Website: <https://security-review.net/>

## What you get

- **Code scan**: 330+ rules, plus the OpenGrep SAST engine, shipped in the image (disabled by default)
- **Review method**: prompts, checklists and development standards given to the agent
- **Dependencies**: manifests, lockfiles and SBOMs checked against the OSV database
- **Web interface**: dashboard, triage, projects, roles and OIDC login, in English, French or Spanish
- **CI/CD gate**: blocks a merge while serious findings stay open, with SARIF export
- **Connectors**: findings sent to Jira, ServiceNow, GitHub, GitLab or Azure DevOps

## Quick start

Docker Compose starts PostgreSQL, the Controller server and the MCP server:

```bash
mkdir secreview && cd secreview
curl -fsSLO https://raw.githubusercontent.com/sec-review/security-review/master/examples/docker/docker-compose.yml
(umask 077 && printf 'POSTGRES_PASSWORD=%s\nSECREVIEW_SECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env)
docker compose up -d --wait
docker compose exec controller security-review-controller user reset-password admin   # password shown once
```

- Web interface: `http://127.0.0.1:8080/ui/` (account `admin`)
- MCP endpoint: `http://127.0.0.1:8000/mcp`

Then [connect your AI agent](https://docs.security-review.net/getting-started/host/).

> **Warning:** the ports are published on every interface of the machine, in plain HTTP. Before
> your team connects, enable [TLS](https://docs.security-review.net/advanced/tls/) or use a
> [reverse proxy](https://docs.security-review.net/advanced/reverse-proxy/).

## One image, several processes

The first argument chooses the process to start:

| Argument        | Process                                                                                                                                                 |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mcp` (default) | MCP server, used by the AI agents (`/mcp`)                                                                                                              |
| `controller`    | Controller server, used by people and pipelines: web interface (`/ui/`), REST API, migrations, administration                                           |
| `scan-engine`   | Optional [scan engine](https://docs.security-review.net/advanced/architecture/scan-engine/), which takes the code scans over from the Controller server |

The MCP server and the Controller server share one database, SQLite or PostgreSQL. Every process
listens on port `8000` in its container.

## Tags

| Tag                 | Content                                            |
| ------------------- | -------------------------------------------------- |
| `latest`            | Latest stable version                              |
| `X.Y.Z`, `X.Y`, `X` | Stable version, from the most to the least precise |
| `X.Y.ZrcN`          | Pre-release, never `latest`                        |

- Platforms: `linux/amd64` and `linux/arm64`
- Runs as a non-root user (UID `10001`), with an SBOM and a provenance attestation
- Also published as `ghcr.io/sec-review/security-review`

## Learn more

- [Server setup](https://docs.security-review.net/getting-started/deploy/) (Docker and Kubernetes)
- [Docker guide](https://docs.security-review.net/advanced/deployment/docker/)
- [Configuration](https://docs.security-review.net/reference/configuration/)
- [Database, backups and upgrades](https://docs.security-review.net/advanced/database/)
- [Changelog](https://github.com/sec-review/security-review/blob/master/CHANGELOG.md)

## License

[Apache 2.0](https://github.com/sec-review/security-review/blob/master/LICENSE)
