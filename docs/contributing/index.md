# Contributing

## Development environment

Python 3.14 or later (the devcontainer and the Docker image use 3.15),
[uv](https://docs.astral.sh/uv/) and Node.js 24 are needed (the [devcontainer](#devcontainer)
provides them and installs the dependencies at creation):

```bash
git clone https://github.com/sec-review/security-review.git
cd security-review
uv sync --extra dev --extra docs --extra postgres
npm --prefix web ci                                   # Angular, Prettier (Node.js 24)
npm --prefix web run build                            # interface served by the Controller server on /ui/
uv run security-review-controller db upgrade
```

Without the Angular build, the Controller server only serves the REST API (`/api/v1`). `scripts/install-hooks.sh`
(optional), linters, formatters and security reviews: see
[Checks, reviews and releases](checks-and-releases.md).

In VS Code (`.vscode/`):

| `launch.json` configuration | Role |
|---|---|
| **Controller (debug: FastAPI + Angular)** | Controller server (port 8080) and `ng serve` (port 4200) under the debugger, then Chrome ([details](#controller-debug-configuration)) |
| **Controller + scan engine (debug)** / **Scan engine (debug, port 8090)** | Controller server with a [scan engine](../advanced/architecture/scan-engine.md) under the debugger, or the engine alone |
| **MCP server (debug, port 8000)** | Runs the **Database upgrade** task, then the HTTP MCP server under the debugger |
| **Controller CLI (prompt for arguments)** | A Controller server command (`db status`, `token list`…) under the debugger |
| **Docs: MkDocs (port 8001)** | `mkdocs serve` with live reload, opens the site in the browser |

| `tasks.json` task | Command |
|---|---|
| **Build security_review** | `uv sync --extra dev --extra docs --extra postgres` |
| **Database upgrade** | `uv run security-review-controller db upgrade` (after **Build**) |
| **Tests** / **Lint** | `pytest`, then ruff and `mkdocs build --strict` |
| **Web UI: build** / **Web UI: dev server (port 4200)** | Angular build served by the Controller server, or `ng serve` with `/api` forwarded to port 8080 (stopped with the debugger by **Web UI: stop dev server**) |
| **Scan engine (port 8090)** | `security-review-scan-engine` without the debugger, same settings as the launch configuration |
| **Docker: compose up** / **down** | `docker-compose.yml` stack of the image, with its own PostgreSQL database (same ports 8000 and 8080: stop the debug configurations first) |

### Controller debug configuration

**Controller (debug: FastAPI + Angular)** starts the Controller server on port 8080 and `ng serve`
on port 4200, then opens Chrome on `http://localhost:4200/ui/` with the TypeScript breakpoints.

- The page reloads by itself, and the Controller server restarts on each save of `src/`
  (`scripts/dev_reload.py`).
- At first start, it migrates the database and shows the password of the initial `admin` account.
- To stay logged in across the restarts, set `SECREVIEW_SECRET_KEY` in your `.env` (ignored by
  git), for example to the output of `openssl rand -hex 32`.

The two scan engine configurations read the shared secret `SECREVIEW_SCAN_ENGINE_TOKEN` from your
`.env` (`openssl rand -hex 32`), which also sends the code scans of the Controller server to the
engines. The engine listens on port 8090 and keeps its OpenGrep rules in
`.venv/var/lib/secreview/scan-engine/`; alone, it needs the Controller server running.

### Devcontainer

The repository provides a devcontainer (`.devcontainer/`) with Python, uv, Node.js, a dedicated
Docker daemon (*docker-in-docker* feature) and a **PostgreSQL 18** database. `compose.yaml`
describes two services:

- `app`: the development container;
- `db`: the database, reachable from `app` under the `db` name and kept in the `secreview-dev-pg`
  volume between two rebuilds.

`SECREVIEW_DATABASE_URL` points to it by default: the MCP server, the Controller server and the CLI
use PostgreSQL. The tests always use an in-memory SQLite database, and ignore your `.env` file and
the `SECREVIEW_*` variables of the shell.

At creation, the devcontainer installs the `psql` client, the Git hooks and the full
environment (`uv sync --extra dev --extra docs --extra postgres`, `npm --prefix web ci`), then migrates the database. It
forwards ports 8000 (MCP server), 8080 (Controller server), 4200 (Angular dev server), 8001 (docs) and
5432 (PostgreSQL, development credentials `secreview` / `secreview`).

It also installs a pinned [OpenGrep](../review/analysis/opengrep.md) release (the one of the Docker
image) in `/usr/local/bin/opengrep`, with `.devcontainer/install-opengrep.sh`, which checks its
SHA-256 digest.

The engine is disabled by default but enabled by the `.vscode/launch.json` configurations. It runs
once a rule is added on the **OpenGrep rules** tab of the **Rules** page of the Controller server, or
the default rules are installed (`security-review-controller opengrep install`). The tests run the
default rules with it.

```bash
psql -h db -U secreview secreview                     # password: secreview
SECREVIEW_DATABASE_URL=sqlite:///./dev.db security-review-mcp serve   # back to SQLite for once
```

The Docker daemon lets you build and run the image of the [Dockerfile](../advanced/deployment/docker.md)
without leaving the container.

## Building the image

```bash
docker build -t security-review .   # SQLite and PostgreSQL (driver included)
```

The build also compiles the [web interface](../usage/index.md) (Node.js stage); the
Controller server serves it on `/ui/`.

The image runs as a non-root user (uid `10001`), without sources nor build tools. The SQLite
database is in the `/var/lib/secreview` volume. The `.env` file is **not** copied into the image:
pass the configuration with `-e` or `--env-file`.

Its `HEALTHCHECK` (`python -m security_review.healthcheck`, every 30 seconds) requests `/healthz`
of the HTTP MCP server or of the Controller server:

- on the loopback interface, over HTTPS when TLS is enabled (trusting only the certificate of the
  container);
- in stdio, nothing listens and the container stays healthy;
- with mutual TLS (`SECREVIEW_TLS_CLIENT_CA`) it is not requested: rely on the probes of the
  orchestrator.

## Definition of done

A contribution, human or produced by an AI agent, is only done if:

- the behavior it adds or fixes is checked by a relevant test, new or existing;
- the `docs/` documentation is up to date in both languages;
- the `README.md` files, which stay summaries, are up to date too;
- when the `security-review` MCP server is up, the changes are reviewed with it (the project
  reviews itself) and the report is saved.

The detailed rules (conventions, security invariants, mapping from code to doc pages) are in
`AGENTS.md` at the root of the repository; `CLAUDE.md` and `.github/copilot-instructions.md` point
to it.

The test method is in [Tests](tests.md); the checks to run and the review procedure are in
[Checks, reviews and releases](checks-and-releases.md).

## Code layout

```
src/security_review/
├── server.py      # prompts, tools, resources, entry point of the MCP server
├── prompts.py     # construction of the prompts
├── standards.py   # development standards: storage, lookup by technology / file, rendering
├── controller.py  # entry point of the Controller server (serve, db and administration commands)
├── ci_client/     # `security-review-ci`: pipeline client of the Controller server, file listing, `lsp` language server (standard library only, package)
├── cli.py         # Controller server commands: db, advisories, rules, token, user, role, project, audit
├── http_server.py # HTTP of both processes: Bearer tokens and roles, TLS, /healthz, uvicorn
├── healthcheck.py # HEALTHCHECK of the Docker image (/healthz of the HTTP processes)
├── config.py      # settings (SECREVIEW_*)
├── app_settings.py # settings changed in the interface (language, outgoing proxy, OIDC), in the database
├── proxy.py       # outgoing proxy of the Controller server (OSV, OIDC): URL, no_proxy, urllib handler
├── update_check.py # search for a newer release on GitHub (About page, optional)
├── storage/       # persistence
│   ├── database.py        # engine, sessions and migrations (Alembic)
│   ├── models.py          # SQLModel models (tables + schemas)
│   ├── migrations/        # Alembic environment and schema revisions (versions/)
│   ├── retention.py       # daily purge of the reports without findings and of the old audit events
│   └── project_names.py   # normalization of the project names (every input)
├── reports/       # security reports
│   ├── services/          # persistence logic of the reports, re-exported by the package
│   │   ├── core.py        #   errors, risk level, status filters and checks
│   │   ├── persistence.py #   saving, reading and pruning of the reports
│   │   ├── triage.py      #   status decisions, severity, agent proposals
│   │   ├── findings.py    #   projects, findings, risk acceptances, comments
│   │   ├── exports.py     #   Markdown renderings, gate, SARIF items
│   │   └── scope.py       #   project scope of a caller
│   ├── coverage.py        # checks the checklist results and scan rules declared with a report
│   ├── sarif.py           # SARIF 2.1.0 export
│   └── trends.py          # trend report
├── rules/         # scan rules and checklists
│   ├── scanner.py         # scan engine, inline suppression, secret masking
│   ├── codescan.py        # whole codebase scan of the files sent by security-review-ci (findings)
│   ├── default_rules.toml # default rules and checklists, copied into the database at first start
│   ├── rules_loader.py    # rule validation, reading of the TOML packs and of the default file
│   ├── rule_store.py      # rules in the database: seeding, import/export, enabling, deletion
│   ├── registry.py        # active rules/checklists (read from the database), reload
│   └── checklists.py      # structure of a checklist item
├── deps/          # dependency analysis
│   ├── dependencies.py    # manifest / lockfile parsers, hygiene
│   ├── depscan.py         # dependency scan and conversion into findings
│   ├── advisories.py      # OSV import, version matching
│   ├── advisory_sync.py   # OSV download by the Controller server (proxy, daily update, history)
│   └── versions.py        # version comparison
├── auth/          # identity and access
│   ├── access_control/    # permissions, roles of the web accounts, OIDC mappings, project requests
│   │   ├── core.py        #   permissions, limits, grants, validation (patch the limits here in tests)
│   │   ├── roles.py       #   roles and the roles of the role tokens
│   │   ├── users.py       #   roles and projects of a user
│   │   ├── members.py     #   members of a project
│   │   ├── projects.py    #   projects, autojoin, project requests
│   │   └── oidc_mappings.py  # OIDC mappings and claims synced at login
│   ├── token_store.py     # Bearer tokens in the database: creation, expiry, rotation, revocation
│   ├── web_users.py       # web interface accounts, local (scrypt) or OIDC (created on the fly), sessions, initial admin
│   ├── oidc.py            # OpenID Connect OIDC login to the web interface (Controller server)
│   └── rate_limit.py      # rate limits of the REST API and of the logins (sliding window in the database)
├── observability/ # audit log and metrics
│   ├── audit.py           # audit log: events of triage decisions, proposals, tokens and project requests
│   ├── audit_syslog.py    # forwarding of the audit events to syslog by the Controller server (optional)
│   └── metrics.py         # Prometheus metrics of the Controller server (/metrics)
├── engines/       # where the scans run: OpenGrep, and the optional scan engines
│   ├── opengrep.py        # OpenGrep sub-process: workspace, slots, normalized matches
│   ├── local.py           # rules then OpenGrep on bounded files, in the process
│   ├── backend.py         # local scan or active enrolled scan engines, the freest first, fallback
│   ├── remote.py          # client of the scan engines (Controller server only)
│   ├── protocol.py        # messages between the Controller server and the engines, shared secret
│   ├── enrollment.py      # enrollment of the engines and their OAuth tokens (Controller server only)
│   ├── controller_client.py # client of the Controller server on an engine: enrollment, token
│   ├── rule_sync.py       # copy of the rules on an engine, brought up to date before each scan
│   └── worker.py          # `security-review-scan-engine`: the scan engine process
├── clients/       # clients of the Controller server
│   └── ci_wheel.py        # wheel of security-review-ci built and served by the Controller server (/api/ci-client/)
├── connectors/    # findings sent to external systems: api (connector API), registry,
│                  # connections, transport (HTTP client), core (sending), jira, servicenow;
│                  # artifactory, harbor, imports (dependencies of the delivered applications)
└── web_api/       # Controller server: REST API /api/v1 and files of the application (/ui)
    ├── __init__.py    # create_app, static files of /ui, assembly of the routers
    ├── schemas/       # request and response models of every route, one module per domain
    ├── deps.py        # identity of the caller, permissions, project scope
    └── *_routes.py    # one router per domain (auth, account, report, ci, rule, token, admin, access)
tests/             # pytest (scanner, services, end-to-end MCP client)
web/               # Angular application (built into src/security_review/webui/)
```

The MCP server never imports the modules of the Controller server that open outgoing connections or
serve its routes (`controller`, `deps/advisory_sync`, `auth/oidc`,
`observability/audit_syslog`, `connectors`, `update_check`, `web_api`, `engines/remote`,
`engines/worker`, `engines/enrollment`, `engines/controller_client`, `engines/rule_sync`), not even indirectly:
`tests/test_server.py` checks it. A module shared by both processes (such as
`app_settings`) imports them inside the function that needs them, never at the top.

## Development by component

Each part of the project has its own page, with its conventions, its invariants and the way to
test it:

| Page | Code | Content |
|---|---|---|
| [MCP server](mcp-server.md) | `server.py`, `prompts.py`, `rules/` | Tools, prompts and resources, scan rules, security invariants of the MCP process |
| [Controller server (FastAPI)](controller.md) | `web_api/`, `cli.py`, `storage/` | REST routes and their schemas, permissions, settings, CLI, schema migrations |
| [Web interface (Angular)](web-ui.md) | `web/` | Build and dev server, code conventions, translations |
| [Writing a connector](connectors.md) | `connectors/api.py`, `examples/connector/` | Third-party connector: `Connector` class, entry point, guarantees of the Controller server |
| [Documentation](documentation.md) | `docs/`, `mkdocs.yml`, `README.md` | Writing and building the bilingual documentation, README, publication |
| [Tests](tests.md) | `tests/`, `tests/conftest.py` | What to test, conventions, fixtures, tests by kind of code |
| [Checks, reviews and releases](checks-and-releases.md) | `.pre-commit-config.yaml`, `.github/workflows/` | Linters, formatters, tests, security review, branches, releases |

The generic standards of each technology (Python and FastAPI, Angular, tests) are served by the
project itself: prompt `development-standards`, tool `get_development_standards` (see
[development standards](../review/standards.md)). These pages only hold what is specific to
this repository; when they conflict, they prevail.
