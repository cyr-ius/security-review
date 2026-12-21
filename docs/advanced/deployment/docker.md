# Docker

## Published Images

Each version is published for `linux/amd64` and `linux/arm64` on the GitHub Container Registry and
Docker Hub. The same image works with SQLite and PostgreSQL: it includes the PostgreSQL driver.

```bash
docker pull ghcr.io/cyr-ius/security-review:latest   # or docker.io/cyrius44/security-review
```

| Tag | Content |
|---|---|
| `X.Y.Z`, `X.Y`, `X`, `latest` | Version `X.Y.Z` (the latest stable version for `latest`) |
| `X.Y.Z-opengrep`, `X.Y-opengrep`, `X-opengrep`, `latest-opengrep` | Deprecated: the same image with the [OpenGrep engine](../../review/analysis/opengrep.md) enabled (`SECREVIEW_OPENGREP_ENABLED=true`), kept until the next major version (former OpenGrep variant) |
| `X.Y.Z-pg`, `X.Y-pg`, `X-pg`, `latest-pg` | Deprecated: aliases of the same image, kept until the next major version (former PostgreSQL variant) |
| `X.Y.ZrcN` (`a`, `b`, `rc`) | Pre-release: applies only to this specific tag; never used for `latest` |

The image ships the [OpenGrep engine](../../review/analysis/opengrep.md), disabled by default to
keep the memory of the Controller server low: set `SECREVIEW_OPENGREP_ENABLED=true` on the
Controller server (and on the scan engines) to run it. The MCP server never runs it. To build the
image locally: `docker build .`.

The images include an SBOM and a provenance attestation (accessible via `docker buildx imagetools inspect --format '{{ json .Provenance }}' IMAGE`).

## Choosing the process

The first argument given to the image chooses the process it starts:

| Command | Process |
|---|---|
| `mcp` (default) | MCP server (`security-review-mcp serve`), in streamable HTTP or in stdio depending on `SECREVIEW_TRANSPORT` (`http` by default, or `stdio`) |
| `mcp ARGS…` | `security-review-mcp ARGS…` (for example `mcp enroll`) |
| `controller` | Controller server (`security-review-controller serve`): REST API, web interface |
| `controller ARGS…` | a command of the Controller server (for example `controller token list`) |
| `scan-engine` | optional [scan engine](../architecture/scan-engine.md) (`security-review-scan-engine`), with `SECREVIEW_OPENGREP_ENABLED=true` to run OpenGrep |

```bash
docker run -d -p 127.0.0.1:8080:8000 ghcr.io/cyr-ius/security-review controller   # Controller server
docker run -d -p 127.0.0.1:8000:8000 ghcr.io/cyr-ius/security-review mcp          # MCP server (HTTP)
```

In stdio, the host of a developer (VS Code, Claude…) starts the container itself and talks to it
on stdin / stdout ([local mode](../../getting-started/stdio.md), local SQLite database in the
volume). In `.mcp.json`:

```json
{
  "mcpServers": {
    "security-review": {
      "type": "stdio",
      "command": "docker",
      "args": ["run", "-i", "--rm", "-e", "SECREVIEW_TRANSPORT=stdio",
               "-v", "secreview-mcp:/var/lib/secreview",
               "ghcr.io/cyr-ius/security-review:latest", "mcp"]
    }
  }
}
```

`-i` is required (the host writes on the standard input of the container). In stdio, the server
refuses a PostgreSQL `SECREVIEW_DATABASE_URL`: to work on the database of the team, connect the
host to the shared MCP server in HTTP. Other arguments are passed to `security-review-mcp`, and
`--entrypoint security-review-controller` still works.

## Docker Compose with PostgreSQL

One file,
[`examples/docker/docker-compose.yml`](https://github.com/cyr-ius/security-review/blob/{{ release_tag }}/examples/docker/docker-compose.yml),
starts everything with the published image: PostgreSQL, the migration of the schema, the
Controller server and the MCP server. The commands that download it and start it are in
[Deploying the server](../../getting-started/deploy.md#with-docker-compose).

The command `printf` writes the `.env` file, readable by you only: the password of PostgreSQL
and the secret of the web sessions, generated at random. `docker compose up -d --wait` returns
once every service is ready. The web interface answers on `http://127.0.0.1:8080/ui/`, the MCP
endpoint on `http://127.0.0.1:8000/mcp`.

Content of the files of version `{{ release_tag }}`:

=== "docker-compose.yml"

    ```yaml
    --8<-- "docker/docker-compose.yml"
    ```

=== ".env"

    ```bash
    POSTGRES_PASSWORD=<48 hexadecimal characters>
    SECREVIEW_SECRET_KEY=<64 hexadecimal characters>
    ```

| Service | Role | Listens on |
|---|---|---|
| `db` | PostgreSQL, reachable by the other services only | — |
| `controller` | Web interface (`/ui/`) and REST API, for people; creates or updates the tables at start | `8080` |
| `mcp` | MCP server (`/mcp`), for the agents | `8000` |

Good to know:

- **Order of start-up.** `controller` waits until PostgreSQL is ready, then creates or updates
  the tables; `mcp`, which only checks them, waits until `controller` is healthy. After an image
  update, `docker compose up -d` is enough: the Controller server applies the new migrations.
- **Keep `.env`.** It holds the password of the database and the secret of the sessions; never
  commit it. The password is inserted as is in the connection URL: keep hexadecimal characters,
  as generated above.
- **Open to the team.** The ports are published on every interface of the server, in plain
  HTTP: enable the [built-in TLS](../tls.md) or put a [reverse proxy](../reverse-proxy.md) in front before the team
  connects. To keep a port on the server only (behind a reverse proxy on the same machine, for
  example), prefix it with `127.0.0.1` (`"127.0.0.1:8000:8000"`). Only the `ports` choose the exposure: inside its container, each process
  listens on every interface (`SECREVIEW_HOST=0.0.0.0`, set by the image, not to be changed).
  For the built-in TLS, uncomment in `controller` and `mcp` the TLS variables
  (`SECREVIEW_TLS_CERTFILE`, `SECREVIEW_TLS_KEYFILE`) and the `volumes` that mounts the
  certificate files read-only from `./tls` (see [Certificate Authority](../tls.md#certificate-authority)).
  The Controller server exposes no write route without a token: it can stay internal, unless the
  [OAuth login of MCP clients](../mcp-oauth.md) is on: the MCP hosts then reach its OAuth routes
  (uncomment `SECREVIEW_MCP_OAUTH_ENABLED` and `SECREVIEW_MCP_URL` in `controller`; behind a
  single reverse proxy host, route `/mcp` and `/.well-known/oauth-protected-resource` to `mcp`,
  everything else to `controller`).
  Add to `.env` the public root URL of the Controller server (`SECREVIEW_PUBLIC_URL=https://…`):
  the Controller server copies it to the database at start, so that the MCP server gives the link of
  the web interface (`/ui`) to an agent without a token, and the connectors link their tickets to the reports. Without it, set
  it on the **General** page.
- **Vulnerability advisories.** The OSV database is **empty** at the first start: the dependency
  analysis answers that no database is loaded. To let the Controller server download it at start-up,
  then every 24 hours, turn on **Download the OSV advisories automatically** on the **OSV
  database** page, or uncomment `SECREVIEW_OSV_AUTO_UPDATE` (and `SECREVIEW_OSV_ECOSYSTEMS`) in
  the `controller` service, then run `docker compose up -d`. Follow the import with
  `docker compose logs -f controller`. Without Internet access, import an archive with
  `advisories import` (see [Dependencies](../../review/analysis/dependencies.md#manual-import)).
- **Hardening.** The containers of Security Review run with a read-only file system and
  without any Linux capability.
- **Data.** The `secreview-pg` volume holds the reports, the accounts and the tokens: back it up
  (see [Backing up PostgreSQL](../database.md#backing-up-postgresql)). It is mounted on `/var/lib/postgresql`,
  where PostgreSQL 18 keeps its data; a volume created by PostgreSQL 17 does not start with this
  image (see [Upgrading PostgreSQL](../database.md#upgrading-postgresql)).

The administration commands run in the Controller container:

```bash
docker compose exec controller security-review-controller token list
```

## Scan engines

The file
[`examples/docker/docker-compose.scan-engines.yml`](https://github.com/cyr-ius/security-review/blob/{{ release_tag }}/examples/docker/docker-compose.scan-engines.yml)
is the complete deployment, on its own: PostgreSQL, the Controller server, the MCP server and two
[scan engines](../architecture/scan-engine.md). The engines run the rules and OpenGrep of every
code scan in place of the Controller server: those of `security-review-ci scan-codebase` and, since
`scan_code` is [delegated to the Controller server](../../review/analysis/opengrep.md#fragment-scans-scan_code)
over the internal network, those of the agents. They use the OpenGrep rules of its database (the
default rules are installed at its start). OpenGrep is enabled on the engines and on the
Controller server, which scans in their place when none answers. Download it in an empty folder,
create `.env` with its three secrets, then pull the image (every service runs the same version)
and start:

```bash
curl -fsSLO https://raw.githubusercontent.com/cyr-ius/security-review/{{ release_tag }}/examples/docker/docker-compose.scan-engines.yml
(umask 077 && printf 'POSTGRES_PASSWORD=%s\nSECREVIEW_SECRET_KEY=%s\nSECREVIEW_SCAN_ENGINE_TOKEN=%s\n' \
    "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > .env)
docker compose -f docker-compose.scan-engines.yml pull
docker compose -f docker-compose.scan-engines.yml up -d --wait
docker compose -f docker-compose.scan-engines.yml exec controller \
    security-review-controller user reset-password admin
```

The web interface answers on `http://127.0.0.1:8080/ui/` and the MCP endpoint on
`http://127.0.0.1:8000/mcp`; set `SECREVIEW_PUBLIC_URL` in `.env` to the address the team uses.
The file has the Compose project name of `docker-compose.yml` (`security-review`): to move an
existing deployment to it, add `SECREVIEW_SCAN_ENGINE_TOKEN` to its `.env` and start it in the
same folder, the database volume is kept.

The engines appear on the **Activity** page. No address of the engines is given to the
Controller server, and no load balancer stands in front of them: each replica enrolls with the
IP address of its container. Change their number with `--scale scan-engine=N`; an engine stopped
by `docker compose stop` or `down` leaves the Controller server at once.

??? example "docker-compose.scan-engines.yml"

    ```yaml
    --8<-- "docker/docker-compose.scan-engines.yml"
    ```

## Without Docker Compose

The same image runs each process in its own container, on an existing PostgreSQL database (see
[Architecture](../architecture/index.md)):

- the **MCP server** is started with the `mcp` command (the default), in streamable HTTP;
- the **Controller server** (REST API, web interface, administration) is started with the
  `controller` command, with the built-in [tokens](../bearer-tokens.md) and [TLS](../tls.md)
  or behind a reverse proxy that handles them.

```bash
DB=postgresql+psycopg2://user:pass@db:5432/secreview

# 1. Controller server: web interface and API, preferably on an internal network; creates or
#    updates the schema (Alembic) at start, so start it first
docker run -d --name secreview-controller -p 127.0.0.1:8080:8000 \
    -e SECREVIEW_DATABASE_URL=$DB \
    ghcr.io/cyr-ius/security-review controller

# 2. MCP server: exposed to the agents and the CI
docker run -d --name secreview-mcp -p 8443:8443 \
    -e SECREVIEW_DATABASE_URL=$DB \
    -v ./tls:/etc/secreview/tls:ro \
    -e SECREVIEW_TLS_CERTFILE=/etc/secreview/tls/cert.pem \
    -e SECREVIEW_TLS_KEYFILE=/etc/secreview/tls/key.pem \
    ghcr.io/cyr-ius/security-review mcp serve --port 8443

# 3. Password of the admin account, created at the first start of the Controller server
docker exec secreview-controller security-review-controller user reset-password admin
```

In the image, both processes listen on every interface of the container (`SECREVIEW_HOST=0.0.0.0`),
port `8000` unless `--port` is given: the `-p` option chooses the address and the port of the
host (`-p 127.0.0.1:8080:8000`: this machine only). Mounted files must be readable by the user of
the container (UID `10001`). The MCP server
refuses to start while the schema is not migrated (step 1).

## Internal Rules and CLI

[Rules](../../review/rules.md#rules-command) are stored in the database; you can import a
directory of TOML packs using the Controller server CLI (running servers will
apply them within seconds):

```bash
docker run --rm -v secreview-data:/var/lib/secreview -v ./rules.d:/rules:ro \
    ghcr.io/cyr-ius/security-review controller rules import /rules
```

Other commands can be executed in the same way:

```bash
docker run --rm -v secreview-data:/var/lib/secreview \
    ghcr.io/cyr-ius/security-review controller token list
```
