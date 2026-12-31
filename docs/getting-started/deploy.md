# Server setup

This page sets up the **shared mode (HTTP)** for a team: the Controller server (web interface,
administration, pipelines) and the MCP server (used by the agents), on the same database. See
[how it works](../services.md).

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
        ctl["Controller container<br/>security-review-controller<br/>web interface, REST API"]
        pg[("PostgreSQL container<br/>reports, rules, tokens")]
    end
    agent -- "HTTPS /mcp<br/>MCP token" --> mcp
    analyst -- "HTTPS /ui<br/>user account" --> ctl
    ci -- "HTTPS /api/v1/ci<br/>ci token" --> ctl
    mcp --> pg
    ctl --> pg
```

At the end, you have:

- a web interface where people read and triage the reports;
- an `/mcp` endpoint, protected by tokens, that the hosts of the developers connect to;
- an `admin` account to manage the users, the tokens and the rules.

## With Docker

The image is available on [Docker Hub](https://hub.docker.com/r/cyrius44/security-review) and
[GitHub Packages](https://github.com/sec-review/security-review/pkgs/container/security-review).
A single image holds all the services: the parameter given at start-up chooses the one to run, `mcp`,
`controller` or `scan-engine` ([details](../advanced/deployment/docker.md#choosing-the-process)).

You will find examples in the [`examples` directory](https://github.com/sec-review/security-review/tree/{{ release_tag }}/examples)
of the repository
([`docker-compose.scan-engines.yml`](https://github.com/sec-review/security-review/blob/{{ release_tag }}/examples/docker/docker-compose.scan-engines.yml)).

### Start now

Copy and paste these commands into a terminal (Docker Compose is required). They:

- download the `docker-compose.yml` file and generate the secrets in `.env`;
- start PostgreSQL, the Controller server and the MCP server.

```bash
mkdir secreview && cd secreview
curl -fsSLO https://raw.githubusercontent.com/sec-review/security-review/{{ release_tag }}/examples/docker/docker-compose.yml
(umask 077 && printf 'POSTGRES_PASSWORD=%s\nSECREVIEW_SECRET_KEY=%s\n' "$(openssl rand -hex 24)" "$(openssl rand -hex 32)" > .env)
docker compose up -d --wait
```

The services answer at:

- `http://127.0.0.1:8080/ui/` for the web interface. Log in with the `admin` account;
- `http://127.0.0.1:8000/mcp` for the MCP server.

!!! warning "Get the password"
    The default account is **admin**. This command generates its password and shows it only once:

    ```bash
    docker compose exec controller security-review-controller user reset-password admin
    ```

    If you lose it, run it again: the previous password stops working. Other commands on the
    accounts: [Command line](../reference/cli.md#accounts-and-roles).

**More information:** see [Docker](../advanced/deployment/docker.md) in the **Advanced** section (opening to
the team, TLS, OSV update, without Docker Compose), and [Database](../advanced/database.md) for backups
and the PostgreSQL upgrade.

## With Kubernetes

Copy and paste these commands into a terminal. In the `secreview` namespace, they:

- deploys PostgreSQL, the Controller server and the MCP server;
- shows the password of the first administrator.

The Controller server creates the tables of the database when it starts.

```bash
kubectl create namespace secreview

# 1. PostgreSQL (official image): one password, in the Secret of the database and in the URL
PGPASSWORD="$(openssl rand -hex 24)"
kubectl -n secreview create secret generic secreview-postgres \
    --from-literal=POSTGRES_PASSWORD="$PGPASSWORD"
kubectl -n secreview create secret generic secreview-db \
    --from-literal=SECREVIEW_DATABASE_URL="postgresql+psycopg2://secreview:${PGPASSWORD}@secreview-postgres:5432/secreview"
unset PGPASSWORD
kubectl -n secreview apply -f https://raw.githubusercontent.com/sec-review/security-review/{{ release_tag }}/examples/kubernetes/postgres.yaml
kubectl -n secreview rollout status statefulset/secreview-postgres

# 2. Security Review: session secret, Controller server and MCP server
kubectl -n secreview create secret generic secreview-controller \
    --from-literal=SECREVIEW_SECRET_KEY="$(openssl rand -hex 32)"
kubectl -n secreview apply -f https://raw.githubusercontent.com/sec-review/security-review/{{ release_tag }}/examples/kubernetes/security-review.yaml
kubectl -n secreview rollout status deploy/secreview-controller
kubectl -n secreview rollout status deploy/secreview-mcp

# 3. First administrator (the password is shown only once)
kubectl -n secreview exec deploy/secreview-controller -c controller -- \
    security-review-controller user reset-password admin
```

### First test

The manifests expose nothing outside the cluster. To log in:

1. Type on your workstation:

    ```bash
    kubectl -n secreview port-forward svc/secreview-controller 8080:80
    ```

2. Open <http://127.0.0.1:8080/ui/> in your browser.
3. Log in with the user `admin` and the password shown by the commands.

Keep the terminal open: the connection stops when you close it.

### For the team

1. Expose each Service through an Ingress with TLS:

    | Service | Used by |
    |---|---|
    | `secreview-mcp` | the agents |
    | `secreview-controller` | the developers (web interface) and the CI |

2. In the ConfigMap of the manifest, set:

    - `SECREVIEW_PUBLIC_URL`: the public address of the Controller server;
    - `SECREVIEW_FORWARDED_ALLOW_IPS`: the addresses of the ingress controller pods. Without it,
      every client seems to come from the Ingress.

To let the agents sign in through the browser instead of a token, see
[OAuth login of MCP clients](../advanced/mcp-oauth.md). With one Ingress per Service, nothing else
needs configuring.

**Further reading:** [Kubernetes](../advanced/deployment/kubernetes.md) (existing PostgreSQL,
content of the manifests, Secrets, exposure, OSV update, several replicas).

## Adding scan engines (optional)

With many developers or pipelines, the code scans load the Controller server.
[Scan engines](../advanced/architecture/scan-engine.md) can take them over, with as many replicas
as needed. Without them, the Controller server scans by itself.

## Next step

[Connect the host](host.md) of each developer to the MCP server. Each one creates their
[personal token](../usage/tokens.md#personal-tokens) in the web interface.

To go further:
[tokens](../advanced/bearer-tokens.md), [TLS](../advanced/tls.md), [OIDC login](../usage/sso.md).
