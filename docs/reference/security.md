# Security and limits

This page tells you what Security Review protects, what you have to protect, and what it does not
detect. Every guarantee is detailed in
[Security guarantees in detail](../advanced/security.md).

## Security of the server itself

### Who can access what

The MCP server (for the agents) and the Controller server (web interface, REST API,
administration) are two separate processes. Compromising the MCP server does not open the
administration interface.

| Who | Reaches |
|---|---|
| Agent with an `mcp` token | The MCP server, for its projects |
| Pipeline with a `ci` token | The scans, gate, SARIF and trend of its projects |
| Script with an `api` token | The REST API, within its rights |
| Person logged in | The web interface, within their permissions |
| Prometheus with a `metrics` token | `/metrics`: counts and project names only |
| Client without a token | No tool: it is only told how to get a token |

- An `admin` token also reaches the MCP server, the REST API and `/metrics`.
- A personal token never reaches more than its user can read, and only writes where they can.
- A token is stored as a digest. Revoking it takes effect at once.
- Passwords are stored as salted digests, and repeated failures are blocked for a while.
- A login through your identity provider (OIDC) or an OAuth login of the MCP clients is optional.

### Where your data goes

- The server stores the reports in your database. Secrets are masked before they are stored.
- `scan_code` works only on the content it receives: the MCP server reads no file of your disk.
- By default, nothing leaves your network: every outgoing connection is off until you turn it on.

The connections you can turn on: scan delegation to the Controller server, OSV advisories, OIDC,
version check, connectors, syslog and scan engines. Each one is
[described here](../advanced/security.md#outgoing-network-calls).

### What an agent can never do

- **Close a finding.** It only proposes a status, which a person approves. A prompt injection in
  the reviewed code cannot dismiss a finding.
- **Accept a risk.** Only a person logged in to the web interface can.
- **Install a scan rule.** It only proposes one.
- **Lower the exposure** of a project, or overwrite what a person confirmed.

The only exception is local mode: you state a decision, then confirm it yourself in your AI tool
([how](prompts-tools.md#decision-of-the-developer-in-local-mode)).

### What you have to do

- Turn on TLS as soon as the server is reachable from other machines.
- Keep the logs of the Controller server private, and change the `admin` password at the first
  login.
- Set `SECREVIEW_SECRET_KEY`, or sessions end at each restart.
- Check who is asking before you approve a project request.
- List in `SECREVIEW_FORWARDED_ALLOW_IPS` only your own proxies, never `*`.
- Secrets typed in the web interface (proxy, OIDC client, connectors) are stored in clear in the
  database: protect it, or use environment variables where possible.

!!! warning "Protect the database"
    The reports hold sensitive information about your vulnerabilities: protect the database
    (file permissions, dedicated PostgreSQL account, encrypted backups).

## Known limits

- The scan gives **leads**, with false positives. A review by the agent and by a person is still
  needed.
- The built-in rules read line by line: they see neither the data flow nor a missing check, such
  as a missing authorization.
- Only the [OpenGrep engine](../review/analysis/opengrep.md) follows the data flow, and not all of
  it: no second-order injection, no C nor C++
  ([details](../advanced/security.md#static-analysis), [measures](detection-benchmark.md)).
- Dependency analysis does not replace a full SCA tool: no transitive resolution of the manifests,
  and a database to keep up to date.
- The [coverage of a review](prompts-tools.md#review-coverage) is declared by the agent: the server
  cannot check that it really read the code.
- With a token that has no user, the `author` of a report is declared by the client
  ([details](../advanced/security.md#author-of-a-report)).
