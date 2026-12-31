# OAuth login of MCP clients

By default, a developer creates a personal MCP token in **My account** and copies it into the
configuration of their agent (see [Agent configuration](../getting-started/host.md)).

With the **OAuth login**, the developer no longer needs a token. At the first connection, the
agent opens the browser, the developer signs in to the web interface (local account or
[OIDC](oidc.md)) and approves the client, then the agent receives its tokens and renews them by
itself.

The flow follows the [authorization of the MCP specification](https://modelcontextprotocol.io/specification/latest/basic/authorization)
(OAuth 2.1, authorization code with PKCE `S256`, dynamic client registration, protected
resource metadata).

The Controller server is the authorization server. The MCP server only checks the tokens.

| Setting | Effect |
|---|---|
| `SECREVIEW_PERSONAL_MCP_TOKENS=false` | Turns off the personal MCP tokens, which keep working otherwise |
| `SECREVIEW_PERSONAL_TOKENS_ENABLED=false` | Turns off the OAuth login too: no client is approved any more, connected clients are refused |

## Enabling it

An administrator with the `settings.manage` permission does it in the web interface:

1. enter the public URL of the Controller server on the **General** page;
2. open the **MCP clients** page, section **OAuth login**;
3. enter the public URL of the MCP server;
4. turn on the **Enable OAuth login** switch.

The change applies at once, with no restart. Turning the login off asks for confirmation. Each
change is recorded in the audit log (`mcp_oauth.changed`).

The OAuth routes follow the settings at each request: a change of the Controller server URL in
**General** changes the issuer with no restart.

### With environment variables

If you would rather not use the web interface, pass these variables to the **Controller
server**:

If you would rather not use the web interface, here are the environment variables to pass to the **Controller server**:

```bash
SECREVIEW_MCP_OAUTH_ENABLED=true
SECREVIEW_MCP_URL=https://mcp.example.com/mcp          # public URL of the MCP endpoint
SECREVIEW_PUBLIC_URL=https://secreview.example.com # issuer (https, http on localhost only)
```

Whatever the method used, the MCP server picks up the changes (within 30 seconds).

Enabled without the URL of the MCP endpoint, the login is suspended: the Controller server
starts, logs a warning, and the **MCP clients** page asks for the URL, which turns the login on
once saved.

### Turning it off or changing the URL

- **Login turned off**: the grants are suspended, not revoked. The MCP server refuses the
  tokens already issued at once, and accepts them again when the login is turned back on. A
  client whose refresh token has expired in the meantime must log in again.
- To cut every client for good, use **Revoke all** (see [Administration](#administration)).
- **URL of the MCP endpoint changed**: a grant is bound to the URL it was issued for. The
  tokens already issued are refused, and every client must log in again.

### Public paths

Behind a reverse proxy, publish these public paths:

| Path | Process |
|---|---|
| `/.well-known/oauth-protected-resource/mcp` (protected resource metadata, RFC 9728) | MCP server |
| `/.well-known/oauth-authorization-server` (metadata, RFC 8414), `/authorize`, `/token`, `/register`, `/revoke` | Controller server |

The issuer must be in `https`: the Controller server refuses to start with an `http` URL
outside localhost.

## Allowed redirect addresses

By default, a client may only send the browser back to the loopback interface of the
workstation (`127.0.0.1`, `localhost`, `::1`, in http or https). Any other site never receives a
code: otherwise, anyone could register a client that sends the browser back to their own site,
and receive the code of a user who follows their link to `/authorize`.

A refused address is dropped, not the client: VS Code also registers
`https://vscode.dev/redirect` next to its loopback address, which is kept. VS Code and Claude
Code therefore need nothing listed. A client is refused (`invalid_redirect_uri`) only when none
of its addresses is accepted.

To allow other addresses:

| Case | Variable |
|---|---|
| A client that only comes back through a website | `SECREVIEW_MCP_OAUTH_REDIRECT_HOSTS`: its host names (https only) |
| A return scheme that is neither http nor https, for example **cursor**://localhost/redirect | `SECREVIEW_MCP_OAUTH_REDIRECT_SCHEMES` |

List only trusted hosts: every path of a listed host is accepted.

```bash
SECREVIEW_MCP_OAUTH_REDIRECT_HOSTS=mcp-client.example.com     # https only
SECREVIEW_MCP_OAUTH_REDIRECT_SCHEMES=cursor
```

The other OAuth settings (token lifetimes, number of clients) are listed in
[Configuration](../reference/configuration.md#oauth-login-of-mcp-clients).

## Host configuration

The server is declared with its URL only, without `Authorization` header:

```json
{
  "mcpServers": {
    "security-review": {
      "type": "http",
      "url": "https://mcp.example.com/mcp"
    }
  }
}
```

## Flow

1. The host calls `/mcp` without a token. The MCP server answers `401` with
   `WWW-Authenticate: Bearer …, resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp"`.
   This document names the Controller server as authorization server.
2. The host registers itself at `/register` (dynamic registration, RFC 7591).
3. It opens `/authorize` in the browser, which goes to the **Connect an MCP client** page of the
   web interface, behind the usual login.
4. The developer approves (or denies) the client there, the browser goes back to the host with
   a single-use code, valid 60 seconds.
5. The host exchanges the code and its PKCE verifier at `/token` for an access token and a
   refresh token, then calls `/mcp` with the access token.

A request left without an answer expires after 10 minutes.

## What a token gives

An access token acts as a [personal MCP token](../usage/tokens.md#personal-mcp-and-ci-tokens) of
the user who approved the client: the projects the user may read, with reports and proposals
saved only on those of `reports.write`. The rights are read again at each request. It only
reaches the MCP server: neither the REST API nor the pipeline routes of the Controller server.

Approving a client needs a web session (a Bearer token never approves a client), and is refused
(`403`) while `SECREVIEW_PERSONAL_TOKENS_ENABLED=false`, like creating a personal MCP token.

| Token | Lifetime | Renewal |
|---|---|---|
| Access token | `SECREVIEW_MCP_OAUTH_ACCESS_MINUTES` (60 minutes) | by the refresh token, without the browser |
| Refresh token | `SECREVIEW_MCP_OAUTH_REFRESH_DAYS` (30 days) | each refresh issues a new pair and extends it |

When `SECREVIEW_TOKEN_MAX_DAYS` is set, the whole grant ends that many days after the
approval, and the client logs in again.

Only the SHA-256 digests of the tokens are stored.

A refresh token already replaced and presented again (a copy, maybe stolen) revokes the whole
grant: the host must log in again.

The only exception is the [`ide` scope](#editors-ide-scope), whose windows share one grant: in
the 10 seconds after a refresh, the replaced token is refused without revoking the grant (it
never gives a token).

## Editors (`ide` scope)

While the OAuth login of the MCP clients is on (`SECREVIEW_MCP_OAUTH_ENABLED` or the web
interface), the same routes also sign in the editors: the LSP server of `security-review-ci`
(VS Code, IntelliJ) gets a token of the `ide` scope instead of asking for a personal `ci` token.

There is no separate switch: turning the MCP login off also refuses the `ide` tokens. The
grants are kept and accepted again once it is back on.

| Step | Parameters |
|---|---|
| `POST /register` | `scope` = `ide` (or `mcp ide`), loopback `redirect_uris`; a public client (`none`) |
| `GET /authorize` | `scope=ide` (one scope per request), `resource=<SECREVIEW_PUBLIC_URL>/api/v1/ide` (its default when left out), PKCE `S256` |
| `POST /token` | as for an MCP client; the answer gives `"scope": "ide"` |

The scope and the resource go together: `scope=ide` with the MCP endpoint, or `scope=mcp` with
the `ide` resource, is refused (`invalid_target`). A scope that is not served is refused
(`invalid_scope`) at registration and authorization.

The consent page says that an **editor (IDE)** asks for access, not an MCP agent, and **My
account** shows the scope of each connected client.

The access token holds the `ide` role: the projects the user may read now, on the
[`/api/v1/ide/*` routes](architecture/controller.md#what-it-serves) only (open findings, gate,
scan of one file never saved). The MCP server refuses it, and the other routes of the
Controller server answer `403`. An `mcp` token is refused on `/api/v1/ide/*`.

Lifetimes, redirects, revocation and audit are those of the MCP clients (the audit events carry
the scope).

## Connected clients

As soon as the login is on, the **My account** page lists the **Connected MCP clients** of the user (name given by the client, dates
of approval, of last use and of expiry) and revokes them (the tokens stop working at once).

Deleting a user deletes its clients. A user keeps at most 20 clients; beyond, the oldest is revoked.

## Administration

With the `tokens.manage` permission, the **MCP clients** page of the Administration menu shows
the **OAuth login** section. The **Tokens** page links to it.

| Button | Effect |
|---|---|
| **Revoke** | Cuts one user of a client |
| **Revoke all** | Cuts every user of every client: each client must be approved again |
| **Delete** | Removes a client with all its grants; the client must register again |

The page calls the clients applications, agents and editors alike.

- The **Applications** table lists the clients that registered with the server, approved or not.
  Below each one, the users who gave it access, one row per approval.
- The search of the top bar finds an application with all its users, or a user with its
  accesses only.
- Click a column header to sort; the browser remembers the choice. By default, the most
  recently used applications come first (an application never used counts from its
  registration).

The section stays available while the login is off: the grants, then suspended, can still be
revoked.

## Registered clients

Anyone may register a client, so every client is **public**. The server replaces the secret-based
method with `none`, issues no secret and relies on PKCE.

At most `SECREVIEW_MCP_OAUTH_MAX_CLIENTS` clients can exist at once. A client nobody approved
within a day is deleted at the next registration. The OAuth routes are subject to the
[rate limiting](../reference/configuration.md#rate-limiting) of the login routes.

The consent page shows the name chosen by the client and the host it goes back to.
Only approve a client you started yourself.

## Enrollment and clients without OAuth

While the OAuth login is on, a client without a token gets the `401` that starts the login,
not the [enrollment server](architecture/mcp-server.md#enrollment-personal-token-and-project-requests).
A host that does not support OAuth uses a personal MCP token, as before. The description of
the `401` says both.

## Audit

Registrations (`oauth.client_registered`), approvals (`oauth.grant_approved`), refusals
(`oauth.grant_denied`), revocations (`oauth.grant_revoked`) and reused refresh tokens
(`oauth.refresh_reused`) are written to the [audit log](audit-log.md), never with a token.

## Troubleshooting

| Symptom | Cause |
|---|---|
| The host still shows the enrollment server | OAuth off on the Controller server, or the MCP server has not read the setting yet (30 seconds) |
| **MCP clients** says the OAuth login is suspended (warning `OAuth login of the MCP clients suspended` in the logs) | `SECREVIEW_MCP_URL` missing: set it, or enter the URL on the **MCP clients** page |
| The Controller server does not start: `needs the public URL of the controller` | `SECREVIEW_PUBLIC_URL` missing |
| The Controller server does not start: `Issuer URL must be HTTPS` | Controller server URL in `http://` outside localhost |
| `invalid_redirect_uri` at registration, or VS Code asks for a client ID ("Dynamic client registration not supported") | no redirect URI on the loopback interface: add its host to `SECREVIEW_MCP_OAUTH_REDIRECT_HOSTS` (https) or its scheme to `SECREVIEW_MCP_OAUTH_REDIRECT_SCHEMES` |
| `invalid_target` back in the host | the host asks for a resource other than `SECREVIEW_MCP_URL`: check that this URL is the one configured in the host |
| **Connect an MCP client** says the request expired | more than 10 minutes, or already answered: restart the login from the host |
