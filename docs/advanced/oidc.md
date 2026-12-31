# OIDC login in detail

The [OIDC login](../usage/sso.md) page describes the setup in the web interface. This page
gives the flow, the variables, the API and the detailed rules.

The Controller server can delegate the login to the interface to an OpenID Connect identity provider
(Keycloak, Microsoft Entra ID, Okta, Authentik, Dex...). The login page then shows a
**Log in with OIDC** button above the form of the local accounts, which
stays available (initial `admin` account, fallback accounts).

The flow is *authorization code* with PKCE (`S256`), state and nonce:

1. `GET /api/v1/auth/oidc/login` redirects the browser to the provider;
2. the provider sends back to `GET /api/v1/auth/oidc/callback`; the Controller server exchanges the
   code (server-to-server call), checks the ID token (signature by the JWKS keys of the
   provider, issuer, audience, expiry, nonce), finds the [OIDC account](#oidc-accounts) of the
   user (or creates it) and keeps the values of its roles claim that an
   [OIDC mapping](#oidc-mappings) names;
3. it hands the interface a signed **session token**, valid `SECREVIEW_SESSION_HOURS` hours,
   that the tab uses like a Bearer token.

## Declaring the client at the provider

Create a *confidential* OIDC client (or a public one, without a secret: PKCE is enough) with:

- **Redirect URL**: `https://<controller>/api/v1/auth/oidc/callback`, the exact public URL seen
  by the browser (behind a reverse proxy, the proxy's);
- a claim holding the groups or roles of the user in the ID token (or, failing that, in the
  *userinfo* answer, which the Controller server reads when the ID token does not contain it).

Keycloak example (realm roles):

```bash
SECREVIEW_OIDC_ENABLED=true
SECREVIEW_OIDC_ISSUER=https://sso.example.com/realms/acme
SECREVIEW_OIDC_CLIENT_ID=security-review
SECREVIEW_OIDC_CLIENT_SECRET=...            # empty for a public client
SECREVIEW_OIDC_REDIRECT_URI=https://secreview.example.com/api/v1/auth/oidc/callback
SECREVIEW_OIDC_ROLES_CLAIM=realm_access.roles   # "groups" by default
SECREVIEW_OIDC_ADMIN_GROUPS=secreview-admins   # created with the admin role (first administrator)
SECREVIEW_OIDC_AUTO_CREATE_USERS=true       # otherwise, create every OIDC account in Utilisateurs
SECREVIEW_SECRET_KEY=$(openssl rand -base64 48)
SECREVIEW_OIDC_DISPLAY_NAME=Keycloak
```

The issuer must use HTTPS (HTTP is only accepted on `localhost`, for development); its
`/.well-known/openid-configuration` document must announce the same `issuer`. If the provider
uses an internal CA, give it with `SECREVIEW_OIDC_CAFILE`. The Controller server reaches the provider
through its outgoing proxy (`HTTPS_PROXY` / `NO_PROXY`, or the **General** page).

## Configuring OIDC in the interface

The same settings can be changed on the **OIDC sign-in** tab of the **Users** page (`users.manage` permission: the OIDC
settings decide who gets which role), without restarting the Controller server. As for
the proxy of the **General** page, **a `SECREVIEW_OIDC_*` variable that is set always takes
precedence**, field by field; a value stored in the database applies only to the fields whose
variable is not set:

- a field whose variable is set has the **Variable** badge (with a lock): it shows the
  variable and cannot be changed; a value stored before the variable was set is marked
  *value set here ignored*, with a **Delete** link;
- otherwise the field has the **Web interface** badge (stored value; **Reset** deletes it and
  the default applies again) or **Default**;
- the **client secret** is never shown again: left empty, the current secret is kept;
  **Delete** stores an empty secret (public client, PKCE only);
- **Test the connection** contacts the provider with the values of the
  form, without storing them: reading of the `/.well-known/openid-configuration` document (same
  `issuer`, HTTPS endpoints), then of the signing keys (JWKS);
- **Save** refuses (`422`) a configuration that would enable an invalid login
  (missing or non-HTTPS issuer, scopes without `openid`...): nothing is
  stored then. An incomplete configuration can be prepared while OIDC stays disabled.

The change applies to the next login, on every replica: the Controller server reads the
configuration at each login and rebuilds the OIDC flow when it changes. Open sessions stay valid
until they expire.

Some settings are variables only: `SECREVIEW_OIDC_CAFILE` (a file of the deployment),
`SECREVIEW_SECRET_KEY` and `SECREVIEW_SESSION_HOURS`. If a variable changed later makes the
combination with stored values invalid, the Controller server starts anyway: OIDC login is
disabled and the error logged.

Through the API (`/api/v1/oidc/settings`, `users.manage`):

- `GET` describes every setting: stored `value` or `null`, `env`, `env_set` (the variable is set
  and takes precedence), `effective`; a set secret reads `***`;
- `PUT` changes the sent fields (`null` deletes the stored value, a missing field is unchanged, a
  field whose variable is set is refused with `422`);
- `POST /api/v1/oidc/settings/test` tests the provider without storing anything.

`PUT` and the test are reserved for an
[administrator](../usage/access-control.md#protected-permissions) (`403` otherwise):

```bash
curl -X PUT https://secreview.example.com/api/v1/oidc/settings \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"enabled": true, "issuer": "https://sso.example.com/realms/acme",
       "client_id": "security-review", "client_secret": "...",
       "redirect_uri": "https://secreview.example.com/api/v1/auth/oidc/callback",
       "display_name": null}'
```

## OIDC accounts

Every OIDC user is an account of the **Users** page (**OIDC** badge), **identified by the issuer
and the `sub` claim** bound at its first login, never by a name.

It is named at its creation by the claim of `SECREVIEW_OIDC_USERNAME_CLAIM`
(`preferred_username` by default), compared exactly, case included. There is no fallback to
`email` or `sub`. An invalid user name (control or invisible character, space, more than 64
characters) is refused.

At login, the Controller server first looks for the account bound to the issuer and the `sub` of the
login: it opens, whatever the username claim says now (a name changed at the provider keeps the
account and its user name). Only an identity bound to no account is looked up by its user name:

| Situation | Result |
|---|---|
| Account bound to this issuer and `sub` | Login, with the permissions of its roles (below), even if the username claim changed |
| OIDC account of this name, not bound yet (created by an administrator) | The account is **bound** to the issuer and `sub`, then login |
| No account, `SECREVIEW_OIDC_AUTO_CREATE_USERS=true` | The account is **created** (`created_by`: `oidc`) if its mappings give it a permission; otherwise refused, without creation |
| No account, `SECREVIEW_OIDC_AUTO_CREATE_USERS=false` (default) | **Refused**: an administrator must first create the OIDC account |
| **Local** account with the same name | **Refused**: an OIDC login never opens a local account |
| OIDC account bound to another `sub` or another issuer | **Refused** (see below) |
| OIDC account deleted by an administrator | **Refused**, even with the automatic creation (see below) |

The account is identified by the issuer and `sub` together, and no two accounts share them:

- a later login with the same user name but another `sub` (provider account recreated) or issuer
  (another provider could reuse the `sub`) is refused;
- an account bound when only the `sub` was recorded gets the issuer at its next login;
- to give the user name to someone else, delete then create the account again.

What an OIDC account may do comes from its
[roles and projects](../usage/access-control.md): those given by an administrator (**Users** or
project members) and those of the [OIDC mappings](#oidc-mappings) of its claim values, recorded
at each login.

An account without any permission is refused and its sessions are closed. A change of roles,
projects or mappings applies at once; a change of groups at the provider, at the next login.

**Deleting an OIDC account** (**Users** page, `DELETE /api/v1/users/{id}` or
`security-review-controller user delete NAME`):

- closes its sessions at once;
- **revokes** its user name and identity (issuer and `sub`): an OIDC login no longer creates it
  again, under that name or another, even with automatic creation and mappings giving a
  permission (the login page says the account was deleted).

To give access back, an administrator creates the account again, or lifts the revocation
(**Allow again**, `DELETE /api/v1/users/revoked/{username}`): it is then created at its next
login. `GET /api/v1/users/revoked` lists revoked accounts, with author and date of deletion.

The [last holder](../usage/access-control.md#the-last-administrator) of the `users.manage` permission
can be neither deleted nor lose it. Preferably keep a local administrator: if the identity
provider becomes unreachable, it remains the only access, besides the CLI.

```
INFO security_review.web: OIDC web user alice created at its first login
INFO security_review.web: OIDC login of oidc:alice through 1 mapped claim(s)
WARNING security_review.web: OIDC login of oidc:bob refused: no web user bob
INFO security_review.web: Web user carol (oidc) deleted by admin
WARNING security_review.web: OIDC login of oidc:carol refused: web user carol was deleted
```

## OIDC mappings

The values of the `SECREVIEW_OIDC_ROLES_CLAIM` claim (list or string, dotted path accepted) are
compared with the **OIDC mappings** of the **OIDC sign-in** tab, one per value. A mapping gives:

- **roles** (permissions on the whole Controller server);
- per-project permissions on every project;
- **projects** with their per-project permissions.

It applies to users whose claim holds **exactly** its value, case included. At each login, the
values named by a mapping are kept for the account; others are ignored. They add up with what the
account was given (see [Roles and permissions](../usage/access-control.md)).

- A change of the mappings applies at once, to every OIDC account, through the values of its last
  login; a value that no mapping names any more is forgotten.
- A project a mapping names is created when the mapping is saved (`project.created`, with the
  claim value). Otherwise a holder of `projects.create` could take the name first and read what
  the mapped team saves there.
- The identity provider never creates a project. A deleted project is removed from mappings; a
  mapping left giving nothing is deleted.

- A login never removes the last holder of `users.manage`: the claim values that gave it are
  kept, with a log warning and a `user.roles_changed` event. Removing such a mapping in the
  interface is refused.

Such an account no longer follows its identity provider.

**Users** shows a **users.manage kept
against the identity provider** alert (account, claim, date of the first kept login) and a
**kept against the IdP** badge (API: `kept_since` on the `oidc` item). Give `users.manage` to
another account: the next login of this one removes the claim and the alert. When you remove an
administrator from the group at the provider, check this page.

| Setting | Effect |
|---|---|
| `SECREVIEW_OIDC_ADMIN_GROUPS` | Comma-separated claim values that hold the `admin` role. Names the first administrator |

At the login of a user holding such a value with no mapping, a mapping to `admin` is created, with
the reading, writing and triage of every project. A mapping already naming the value is left as
changed; a deleted one is created again.

```bash
# Every OIDC mapping, replaced at once
curl -X PUT https://secreview.example.com/api/v1/oidc/mappings \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"mappings": [{"claim": "secreview-admins", "role_ids": [1], "all_projects_permissions": ["reports.read", "findings.triage"]},
                    {"claim": "payments-team", "projects": [{"project": "billing", "permissions": ["reports.read", "findings.triage"]}]}]}'
```

A restricted session behaves like a
[token restricted to a project](bearer-tokens.md#tokens-restricted-to-a-project): the other
projects, their reports and their findings are handled as missing.

Example: with the claim `["payments-team", "staff"]`, a mapping of `payments-team` to the
project `billing` with the reading and the triage, and no mapping of `staff`, the user reads and
triages `billing` (and keeps the projects given to its account).

The label of an OIDC session is `oidc:<username>`: it is the one that appears in the logs and
in the triage history.

## OIDC only

With `SECREVIEW_OIDC_ONLY=true`, the identity provider becomes the only way in: the login page
only offers its button, and `POST /api/v1/auth/login` refuses the user name and password of the
local accounts (`403`, logged). The sessions already open stay valid until they expire.

```bash
SECREVIEW_OIDC_ENABLED=true
SECREVIEW_OIDC_ONLY=true
```

It applies only while OIDC works: with OIDC disabled, or with settings refused at their check,
the local accounts log in again, so that nobody is locked out. `SECREVIEW_OIDC_ONLY` is a
variable only, never changed in the interface: if the provider is unavailable, unset it and
restart the Controller server, then log in with a local account (its password can be set with
`security-review-controller user reset-password`).

## Sessions

- The session token is signed (HMAC-SHA256) with a key derived from `SECREVIEW_SECRET_KEY` (at
  least 32 characters), like the one of
  [local accounts](architecture/controller.md#login-and-sessions).
- It names the OIDC account, read again at every request: deleting the account or changing roles or
  mappings applies at once.
- Every Controller server replica must share the secret. Without it, a random one is drawn at each
  start and sessions end at restart.

On failure, the login page gives the cause (access denied at the provider, no permission, OIDC account
not created yet or deleted, user name taken by a local account or bound to another account,
missing user name, expired state, invalid token, unreachable provider); the detail is logged by
the Controller server, without code or token.
