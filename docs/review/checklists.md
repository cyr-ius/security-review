# Checklists

A checklist lists the points that the agent checks **by hand**, one by one, during a review.
It covers what a [rule](rules.md) cannot see: business logic, access rights, flows across
files. Each item says what to look for, for example "every query is filtered by the tenant of
the token".

Like the rules, the checklists are stored in the **database**: every instance of the server
sharing the database uses the same items, and your security teams add or edit them **without
touching the code**.

## Domains

A checklist covers a **domain**. The server ships with default items, copied into the database
at first start, for these domains:

| Domain | Examples of points |
|---|---|
| `*` | Points that apply to every language: information disclosure through output, logs, errors or API responses; secrets kept out of logs (tokens, passwords, URLs with credentials) and masked before storage and in returned excerpts; checks that fail closed; tenant isolation; audit trail of sensitive actions; exceptional conditions (rollback, release of resources, unhandled or swallowed errors, unexpected values) |
| `python`, `java`, `go`, `csharp`, `rust`, `php`, `ruby`, `kotlin` | Language and framework pitfalls |
| `terraform` | Network exposure, IAM, storage encryption, secrets in variables and state, audit logging, modules and providers, provisioners, recovery, plan and apply in the pipeline |
| `angular`, `node` | Front end, and TypeScript and JavaScript back end |
| `django`, `flask`, `fastapi`, `spring`, `react`, `nextjs`, `vue`, `express`, `nestjs`, `aspnet`, `laravel`, `symfony`, `rails` | What the framework adds to its language: see [Frameworks](#frameworks) |
| `api` | Validation of OAuth/OIDC tokens, webhooks, sensitive business flows, HTTP desync, CRLF injection, file upload, WebSocket and server-sent events, GraphQL, gRPC, message queues |
| `auth` | Password reset, e-mail change, MFA and its bypasses, account enumeration, session revocation, SSO account linking, privilege escalation, service accounts |
| `llm` | Direct and indirect prompt injection, unchecked model output, excessive rights of tools and agents, MCP servers, RAG isolation, data sent to the provider, cost limits, model provenance |
| `privacy` | Personal data: minimization, retention and deletion, export and erasure requests, consent and trackers, sharing with third parties, logs and URLs, sensitive data, test data |
| `internet-exposed` | Application reached from the Internet: direct access to the origin, brute force, costly requests, administration and documentation routes, TLS at the edge, browser protections, forgotten entry points, detection of the attacks |
| `config` | Kubernetes hardening, RBAC, proxy headers, WAF, encrypted connections to back-end services (LDAPS...), instructions for AI assistants |
| `cicd` | Secrets and script injection in pipelines, runner isolation, security gates |
| `dependencies` | Known vulnerable versions, lockfile integrity, dependency confusion, install-time code |

`get_review_checklist` and the **Checklists** page of the web interface show them in full.

You can create any other domain (lowercase letters, digits, `-` and `_`, 31 characters at most).
Two domains are special and added to **every** review prompt, whatever the language:

- `*` holds the points that apply to every language (like a rule with `languages = ["*"]`);
- `company` holds the requirements of your organization.

### Frameworks

The checklist of a framework **completes** the one of its language: it only holds the traps of the
framework itself, those that a review of the language alone misses.

| Domain | Language | Examples of points |
|---|---|---|
| `django` | Python | Lookups chosen by the client (`filter(**request.GET)`), `get_queryset` not filtered, order of the mixins, Django REST framework permissions that never run |
| `flask` | Python | `login_required` above `@app.route`, readable client-side session, no CSRF protection by default, Werkzeug debugger |
| `fastapi` | Python | Router or `mount()` without the security dependency, `response_model`, `OAuth2PasswordBearer` taken for a verification, blocking calls |
| `spring` | Java, Kotlin | Order of the matchers, `@PreAuthorize` that does not run, published repositories, SpEL, audience of the tokens |
| `react` | TypeScript, JavaScript | Spread props, `javascript:` URLs, secrets in public variables, state written in the page |
| `nextjs` | TypeScript, JavaScript | Server Actions without a check, authorization in the middleware only, data sent to client components, shared cache |
| `vue` (and Nuxt) | TypeScript, JavaScript | `v-html`, templates built from data, `server/api` routes, `runtimeConfig.public`, state shared between requests |
| `express` | TypeScript, JavaScript | Order of the middlewares, comparison of paths, type of the parameters, rejected promises, `res.render` options |
| `nestjs` | TypeScript, JavaScript | Guards out of reach, DTO never validated, `@Exclude` without effect, state kept in a provider |
| `aspnet` | C# | Order of the pipeline, `FallbackPolicy`, antiforgery of the minimal APIs, Blazor, Data Protection keys, Identity |
| `laravel` | PHP | Route model binding without a policy, `$guarded`, Blade, Livewire properties, `APP_KEY`, signed links |
| `symfony` | PHP | First match of `access_control`, voters, `#[MapRequestPayload]`, Twig, profiler and `APP_SECRET` |
| `rails` | Ruby | Scope of the queries, `permit`, `render` and `redirect_to`, Active Storage, Action Cable, Devise |

`react` and `nextjs` are both used for a Next.js project.

## Checklists in review prompts

| Prompt | Embedded checklists |
|---|---|
| `security-review` | The checklists of `language` (`python`, `java`, `go`, `csharp`, `rust`, `php`, `ruby`, `kotlin` with `java`, `terraform` with `config`, `angular` and `node` for `typescript` and `javascript`, `config` for `docker`, `yaml` and `config`, plus `cicd` for `gitlab-ci`, `jenkins` and the files that look like a pipeline), then `api`, plus `dependencies` when the code names a dependency file |
| `codebase-review` | The checklists of `languages`, then `api`, `config` and `cicd` |
| `dependency-review` | `dependencies` |

The [framework checklists](#frameworks) are added when the caller names the framework
(`language` or `languages`: `python, django`), and in `security-review` when the code given imports
it. Otherwise the prompt names those of the server, and `get_review_checklist` on a language names
the ones of its frameworks: the agent fetches those the code uses.

A dependency file is a manifest, lockfile or SBOM supported by `scan_dependencies`
(`pyproject.toml`, `uv.lock`, `package-lock.json`, `pom.xml`...), named in the code or diff, for
example in a `+++ b/web/package-lock.json` header.

The `*` and `company` checklists are added to every prompt. The other domains, internal ones included, are
named at the end of the checklists: the agent fetches with `get_review_checklist` those that
apply to the code it reviews. For `auth`, `internet-exposed`, `llm` and `privacy`, which no language selects, the prompt says when to
fetch them: `auth` when the code handles sign-in, accounts, sessions, roles or service accounts, `internet-exposed` when the
[identity card](../usage/projects.md#identity-card) of the project says so, `llm` when it calls
a language model or handles agents, RAG or MCP, `privacy` when it handles personal data. Without a prompt, the agent calls `list_checklists` then
`get_review_checklist` itself (see [How a review works](index.md#how-the-system-picks-the-checklists)).
Hosts that read skills over MCP also find each checklist as an
[Agent Skill](../reference/prompts-tools.md#agent-skills) (`skill://secreview/<domain>-checklist/SKILL.md`).

The agent then declares the outcome of each item it walked through in `save_security_report`;
an item of a domain it used but did not report is stored as `not_covered`
([review coverage](../reference/prompts-tools.md#review-coverage)).

## Creating a checklist item

An item has these fields:

| Field | Content |
|---|---|
| `domain` | Domain of the item (`*`, `company`, `python`, or a new domain) |
| `id` | Unique identifier, in capitals with at least one dash, for example `ACME-CL-01` (50 characters at most). The agents cite it in their reports: never reuse it for another point. It must be unique across all domains, and a new item cannot use the prefix of a default family (`PY`, `GEN`, `API`...: [reserved](rules.md#rules-command)) |
| `title` | Short name of the point (300 characters at most) |
| `what_to_look_for` | What the agent must check (5000 characters at most) |
| `cwe` | Optional, for example `CWE-639` |

### From the web interface

The **Checklists** page (`rules.read` permission) lists every item, with search, sort and
filters by domain and origin. Users with `rules.manage` create, edit or delete the custom items. A default
item can be edited, but not deleted; an edited default item is no longer updated by new
versions of the server. Every change is applied at once and included in the review prompts.

### With a TOML pack

The `[[checklist]]` entries of a [TOML pack](rules.md#pack-format) add or replace items by
identifier:

```toml
[[checklist]]
domain = "company"                           # "company" and "*" are added to EVERY review prompt
id = "ACME-CL-01"
title = "Tenant isolation"
what_to_look_for = "Every query is filtered by the tenant of the token."
cwe = "CWE-639"
```

```bash
security-review-controller rules import examples/rules/company.toml   # import a pack
security-review-controller rules delete ACME-CL-01                    # delete a custom item
```

The pack is imported with `security-review-controller rules import` or with the **Import** button
of the **Checklists** page, which also exports the custom or edited items
(`security-review-checklists.toml`); see
[import and export](rules.md#import-and-export-in-the-web-interface).

### With the REST API

| Method | Route | Role |
|---|---|---|
| `GET` | `/api/v1/checklists` | Lists the stored items (origin, edited or not) and the loading errors |
| `POST` | `/api/v1/checklists` | Creates an item: body `{"domain", "id", "title", "what_to_look_for", "cwe"}` |
| `PUT` | `/api/v1/checklists/{domain}/{id}` | Edits an item |
| `DELETE` | `/api/v1/checklists/{domain}/{id}` | Deletes a custom item |

`GET` needs the `rules.read` permission, the other routes `rules.manage`.

!!! warning "Trusted content"
    The text of the items is read by the agents during every review: like the rules, it is
    **trusted** content that only administrators change. Version your packs in a reviewed
    repository.
