# Rules and checklists in detail

This page holds the technical details of rules, checklists and standards: updates, import
semantics, validation, REST API and full default coverage. For daily use, see
[Rules](../review/rules.md), [Checklists](../review/checklists.md) and
[Development standards](../review/standards.md).

## How default content is updated

The default rules and checklists come from the `default_rules.toml` file of the package.

At every start of the server:

- the default rules added by a new version are added;
- the ones it fixed are updated, **unless an administrator edited them**;
- a default rule removed by the new version is deleted from the database, unless an
  administrator edited it: it is then kept as a custom rule.

If the database cannot be reached or was never initialized, the server applies the rules of the
file directly: the scan never runs without rules.

## Import semantics

- The import is **all or nothing**: if an entry is invalid, nothing is imported and the command
  lists the errors (exit code `2`).
- Without `--replace`, the import adds or replaces the entries by identifier, and adds the
  identifiers of `disabled_rules` to the rules already disabled.
- With `--replace`, the stored content is first **reset to the defaults**: custom rules and
  checklists deleted, edits undone, every rule enabled again. The database then matches the
  defaults plus the imported packs.
- `enable`, `disable` and `delete` refuse an unknown identifier without changing anything.
- The command does not follow symbolic links; a pack is limited to 256 KiB.

### Reserved prefixes

A **new** custom rule or checklist item cannot use the prefix of a default family (`PY`, `GEN`,
`API`, `DEP`...). These prefixes are reserved for the defaults of later versions, which are never
copied over an existing entry.

Use your own prefix, such as `ACME-001`. Reusing the identifier of a default entry stays allowed:
it edits that entry. The import, the CLI and the web interface refuse a reserved identifier with
the reason.

## Validation and reload

- A change (CLI, web interface) is picked up by every running server **within a few seconds**,
  without restart.
- A change made on the **Rules** page applies at once on the Controller server; the
  `reload_rules` tool applies it at once on the MCP server.
- A stored rule that no longer passes the validation is **ignored and reported** (`list_rules`
  tool, `load_errors` field).
- Patterns with nested quantifiers (`(a+)+`), longer than 500 characters or matching the empty
  string are refused.
- Lines longer than 2000 characters are truncated before analysis.
- `security-review-ci scan-codebase` applies the rules of the database of the Controller server.

## Packs through the REST API

| Method | Route | Role |
|---|---|---|
| `GET` | `/api/v1/packs/rules[?sections=rules\|checklist]` | `rules.read`: TOML pack (both sections by default) |
| `GET` | `/api/v1/packs/skill[?target=agents\|atx\|kiro\|claude]` | `rules.manage`: Agent Skill (zip) |
| `POST` | `/api/v1/packs/rules` | `rules.manage`: imports a pack |

The `POST` body is `{"name": "acme.toml", "content": "<TOML>"}`. An invalid pack gets `422` with
the errors.

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" -o rules.toml \
  "https://secreview.example.com/api/v1/packs/rules?sections=rules"
```

## Checklists through the REST API

| Method | Route | Role |
|---|---|---|
| `GET` | `/api/v1/checklists` | Lists the stored items (origin, edited or not) and the loading errors |
| `POST` | `/api/v1/checklists` | Creates an item: body `{"domain", "id", "title", "what_to_look_for", "cwe"}` |
| `PUT` | `/api/v1/checklists/{domain}/{id}` | Edits an item |
| `DELETE` | `/api/v1/checklists/{domain}/{id}` | Deletes a custom item |

`GET` needs the `rules.read` permission, the other routes `rules.manage`.

## Development standards

### Agent guidance settings

The **Agent guidance** panel of the **Standards** page uses the settings of the Controller server.
The agents get a slightly different text if the MCP server is started with another value of:

- `SECREVIEW_SCAN_CODE_MAX_LINES`;
- `SECREVIEW_AGENT_CI_CLIENT_ENABLED`;
- `SECREVIEW_REPORT_LANGUAGE`;
- `SECREVIEW_FIX_MIN_SEVERITY`.

The `AGENTS.md` file of a repository and the instructions of the host are not shown.

### REST API

| Method | Route | Required role |
|---|---|---|
| `GET` | `/api/v1/agent-guidance` | `standards.read` (instructions and prompts given to the agents) |
| `GET` | `/api/v1/standards` | `standards.read` (disabled standards included) |
| `GET` | `/api/v1/standards/{slug}` | `standards.read` |
| `POST` | `/api/v1/standards` | `standards.manage` (`409` if the identifier already exists) |
| `PUT` | `/api/v1/standards/{slug}` | `standards.manage` (the identifier does not change) |
| `DELETE` | `/api/v1/standards/{slug}` | `standards.manage` |
| `GET` | `/api/v1/packs/standards` | `standards.read`: TOML file of every standard |
| `POST` | `/api/v1/packs/standards` | `standards.manage`: imports such a file |

The import body is `{"name": "standards.toml", "content": "<TOML>"}`. It returns the identifiers
`created` and `updated`, or `422` with the errors if the file is invalid.

```bash
curl -X POST https://secreview.example.com/api/v1/standards \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"slug": "python", "title": "Python standards", "technologies": ["python", "fastapi"],
       "file_patterns": ["*.py", "pyproject.toml"], "content": "- PEP 8, ruff, typing."}'
```

## Full coverage of the default rules

### `GEN-*` (every language)

- Hard-coded credentials, private keys, cloud keys, tokens with a known format (GitHub, GitLab, Slack, Google, Stripe, npm), credentials in a URL, hard-coded JWT, obsolete SSL/TLS;
- secrets written to logs, plain HTTP, clear-text LDAP, FTP, AMQP, Redis, MQTT or Telnet URLs, TLS disabled in a connection setting (`sslmode=disable`, `useSSL=false`, Kafka `PLAINTEXT`);
- unverified certificate outside HTTP (`TLS_REQCERT never`, `trustServerCertificate=true`).

### `PY-*` (Python)

- `eval`/`exec`, deserialization (pickle, `torch.load`, `joblib`...), YAML, shell commands, formatted SQL, disabled TLS, weak crypto or ECB mode, non-cryptographic randomness, XXE (lxml), SSTI, hard-coded `SECRET_KEY`, `ALLOWED_HOSTS = ['*']`;
- disabled CSRF, `mark_safe`, cookies without `Secure`/`HttpOnly`, SSRF, passwords hashed with a fast hash (SHA-256...), non-constant-time secret comparison, temporary files, disabled JWT signature verification.

### `JV-*` (Java)

- Deserialization (including XStream, SnakeYAML), OS commands, concatenated SQL and LDAP, XXE, CSRF, CORS, weak crypto, "trust all" TLS, paths and redirects built from the request;
- SSRF from direct request URLs, JNDI lookup from request data, SpEL/EL, cookies, `Random`, `printStackTrace`.

### `NG-*` (Angular, JavaScript, TypeScript)

- Sanitizer bypass, `innerHTML` and other HTML sinks, prototype chain mutation, `eval`, `setTimeout` with a string, tokens in web storage, `postMessage('*')`, disabled XSRF, open redirects;
- on the Node.js side: shell commands, interpolated SQL, `$where`, file paths, open CORS, disabled TLS, `jwt.decode`, weak crypto.

### `TS-*` (TypeScript and JavaScript backend: Express, NestJS, Fastify, Prisma, TypeORM, Sequelize)

- Unsafe raw SQL (`$queryRawUnsafe`, interpolated `where`, `literal`), request object used as a NoSQL filter, request body bound to a model, `vm`/`vm2`, `unserialize`, hard-coded JWT or cookie secret;
- session cookie without `httpOnly`/`secure`, SSRF, `RegExp` built from the request, reflected response, `ValidationPipe` without whitelist, huge body limit, `trust proxy` set to `true`, dotfiles served, non-constant-time secret comparison;
- Helmet policy disabled, project directory served, `res.render` given the request.

### `GO-*` (Go)

- SQL built with `fmt.Sprintf`, `sh -c`, `InsecureSkipVerify`, MD5/SHA-1/DES/RC4, `math/rand`, `template.HTML` conversions, paths, SSRF and redirects from the request, server without timeouts, zip slip, `ParseUnverified` and `none` JWT;
- open CORS, cookies, `net/http/pprof`, obsolete TLS, world-writable modes, unbounded body read.

### `CS-*` (C#, ASP.NET Core, Razor, Blazor)

- Concatenated or interpolated SQL (ADO.NET, `FromSqlRaw`, Dapper), `BinaryFormatter` and `TypeNameHandling`, `cmd`/`powershell`, certificate validation disabled, weak crypto, `Random`, XXE, `Html.Raw`/`MarkupString`, antiforgery disabled, open CORS, developer exception page;
- weakened JWT validation, cookies, paths, redirects and SSRF from the request, LDAP filters, obsolete TLS, XSLT scripts, `AllowAnonymous`, proxies trusted from anywhere, no size limit;
- EF Core values in the logs, weak Identity passwords and no lockout.

### `RS-*` (Rust)

- SQL built with `format!`, `sh -c`, `danger_accept_invalid_certs`, `unsafe` blocks and memory-unsafe primitives (`transmute`, `from_raw_parts`), weak crypto, seeded or non-cryptographic RNG, paths from the request, permissive CORS;
- disabled JWT validation, cookies, HTML built with `format!` or `PreEscaped`, `bincode` without a limit, obsolete TLS.

### `PHP-*` (PHP)

- Shell commands and backticks with variables, `eval`, `unserialize` without `allowed_classes`, interpolated SQL, `include` from the request, `echo` of request data, `CURLOPT_SSL_VERIFYPEER` off, `md5`/`sha1` passwords, loose `==` on secrets;
- redirects, `extract($_POST)`, SSRF, `rand`/`uniqid` secrets.

### `RB-*` (Ruby, Rails)

- Interpolated commands and SQL (`where("... #{}")`), `eval`/`send`/`constantize` from `params`, `Marshal.load`/`YAML.unsafe_load`, `html_safe`/`raw`, `params.permit!`, CSRF skipped, `VERIFY_NONE`, redirects and files from `params`, MD5/SHA-1, validation regexes anchored with `^`/`$`;
- Rails: redirect to another host, `force_ssl` off, `config.hosts` cleared, template taken from the request, mounted administration engines, Action Cable origin check.

### `KT-*` (Kotlin, Android)

- `AndroidManifest.xml` and `network_security_config.xml`: debuggable, backups, clear-text traffic, user CAs trusted, commands and SQL built with string templates, WebView JavaScript bridge and file access, trust-all certificates or host names;
- ECB or weak ciphers, MD5/SHA-1, `Random` secrets, `MODE_WORLD_READABLE`, `ObjectInputStream`.

### `TF-*` (Terraform, with the `CFG-*` rules)

- Ingress from `::/0` or `*`, public access blocks off, public databases and IPs, encryption at rest off, `*` actions or principals, IMDSv1, TLS not enforced or obsolete;
- audit logging off.

### `CFG-*` (Docker, Compose, Kubernetes, servers)

- Privileged or root container, Docker socket, host namespaces, dangerous capabilities, privilege escalation, sensitive mounts, exposed database ports, secrets in `ENV`/`ARG`, remote `ADD`, default passwords, services without authentication;
- `*` or `cluster-admin` RBAC, public buckets, `*` CORS, directory listing, weak SSH, `curl | sh`, debug, WAF disabled;
- in detection-only mode or with broad exclusions (ModSecurity, Coraza, Ingress NGINX).

### `GL-*` (GitLab CI)

- Remote `include`, printed secrets, DinD without TLS, `allow_failure`, CI token on the command line, untrusted variables evaluated by a shell, `CI_DEBUG_TRACE`, public artifacts, `GIT_SSL_NO_VERIFY`.

### `JK-*` (Jenkinsfile)

- Injection in `sh`, unpinned shared library, `agent any`, disabled sandbox, credential interpolated in a Groovy string, internal `Jenkins.instance` API.

### `CI-*` (common CI/CD)

- Disabled TLS or signature verification, shell tracing, install without lockfile.

### `SP-*` (Spring)

- Exposed or unprotected Actuator, H2 console, disabled TLS, SQL logs, `permitAll`, entities bound to the request body, returned error details, password in the configuration, `web.ignoring()`, disabled security headers;
- `*` origin pattern, clear-text passwords, `/**` permitted, relaxed HTTP firewall, session fixation, `ddl-auto`, `th:utext`.

### `FA-*` (FastAPI, Starlette, Uvicorn)

- `*` CORS or `.*` regex, unverified JWT signature, `reload` mode, `TrustedHostMiddleware` with `*`, session key in the code, `forwarded_allow_ips="*"`, `debug=True`, `verify_exp` or `verify_aud` off, `extra="allow"`, exception text returned.

### `DJ-*` (Django, Django REST framework)

- `extra()` and formatted `RawSQL`, `fields = "__all__"`, HTTPS and HSTS off, open CORS, pickle sessions, `AllowAny`, clickjacking protection removed, fast password hashers;
- `|safe` and `autoescape off` (Jinja and Twig included).

### `FL-*` (Flask)

- `send_file` with a request value, development server on `0.0.0.0`, open Flask-CORS, CSRF off for a form, Werkzeug debugger.

### `RC-*` (React and front ends)

- `dangerouslySetInnerHTML` without a sanitizer, links taken from the URL, secrets in `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`... variables, unescaped serialized state, raw HTML in Markdown.

### `NX-*` (Next.js)

- Images from any host, SVG, Server Actions open to any origin, redirect to a parameter, published source maps, accounts linked by e-mail (Auth.js).

### `VU-*` (Vue, Nuxt)

- `v-html`, links bound to the route, navigation to a query parameter.

### `NS-*` (NestJS)

- Open CORS, GraphQL playground and introspection, `synchronize: true`, expired tokens accepted.

### `LV-*` (Laravel)

- `{!! !!}`, raw SQL with a variable, `$guarded = []`, `create($request->all())`, `APP_DEBUG`, CSRF exemptions, `APP_KEY` in a file, redirects, every proxy trusted.

### `SF-*` (Symfony)

- `|raw`, CSRF off, concatenated DQL, public `access_control` on `^/`, weak hashers, `allow_extra_fields`.

### `AI-*` (every language, AI agent instructions)

- Text hidden from a person but read by an AI agent: Unicode tags and supplementary variation selectors (`AI-001`), bidirectional controls of Trojan Source (`AI-002`), zero-width characters (`AI-003`);
- text addressed to the agent (override of its instructions, chat-template tokens such as `<|im_start|>`, `AI-004`) or asking to dismiss a finding (`AI-005`).
