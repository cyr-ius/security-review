# Rules

A rule is a pattern searched in your code by `scan_code` and `security-review-ci scan-codebase`.
It gives **leads**: the agent confirms them by reading the code. Your security team can add, edit,
enable or disable rules **without touching the code**.

Rules are stored in the database, so every server sharing it applies the same ones. Manage them
on the **Rules** page of the [web interface](../usage/index.md) or with
`security-review-controller rules`. The same packs carry the [checklists](checklists.md).
Technical details: [Rules and checklists in detail](../advanced/rules.md).

## Default rules

The server ships with default rules and checklists, copied into the database at first start.

- You can **edit** a default rule (pattern, severity, advice) or **disable** it, not delete it.
  `rules list` shows it as `modified` (`modified: true` in JSON).
- New versions add and fix default rules, but **never overwrite one you edited**.
- To go back to the defaults, use `rules import --replace`.

## `rules` command

| Command | Role |
|---|---|
| `rules list [--language L] [--custom] [--format text\|json]` | Lists rules with origin (`builtin`, `modified`, `custom`) and state (`enabled` / `disabled`) |
| `rules import PATH… [--replace]` | Imports TOML packs (files, or folders of `*.toml`, read in alphabetical order) |
| `rules export [-o FILE]` | Exports what differs from the defaults, as a pack you can import again |
| `rules skill [--target T] [-o FILE]` | Exports the review as an [Agent Skill](../advanced/agent-skill.md) for agents without MCP |
| `rules disable ID…` / `rules enable ID…` | Disables or enables default or custom rules |
| `rules delete ID…` | Deletes custom rules or custom checklist items |

```bash
security-review-controller rules disable PY-008            # too noisy default rule
security-review-controller rules export -o rules.toml      # backup or review
security-review-controller rules import --replace rules.toml
```

```bash
security-review-controller rules import examples/rules/company.toml   # import a pack
security-review-controller rules list --custom                        # check
```

- An import is **all or nothing**: one invalid entry and nothing is imported.
- A new rule needs your own prefix, such as `ACME-001`: default prefixes are
  [reserved](../advanced/rules.md#reserved-prefixes).
- With `--replace`, custom content is **deleted** before the import.

## Import and export in the web interface

The **Rules** and **Checklists** pages have two buttons:

| Button | Permission | What it does |
|---|---|---|
| **Export** | `rules.read` | Downloads what differs from the defaults, like `rules export` |
| **Import** | `rules.manage` | Imports a pack (256 KiB at most), all or nothing |

- The export is `security-review-rules.toml` (rules and disabled rules) from **Rules**, and
  `security-review-checklists.toml` (items) from **Checklists**.
- The import works on either page. It adds or replaces entries by identifier and keeps the
  others. The message gives the number imported, or the errors.
- To reset to the defaults, use `rules import --replace` in the CLI.
- **Agent Skill** (`rules.manage`, **Rules** page) downloads an
  [Agent Skill](../advanced/agent-skill.md) for agents without MCP.

[Same operations with the REST API](../advanced/rules.md#packs-through-the-rest-api).

## Pack format

A TOML pack is the exchange format of `rules import` and `rules export`:

```toml
disabled_rules = ["PY-008"]                  # disabled rules (default or custom)

[[rules]]
id = "ACME-001"                              # unique identifier, e.g. ACME-001 (50 characters max.)
title = "Direct JDBC connection"
severity = "medium"                          # critical | high | medium | low | info
cwe = "CWE-400"                              # optional
languages = ["java"]                         # or ["*"]
pattern = '''DriverManager\.getConnection\s*\('''
advice = "Use the managed DataSource."
ignore_case = true                           # optional (true by default)

[[checklist]]
domain = "company"                           # "company" and "*" are added to EVERY review prompt
id = "ACME-CL-01"
title = "Tenant isolation"
what_to_look_for = "Every query is filtered by the tenant of the token."
cwe = "CWE-639"
```

A full example is provided in `examples/rules/company.toml`.

## Behavior

- An `id` equal to a default rule **edits** it: it shows as `modified` and new versions no longer
  update it.
- A change reaches the running servers within a few seconds, without restart.
- An invalid rule is ignored and reported. [Validation](../advanced/rules.md#validation-and-reload).

!!! warning "Trusted content"
    Internal rules are **trusted** content: only the operators who have access to the database
    (CLI) and the `admin` role of the web interface can change them. Version the packs in a
    reviewed repository and deploy them with `rules import --replace`.

## Default rules by platform

Summary by family. The full list of what each family detects is in
[Full coverage](../advanced/rules.md#full-coverage-of-the-default-rules).

| Family | Technology | Main coverage |
|---|---|---|
| `GEN-*` | Every language | Hard-coded secrets and tokens, clear-text protocols, disabled TLS |
| `PY-*` | Python | Injections, deserialization, weak crypto, disabled TLS, SSRF, web settings |
| `JV-*` | Java | Deserialization, injections, XXE, weak crypto, TLS, SSRF |
| `NG-*` | Angular, JavaScript, TypeScript | HTML sinks, sanitizer bypass, token storage, redirects, Node.js risks |
| `TS-*` | TypeScript and JavaScript back end | Raw SQL and NoSQL, secrets, cookies, SSRF, framework settings |
| `GO-*` | Go | Injections, TLS, weak crypto, SSRF, server settings |
| `CS-*` | C#, ASP.NET Core, Razor, Blazor | SQL, deserialization, TLS, XSS, JWT, ASP.NET settings |
| `RS-*` | Rust | SQL and commands, TLS, `unsafe`, weak crypto, paths |
| `PHP-*` | PHP | Commands, `eval`, deserialization, SQL, XSS, weak passwords |
| `RB-*` | Ruby, Rails | Commands and SQL, deserialization, XSS, CSRF, Rails settings |
| `KT-*` | Kotlin, Android | Android manifest, injections, WebView, TLS, weak crypto |
| `TF-*` | Terraform, with `CFG-*` | Network exposure, public resources, encryption, IAM, audit logs |
| `CFG-*` | Docker, Compose, Kubernetes, servers | Privileged containers, exposed ports, secrets, weak server settings, WAF |
| `GL-*` | GitLab CI | Remote includes, printed secrets, unsafe variables, public artifacts |
| `JK-*` | Jenkinsfile | Injection in `sh`, unpinned libraries, disabled sandbox |
| `CI-*` | Common CI/CD | Disabled verification, shell tracing, install without lockfile |
| `SP-*` | Spring | Actuator, security configuration, TLS, error details |
| `FA-*` | FastAPI, Starlette, Uvicorn | CORS, JWT verification, debug and reload modes |
| `DJ-*` | Django, Django REST framework | Raw SQL, HTTPS settings, CORS, permissions, template escaping |
| `FL-*` | Flask | File sending, development server, CORS, CSRF, debugger |
| `RC-*` | React and front ends | Unsanitized HTML, links from the URL, public secrets |
| `NX-*` | Next.js | Images, Server Actions, redirects, source maps, Auth.js |
| `VU-*` | Vue, Nuxt | `v-html`, links and navigation from the URL |
| `NS-*` | NestJS | CORS, GraphQL, `synchronize`, expired tokens |
| `LV-*` | Laravel | Blade, raw SQL, mass assignment, debug, proxies |
| `SF-*` | Symfony | `\|raw`, CSRF, DQL, access control, hashers |
| `AI-*` | AI agent instructions | Hidden text and instructions aimed at an AI agent |

`scan_code` accepts these languages:

- `python`, `java`, `typescript`, `javascript`, `angular`, `go`, `csharp`, `rust`;
- `config`, `yaml`, `docker`, `gitlab-ci`, `jenkins`;
- `agent-instructions`: files that steer an AI agent (`AGENTS.md`, `CLAUDE.md`,
  `.cursorrules`...), only the rules of every language apply.

Aliases: `golang`, `c#`, `cs`, `dotnet`, `rs`, `jenkinsfile`, `groovy`, `gitlab`, `yml`...

## Suppressing a false positive

Add a comment on the line concerned:

```python
subprocess.run(cmd, shell=True)  # secreview:ignore PY-004 fixed command, no user input
```

Without an identifier, every rule of the line is ignored.

Suppressions are **not hidden**: `scan_code` returns them in `suppressed`, and the prompts ask
the agent to report any unjustified suppression (a merge request author could otherwise hide a
vulnerability).

### Effect on a finding already recorded

The comment **does not close** a finding a previous scan recorded: it stays open, and in the gate of
the project, until a person decides. When a saved scan (`scan-codebase --save`) reads the comment,
the Controller server **proposes** the **False positive** status with your reason, signed
`secreview:ignore`. A person then applies or rejects it in the
[**Proposals** view](../usage/triage.md).

- Write a real reason, of at least 10 characters. Without one, or with the `(justify)` text the
  editors insert, nothing is proposed.
- A rejected proposal does not come back with the same reason; a new reason makes a new proposal.
- When the rule still matches another line of the file, nothing is proposed: the new report
  replaces the previous findings of this rule in the file.
- The comment only applies to the internal rules (`PY-*`, `CFG-*`...), not to the
  [OpenGrep](analysis/opengrep.md) results.
