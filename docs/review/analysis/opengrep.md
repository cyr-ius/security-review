# OpenGrep engine

OpenGrep is an optional second analysis engine, run by the Controller server. It follows a value
through the code, so it finds flaws that a line-by-line rule misses, such as an injection passing
through several functions.

It runs during a whole-codebase scan (`security-review-ci scan-codebase`). The built-in scanner
stays enabled and unchanged. Findings of both engines go into the same report and SARIF export;
OpenGrep rule ids start with `OPENGREP:` (`OPENGREP:secreview.python.taint-sql`).

Internals, memory, concurrency, tuning and API: [OpenGrep in detail](../../advanced/opengrep.md).

## What the static analysis covers

- **Languages**: Java, Kotlin, Python, JavaScript/TypeScript, C#, Go, Rust, PHP and Ruby.
- **Rules**: 297, 165 of them taint rules, which follow a value to a dangerous call
  ([default rules](#default-rules)).
- **Data flow**: from one function to another within a file and, in a codebase scan, from one file
  to another ([cross-file analysis](#cross-file-analysis)).
- **Effectiveness**: [measured on the OWASP Benchmark](../../reference/detection-benchmark.md).

!!! warning "Its limits"
    - It builds no full model of the program (complete call graph, dependency injection,
      reflection).
    - It does not see business logic or a missing check: that remains the work of the AI review and
      of a human reviewer.
    - Without OpenGrep, the pattern scan only produces **leads**, with false positives.
    - The dependencies have their own [analysis](dependencies.md), which is not a full SCA.

    All the limits: [Security and limits](../../reference/security.md#known-limits).

## Enabling OpenGrep

OpenGrep is **disabled by default**, to keep the memory of the Controller server low.

### Docker image

The [Docker image](../../advanced/deployment/docker.md#published-images) ships OpenGrep. Set this
variable on the Controller server, and on the
[scan engines](../../advanced/architecture/scan-engine.md) if you use some:

```bash
SECREVIEW_OPENGREP_ENABLED=true
```

### PyPI package

1. Install OpenGrep yourself.
2. Set `SECREVIEW_OPENGREP_ENABLED=true`.
3. If it is not in `/usr/local/bin`, give its path in `SECREVIEW_OPENGREP_BINARY`.

## Configuration

Once enabled, OpenGrep runs when at least one rule is installed. The
[default rules](#default-rules) are installed at each start.

The variables you are most likely to change, on the Controller server:

| Variable | Default | Effect |
|---|---|---|
| `SECREVIEW_OPENGREP_ENABLED` | `false` | Turns OpenGrep on |
| `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` | `600` | Maximum duration of one scan |
| `SECREVIEW_OPENGREP_MAX_MEMORY_MB` | `2048` | Memory of one scan, in MiB |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` | `1` | Scans running at the same time |

All the variables are listed in
[tuning variables](../../advanced/opengrep.md#tuning-variables).

## Fragment scans (`scan_code`)

By default, `scan_code` only applies the rules of the MCP server: OpenGrep does not run.

To add OpenGrep, delegate these scans to the Controller server. The fragment is then sent to it,
scanned with its rules and OpenGrep, and nothing is stored.

An administrator turns the delegation on in either way:

- in the web interface, on the **Activity** page: switch **The MCP server delegates code analysis
  to the Controller server** (section **Delegation of code scans**);
- or with `SECREVIEW_SCANCODE_DELEGATED` on the Controller server, which locks the switch.

The same switch is required by
[`scan_codebase`](scan-codebase.md#scan-started-by-the-agent-scan_codebase). If the Controller
server does not answer, `scan_code` falls back to the local rules and says why. See
[delegation in detail](../../advanced/opengrep.md#delegation-of-fragment-scans).

## Cross-file analysis

A codebase scan follows a value from one file to another: a parameter read in a route, passed to a
service, then used in a query. The finding is reported on the dangerous call.

It is **enabled by default**. It does not apply to a single fragment (`scan_code`, or a file saved
in the IDE). A [scan of a change](scan-codebase.md#scan-of-a-change-scan_changes-scan_diff) uses it.

To include your own taint rules, add this option:

```yaml
    mode: taint
    options:
      taint_interfile: true
```

It costs time and memory. On a large project, raise `SECREVIEW_OPENGREP_MAX_MEMORY_MB` and
`SECREVIEW_OPENGREP_TIMEOUT_SECONDS`, or set `SECREVIEW_OPENGREP_INTERFILE=false`. Measures and
fallbacks: [cross-file analysis in detail](../../advanced/opengrep.md#cross-file-analysis).

## Default rules

Security Review ships 297 OpenGrep rules written for the project (Apache-2.0). They complement the
[built-in rules](../rules.md) with three kinds of checks:

- **data flow**: user input that reaches a dangerous call (SQL, command, file path, outgoing
  URL...);
- **structure**: a missing option (Dockerfile without `USER`) or a risky combination (CORS with
  any origin and credentials);
- **error handling**: a security check that answers yes on error, or error details sent to the
  client.

A value read back from the database, a file or a cache is not followed. See
[what the rules follow](../../advanced/opengrep.md#what-the-default-rules-follow).

| Language (directory) | Rules |
|---|---|
| Python (`python`) | 42 |
| Java, Spring (`java`) | 43 |
| JavaScript, TypeScript, Angular (`javascript`) | 35 |
| Go (`go`) | 26 |
| C#, ASP.NET Core (`csharp`) | 34 |
| PHP: plain PHP, Laravel, Symfony (`php`) | 25 |
| Ruby, Rails (`ruby`) | 21 |
| Kotlin: Spring, Ktor, Android (`kotlin`) | 26 |
| Rust (`rust`) | 16 |
| TypeScript: NestJS, Prisma, TypeORM (`typescript`) | 5 |
| Dockerfile (`dockerfile`) | 6 |
| GitHub Actions (`github-actions`) | 12 |
| Kubernetes (`kubernetes`) | 3 |
| Terraform (`terraform`) | 3 |

The checks of each language are listed in
[default rules by language](../../advanced/opengrep.md#default-rules-by-language).

### Updating and reinstalling

At each start, the Controller server adds the new default rules and updates those you left
unchanged. A rule you edited or deleted is left alone.

To install them on demand:

```bash
security-review-controller opengrep list                          # bundled rules by language
security-review-controller opengrep install                       # every language
security-review-controller opengrep install --language python --language javascript
security-review-controller opengrep install --overwrite           # after an upgrade
```

An existing rule is kept, unless you add `--overwrite`. The command prints the installed, replaced
and skipped ids (JSON). In a container, run it in the Controller server:
`docker compose exec controller security-review-controller opengrep install`.

!!! note "Upgrading from a version that kept the rules in files"
    The rule files are imported into the database once, at the first start. See
    [upgrading from rule files](../../advanced/opengrep.md#upgrading-from-rule-files).

## Managing rules from the web interface

Open the **OpenGrep rules** tab of the **Rules** page (`/ui/rules/opengrep`).

| Permission | What you can do |
|---|---|
| `rules.read` | Read the YAML rules |
| `rules.manage` | Create, edit, validate and delete rules |

The table shows the identifier, message, CWE, language, severity and date of the last change. You
can search, filter by language and severity, and sort.

The severity comes from the rule: `ERROR` gives **High**, `WARNING` **Medium**, `INFO` **Low**.

The pencil (the eye with `rules.read` only) opens the rule, with **Validate**, **Save rule** and
**Delete rule**.

Each rule holds exactly one OpenGrep rule, whose YAML id matches the identifier. Rules are never
downloaded from a remote source. Creating or editing one needs the OpenGrep executable on the
Controller server (see [validation](../../advanced/opengrep.md#rule-storage-and-validation)).

## Rules proposed by agents

When a confirmed issue follows a pattern the scan missed, the agent can propose a rule
(`propose_opengrep_rule`, see [tools](../../reference/prompts-tools.md#tools)), with its reason and
test code.

**The rule is not installed**: it waits for a person.

1. Open the **OpenGrep rules** tab. Pending proposals are at the top, and their number is shown
   next to **Rules** in the menu.
2. Click **Review**: you see the project, author, reason, test result and test code.
3. Correct the YAML if needed (not its identifier) and validate it.
4. Choose **Approve and install**, or **Reject** with an optional reason.

This needs `rules.manage` and a person logged in to the web interface. An agent cannot approve its
own rule. Refusal cases: [what is refused](../../advanced/opengrep.md#rules-proposed-by-agents).

### Test of a proposed rule

Before storing the proposal, the Controller server runs the rule on its test code. A
`ruleid: <id>` or `ok: <id>` comment applies to the next line:

```python
# ruleid: acme.python.unsafe-template
render_template_string(request.args.get("t"))
# ok: acme.python.unsafe-template
render_template("page.html")
```

| Result | Effect |
|---|---|
| Passed | Every `ruleid:` line matches and no `ok:` line does. Shown as **Passed** |
| Failed | **Proposal refused**: the agent corrects the rule and proposes it again |
| Not tested | The test could not run. Stored as **Not tested**, with the reason |

A passed test does not approve the rule: a person still decides. See
[how the test runs](../../advanced/opengrep.md#test-of-a-proposed-rule).

## Operational security

- Run the Controller server as the unprivileged `secreview` user, with CPU, memory and process
  limits on its container.
- Only administrators should change rules: treat a change as security-sensitive.
- A `503` answer means OpenGrep is busy or unavailable: retry later.
- If rules are installed but OpenGrep is missing or fails, the code scan **fails**. It never
  reports a success with the built-in rules alone.

!!! warning "A successful scan may be incomplete"
    When OpenGrep runs out of memory or time, it gives up some rules. The scan succeeds and says
    so: warning of `security-review-ci`, `incomplete_rules` in the answer and the report. A policy
    can [block the gate](../policies.md#incomplete-code-scans). See
    [very large projects](../../advanced/architecture/scan-engine.md#how-long-a-scan-takes-and-how-much-memory).
