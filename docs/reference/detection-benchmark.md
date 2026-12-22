# Detection benchmark

How well the scan detects vulnerabilities, measured on the
[OWASP Benchmark](https://owasp.org/www-project-benchmark/), and what this measure does not tell.
It covers a whole-codebase scan on the Controller server with the
[OpenGrep engine](../review/analysis/opengrep.md) enabled (`SECREVIEW_OPENGREP_ENABLED=true`), where both engines
run: the built-in pattern rules and the default OpenGrep rules.

## What the scan is

| Engine | Analysis | Role |
|---|---|---|
| [Built-in rules](../review/rules.md) (always enabled) | Line-by-line patterns (regular expressions) | Leads: weak algorithms, risky calls, secrets, configuration. Broad, with false positives |
| [OpenGrep rules](../review/analysis/opengrep.md#default-rules) (`SECREVIEW_OPENGREP_ENABLED=true`) | Syntax tree, and data flow for the taint rules (165 today, 77 when the scores below were measured) | Static analysis (SAST): a value read from the request is followed to a dangerous call, a sanitizer on the way stops it |

The taint analysis follows a value **within a file**: through variables, string building, lists
and dictionaries, and through the functions of the file (`--taint-intrafile`,
`SECREVIEW_OPENGREP_TAINT_INTRAFILE`). The
[cross-file analysis](../review/analysis/opengrep.md#cross-file-analysis), enabled by default,
also follows it from one file to another (controller, then service, then data access layer): it is
measured [separately](#cross-file-analysis), the scores below are measured without it. The AI
review, guided by the [checklists](../review/checklists.md), and a human reviewer cover the flows
the scan misses, the business logic and the missing checks (authorization, for example).

## Results

Score of the OWASP Benchmark: **true positive rate (TPR) minus false positive rate (FPR)**, per
category, then averaged over the categories. A tool that flags everything, or nothing, scores 0 %.

| Benchmark | Test cases | Built-in rules | OpenGrep rules | Both engines |
|---|---|---|---|---|
| Java 1.2 | 2,740 | 23 % | 59 % | **67 %** (TPR 85 %, FPR 19 %) |
| Python 0.1 | 1,230 | 16 % | 31 % | **45 %** (TPR 77 %, FPR 31 %) |

Measured on 2026-11-12 with OpenGrep 1.31.0 and `--taint-intrafile`, and the rules of commit
`0a0614b1` (147 OpenGrep rules, built-in rules of `default_rules.toml`). Without
`--taint-intrafile`, Java scores 51 % (TPR 84 %, FPR 34 %): following the value into the helper
methods of a test case shows when they return a constant. Python is unchanged.

### With the AI review (estimate)

The scan produces leads that the [AI review](../review/index.md) confirms or dismisses by
reading the code. To estimate the score of this whole chain, 394 flagged test cases (209 Java,
185 Python) were sampled at random and triaged blind by an AI agent (Claude Sonnet), which saw
only the code of the test file and the alerts, never the expected result:

| Benchmark | Real alerts kept | False alerts dismissed | Estimated score (95 % range) |
|---|---|---|---|
| Java 1.2 | 89 / 89 | 119 / 120 | **85 %** (81 to 85 %) |
| Python 0.1 | 78 / 79 | 93 / 106 | **72 %** (65 to 74 %) |

The rates measured on the sample are applied to the true and false positive rates of the
whole benchmark; the range comes from the 95 % confidence intervals of these rates. The review
cannot raise the detection: the estimated score stays below the true positive rate of the rules.

This is an estimate, not a measure of the benchmark:

- the sample is limited (120 safe Java cases, 106 safe Python cases), and part of the Java cases
  were triaged on the alerts of the rules before `--taint-intrafile`;
- the agent sometimes kept an alert without a specific reason: these errors keep false alerts,
  so they lower the estimate rather than raise it;
- the agent saw one file at a time and was told that helpers do what their name says, where a
  real review explores the repository;
- the OWASP Benchmark is public: the model may know its idioms, which can flatter the triage;
- the score depends on the model of the host that runs the review.

### Java, per category (both engines)

| Category | CWE | TPR | FPR | Score |
|---|---|---|---|---|
| Command injection | 78 | 63 % | 35 % | 27 % |
| Weak cipher | 327 | 75 % | 0 % | 75 % |
| Weak hash | 328 | 69 % | 0 % | 69 % |
| LDAP injection | 90 | 89 % | 22 % | 67 % |
| Path traversal | 22 | 82 % | 31 % | 51 % |
| Insecure cookie | 614 | 100 % | 0 % | 100 % |
| SQL injection | 89 | 94 % | 26 % | 68 % |
| Trust boundary violation | 501 | 87 % | 47 % | 40 % |
| Weak random | 330 | 100 % | 0 % | 100 % |
| XPath injection | 643 | 93 % | 15 % | 78 % |
| Cross-site scripting | 79 | 89 % | 32 % | 57 % |

### Python, per category (both engines)

| Category | CWE | TPR | FPR | Score |
|---|---|---|---|---|
| Command injection | 78 | 54 % | 100 % | -46 % |
| Code injection | 94 | 100 % | 100 % | 0 % |
| Deserialization | 502 | 100 % | 33 % | 67 % |
| Weak hash | 328 | 100 % | 0 % | 100 % |
| LDAP injection | 90 | 50 % | 0 % | 50 % |
| Path traversal | 22 | 65 % | 43 % | 22 % |
| Open redirect | 601 | 77 % | 43 % | 34 % |
| Insecure cookie | 614 | 100 % | 0 % | 100 % |
| SQL injection | 89 | 60 % | 0 % | 60 % |
| Trust boundary violation | 501 | 50 % | 26 % | 24 % |
| Weak random | 330 | 100 % | 0 % | 100 % |
| XPath injection | 643 | 63 % | 31 % | 32 % |
| Cross-site scripting | 79 | 58 % | 29 % | 29 % |
| XML external entities | 611 | 100 % | 35 % | 65 % |

## Reading the results

- **Most remaining false positives come from conditions and containers.** A test case is safe
  when the value is dropped or replaced along the way (a branch that is never taken, a list
  element that is not the one read back, a value replaced in a dictionary). OpenGrep does not
  evaluate conditions and does not tell the keys of a container apart: such a case is flagged,
  and left to the review. Helper methods that return a constant are no longer flagged, since the
  analysis follows the functions of the file.
- **The two engines complement each other.** The strict OpenGrep rules flag a weak hash or a
  weak random value only for a named secret (password, token, key); the broad built-in rules flag
  every use, which is what the benchmark expects. The gate does not block these medium leads at
  its default threshold.
- **Code injection and command injection in Python** score low. The built-in rules flag every
  `eval` or `exec`, whatever the origin of the value. The command category has only 7 safe cases,
  all flagged because the value is dropped along the way: each false positive weighs heavily.
- **The benchmark is synthetic.** Its test cases are small servlets or Flask routes, each with
  one flow. A score does not predict the results on a real application. The rules are written to
  be generic: no change targets an idiom of the benchmark.

## Precision on real code

Each change to the default rules is also checked on open-source projects that are not tests:
a new alert there must be a real issue, otherwise the rule is corrected. The corpus covers
WebGoat, Spring PetClinic, Django, Flask, Express, OWASP Juice Shop, eShopOnWeb, Gitea and a
Rust (Axum, SQLx) application, plus non-web Python projects (httpie, black, pip, uvicorn), on
which command line arguments and the environment are not sources.

### PHP, Ruby, Kotlin, Android and Terraform

These families have no OWASP Benchmark: each one is measured on a deliberately vulnerable
application (what is detected) and on a maintained real application (what is noise), with the
built-in rules (the families of the language, plus `CFG-*` for Terraform).

| Language | Vulnerable application | Alerts | Real application | Alerts |
|---|---|---|---|---|
| PHP | DVWA | 41 | BookStack (Laravel) | 0 `PHP-*` |
| Ruby, Rails | RailsGoat | 18 | Lobsters | 18 |
| Kotlin, Android | AndroGoat | 14 | Now in Android | 2 (`allowBackup`) |
| Terraform | TerraGoat | 29 | terraform-aws-eks | 6 |

Measured on 2026-11-21 with the rules of the commit that adds them. The first run found false
positives on the real applications, now corrected and covered by a test: MySQL identifiers in
backticks read as shell commands (`PHP-001`, `RB-001`), `raw` on a fixed string (`RB-005`), a
string hash key read as a SQL fragment (`RB-002`), and a comment ending in `from IRSA` read as a
Dockerfile `FROM` (`CFG-003`). The remaining alerts on the real applications are leads to check:
`raw` with an interpolated user name, a command run through a shell, `0.0.0.0/0` in an egress rule
(`CFG-004` does not tell ingress from egress), backups allowed.

A line-by-line rule does not follow a value. The OpenGrep taint rules of PHP and Ruby do, within a
file:

| Application | OpenGrep alerts | Detail |
|---|---|---|
| DVWA | 38 | Command 9, SQL 8, XSS 6, redirect 3, `eval` 2, path 10 |
| BookStack | 3 | A redirect guarded by a same-origin check, two `unlink` |
| RailsGoat | 9 | Every known flow: SQL, `Marshal.load`, `constantize`, `send_file`, redirects, `html_safe` |
| Lobsters | 2 | A duration interpolated into SQL, a `send_file` |

The first run on the real applications found false positives, corrected and covered by a test: a
Laravel `$request->query()` read as a database query, `php://input` read as a path, redirects to a
URL built by the application (`$page->getUrl()`, `redirect_to @post`, `user_path(params[:id])`,
a relative path), Active Record `or()` and records found with `find_by`. A flow that crosses files
is still missed: DVWA builds its XSS in one file and prints it from another.

### Cross-file analysis

Each project of the corpus was scanned with the default OpenGrep rules twice, without and with
the [cross-file analysis](../review/analysis/opengrep.md#cross-file-analysis)
(`--enable-interfile --interfile-depth 3`, `--taint-intrafile` in both runs, 2 jobs). The first
run found mostly false positives on the real applications; the rules were then corrected, each
correction covered by a test:

| Project | Added alerts, first run | Added alerts, corrected rules | Of which real | Duration | Peak memory |
|---|---|---|---|---|---|
| RailsGoat | 2 | 2 | 2 (command and path in a model called by a controller) | 3 → 10 s | 259 → 319 MiB |
| WebGoat | 4 | 4 | 1 or 2 (a user name concatenated into SQL, validated on input) | 25 → 134 s | 528 → 986 MiB |
| OWASP Juice Shop | 7 | 1 | 0 (a prototype pollution unreachable in practice) | 15 → 67 s | 525 → 767 MiB |
| DVWA, PyGoat, Spring PetClinic, Flask | 0 | 0 | | × 2 to 3 | + 10 to 25 % |
| eShopOnWeb | 3 | 0 | | × 2 | + 20 % |
| Lobsters | 1 | 0 | | × 3.5 | + 55 % |
| BookStack | 24 | 5 | 0 | 14 → 48 s | 286 → 897 MiB |
| Django | 7 | 0 | | 27 → 96 s | 311 → 855 MiB |
| Gitea | 5 | 1 | A lead (open redirect) | 43 → 96 s | 300 MiB → 1.9 GiB |

Measured on 2026-12-20 with OpenGrep 2.2.0, on the files that `scan-codebase` sends for Juice Shop and
Gitea (source files only). The corrected rules lose no finding of the scan without the cross-file
analysis on the deliberately vulnerable applications, and the cross-file analysis also removes
false positives: six open redirects on Django (URLs built by its admin), four DOM XSS on Gitea
(HTML returned by its own server), a `send_file` on Lobsters.

The corrections make the default taint rules more precise, with or without the cross-file
analysis:

- sinks matched by name only now require the right object: an HTTP client (`taint-ssrf` in C#),
  a SQL connection or a raw query fragment rather than a query builder or a storage disk
  (`taint-sql` in PHP and Go), a Go template rather than `url.Parse`;
- values of the application are no longer request data: an entity found in the database, a value
  looked up in a constant or an allow-list, a value compared with literals, a value rejected by a
  validator before use, the temporary path of an uploaded file, a CSRF secret;
- a source matched by a property name (`$this->files->...`) must be the request object.

The 5 alerts left on BookStack need what the engine does not track: the keys of an array, the
`$fillable` of a model declared in another file. Few flows cross files only through function
calls: DVWA builds its XSS in a file that another one includes, which the analysis does not
follow. The cross-file analysis is enabled by default.

## Method

1. Scan the source of the benchmark with the default OpenGrep rules of the language
   (`opengrep scan --json --taint-intrafile --config src/security_review/rules/opengrep/<language> <benchmark>`),
   and each test file with the built-in rules (`scanner.scan_content_detailed`).
2. A test case is **flagged** when a finding on its file has the CWE of its category, or a child
   CWE (338 for 330, 95 for 94, 77 for 78, 80 for 79, 326 for 327, 916 for 328).
3. Compare with `expectedresults-<version>.csv` of the benchmark: a flagged real vulnerability is
   a true positive, a flagged safe case a false positive. The score is computed per category,
   then averaged.

This counts a finding by its CWE and its file, as the benchmark's own scorecards do; it does not
check the line.
