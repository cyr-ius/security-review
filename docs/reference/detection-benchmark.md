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
| [OpenGrep rules](../review/analysis/opengrep.md#default-rules) (`SECREVIEW_OPENGREP_ENABLED=true`) | Syntax tree, and data flow for the taint rules (165 of the 297 default rules) | Static analysis (SAST): a value read from the request is followed to a dangerous call, a sanitizer on the way stops it |

The taint analysis follows a value **within a file**: through variables, string building, lists
and dictionaries, and through the functions of the file (`--taint-intrafile`,
`SECREVIEW_OPENGREP_TAINT_INTRAFILE`).

The
[cross-file analysis](../review/analysis/opengrep.md#cross-file-analysis), enabled by default,
also follows it from one file to another (controller, then service, then data access layer): the
scores below are given with and without it.

The AI
review, guided by the [checklists](../review/checklists.md), and a human reviewer cover the flows
the scan misses, the business logic and the missing checks (authorization, for example).

## Results

Score of the OWASP Benchmark: **true positive rate (TPR) minus false positive rate (FPR)**, per
category, then averaged over the categories. A tool that flags everything, or nothing, scores 0 %.

| Benchmark | Test cases | Built-in rules | OpenGrep rules | Both engines | Both, without the cross-file analysis |
|---|---|---|---|---|---|
| Java 1.2 | 2,740 | 23 % | 56 % | **64 %** (TPR 91 %, FPR 27 %) | 61 % (TPR 85 %, FPR 25 %) |
| Python 0.1 | 1,230 | 16 % | 27 % | **43 %** (TPR 80 %, FPR 38 %) | 43 % (TPR 80 %, FPR 38 %) |

Measured on 2026-12-28 with OpenGrep 2.2.0 and the default settings (`--taint-intrafile`, cross-file
analysis of depth 3), and the rules of commit `fc35565b`: 297 OpenGrep rules, of which 165 follow a
data flow, and the built-in rules of `default_rules.toml`. The benchmarks are pinned to the commits
`86d670ff` (Java) and `f1291485` (Python).

The cross-file analysis finds more in Java (TPR 85 to 91 %), where the test cases call helper
classes of the project, and flags slightly more safe cases (FPR 25 to 27 %). It changes nothing in
Python.

### Why the scores are lower than before

The previous measure (2026-11-12, OpenGrep 1.31.0, commit `0a0614b1`: 147 rules, of which 60 follow a
data flow) gave 67 % in Java and 45 % in Python, without the cross-file analysis. Replayed with the
rules and the engine of that date, the script below finds the same scores, so each drop has one
cause:

| Benchmark | Before | Now, same analysis | Cause |
|---|---|---|---|
| Java 1.2 | 67 % | 61 % | **The rules** (commit `19b99b4a`) |
| Python 0.1 | 45 % | 43 % | **The engine** |

- **Java, the rules**: they follow a value put in a map or a builder, but do not tell the keys of a
  map apart. The 69 more safe cases flagged all put the request value in a `HashMap` and read
  another key.
- **Python, the engine**: OpenGrep 2 analyzes the `match` statement, which OpenGrep 1.31.0 did not
  follow. It finds more real vulnerabilities (TPR 77 to 80 %) and flags the safe cases whose
  dangerous branch is never taken (FPR 31 to 38 %). The rules added since change nothing.

Both changes follow flows that exist in real code; no rule was changed to raise the score.

### With the AI review (estimate)

The scan produces leads that the [AI review](../review/index.md) confirms or dismisses by
reading the code.

To estimate the score of this whole chain, 400 flagged test cases (210 Java,
190 Python) were drawn at random from the alerts of the current scan and triaged blind by AI agents
(Claude Sonnet) on 2026-12-28. They saw the code of the test file, the alerts and the code of the
helper classes, never the expected result; the names of the test cases and the comments were removed:

| Benchmark | Real alerts kept | False alerts dismissed | Estimated score (95 % range) |
|---|---|---|---|
| Java 1.2 | 90 / 90 | 120 / 120 | **91 %** (86 to 91 %) |
| Python 0.1 | 80 / 80 | 110 / 110 | **80 %** (75 to 80 %) |

The rates measured on the sample are applied to the true and false positive rates of the
whole benchmark (both engines, commit `3a58cbe9`, same scores as above); the range comes from the
95 % confidence intervals of these rates.

The review cannot raise the detection: with no error on
the sample, the estimate equals the true positive rate of the rules, its ceiling. What is still
missed is what the scan does not flag.

**Read it as the best case, not as what to expect on your code:**

- no error on 400 cases does not mean that the review makes none: the sample is limited, hence the
  range;
- the test cases are short, and their false alerts repeat a few patterns (a branch never taken,
  another element of a list or a map). The instructions asked the agents to follow the value through
  conditions, lists and maps, which suits these patterns, and some constants of the code contain
  the word "safe";
- 73 of the 170 real alerts are weak algorithms, weak random values or insecure cookies, which are
  easy to confirm;
- the OWASP Benchmark is public: the model may know its idioms, even without the names;
- the score depends on the model of the host that runs the review.

The previous estimate (November 2026: 85 % in Java, 72 % in Python) is not comparable. The agents did
not have the code of the helpers and were told that they do what their name says. The rise comes at
least in part from this change of method: it does not measure a progress of the scan.

### Java, per category (both engines)

| Category | CWE | TPR | FPR | Score | Without cross-file |
|---|---|---|---|---|---|
| Command injection | 78 | 66 % | 42 % | 24 % | 25 % |
| Weak cipher | 327 | 75 % | 0 % | 75 % | 75 % |
| Weak hash | 328 | 69 % | 0 % | 69 % | 69 % |
| LDAP injection | 90 | 100 % | 41 % | 59 % | 51 % |
| Path traversal | 22 | 92 % | 47 % | 44 % | 39 % |
| Insecure cookie | 614 | 100 % | 0 % | 100 % | 100 % |
| SQL injection | 89 | 100 % | 38 % | 62 % | 58 % |
| Trust boundary violation | 501 | 100 % | 56 % | 44 % | 31 % |
| Weak random | 330 | 100 % | 0 % | 100 % | 100 % |
| XPath injection | 643 | 100 % | 35 % | 65 % | 68 % |
| Cross-site scripting | 79 | 100 % | 43 % | 57 % | 50 % |

### Python, per category (both engines)

| Category | CWE | TPR | FPR | Score | Without cross-file |
|---|---|---|---|---|---|
| Command injection | 78 | 54 % | 100 % | -46 % | -46 % |
| Code injection | 94 | 100 % | 100 % | 0 % | 0 % |
| Deserialization | 502 | 100 % | 33 % | 67 % | 67 % |
| Weak hash | 328 | 100 % | 0 % | 100 % | 100 % |
| LDAP injection | 90 | 75 % | 15 % | 60 % | 60 % |
| Path traversal | 22 | 69 % | 51 % | 18 % | 18 % |
| Open redirect | 601 | 77 % | 62 % | 15 % | 15 % |
| Insecure cookie | 614 | 100 % | 0 % | 100 % | 100 % |
| SQL injection | 89 | 60 % | 0 % | 60 % | 60 % |
| Trust boundary violation | 501 | 56 % | 53 % | 3 % | 3 % |
| Weak random | 330 | 100 % | 0 % | 100 % | 100 % |
| XPath injection | 643 | 71 % | 40 % | 31 % | 31 % |
| Cross-site scripting | 79 | 61 % | 36 % | 25 % | 25 % |
| XML external entities | 611 | 100 % | 35 % | 65 % | 65 % |

## Reading the results

- **Most remaining false positives come from conditions and containers.** A test case is safe
  when the value is dropped or replaced along the way (a branch that is never taken, a list
  element or a map key that is not the one read back).

    OpenGrep does not evaluate conditions and
  does not tell the keys of a container apart: such a case is flagged, and left to the review.
  Helper methods that return a constant are not flagged, since the analysis follows the functions
  of the file.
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

The figures of this section were measured again on 2026-12-28, on the projects and commits pinned in
`scripts/detection_benchmark.py` (the Rust application is not one of them). The commits of the
previous measures were not recorded: a difference with them can come from the project.

### PHP, Ruby, Kotlin, Android and Terraform

These families have no OWASP Benchmark: each one is measured on a deliberately vulnerable
application (what is detected) and on a maintained real application (what is noise), with the
built-in rules (the families of the language, plus `CFG-*` for Terraform).

| Language | Vulnerable application | Alerts | Real application | Alerts |
|---|---|---|---|---|
| PHP | DVWA | 40 `PHP-*` | BookStack (Laravel) | 0 `PHP-*` |
| Ruby, Rails | RailsGoat | 18 | Lobsters | 25 |
| Kotlin, Android | AndroGoat | 14 | Now in Android | 2 (`allowBackup`) |
| Terraform | TerraGoat | 29 | terraform-aws-eks | 6 |

The remaining alerts on the real applications are leads to check: HTML marked as safe (`RB-005`,
19 of the 25 alerts of Lobsters), a command run through a shell, `0.0.0.0/0` in an egress rule
(`CFG-004` does not tell ingress from egress), backups allowed.

These rules have not changed since they were added (2026-11-21), when the first run found false
positives on the real applications, corrected and covered by a test:

- MySQL identifiers in backticks read as shell commands (`PHP-001`, `RB-001`);
- `raw` on a fixed string (`RB-005`);
- a string hash key read as a SQL fragment (`RB-002`);
- a comment ending in `from IRSA` read as a Dockerfile `FROM` (`CFG-003`).

A line-by-line rule does not follow a value. The OpenGrep taint rules do. Their alerts, with the
cross-file analysis:

| Application | Taint alerts | Detail |
|---|---|---|
| DVWA | 53 | SQL 12, path 10, command 9, response header 8, XSS 6, upload 3, redirect 3, `eval` 2 |
| BookStack | 9 | File upload 3, mass assignment 3, SQL 2, a redirect guarded by a same-origin check |
| RailsGoat | 12 | `constantize` 3, redirect 2, path 2, command, SQL, `Marshal.load`, mass assignment, `html_safe` |
| Lobsters | 1 | A request value in a JavaScript log |

The first run on the real applications found false positives, corrected and covered by a test: a
Laravel `$request->query()` read as a database query, `php://input` read as a path, redirects to a
URL built by the application (`$page->getUrl()`, `redirect_to @post`, `user_path(params[:id])`,
a relative path), Active Record `or()` and records found with `find_by`.

A flow that goes
through an included file is still missed: DVWA builds its XSS in one file and prints it from another.

### Cross-file analysis

Each project of the corpus was scanned with the default OpenGrep rules twice, without and with
the [cross-file analysis](../review/analysis/opengrep.md#cross-file-analysis)
(`--enable-interfile --interfile-depth 3`, `--taint-intrafile` in both runs, 2 jobs):

| Project | Files | Alerts without → with | Added | Removed | Duration | Peak memory |
|---|---|---|---|---|---|---|
| RailsGoat | 179 | 15 → 17 | 2 | 0 | 3.1 → 8.7 s | 0.3 → 0.4 GiB |
| WebGoat | 1,076 | 65 → 68 | 4 | 1 | 28 → 145 s | 0.6 → 1.0 GiB |
| OWASP Juice Shop | 886 | 272 → 273 | 1 | 0 | 22 → 103 s | 0.6 → 0.9 GiB |
| DVWA | 197 | 68 → 68 | 0 | 0 | 1.8 → 4.9 s | 0.3 → 0.4 GiB |
| PyGoat | 333 | 114 → 114 | 0 | 0 | 3.1 → 8.4 s | 0.3 → 0.4 GiB |
| Spring PetClinic | 88 | 12 → 12 | 0 | 0 | 0.8 → 1.4 s | 0.2 → 0.3 GiB |
| Flask | 117 | 1 → 1 | 0 | 0 | 1.9 → 5.9 s | 0.3 → 0.3 GiB |
| Express | 157 | 9 → 9 | 0 | 0 | 1.4 → 3.0 s | 0.3 → 0.3 GiB |
| eShopOnWeb | 324 | 21 → 21 | 0 | 0 | 1.3 → 3.6 s | 0.3 → 0.3 GiB |
| httpie | 157 | 29 → 30 | 1 | 0 | 2.5 → 6.4 s | 0.3 → 0.4 GiB |
| black | 521 | 4 → 4 | 0 | 0 | 12 → 52 s | 0.6 → 0.7 GiB |
| pip | 783 | 13 → 16 | 3 | 0 | 22 → 84 s | 0.5 → 0.8 GiB |
| uvicorn | 96 | 16 → 16 | 0 | 0 | 7.6 → 28 s | 0.3 → 0.4 GiB |
| Lobsters | 726 | 9 → 8 | 0 | 1 | 3.4 → 11 s | 0.3 → 0.5 GiB |
| BookStack | 2,238 | 53 → 58 | 5 | 0 | 18 → 52 s | 0.4 → 1.0 GiB |
| Django | 3,454 | 44 → 38 | 0 | 6 | 27 → 93 s | 0.4 → 1.0 GiB |
| Gitea | 3,829 | 47 → 44 | 1 | 4 | 68 → 104 s | 0.4 → 1.9 GiB |
| Spring Boot | 9,628 | 141 → 143 | 2 | 0 | 48 → 108 s | 0.5 → 1.5 GiB |
| Mattermost | 9,584 | 130 → 126 | 0 | 4 | 340 → 310 s | 0.8 → 3.5 GiB |

Measured on 2026-12-28 with OpenGrep 2.2.0, on the files that `scan-codebase` sends. The duration is
that of OpenGrep; the memory is that of the whole scan process, files included. Large projects are
measured with more jobs in [Scan engines: sizing](../advanced/architecture/scan-engine.md#sizing).

- **Mattermost** is above the size that a deployment accepts by default, and OpenGrep
  [gave up some rules for lack of memory](../advanced/architecture/scan-engine.md#how-long-a-scan-takes-and-how-much-memory)
  with the cross-file analysis: its figures are incomplete.
- **Added alerts.** The two of RailsGoat are real (a command and a path, in a model called by a
  controller). On WebGoat, one is a lead: a user name concatenated into SQL, validated on input.
  The open redirect of Gitea is a lead. The others are not vulnerabilities:
    - a path checked before use, a utility run by hand and a log at debug level (WebGoat);
    - a file name taken from a response header and cleaned (httpie), the HTTP client copied into pip;
    - a prototype pollution unreachable in practice (Juice Shop), two logs of the error handler of
      Spring Boot.
- **Removed alerts.** They are false positives: URLs built by the admin of Django, HTML returned by
  the own server of Gitea, redirects validated by a function of another file (Mattermost), a
  `send_file` on Lobsters.

A first measure, on 2026-12-20, found mostly false positives on the real applications (24 on
BookStack, 7 on Django, 5 on Gitea); the rules were then corrected, each correction covered by a
test.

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

`scripts/detection_benchmark.py` clones the OWASP Benchmark and the projects of the corpus at the
commits it pins, scans them with the code of the product and prints these figures. The projects are
only read, never run nor built; neither the database nor the `.env` file is used:

```bash
uv run python scripts/detection_benchmark.py owasp --workdir /tmp/bench --output owasp.json
uv run python scripts/detection_benchmark.py corpus django gitea --workdir /tmp/bench --jobs 2
```

`--rules` measures the rules of another commit (from `git archive`), to tell the effect of the rules
from that of the engine. For the OWASP Benchmark:

1. Scan the files that `scan-codebase` sends with all the default OpenGrep rules, without then with
   the cross-file analysis, and with the built-in rules (`scanner.scan_content_detailed`).
2. A test case is **flagged** when a finding on its file has the CWE of its category, or a child
   CWE (338 for 330, 95 for 94, 77 for 78, 80 for 79, 326 for 327, 916 for 328).
3. Compare with `expectedresults-<version>.csv` of the benchmark: a flagged real vulnerability is
   a true positive, a flagged safe case a false positive. The score is computed per category,
   then averaged.

This counts a finding by its CWE and its file, as the benchmark's own scorecards do; it does not
check the line.
