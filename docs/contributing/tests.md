# Tests

The tests run with pytest, without network access, on an in-memory SQLite database, in
parallel (pytest-xdist, 4 workers; `-n0` runs them serially to debug). Do not start several runs at
once: they add up their workers and can exhaust the memory of the machine.

```bash
uv run pytest tests/test_scanner.py -k python   # target the tests of the changed module first
uv run pytest                                   # then the whole suite, once
```

## What to test

A test protects a contract or an invariant, not a line of code, and there is no coverage target.

Test first:

- the security invariants;
- the public contracts: MCP tools and prompts, CLI exit codes, REST schema, migrations;
- each fixed bug (one regression test).

Do not test what a library already guarantees, implementation details or the exact text of a
message. Before adding a test, extend the one that already covers the behavior (extra assertion,
`parametrize` row): a change usually adds one to three tests.

A fixed bug gets **one** regression test that fails before the fix. A security invariant is
tested once, as close as possible to the module that guarantees it. The tests of a change are in
the same commit as the change.

## Conventions

- One file per module: `tests/test_<module>.py`. Add to the existing file rather than creating a
  new one.
- `tests/conftest.py` ignores the `.env` file of the developer and the `SECREVIEW_*` variables
  of the shell: a test that needs a setting sets it itself (`monkeypatch.setenv`,
  `Settings(...)`).
- `tests/conftest.py` gives each test an in-memory SQLite database and an empty rule registry:
  never use the real database. It also points `SECREVIEW_OPENGREP_RULES_DIR` (the copy of the
  OpenGrep rules written for a scan) under `tmp_path` (`opengrep_rules_dir` fixture).
- Other fixtures: `import_pack` imports internal rules (TOML pack), `triage` records a decision as a
  person would, `tmp_path` holds the files.
- The database is marked at the latest revision: `outdated_schema` marks it one revision behind,
  and `legacy_database` replaces it by a database of version 1.x (no revision), for the migration
  tests.
- `make_user` creates an account with `role`, on its projects (every project without any), roles
  `role_ids` and projects `read_only` that it only reads. `reader`, `reviewer` (reading and writing)
  and `triager` stand for their per-project permissions, `admin` for the built-in role with every
  per-project permission.
- `known_projects` makes projects known and `map_claim` adds an OIDC mapping the same way; the
  database has the built-in `admin` role.
- `tests/conftest.py` hashes passwords with a tiny scrypt cost; a test that checks the production
  cost is marked `@pytest.mark.real_password_hashing`.
- No network, no `sleep`, no dependency on the order of the tests. Keys and tokens are fake.

## Tests by kind of code

| Code | Test | Example |
|---|---|---|
| MCP tool, prompt or resource | End to end with `mcp.client.Client(mcp)` (`pytestmark = pytest.mark.anyio`), with a representative error case (`result.is_error`) | `tests/test_server.py`, see [MCP server](mcp-server.md#tests) |
| Scan rule | At least one **positive** case (the vulnerable pattern is found) and one **negative** case (the equivalent safe code is not) | `tests/test_scanner.py` |
| Default OpenGrep rule | Annotated cases in `tests/opengrep_rules/<language>/`, see [below](#default-opengrep-rules) | `tests/test_opengrep_rules.py` |
| REST route | `TestClient` with the `client`, `secured` or `web_sessions` fixtures, status code and body, at least one refusal | `tests/test_web_api.py`, see [Controller server](controller.md#tests) |
| CLI command | `cli.run([...])` (or `server.main([...])`), **exit code** and output (`capsys`) | `tests/test_cli_and_tools.py` |
| Table model | A new Alembic revision; `test_upgrade_creates_the_schema_of_the_models` checks that the migrations produce the models | `tests/test_database.py` |
| Angular interface | No unit test: `npm run build` checks the types and the translation keys; the audit catalog is checked by `tests/test_audit.py` | [Web interface](web-ui.md#checks) |

```python
def test_advisories_import_and_status(tmp_path, capsys):
    assert cli.run(["advisories", "status"]) == 0
    assert json.loads(capsys.readouterr().out)["loaded"] is False
    assert cli.run(["advisories", "import", str(import_osv(tmp_path))]) == 0
    capsys.readouterr()
    assert cli.run(["advisories", "status"]) == 0
    assert json.loads(capsys.readouterr().out)["advisories"] == 1
    assert cli.run(["advisories", "import", str(tmp_path / "nope.json")]) == cli.EXIT_ERROR
```

In CI, `tests.yml` runs the suite on Python 3.14 and 3.15 (see
[Checks, reviews and releases](checks-and-releases.md)).

## Tests on PostgreSQL

The lock of the scan queue between several Controller servers cannot be tested on SQLite. Its test
in `tests/test_scan_queue.py` is skipped unless `TEST_POSTGRES_URL` gives a PostgreSQL server; the
**postgres** job of `tests.yml` starts one. The test creates its own database and drops it at the
end: the user of the URL must be allowed to create databases. Use a disposable server:

```bash
docker run --rm -d --name secreview-test-pg -e POSTGRES_PASSWORD=postgres -p 127.0.0.1:5433:5432 postgres:18-alpine
TEST_POSTGRES_URL=postgresql+psycopg2://postgres:postgres@127.0.0.1:5433/postgres \
  uv run pytest -n0 tests/test_scan_queue.py
docker stop secreview-test-pg
```

## Default OpenGrep rules

The [default OpenGrep rules](../review/analysis/opengrep.md#default-rules) are YAML files in
`src/security_review/rules/opengrep/<language>/`, one rule per file named after its id
(`secreview.<language>.<check>`). Their cases are source files in
`tests/opengrep_rules/<language>/`, excluded from ruff: a `ruleid:` comment says that the next
code line must match the rule, an `ok:` comment that it must not (the safe equivalent).

```python
@app.get("/fetch")
def fetch():
    url = request.args.get("url")
    # ruleid: secreview.python.taint-ssrf
    requests.get(url, timeout=5)
    # ok: secreview.python.taint-ssrf
    requests.get("https://api.example.com/status", params={"q": url}, timeout=5)
```

`test_bundled_rules_match_their_test_cases` runs OpenGrep on these cases and fails when a rule
misses a `ruleid:` line, matches an `ok:` line, or has no case at all. It needs the `opengrep`
executable (installed in the devcontainer and in CI) and is skipped without it.

## Detection benchmark

`scripts/detection_benchmark.py` measures the default rules on the OWASP Benchmark and on a corpus of
real projects, cloned at pinned commits outside this repository.

It gives the figures of the
[detection benchmark](../reference/detection-benchmark.md#method), and is run by hand, never in CI: run
it again after a change of the taint rules or of the OpenGrep version, and update that page. Never
adjust a rule to an idiom of the benchmark.

It also shows what the engine logs, including the rules that OpenGrep gave up for lack of memory or
time (`OpenGrep scan incomplete`): figures with such a warning are incomplete.

## Load test of the codebase scans

`scripts/load_test_scans.py` measures how many `scan-codebase` a deployment sustains, to choose the
number of [scan engines](../advanced/architecture/scan-engine.md#sizing). It is run by hand, never in
CI:

```bash
# Disposable: a controller (SQLite, temporary directory) and two scan engines on this machine
uv run python scripts/load_test_scans.py ../my-repository --local 2 --concurrency 1,2,4

# A test deployment, with a ci token of the project load-test in SECREVIEW_CI_TOKEN
uv run python scripts/load_test_scans.py ../my-repository --url https://secreview-test.example.com \
    --project load-test --concurrency 1,5,20 --output load.json
```

Each line gives, for a number of clients at once, the scans that succeeded and failed, the `503`
answers of busy engines, the duration of a scan as a pipeline sees it (median and 95th percentile,
retries included) and the scans per hour; `--local` adds the peak memory of each engine. `--copies`
repeats the files to get closer to a large repository.

- `--local` needs `opengrep`, and refuses to start without 4 GiB available per engine
  (`--engine-memory-gb` lowers it for a small directory).
- Do not aim it at a production deployment: its scans take the slots of the pipelines.
- The reports are not saved: the load of the database is not measured.
- Each scan carries a file of its own, so that no result of a [previous
  scan](../review/analysis/scan-codebase.md#files-already-scanned) is reused.
