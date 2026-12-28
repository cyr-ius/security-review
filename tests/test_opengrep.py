"""Tests for the optional OpenGrep whole-codebase engine."""

import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

from security_review.config import Settings, get_settings
from security_review.engines import local, opengrep
from security_review.engines.protocol import EngineResponse
from security_review.rules import codescan, opengrep_rule_store
from security_review.rules.codescan import SourceFile
from security_review.storage.models import Severity


def test_engine_disabled_by_default_runs_only_once_rules_are_installed(tmp_path, monkeypatch):
    # Disabled by default (a PyPI installation has no executable); once enabled, skipped
    # without any rule: scan-codebase works out of the box
    assert Settings().opengrep_enabled is False
    rules = tmp_path / "rules"
    settings = SimpleNamespace(
        opengrep_enabled=True,
        opengrep_binary=str(tmp_path / "missing-opengrep"),
        opengrep_rules_dir=str(rules),
    )
    monkeypatch.setattr(opengrep, "get_settings", lambda: settings)
    assert opengrep.scan_files([("app.py", "print('hello')")], rules_dir=rules) == {}

    # Installed rules without the executable are a misconfiguration, never a silent skip
    rules.mkdir()
    (rules / "demo.yaml").write_text("rules: []\n", encoding="utf-8")
    with pytest.raises(opengrep.OpenGrepError, match="executable is unavailable"):
        opengrep.scan_files([("app.py", "print('hello')")], rules_dir=rules)


def test_safe_relative_path_rejects_traversal():
    with pytest.raises(ValueError, match="Invalid source path"):
        opengrep._safe_relative_path("../outside.py")
    with pytest.raises(ValueError, match="Invalid source path"):
        opengrep._safe_relative_path("/etc/passwd")


def test_normalize_result_maps_severity_cwe_and_redacts_secrets():
    path, finding = opengrep._normalize_result(
        {
            "check_id": "python.lang.security.audit.hardcoded-password",
            "path": "app.py",
            "start": {"line": 8},
            "end": {"line": 9},
            "extra": {
                "message": "Hardcoded password",
                "severity": "ERROR",
                "metadata": {"cwe": ["CWE-798"]},
                "lines": 'password = "SuperSecret123"',
            },
        }
    )
    assert path == "app.py"
    assert finding["severity"] == "high"
    assert finding["cwe"] == "CWE-798"
    assert finding["line"] == 8 and finding["line_end"] == 9
    assert "SuperSecret123" not in finding["excerpt"]


def test_scan_files_executes_with_private_workspace_and_parses_json(tmp_path, monkeypatch):
    binary = tmp_path / "opengrep"
    binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "security.yml").write_text("rules: []\n", encoding="utf-8")
    settings = SimpleNamespace(
        opengrep_enabled=True,
        opengrep_binary=str(binary),
        opengrep_rules_dir=str(rules),
        opengrep_timeout_seconds=15,
        opengrep_max_concurrent_scans=1,
        opengrep_jobs=2,
        opengrep_max_memory_mb=512,
        opengrep_fragment_max_memory_mb=256,
        opengrep_max_concurrent_fragment_scans=1,
        opengrep_taint_intrafile=True,
        opengrep_interfile=False,
        opengrep_interfile_depth=4,
        opengrep_interfile_timeout_seconds=60,
        max_scan_file_chars=1000,
    )
    monkeypatch.setattr(opengrep, "get_settings", lambda: settings)
    monkeypatch.setattr(opengrep.shutil, "which", lambda _: str(binary))
    monkeypatch.setenv("XDG_CACHE_HOME", "/home/secreview/.cache")
    monkeypatch.setenv("SECREVIEW_DATABASE_URL", "postgresql://user:secret@db/secreview")

    def fake_run(command, **kwargs):
        workspace = Path(kwargs["cwd"])
        assert (workspace / "app.py").is_file()
        # Private HOME and a UTF-8 locale (a rule with an accent fails every scan under ASCII);
        # nothing else of the controller
        env = kwargs["env"]
        assert set(env) == {"PATH", "HOME", "NO_COLOR", "LANG", "LC_ALL"}
        assert env["LC_ALL"] == env["LANG"] == "C.UTF-8"
        assert command[1:4] == ["scan", "--json", "--config"]
        # A scan_code fragment is one small file: one core and its own memory limit, so that
        # the fragment slots fit beside a codebase scan
        limits = ["1", "--max-memory", "256"] if fragment else ["2", "--max-memory", "512"]
        assert command[5:9] == ["--jobs", *limits]
        # Inter-procedural taint within a file, unless disabled (older executables lack it)
        intrafile = ["--taint-intrafile"] if settings.opengrep_taint_intrafile else []
        # Taint from one file to another in a codebase scan only, always with a bounded depth
        interfile = (
            ["--enable-interfile", "--interfile-depth", "4", "--interfile-timeout", "60"]
            if settings.opengrep_interfile and not fragment
            else []
        )
        assert command[9:] == [*intrafile, *interfile, str(workspace)]
        payload = {
            "results": [
                {
                    "check_id": "python.security.demo",
                    "path": "app.py",
                    "start": {"line": 2},
                    "end": {"line": 2},
                    "extra": {
                        "message": "Unsafe call",
                        "severity": "WARNING",
                        "metadata": {"cwe": "CWE-78"},
                        "lines": "run(command)",
                    },
                }
            ]
        }
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(opengrep, "_run", fake_run)
    fragment = True
    assert opengrep.scan_files([("app.py", "run(command)\n")], fragment=True, rules_dir=rules)
    fragment = False
    result = opengrep.scan_files([("app.py", "print('ok')\nrun(command)\n")], rules_dir=rules)
    assert result["app.py"][0]["rule_id"] == "OPENGREP:python.security.demo"
    assert result["app.py"][0]["severity"] == "medium"
    settings.opengrep_taint_intrafile = False
    assert opengrep.scan_files([("app.py", "run(command)\n")], rules_dir=rules)["app.py"]
    settings.opengrep_interfile = True
    assert opengrep.scan_files([("app.py", "run(command)\n")], rules_dir=rules)["app.py"]
    fragment = True
    assert opengrep.scan_files([("app.py", "run(command)\n")], fragment=True, rules_dir=rules)


def test_interfile_scan_never_loses_a_finding_of_the_scan_without_it(tmp_path, monkeypatch, caplog):
    """Files left out of the interfile graph get a pass without it; a failure falls back."""
    binary = tmp_path / "opengrep"
    binary.touch()
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rules.yaml").write_text("rules: []\n", encoding="utf-8")
    settings = Settings(opengrep_enabled=True, opengrep_binary=str(binary), opengrep_interfile=True)
    monkeypatch.setattr(opengrep, "get_settings", lambda: settings)
    monkeypatch.setattr(opengrep.shutil, "which", lambda _: str(binary))

    def result(path):
        return {
            "check_id": "demo",
            "path": path,
            "start": {"line": 1},
            "end": {"line": 1},
            "extra": {"message": "m", "severity": "ERROR", "lines": "x"},
        }

    absent = {
        "message": "SemgrepWarning:\n 1 TypeScript targets under /src/secret-app absent from "
        "the interfile graph: /src/secret-app/b.ts; their interfile taint rules did not run"
    }
    interfile_status = 0
    commands = []

    def fake_run(command, **kwargs):
        commands.append("--enable-interfile" in command)
        if "--enable-interfile" in command:
            payload = {"results": [result("a.py")], "errors": [absent]}
            return SimpleNamespace(
                returncode=interfile_status, stdout=json.dumps(payload), stderr=""
            )
        payload = {"results": [result("a.py"), result("b.ts")], "errors": []}
        return SimpleNamespace(returncode=0, stdout=json.dumps(payload), stderr="")

    monkeypatch.setattr(opengrep, "_run", fake_run)
    files = [("a.py", "x\n"), ("b.ts", "x\n")]
    with caplog.at_level("INFO", logger="security_review"):
        found = opengrep.scan_files(files, rules_dir=rules)
    assert commands == [True, False]
    assert {path: len(items) for path, items in found.items()} == {"a.py": 1, "b.ts": 1}
    assert "1 TypeScript file(s) out of the interfile graph" in caplog.text
    assert "secret-app" not in caplog.text

    assert found.complete

    commands.clear()
    interfile_status = 2
    found = opengrep.scan_files(files, rules_dir=rules)
    assert commands == [True, False]
    assert set(found) == {"a.py", "b.ts"}
    # Without the interfile analysis, a flow between two files may be missing
    assert not found.complete


@pytest.mark.parametrize(
    ("message", "complete"),
    [
        ("rule x: the interfile search stopped at depth 3 with calls beyond it", True),
        ("timeout for rule x in interfile analysis", False),
        ("interfile: rule x failed; surfacing as error", False),
    ],
)
def test_only_an_interfile_search_stopped_at_its_depth_is_complete(message, complete):
    """The depth is a setting: another scan stops at the same place, unlike a time limit."""
    assert opengrep._is_complete({"errors": [{"type": "x", "message": message}]}) is complete


def test_rules_given_up_by_opengrep_are_logged_without_any_path(tmp_path, monkeypatch, caplog):
    """OpenGrep exits with 0 when it gives up rules: only its errors tell that findings are lost."""
    binary = tmp_path / "opengrep"
    binary.touch()
    rules = tmp_path / "private-dir"
    rules.mkdir()
    (rules / "rules.yaml").write_text("rules: []\n", encoding="utf-8")
    settings = Settings(opengrep_enabled=True, opengrep_binary=str(binary))
    monkeypatch.setattr(opengrep, "get_settings", lambda: settings)
    monkeypatch.setattr(opengrep.shutil, "which", lambda _: str(binary))
    prefix = ".".join(rules.resolve().parts[1:]) + "."

    def error(kind, rule_id, **fields):
        message = f"{kind} when running {rule_id} on /src/secret-app/a.py"
        return {"type": kind, "rule_id": rule_id, "message": message, **fields}

    errors = [
        error("Out of memory", prefix + "secreview.go.sqli"),
        error("Out of memory", prefix + "secreview.go.xss"),
        error("Timeout", prefix + "secreview.go.sqli", path="/src/secret-app/a.py"),
        error("Timeout", prefix + "secreview.go.sqli", path="/src/secret-app/b.py"),
        # Only counted: a path or a line break must not reach the log
        error("Timeout", "other.private-dir.rule"),
        error("Timeout", prefix + "x\nforged"),
        {"type": ["PartialParsing", []], "message": "/src/secret-app/c.py"},
        "unexpected",
    ]
    output = json.dumps({"results": [], "errors": errors})
    monkeypatch.setattr(
        opengrep, "_run", lambda *_, **__: SimpleNamespace(returncode=0, stdout=output, stderr="")
    )
    with caplog.at_level("WARNING", logger="security_review"):
        found = opengrep.scan_files([("a.py", "x\n")], rules_dir=rules)
    # Never cached (engines.result_cache)
    assert found == {} and not found.complete
    # The same rules go to the client, the report and the gate, through the engine protocol
    answer = {"files": [], "engines": ["opengrep"], "incomplete_rules": found.incomplete_rules}
    given_up = EngineResponse.model_validate(answer).incomplete_rules
    assert [(rule.reason, rule.rule_id, rule.count) for rule in given_up] == [
        ("out_of_memory", "secreview.go.sqli", 1),
        ("out_of_memory", "secreview.go.xss", 1),
        ("timeout", "", 2),
        ("timeout", "secreview.go.sqli", 2),
    ]
    memory, timeout = (record.getMessage() for record in caplog.records)
    assert "Out of memory x 2" in memory and "secreview.go.sqli, secreview.go.xss" in memory
    assert "Timeout x 4 (rules: secreview.go.sqli)" in timeout
    assert not any(text in caplog.text for text in ("secret-app", "private-dir", "forged"))


def test_scan_files_rejects_nonzero_exit_and_busy_engine(tmp_path, monkeypatch):
    binary = tmp_path / "opengrep"
    binary.touch()
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "rules.yaml").write_text("rules: []\n", encoding="utf-8")
    settings = SimpleNamespace(
        opengrep_enabled=True,
        opengrep_binary=str(binary),
        opengrep_rules_dir=str(rules),
        opengrep_timeout_seconds=1,
        opengrep_max_concurrent_scans=1,
        opengrep_max_concurrent_fragment_scans=1,
        opengrep_jobs=1,
        opengrep_max_memory_mb=0,
        opengrep_fragment_max_memory_mb=0,
        opengrep_taint_intrafile=False,
        opengrep_interfile=False,
    )
    monkeypatch.setattr(opengrep, "get_settings", lambda: settings)
    monkeypatch.setattr(opengrep.shutil, "which", lambda _: str(binary))
    monkeypatch.setattr(
        opengrep,
        "_run",
        lambda *args, **kwargs: SimpleNamespace(returncode=2, stdout="", stderr="secret details"),
    )
    with pytest.raises(opengrep.OpenGrepError, match="scan failed"):
        opengrep.scan_files([("app.py", "print('ok')")], rules_dir=rules)

    # Every slot taken: the scan is refused before writing the sources, and the slot is free again
    # once the running scan ends
    with opengrep._scan_slot(1), pytest.raises(opengrep.OpenGrepBusyError, match="busy"):
        opengrep.scan_files([("app.py", "print('ok')")], rules_dir=rules)
    with pytest.raises(opengrep.OpenGrepError, match="scan failed"):
        opengrep.scan_files([("app.py", "print('ok')")], rules_dir=rules)
    # The fragments of scan_code have their own slots: they never take those of the pipelines
    with opengrep._scan_slot(1), pytest.raises(opengrep.OpenGrepError, match="scan failed"):
        opengrep.scan_files([("app.py", "print('ok')")], fragment=True, rules_dir=rules)
    with opengrep._scan_slot(1, "fragment"):
        with pytest.raises(opengrep.OpenGrepBusyError, match="busy"):
            opengrep.scan_files([("app.py", "print('ok')")], fragment=True, rules_dir=rules)
        with pytest.raises(opengrep.OpenGrepError, match="scan failed"):
            opengrep.scan_files([("app.py", "print('ok')")], rules_dir=rules)


def test_codebase_scan_merges_opengrep_findings(monkeypatch, import_pack):
    # Rules that repeat OpenGrep on lines 3 and 4 (CWE-328 is the weak crypto of CWE-327), and
    # one that reports another weakness on line 5
    rules = [("ACME-001", "CWE-78", "subprocess"), ("ACME-002", "CWE-328", "md5")]
    rules.append(("ACME-003", "CWE-347", "decode_unsigned"))
    import_pack(
        "".join(
            f'[[rules]]\nid = "{rid}"\ntitle = "Demo {rid}"\nseverity = "critical"\n'
            f'cwe = "{cwe}"\nlanguages = ["python"]\npattern = "{pattern}"\nadvice = "Fix it."\n'
            for rid, cwe, pattern in rules
        )
    )

    def opengrep_match(rule: str, cwe: str, line: int) -> dict:
        return {
            "title": f"OpenGrep {rule}",
            "description": "Command injection risk",
            "severity": "high",
            "rule_id": f"OPENGREP:python.security.{rule}",
            "cwe": cwe,
            "line": line,
            "line_end": line + 1,
            "excerpt": "subprocess.run(command)",
            "advice": "Use a safe argument list.",
        }

    found = [opengrep_match("demo", "CWE-78", 3), opengrep_match("hash", "CWE-327", 4)]
    found.append(opengrep_match("tls", "CWE-295", 5))
    monkeypatch.setattr(get_settings(), "opengrep_enabled", True)
    monkeypatch.setattr(
        opengrep, "scan_files", lambda files, fragment=False, rules_dir=None: {"app.py": found}
    )
    source = SourceFile(
        "app.py", "import os\n\nsubprocess.run(command)\nmd5(data)\ndecode_unsigned(token)\n"
    )

    result = codescan.scan_files([source])

    findings = codescan.to_findings(result)
    # A finding kept for a rule it repeats takes its higher severity: the gate still blocks
    assert [(f.rule_id, f.line_start, f.severity) for f in findings] == [
        ("OPENGREP:python.security.demo", 3, Severity.CRITICAL),
        ("OPENGREP:python.security.hash", 4, Severity.CRITICAL),
        ("ACME-003", 5, Severity.CRITICAL),
        ("OPENGREP:python.security.tls", 5, Severity.HIGH),
    ]
    assert findings[0].description == "Command injection risk"
    assert findings[0].line_end == 4
    # The rules never push the OpenGrep matches out of the matches kept per file
    monkeypatch.setattr(local, "MAX_MATCHES_PER_FILE", 3)
    entry = codescan.scan_files([source])["files"][0]
    assert [m["rule_id"] for m in entry["matches"]] == [m["rule_id"] for m in found]
    assert entry["truncated"]


@pytest.mark.skipif(shutil.which("opengrep") is None, reason="OpenGrep is not installed")
def test_scan_files_reports_the_rule_id_without_the_rules_directory(tmp_path, monkeypatch):
    # Regression: OpenGrep prefixes rule ids with the dotted path of the --config directory
    # (var.lib.secreview.rules.opengrep.x), which hid the rule id once truncated
    rules = tmp_path / "var" / "lib" / "secreview" / "rules" / "opengrep"
    rules.mkdir(parents=True)
    bundled = opengrep_rule_store.BUNDLED_DIR / "python" / "secreview.python.taint-sql.yaml"
    (rules / bundled.name).write_text(bundled.read_text(encoding="utf-8"), encoding="utf-8")
    settings = SimpleNamespace(
        opengrep_enabled=True,
        opengrep_binary="opengrep",
        opengrep_rules_dir=str(rules),
        opengrep_timeout_seconds=120,
        opengrep_max_concurrent_scans=1,
        opengrep_max_concurrent_fragment_scans=1,
        opengrep_fragment_max_memory_mb=0,
        opengrep_jobs=1,
        opengrep_max_memory_mb=0,
        opengrep_taint_intrafile=True,
        opengrep_interfile=False,
        opengrep_interfile_depth=3,
        opengrep_interfile_timeout_seconds=60,
    )
    monkeypatch.setattr(opengrep, "get_settings", lambda: settings)
    source = (
        "from flask import request\n"
        "def users(cursor):\n"
        "    cursor.execute(\"SELECT * FROM users WHERE name = '\" + request.args['n'] + \"'\")\n"
    )
    result = opengrep.scan_files([("app.py", source)], rules_dir=rules)
    assert [finding["rule_id"] for finding in result["app.py"]] == [
        "OPENGREP:secreview.python.taint-sql"
    ]
    assert result["app.py"][0]["cwe"] == "CWE-89"
    # The request value reaches the query in another file: found by a codebase scan with
    # SECREVIEW_OPENGREP_INTERFILE only, never by a fragment (one file)
    split = [
        (
            "views.py",
            "from flask import request\nfrom db import find\n"
            "def users():\n    return find(request.args['n'])\n",
        ),
        (
            "db.py",
            "def find(name):\n"
            '    get_cursor().execute("SELECT * FROM users WHERE name = \'" + name + "\'")\n',
        ),
    ]
    assert opengrep.scan_files(split, rules_dir=rules) == {}
    settings.opengrep_interfile = True
    assert opengrep.scan_files(split, fragment=True, rules_dir=rules) == {}
    found = opengrep.scan_files(split, rules_dir=rules)
    assert [(f["rule_id"], f["line"]) for f in found["db.py"]] == [
        ("OPENGREP:secreview.python.taint-sql", 2)
    ]
    trace = found["db.py"][0]["analysis_evidence"]["trace"]
    assert any(node["path"] == "views.py" and node["role"] == "source" for node in trace)
    assert any(node["path"] == "db.py" and node["role"] == "sink" for node in trace)


@pytest.mark.skipif(shutil.which("opengrep") is None, reason="OpenGrep is not installed")
def test_interfile_taint_evidence_classifies_a_changed_middle_file(tmp_path, monkeypatch):
    """A real three-module taint path becomes new when only its middle module changes."""
    from security_review.reports.new_code import (
        ChangedRange,
        FindingClassification,
        FindingSnapshot,
        classify_finding,
    )

    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "interfile-test.yaml").write_text(
        "rules:\n"
        "  - id: interfile.input-to-system\n"
        "    mode: taint\n"
        "    pattern-sources:\n"
        "      - pattern: input()\n"
        "    pattern-sinks:\n"
        "      - pattern: os.system(...)\n"
        "    message: Input reaches an operating system command\n"
        "    languages: [python]\n"
        "    severity: ERROR\n"
        "    options:\n"
        "      taint_interfile: true\n",
        encoding="utf-8",
    )
    settings = SimpleNamespace(
        opengrep_enabled=True,
        opengrep_binary="opengrep",
        opengrep_rules_dir=str(rules),
        opengrep_timeout_seconds=120,
        opengrep_max_concurrent_scans=1,
        opengrep_max_concurrent_fragment_scans=1,
        opengrep_fragment_max_memory_mb=0,
        opengrep_jobs=1,
        opengrep_max_memory_mb=0,
        opengrep_taint_intrafile=True,
        opengrep_interfile=True,
        opengrep_interfile_depth=4,
        opengrep_interfile_timeout_seconds=60,
    )
    monkeypatch.setattr(opengrep, "get_settings", lambda: settings)
    original_run = opengrep._run

    def diagnostic_run(*args, **kwargs):
        process = original_run(*args, **kwargs)
        if process.returncode not in (0, 1):
            pytest.fail(f"OpenGrep diagnostic: {process.stderr[:4000]}")
        return process

    monkeypatch.setattr(opengrep, "_run", diagnostic_run)

    def scan(intermediate: str) -> dict:
        files = [
            ("a.py", "from b import step_b\nstep_b(input())\n"),
            (
                "b.py",
                "from c import sink_it\n"
                "def step_b(value):\n"
                f"    intermediate = {intermediate}\n"
                "    return sink_it(intermediate)\n",
            ),
            (
                "c.py",
                "import os\ndef sink_it(command):\n    os.system(command)\n",
            ),
        ]
        result = opengrep.scan_files(files, rules_dir=rules)
        assert "c.py" in result, "OpenGrep did not follow the taint path across all modules"
        assert len(result["c.py"]) == 1
        evidence = result["c.py"][0].get("analysis_evidence")
        assert evidence is not None, "OpenGrep did not return a dataflow trace"
        return {"finding": result["c.py"][0], "evidence": evidence}

    base = scan("value + 'x'")
    head = scan("value + 'y'")

    trace = head["evidence"]["trace"]
    assert any(node["path"] == "a.py" and node["role"] == "source" for node in trace)
    assert any(node["path"] == "b.py" and node["role"] == "intermediate" for node in trace)
    assert any(node["path"] == "c.py" and node["role"] == "sink" for node in trace)

    result = classify_finding(
        FindingSnapshot("same-finding", "c.py", head["finding"]["line"], head["evidence"]),
        [FindingSnapshot("same-finding", "c.py", base["finding"]["line"], base["evidence"])],
        [ChangedRange("b.py", 3, 3)],
    )
    assert result.classification == FindingClassification.NEW
    assert result.method == "taint_path"


def test_the_controller_scans_with_a_copy_of_the_rules_of_the_database(
    opengrep_rules_dir, monkeypatch
):
    # The rules live in the database: any replica scans with the rules saved by another one,
    # copied into its working directory (SECREVIEW_OPENGREP_RULES_DIR) only for OpenGrep
    monkeypatch.setattr(get_settings(), "opengrep_enabled", True)
    monkeypatch.setattr(opengrep_rule_store, "validate_rule", lambda rule_id, content: "ok")
    seen: list[dict[str, str]] = []

    def fake_scan_files(files, fragment=False, rules_dir=None):
        seen.append({path.stem: path.read_text() for path in rules_dir.glob("*.yaml")})
        assert rules_dir.is_relative_to(opengrep_rules_dir)
        return {}

    monkeypatch.setattr(opengrep, "scan_files", fake_scan_files)
    rule = "rules:\n  - id: acme.demo\n    pattern: eval($X)\n"
    opengrep_rule_store.save_rule("acme.demo", rule, create=True)
    codescan.scan_files([SourceFile("app.py", "eval(x)\n")])
    opengrep_rule_store.save_rule("acme.demo", rule.replace("eval", "exec"), create=False)
    codescan.scan_files([SourceFile("app.py", "eval(x)\n")])
    opengrep_rule_store.delete_rule("acme.demo")
    codescan.scan_files([SourceFile("app.py", "eval(x)\n")])

    assert seen == [{"acme.demo": rule}, {"acme.demo": rule.replace("eval", "exec")}, {}]


def test_normalize_result_preserves_only_taint_path_locations():
    path, finding = opengrep._normalize_result(
        {
            "check_id": "python.security.sql",
            "path": "db.py",
            "start": {"line": 24},
            "end": {"line": 24},
            "extra": {
                "message": "SQL injection",
                "severity": "ERROR",
                "lines": "cursor.execute(query)",
                "dataflow_trace": {
                    "taint_source": {
                        "content": "secret source excerpt",
                        "location": {"path": "app/web.py", "start": {"line": 10}},
                    },
                    "intermediate_vars": [
                        {
                            "content": "secret intermediate excerpt",
                            "location": {"path": "service.py", "start": {"line": 18}},
                        }
                    ],
                    "taint_sink": {
                        "content": "secret sink excerpt",
                        "location": {"path": "db.py", "start": {"line": 24}},
                    },
                },
            },
        }
    )
    assert path == "db.py"
    assert finding["analysis_evidence"] == {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [
            {"path": "app/web.py", "line": 10, "role": "source"},
            {"path": "service.py", "line": 18, "role": "intermediate"},
            {"path": "db.py", "line": 24, "role": "sink"},
        ],
    }
    assert "secret" not in repr(finding["analysis_evidence"])


def test_normalize_result_parses_opengrep_2_dataflow_steps():
    path, finding = opengrep._normalize_result(
        {
            "check_id": "python.security.sql",
            "path": "app/db.py",
            "start": {"line": 24},
            "end": {"line": 24},
            "extra": {
                "message": "SQL injection",
                "severity": "ERROR",
                "dataflow_trace": [
                    {
                        "kind": "source",
                        "location": {"path": "app/views.py", "start": {"line": 10}},
                        "children": [],
                    },
                    {
                        "kind": "through_call",
                        "location": {"path": "app/service.py", "start": {"line": 18}},
                        "children": [
                            {
                                "kind": "parameter",
                                "location": {"path": "app/service.py", "start": {"line": 16}},
                                "children": [],
                            },
                            {
                                "kind": "return",
                                "location": {"path": "app/service.py", "start": {"line": 19}},
                                "children": [],
                            },
                        ],
                    },
                    {
                        "kind": "sink",
                        "location": {"path": "app/db.py", "start": {"line": 24}},
                        "children": [],
                    },
                ],
            },
        }
    )
    assert path == "app/db.py"
    assert finding["analysis_evidence"]["trace"] == [
        {"path": "app/views.py", "line": 10, "role": "source"},
        {"path": "app/service.py", "line": 18, "role": "intermediate"},
        {"path": "app/service.py", "line": 16, "role": "intermediate"},
        {"path": "app/service.py", "line": 19, "role": "intermediate"},
        {"path": "app/db.py", "line": 24, "role": "sink"},
    ]


def test_relative_trace_paths_reject_paths_outside_workspace(tmp_path):
    workspace = tmp_path / "source"
    workspace.mkdir()
    (workspace / "app.py").write_text("print('ok')", encoding="utf-8")
    evidence = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [
            {"path": str(workspace / "app.py"), "line": 1, "role": "sink"},
            {"path": str(tmp_path / "outside.py"), "line": 1, "role": "source"},
            {"path": "../outside.py", "line": 1, "role": "source"},
        ],
    }
    assert opengrep._relative_trace_paths(evidence, workspace) == {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app.py", "line": 1, "role": "sink"}],
    }


def test_finding_analysis_evidence_is_bounded_and_location_only():
    from security_review.storage.models import FindingCreate, Severity

    finding = FindingCreate(
        title="SQL injection",
        severity=Severity.HIGH,
        description="Untrusted data reaches a SQL query.",
        analysis_evidence={
            "schema_version": 1,
            "engine": "opengrep",
            "trace": [{"path": "app.py", "line": 12, "role": "source", "content": "secret"}],
        },
    )
    assert finding.analysis_evidence == {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app.py", "line": 12, "role": "source"}],
    }

    with pytest.raises(ValueError, match="invalid taint location"):
        FindingCreate(
            title="SQL injection",
            severity=Severity.HIGH,
            description="Untrusted data reaches a SQL query.",
            analysis_evidence={
                "schema_version": 1,
                "engine": "opengrep",
                "trace": [{"path": "../outside.py", "line": 12, "role": "source"}],
            },
        )
