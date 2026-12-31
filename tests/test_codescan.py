"""Tests for the whole-codebase scan run by the controller (module and codebase-review prompt).

The listing of the files is done by the pipeline client: see test_ci_client.
"""

import json

import pytest
from mcp.client import Client

from security_review.config import get_settings
from security_review.engines import opengrep
from security_review.reports import services
from security_review.rules import codescan, rule_store
from security_review.rules.codescan import SourceFile
from security_review.server import mcp
from security_review.storage.models import Severity

FILES = [
    SourceFile("app/views.py", "import subprocess\nsubprocess.run(cmd, shell=True)\n"),
    SourceFile("app/ok.py", "print('hello')\n"),
    SourceFile("Dockerfile", "FROM python:latest\nUSER root\n"),
    SourceFile("settings.properties", 'password = "Sup3rSecret99"\n'),
]


# ── scan_files ───────────────────────────────────────────────────────────────


def test_scan_files_matches_and_masks_secrets():
    result = codescan.scan_files(FILES, listing="walk", root="shop")
    files = {entry["file"] for entry in result["files"]}
    assert files == {"app/views.py", "app/ok.py", "Dockerfile", "settings.properties"}
    assert (result["root"], result["listing"], result["files_scanned"]) == ("shop", "walk", 4)
    rules = {m["rule_id"] for entry in result["files"] for m in entry["matches"]}
    assert {"PY-004", "GEN-001"} <= rules
    assert "Sup3rSecret99" not in json.dumps(result)


def test_scan_files_detects_the_language_from_the_path_again():
    # A path whose type is not scanned is counted, whatever the client claims
    result = codescan.scan_files([SourceFile("README.md", "eval(x)\n")], unsupported=2)
    assert result["files_scanned"] == 0 and result["files_unsupported"] == 3


def test_scan_files_reports_skipped_and_oversized_files(monkeypatch):
    monkeypatch.setattr(get_settings(), "max_scan_file_chars", 20)
    big = SourceFile("big.py", "x = 1\n" * 10)
    result = codescan.scan_files([big, FILES[1]], [("blob.py", "binary file")], excluded=3)
    reasons = {entry["file"]: entry["reason"] for entry in result["skipped"]}
    assert reasons["blob.py"] == "binary file"
    assert reasons["big.py"].startswith("larger than 20 characters")
    assert result["files_skipped"] == 5 and result["files_scanned"] == 1


def test_scan_content_adds_the_opengrep_matches_of_the_fragment(monkeypatch):
    monkeypatch.setattr(get_settings(), "opengrep_enabled", True)
    scanned: list = []
    opengrep_match = {"rule_id": "OPENGREP:secreview.python.eval", "line": 1}

    def fake_opengrep(files, fragment, rules_dir=None):
        assert fragment  # in the slots of the fragments, not of the pipelines
        scanned.extend(files)
        return {files[0][0]: [opengrep_match]}

    monkeypatch.setattr(opengrep, "scan_files", fake_opengrep)

    result = codescan.scan_content(FILES[0].content, "py")

    # OpenGrep picks its rules from the name of the file: one of the language of the fragment
    assert scanned == [("fragment.py", FILES[0].content)]
    assert (result["language"], result["engines"]) == ("python", ["rules", "opengrep"])
    assert {m["rule_id"] for m in result["matches"]} >= {"PY-004", opengrep_match["rule_id"]}
    # No slot for the fragments: the rules only
    monkeypatch.setattr(get_settings(), "opengrep_max_concurrent_fragment_scans", 0)
    assert codescan.scan_content(FILES[0].content, "py")["engines"] == ["rules"]


def test_scan_files_refuses_too_many_files(monkeypatch):
    monkeypatch.setattr(get_settings(), "max_scan_files", 3)
    with pytest.raises(ValueError, match="SECREVIEW_MAX_SCAN_FILES"):
        codescan.scan_files(FILES)


def test_scan_files_reports_suppressed_matches():
    source = SourceFile("a.py", "subprocess.run(c, shell=True)  # secreview:ignore PY-004\n")
    result = codescan.scan_files([source])
    assert result["matches_count"] == 0 and result["suppressed_count"] == 1


def test_scan_files_applies_internal_rules():
    rule_store.import_packs(
        [
            (
                "p.toml",
                'disabled_rules = ["PY-001"]\n[[rules]]\nid = "ACME-001"\ntitle = "Legacy"\n'
                'severity = "high"\nlanguages = ["python"]\npattern = "LegacyCrypto"\n',
            )
        ]
    )
    result = codescan.scan_files([SourceFile("app.py", "LegacyCrypto.encrypt(x)\neval(y)\n")])
    found = {match["rule_id"] for entry in result["files"] for match in entry["matches"]}
    assert "ACME-001" in found
    assert "PY-001" not in found


def test_to_findings_sorted_with_categories():
    result = codescan.scan_files(FILES)
    findings = codescan.to_findings(result)
    assert findings[0].severity in (Severity.CRITICAL, Severity.HIGH)
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["GEN-001"].category == "secret"
    assert by_rule["PY-004"].category == "code" and by_rule["PY-004"].file_path == "app/views.py"
    assert codescan.blocking_count(result, Severity.CRITICAL) <= len(findings)


# ── save and SARIF ───────────────────────────────────────────────────────────


def test_save_stores_a_code_scan_report():
    result = codescan.scan_files(FILES, [("blob.py", "binary file")], root="shop")
    saved = codescan.save(result, "demo", branch="main", author="alice", submitted_by="jenkins")
    report = services.get_report(saved["report_id"])
    assert report.reviewer == "security-review-ci scan-codebase"
    assert (report.author, report.submitted_by, report.branch) == ("alice", "jenkins", "main")
    assert report.review_type == "scan-codebase"
    assert "Codebase shop" in report.scope and "not scanned: blob.py" in report.scope
    assert {f.file_path for f in report.findings} >= {"app/views.py"}
    assert "Sup3rSecret99" not in json.dumps(report.model_dump(mode="json"))
    # The files of the scan, scanned ones first, are listed with the report
    files = {f.path: f for f in report.scanned_files}
    assert report.scanned_files[-1].path == "blob.py" and files["blob.py"].reason == "binary file"
    assert files["app/views.py"].language == "python" and files["app/views.py"].matches >= 1
    assert files["app/ok.py"].matches == 0 and files["app/ok.py"].reason is None


def test_a_marker_proposes_a_status_once_and_never_closes_the_finding():
    def scan(marker: str) -> dict:
        source = SourceFile("app.py", f"import subprocess\nsubprocess.run(c, shell=True){marker}\n")
        saved = codescan.save(codescan.scan_files([source]), "demo", submitted_by="ci")
        return services.get_report(saved["report_id"]).findings

    found = next(f for f in scan("") if f.rule_id == "PY-004")
    read = lambda: services.get_project_finding(found.id)  # noqa: E731

    # No reason, or the text the editors insert: nothing to decide on
    for marker in ("  # secreview:ignore PY-004", "  # secreview:ignore PY-004 (justify)"):
        scan(marker)
        assert read()["proposed_status"] is None
    # A reason: proposed (secrets masked), but the finding stays open and in the gate
    reason = "fixed command, password = 'Sup3rSecret99'"
    scan(f"  # secreview:ignore PY-004 ({reason})")
    item = read()
    assert (item["status"], item["proposed_status"]) == ("open", "false_positive")
    assert item["proposed_by"] == "secreview:ignore"
    assert item["proposed_reason"].startswith("fixed command")
    assert "Sup3rSecret99" not in item["proposed_reason"]
    assert services.evaluate_gate("demo", Severity.LOW)["passed"] is False
    # Rejected: the same reason does not come back, another one does
    services.clear_finding_proposal(found.id, "alice")
    scan(f"  # secreview:ignore PY-004 ({reason})")
    assert read()["proposed_status"] is None
    scan("  # secreview:ignore PY-004 constant command, no user input")
    assert read()["proposed_reason"] == "constant command, no user input"


def test_save_keeps_most_severe_within_limit(monkeypatch):
    monkeypatch.setattr(get_settings(), "max_findings_per_report", 1)
    saved = codescan.save(codescan.scan_files(FILES), "demo")
    stored = services.get_report(saved["report_id"])
    assert len(stored.findings) == 1 and "Only the 1 most severe" in stored.summary


def test_to_sarif_with_and_without_a_saved_report():
    result = codescan.scan_files(FILES)
    log = codescan.to_sarif(result, "demo", commit_sha="abc123")
    results = log["runs"][0]["results"]
    assert results and results[0]["level"] in ("error", "warning", "note")
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results}
    assert "app/views.py" in uris

    saved = codescan.save(result, "demo")
    stored = codescan.to_sarif(result, "demo", saved)
    assert len(stored["runs"][0]["results"]) == len(results)


# ── codebase-review prompt ───────────────────────────────────────────────────


@pytest.mark.anyio
async def test_codebase_review_prompt():
    async with Client(mcp) as client:
        prompts = {p.name for p in (await client.list_prompts()).prompts}
        assert "codebase-review" in prompts
        result = await client.get_prompt(
            "codebase-review",
            {"languages": "python, angular", "scan_results": '{"matches_count": 3}'},
        )
    text = result.messages[0].content.text
    assert "whole codebase" in text and "(python, angular)" in text
    assert '"matches_count": 3' in text
    assert "Coverage" in text and "save_security_report" in text
    # The files read are declared, so that the unread scan leads can be listed
    assert "`files_reviewed`" in text and "`review_group`" in text
    # The branch is never inferred from the checkout: the user gives it
    assert "Ask the user for the repository branch" in text
    assert "`git branch --show-current`" not in text
    assert "`git rev-parse HEAD`" in text
    # The command of scan_codebase carries the branch: only the commit is left to add
    assert "already carries the supplied branch" in text and "--commit <commit_sha>" in text


@pytest.mark.anyio
async def test_codebase_review_prompt_rejects_huge_scan_results(monkeypatch):
    monkeypatch.setattr(get_settings(), "max_content_chars", 10)
    async with Client(mcp) as client:
        with pytest.raises(Exception, match="too large"):
            await client.get_prompt("codebase-review", {"scan_results": "x" * 11})


def test_context_files_only_report_the_flows_of_the_changed_files(monkeypatch):
    """scan-codebase --changed: a lead of an unchanged file is reported only when the data comes
    from (or goes through) a changed one."""

    def step(path: str, line: int, role: str) -> dict:
        return {"path": path, "line": line, "role": role}

    def scan(sources):
        def match(line, *trace):
            return {
                "rule_id": "OPENGREP:secreview.python.taint-sql",
                "title": "SQL",
                "severity": "high",
                "cwe": "CWE-89",
                "line": line,
                "excerpt": "",
                "advice": "",
                "analysis_evidence": {"trace": list(trace)},
            }

        crossing = match(5, step("route.py", 7, "source"), step("dao.py", 5, "sink"))
        inside = match(9, step("dao.py", 8, "source"), step("dao.py", 9, "sink"))
        matches = {"dao.py": [crossing, inside]}
        return {
            "files": [
                {"matches": matches.get(s.path, []), "suppressed": [], "truncated": False}
                for s in sources
            ],
            "engines": ["rules", "opengrep"],
        }

    monkeypatch.setattr(codescan.backend, "scan", scan)
    files = [SourceFile("route.py", "x\n"), SourceFile("dao.py", "x\n"), SourceFile("a.py", "x\n")]

    result = codescan.scan_files(files, context=["dao.py", "a.py"])

    assert [entry["file"] for entry in result["files"]] == ["route.py", "dao.py"]
    [lead] = result["files"][1]["matches"]
    assert lead["flow"] == ["route.py:7", "dao.py:5"]
    # The verdict and the counts are those of the change, not of its context
    assert (result["matches_count"], result["by_severity"]["high"]) == (1, 1)
    assert (result["files_scanned"], result["context_files"]) == (1, 2)
