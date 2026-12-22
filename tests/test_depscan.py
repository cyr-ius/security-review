"""Tests for the dependency scan (parsing + advisory matching + findings)."""

import json
from datetime import UTC, datetime, timedelta

import pytest
from sqlmodel import select
from test_advisories import osv

from security_review.config import get_settings
from security_review.deps import advisories, depscan
from security_review.reports import services
from security_review.storage.database import session_scope
from security_review.storage.models import Advisory, SecurityReport, Severity

REQUIREMENTS = "flask==1.0\nrequests==2.19.0\n"


def load(*records, tmp_path):
    """Import OSV records through a temporary directory."""
    for index, record in enumerate(records):
        (tmp_path / f"{index}.json").write_text(json.dumps(record), encoding="utf-8")
    return advisories.import_advisories(tmp_path)


def test_without_database_the_check_is_skipped_and_explained():
    result = depscan.scan_dependencies(REQUIREMENTS, "requirements.txt")
    assert result["vulnerability_check"] == "skipped_no_advisory_database"
    assert result["vulnerabilities"] == []
    assert any("CANNOT" in note for note in result["notes"])


def test_vulnerable_component_is_found_with_line_and_upgrade(tmp_path):
    load(osv(severity="HIGH", fixed="2.20.0"), tmp_path=tmp_path)
    result = depscan.scan_dependencies(REQUIREMENTS, "requirements.txt")
    assert result["vulnerability_check"] == "performed"
    (vuln,) = result["vulnerabilities"]
    assert (vuln["package"], vuln["version"], vuln["line"]) == ("requests", "2.19.0", 2)
    assert vuln["severity"] == "high" and vuln["severity_known"] is True
    assert vuln["recommended_upgrade"] == "2.20.0"


def test_vulnerable_component_is_found_in_uv_lock(tmp_path):
    load(osv(severity="HIGH", fixed="2.20.0"), tmp_path=tmp_path)
    lock = (
        'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.19.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    result = depscan.scan_dependencies(lock, "uv.lock")
    assert result["vulnerability_check"] == "performed"
    (vuln,) = result["vulnerabilities"]
    assert (vuln["package"], vuln["version"]) == ("requests", "2.19.0")
    assert vuln["recommended_upgrade"] == "2.20.0"


def test_fixed_version_is_not_reported(tmp_path):
    load(osv(fixed="2.0.0"), tmp_path=tmp_path)
    assert depscan.scan_dependencies(REQUIREMENTS, "requirements.txt")["vulnerabilities"] == []


def test_ecosystem_without_advisory_is_reported(tmp_path):
    load(osv(), tmp_path=tmp_path)
    result = depscan.scan_dependencies(
        '{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0"}}}',
        "package-lock.json",
    )
    assert result["vulnerability_check"] == "skipped_no_advisories_for_ecosystem"


SBOM = json.dumps(
    {
        "bomFormat": "CycloneDX",
        "components": [
            {"purl": "pkg:maven/org.springframework/spring-web@5.3.0"},
            {"purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8"},
            {"purl": "pkg:npm/lodash@4.17.0"},
        ],
    }
)


def test_transitive_maven_dependency_is_found_in_a_cyclonedx_sbom(tmp_path):
    load(
        osv(
            "GHSA-1",
            package="com.fasterxml.jackson.core:jackson-databind",
            ecosystem="Maven",
            fixed="2.9.10",
            severity="CRITICAL",
        ),
        tmp_path=tmp_path,
    )
    result = depscan.scan_dependencies(SBOM, "bom.json")
    assert result["vulnerability_check"] == "performed"
    assert result["is_lockfile"] and result["components_resolved"] == 3
    (vuln,) = result["vulnerabilities"]
    assert (vuln["package"], vuln["version"]) == (
        "com.fasterxml.jackson.core:jackson-databind",
        "2.9.8",
    )
    assert vuln["recommended_upgrade"] == "2.9.10"
    # npm has no advisory: the check still ran for Maven, and the gap is reported
    assert any("no npm advisory" in note for note in result["notes"])
    (finding,) = [f for f in depscan.to_findings(result) if f.rule_id == "GHSA-1"]
    assert finding.file_path == "bom.json" and finding.severity.value == "critical"


GO_MOD = """module example.com/app

go 1.22

require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.0.0-20220127200216-cd36cc0744dd // indirect
)
"""
CARGO_LOCK = """version = 3

[[package]]
name = "app"
version = "0.1.0"

[[package]]
name = "time"
version = "0.1.43"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
PACKAGES_LOCK = json.dumps(
    {
        "version": 1,
        "dependencies": {
            "net8.0": {"Newtonsoft.Json": {"type": "Direct", "resolved": "12.0.1"}},
        },
    }
)

COMPOSER_LOCK = json.dumps(
    {"packages": [{"name": "guzzlehttp/guzzle", "version": "v7.4.1"}], "packages-dev": []}
)
GEMFILE_LOCK = """GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.13.1-x86_64-linux)
      racc (~> 1.4)

PLATFORMS
  x86_64-linux
"""
PUBSPEC_LOCK = """packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "0.13.0"
"""
MIX_LOCK = """%{
  "plug": {:hex, :plug, "1.14.0", "abc", [:mix], [], "hexpm", "def"},
}
"""


@pytest.mark.parametrize(
    ("content", "filename", "record", "expected"),
    [
        (
            COMPOSER_LOCK,
            "composer.lock",
            osv("GHSA-p", "guzzlehttp/guzzle", "Packagist", fixed="7.4.5"),
            ("guzzlehttp/guzzle", "7.4.1", None, "7.4.5"),
        ),
        (
            GEMFILE_LOCK,
            "Gemfile.lock",
            osv("GHSA-r", "nokogiri", "RubyGems", fixed="1.13.2"),
            ("nokogiri", "1.13.1", 4, "1.13.2"),
        ),
        (
            PUBSPEC_LOCK,
            "pubspec.lock",
            osv("GHSA-d", "http", "Pub", fixed="0.13.3"),
            ("http", "0.13.0", 2, "0.13.3"),
        ),
        (
            MIX_LOCK,
            "mix.lock",
            osv("GHSA-x", "plug", "Hex", fixed="1.14.2"),
            ("plug", "1.14.0", 2, "1.14.2"),
        ),
        (
            GO_MOD,
            "go.mod",
            osv("GO-1", "golang.org/x/net", "Go", fixed="0.7.0"),
            ("golang.org/x/net", "v0.0.0-20220127200216-cd36cc0744dd", 7, "0.7.0"),
        ),
        (
            CARGO_LOCK,
            "Cargo.lock",
            osv("RUSTSEC-1", "time", "crates.io", introduced="0.1.0", fixed="0.2.23"),
            ("time", "0.1.43", None, "0.2.23"),
        ),
        (
            PACKAGES_LOCK,
            "packages.lock.json",
            osv("GHSA-n", "newtonsoft.json", "NuGet", fixed="13.0.1"),
            ("Newtonsoft.Json", "12.0.1", None, "13.0.1"),
        ),
    ],
)
def test_lockfile_components_of_other_ecosystems_are_matched(
    tmp_path, content, filename, record, expected
):
    load(record, tmp_path=tmp_path)
    result = depscan.scan_dependencies(content, filename)
    assert result["vulnerability_check"] == "performed" and result["is_lockfile"]
    (vuln,) = result["vulnerabilities"]
    found = (vuln["package"], vuln["version"], vuln["line"], vuln["recommended_upgrade"])
    assert found == expected


def test_sbom_without_advisories_for_any_of_its_ecosystems_is_skipped(tmp_path):
    load(osv(), tmp_path=tmp_path)
    result = depscan.scan_dependencies(SBOM, "bom.json")
    assert result["vulnerability_check"] == "skipped_no_advisories_for_ecosystem"
    assert any("Maven, npm" in note for note in result["notes"])


def test_unknown_severity_defaults_to_medium(tmp_path):
    load(osv(fixed="2.20.0"), tmp_path=tmp_path)
    (vuln,) = depscan.scan_dependencies(REQUIREMENTS, "requirements.txt")["vulnerabilities"]
    assert vuln["severity"] == "medium" and vuln["severity_known"] is False
    (finding,) = [
        f
        for f in depscan.to_findings(depscan.scan_dependencies(REQUIREMENTS, "requirements.txt"))
        if f.rule_id == "PYSEC-1"
    ]
    assert "medium is assumed" in finding.description


def test_stale_database_adds_a_note(tmp_path):
    load(osv(fixed="2.20.0"), tmp_path=tmp_path)
    with session_scope() as session:
        for row in session.exec(select(Advisory)):
            row.imported_at = datetime.now(UTC) - timedelta(days=90)
            session.add(row)
    result = depscan.scan_dependencies(REQUIREMENTS, "requirements.txt")
    assert any("days ago" in note for note in result["notes"])


def test_findings_can_be_saved_as_a_report(tmp_path):
    load(
        osv(severity="CRITICAL", fixed="2.20.0"),
        osv("PYSEC-2", fixed="2.20.0", summary="Requests:  Header\ninjection"),
        tmp_path=tmp_path,
    )
    result = depscan.scan_dependencies("requests==2.19.0\nflask\n", "requirements.txt")
    findings = depscan.to_findings(result)
    assert {f.rule_id for f in findings} == {"PYSEC-1", "PYSEC-2", "DEP-001"}
    assert all(f.category == "dependency" for f in findings)
    # Two advisories of one component: the title tells them apart, the summary counts it once
    titles = {f.rule_id: f.title for f in findings}
    assert titles["PYSEC-1"] == "requests 2.19.0: Issue in requests"
    assert titles["PYSEC-2"] == "requests 2.19.0: Header injection"
    content = depscan.report_content([result])
    assert "1 vulnerable component(s) (2 advisory(ies))" in content["summary"]
    saved = services.save_report(project="demo", summary="Dependency scan", findings=findings)
    assert saved["findings_count"] == 3
    assert saved["risk_level"] == "critical"


# ── Scans sent by security-review-ci scan-deps ───────────────────────────────


def test_scan_files_keeps_the_relative_path_and_counts_blocking_entries(tmp_path):
    load(osv(severity="HIGH", fixed="2.20.0"), tmp_path=tmp_path)
    results = depscan.scan_files([("backend\\requirements.txt", "requests==2.19.0\nflask\n")])
    # The manifests of a monorepo keep distinct findings
    assert results[0]["file"] == "backend/requirements.txt"
    assert depscan.blocking_count(results, Severity.HIGH) == 1
    assert depscan.blocking_count(results, Severity.LOW) == 2
    assert depscan.blocking_count(results, Severity.CRITICAL) == 0


def test_scan_files_limits_and_errors(monkeypatch):
    with pytest.raises(ValueError, match="No dependency file"):
        depscan.scan_files([])
    with pytest.raises(ValueError, match="Unsupported"):
        depscan.scan_files([("notes.md", "x")])
    monkeypatch.setattr(get_settings(), "max_scan_files", 1)
    with pytest.raises(ValueError, match="SECREVIEW_MAX_SCAN_FILES"):
        depscan.scan_files([("requirements.txt", "flask==1.0\n")] * 2)
    monkeypatch.setattr(get_settings(), "max_dependency_chars", 5)
    with pytest.raises(ValueError, match="SECREVIEW_MAX_DEPENDENCY_CHARS"):
        depscan.scan_files([("requirements.txt", "flask==1.0\n")])


def test_scan_files_require_database():
    assert depscan.scan_files([("requirements.txt", "flask==1.0\n")])
    with pytest.raises(ValueError, match="require_database"):
        depscan.scan_files([("requirements.txt", "flask==1.0\n")], require_database=True)


def test_save_stores_a_dependency_scan_report(tmp_path):
    load(osv(severity="CRITICAL", fixed="2.20.0"), tmp_path=tmp_path)
    results = depscan.scan_files([("requirements.txt", "requests==2.19.0\n")])
    saved = depscan.save(results, "demo", commit_sha="abc123", author="alice", submitted_by="ci")
    report = services.get_report(saved["report_id"])
    assert (saved["review_type"], saved["risk_level"]) == ("dependency-scan", "critical")
    assert report.reviewer == "security-review-ci scan-deps"
    assert (report.author, report.submitted_by, report.scope) == ("alice", "ci", "requirements.txt")
    [listed] = report.scanned_files
    assert (listed.path, listed.ecosystem, listed.components) == ("requirements.txt", "PyPI", 1)
    assert (listed.matches, listed.vulnerability_check) == (len(report.findings), "performed")


def test_save_keeps_the_dependency_inventory_of_the_scan(monkeypatch):
    results = depscan.scan_files(
        [("svc/requirements.txt", "Flask_Login==0.6.0\nrequests>=2\n"), ("go.mod", GO_MOD)]
    )
    saved = depscan.save(results, "demo")
    with session_scope() as session:
        stored = json.loads(session.get(SecurityReport, saved["report_id"]).dependency_inventory)
    # Resolved components only, with their normalized names, per file
    assert stored["complete"] is True
    assert stored["files"]["svc/requirements.txt"] == [["PyPI", "flask-login", "0.6.0"]]
    assert "go.mod" in stored["files"]

    # Above the limit nothing is kept: the diff-aware gate treats the snapshot as incomplete
    monkeypatch.setattr(get_settings(), "max_dependency_inventory", 1)
    saved = depscan.save(depscan.scan_files([("go.mod", GO_MOD)]), "demo")
    with session_scope() as session:
        stored = json.loads(session.get(SecurityReport, saved["report_id"]).dependency_inventory)
    assert (stored["complete"], stored["files"]) == (False, {})
