"""Tests for the search of the advisory database and the projects it affects."""

import csv
import io
from datetime import timedelta

from test_advisories import osv
from test_depscan import load

from security_review.deps import depscan, exposure
from security_review.reports import services
from security_review.storage.database import session_scope
from security_review.storage.models import SecurityReport, Severity, utcnow
from security_review.storage.projects import ensure_project


def scan(project, content, filename="requirements.txt", **fields):
    """Save the dependency scan of one file."""
    return depscan.save(depscan.scan_files([(filename, content)]), project, **fields)["report_id"]


def ids(page):
    return [item["advisory_id"] for item in page["advisories"]]


def test_an_advisory_published_after_the_scan_names_the_projects_it_affects(tmp_path):
    scan("shop", "requests==2.19.0\n")
    scan("billing", "requests==2.31.0\n")
    scan("secret", "requests==2.19.0\n")
    with session_scope() as session:
        ensure_project(session, "never-scanned")
    load(
        osv("GHSA-new", fixed="2.20.0", aliases=["CVE-2026-1"], published="2026-12-30T00:00:00Z"),
        osv("GHSA-old", fixed="2.20.0", severity="HIGH", published="2020-01-01T00:00:00Z"),
        osv("GHSA-other", package="requests-oauth", aliases=["CVE-2026-10"]),
        tmp_path=tmp_path,
    )
    visible = {"shop", "billing", "never-scanned"}

    # Without a search: what affects the projects, the latest published first
    page = exposure.list_vulnerabilities(visible)
    assert ids(page) == ["GHSA-new", "GHSA-old"]
    [impact] = page["advisories"][0]["impacts"]
    assert (impact["project"], impact["version"], impact["file"]) == (
        "shop",
        "2.19.0",
        "requirements.txt",
    )
    assert impact["recommended_upgrade"] == "2.20.0"
    # Unknown is not safe: the project without a scan is named, the one out of scope never is
    assert (page["projects_checked"], page["projects_unchecked"]) == (2, ["never-scanned"])
    assert ids(exposure.list_vulnerabilities(visible, severities=[Severity.HIGH])) == ["GHSA-old"]
    assert ids(exposure.list_vulnerabilities(visible, sort_by="severity"))[0] == "GHSA-old"

    # By id or alias (the whole one), affected projects or not
    [found] = exposure.list_vulnerabilities(visible, "cve-2026-1")["advisories"]
    assert (found["advisory_id"], found["projects_affected"]) == ("GHSA-new", 1)

    # Filtered by project: only what affects it, also with a search, never out of the scope
    def of(project, search=None):
        return exposure.list_vulnerabilities(visible, search, only=[project])

    assert ids(of("shop")) == ids(of("shop", "requests")) == ["GHSA-new", "GHSA-old"]
    assert ids(of("billing")) == ids(of("billing", "requests")) == []
    assert ids(of("secret")) == ids(of("secret", "requests")) == []


def test_search_of_a_package_and_of_one_of_its_versions(tmp_path):
    load(
        osv("GHSA-1", package="lodash", ecosystem="npm", fixed="4.17.21"),
        osv("GHSA-2", package="lodash-es", ecosystem="npm", published="2026-12-30"),
        osv("GHSA-3", package="org.apache:log4j-core", ecosystem="Maven", fixed="2.17.0"),
        osv("GHSA-4", package="Foo_Bar", ecosystem="PyPI"),
        osv("GHSA-5", package="@scope/pkg", ecosystem="npm", fixed="2.0.0"),
        tmp_path=tmp_path,
    )

    def search(text):
        return ids(exposure.list_vulnerabilities(None, text))

    assert search("Lodash") == ["GHSA-1", "GHSA-2"]  # the exact name first
    assert search("lodash@4.17.20") == ["GHSA-1"]
    assert search("lodash@4.17.21") == []
    assert search("log4j-core@2.14.1") == ["GHSA-3"]
    assert search("foo.bar") == ["GHSA-4"]
    assert search("@scope/pkg") == search("@scope/pkg@1.0.0") == ["GHSA-5"]
    assert search("%") == []


def test_a_project_is_judged_on_its_default_branch(tmp_path):
    load(osv(fixed="2.20.0"), tmp_path=tmp_path)
    with session_scope() as session:
        ensure_project(session, "shop").default_branch = "main"
    # Two parts of a monorepo scanned apart for one commit, then a feature branch
    scan("shop", "requests==2.19.0\n", "api/requirements.txt", branch="main", commit_sha="b" * 40)
    scan("shop", "flask==1.0\n", "web/requirements.txt", branch="main", commit_sha="b" * 40)
    scan("shop", "requests==2.31.0\n", "api/requirements.txt", branch="fix", commit_sha="c" * 40)
    [found] = exposure.list_vulnerabilities(None)["advisories"]
    assert [(i["file"], i["branch"]) for i in found["impacts"]] == [
        ("api/requirements.txt", "main")
    ]

    # The next scan of the default branch replaces them
    scan("shop", "requests==2.31.0\n", "api/requirements.txt", branch="main", commit_sha="d" * 40)
    assert exposure.list_vulnerabilities(None)["total"] == 0


def test_the_purge_keeps_the_scan_a_new_advisory_is_compared_with(tmp_path):
    lock = "[[package]]\nname = 'requests'\nversion = '2.19.0'\nsource = {registry = 'x'}\n"
    old = scan("shop", lock, "uv.lock")  # without any finding
    services.save_report("shop", "Latest clean review", [])
    with session_scope() as session:
        session.get(SecurityReport, old).created_at = utcnow() - timedelta(days=365)
    assert services.prune_empty_reports(90)["deleted"] == 0
    load(osv(fixed="2.20.0"), tmp_path=tmp_path)
    assert exposure.list_vulnerabilities(None)["advisories"][0]["projects_affected"] == 1


def test_csv_export_lists_every_impact_and_neutralizes_formulas(tmp_path, monkeypatch):
    vector = "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
    scan("shop", "requests==2.19.0\n")
    scan("billing", "requests==2.19.0\n")
    with session_scope() as session:
        ensure_project(session, "never-scanned")
    load(
        osv("GHSA-1", fixed="2.20.0", summary='=HYPERLINK("http://evil")')
        | {"severity": [{"type": "CVSS_V3", "score": f"CVSS:3.1/{vector}"}]},
        osv("GHSA-2", package="requests-oauth"),
        tmp_path=tmp_path,
    )
    page = exposure.list_vulnerabilities(None, "requests")
    assert [item["cvss_score"] for item in page["advisories"]] == [7.5, None]
    monkeypatch.setattr(exposure, "MAX_IMPACTS", 1)  # bound of a page, not of the export
    content, truncated = exposure.export_csv(None, "requests")
    rows = list(csv.DictReader(io.StringIO(content)))
    assert [(r["status"], r["project"], r["advisory_id"]) for r in rows] == [
        ("affected", "billing", "GHSA-1"),
        ("affected", "shop", "GHSA-1"),
        ("none_known", "", "GHSA-2"),
        ("not_checked", "never-scanned", ""),
    ]
    assert rows[0]["summary"].startswith("'=")
    assert [r["cvss_score"] for r in rows] == ["7.5", "7.5", "", ""]
    assert truncated is False

    monkeypatch.setattr(exposure, "MAX_EXPORT_ADVISORIES", 1)
    assert exposure.export_csv(None, "requests")[1] is True
