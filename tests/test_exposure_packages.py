"""Tests for the vulnerable packages of the projects."""

import csv
import io

from test_advisories import osv
from test_depscan import load
from test_exposure import scan

from security_review.deps import exposure_packages
from security_review.storage.database import session_scope
from security_review.storage.models import ExploitSignal, Severity
from security_review.storage.projects import ensure_project


def names(page):
    return [(item["name"], item["version"]) for item in page["packages"]]


def test_one_row_per_package_version_with_a_single_safe_upgrade(tmp_path):
    scan("shop", "requests==2.19.0\n")
    scan("billing", "requests==2.19.0\n")
    scan("blog", "requests==2.25.0\n")
    scan("secret", "requests==2.19.0\n")
    load(
        osv("GHSA-1", fixed="2.20.0", aliases=["CVE-2026-1"]),
        osv("PYSEC-1", fixed="2.20.0", aliases=["CVE-2026-1"], severity="CRITICAL"),
        osv("GHSA-2", fixed="2.22.0", severity="LOW"),
        # Affects the version that fixes the others, not the one in use
        osv("GHSA-3", introduced="2.22.0", fixed="2.26.0", severity="HIGH"),
        osv("GHSA-4", fixed=None, severity="LOW"),
        tmp_path=tmp_path,
    )
    visible = {"shop", "billing", "blog"}

    page = exposure_packages.list_packages(visible)
    assert names(page) == [("requests", "2.19.0"), ("requests", "2.25.0")]
    first, second = page["packages"]
    # The aliases are one issue, of the worst severity
    assert [item["severity"] for item in first["advisories"]] == ["critical", "low", "low"]
    assert (first["severity"], first["advisories_total"]) == ("critical", 3)
    assert [use["project"] for use in first["uses"]] == ["billing", "shop"]
    # 2.22.0 fixes what has a fix but brings GHSA-3: the next one is free of it; GHSA-4 stays
    assert (first["upgrade"], first["unresolved"]) == ("2.26.0", 1)
    assert (second["upgrade"], second["unresolved"]) == ("2.26.0", 1)
    assert names(exposure_packages.list_packages(visible, severities=[Severity.HIGH])) == [
        ("requests", "2.25.0")
    ]
    assert exposure_packages.list_packages(visible, only=["secret"])["total"] == 0


def test_search_sort_and_export_of_the_packages(tmp_path):
    scan("shop", "requests==2.19.0\nflask==1.0\nflask-login==0.1\nsafe==1.0\n")
    with session_scope() as session:
        ensure_project(session, "never-scanned")
        session.add(ExploitSignal(cve="CVE-2026-1007", kev_added="2026-12-01", epss=0.9))
    load(
        osv("GHSA-1", severity="CRITICAL", fixed="2.20.0"),
        osv("GHSA-2", package="flask", fixed=None, severity="LOW", aliases=["CVE-2026-1007"]),
        osv("GHSA-3", package="flask-login", fixed="0.2", severity="LOW"),
        tmp_path=tmp_path,
    )

    def search(text=None, **options):
        page = exposure_packages.list_packages(None, text, **options)
        return [item["name"] for item in page["packages"]]

    # What is exploited comes before a worse severity
    assert search() == ["flask", "requests", "flask-login"]
    assert search(sort_by="package", descending=False) == ["flask", "flask-login", "requests"]
    assert search(exploited=True) == ["flask"]
    assert search("FLASK") == ["flask", "flask-login"]
    assert search("flask@1.0") == search("cve-2026-1007") == ["flask"]
    assert search("flask@2.0") == search("safe") == []

    content, truncated = exposure_packages.export_csv(None, "flask")
    rows = list(csv.DictReader(io.StringIO(content)))
    assert truncated is False
    assert [(r["status"], r["package"], r["upgrade"], r["unresolved"]) for r in rows] == [
        ("affected", "flask", "", "1"),
        ("affected", "flask-login", "0.2", "0"),
        ("not_checked", "", "", ""),
    ]
