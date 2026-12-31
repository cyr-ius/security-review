"""Summary of a project against security frameworks (reports.frameworks)."""

import json
from datetime import timedelta

import pytest

from security_review.auth import access_control
from security_review.deps import advisories, depscan
from security_review.reports import frameworks, services
from security_review.rules import registry
from security_review.storage.models import (
    ChecklistResult,
    FindingCreate,
    FindingStatus,
    ReviewType,
    utcnow,
)

GROUP = "0123456789abcdef0123456789abcdef"


def _finding(title: str, severity: str = "high", **fields) -> FindingCreate:
    return FindingCreate(title=title, severity=severity, description="A flaw", **fields)


def _summary(project: str = "shop-api") -> tuple[dict, dict, dict]:
    """The summary, and the requirements of the OWASP Top 10 and of the CRA by id."""
    summary = frameworks.project_frameworks(project)
    owasp, cra = (
        {item["id"]: item for item in framework["requirements"]}
        for framework in summary["frameworks"]
    )
    return summary, owasp, cra


def test_open_findings_are_classified_on_the_default_branch_only():
    """The CWE classifies a finding, else its OWASP label (2021 or 2025); a dependency goes to
    the supply chain whatever its CWE. Another branch and the info findings do not count."""
    services.save_report(
        "shop-api",
        "Review of main",
        [
            _finding("SQL injection", "critical", cwe="CWE-89", owasp="A01:2021"),
            _finding("SSRF without a CWE", owasp="A10:2021 SSRF", file_path="a.py"),
            _finding("Vulnerable library", category="sca", cwe="CWE-79", file_path="uv.lock"),
            _finding("Catastrophic regex", "low", cwe="CWE-1333", file_path="b.py"),
            _finding("Observation", "info", cwe="CWE-778"),
        ],
        branch="main",
    )
    services.save_report(
        "shop-api", "Feature", [_finding("Weak hash", cwe="CWE-327")], branch="feat/x"
    )
    _, owasp, _ = _summary()
    assert owasp["A04"]["open_findings"] == 1  # default branch unknown: every branch counts

    access_control.set_default_branch("shop-api", "main", "user:alice")
    summary, owasp, cra = _summary()

    assert summary["branch"] == "main"
    assert {key: item["open_findings"] for key, item in owasp.items() if item["open_findings"]} == {
        "A01": 1,
        "A03": 1,
        "A05": 1,
    }
    assert owasp["A05"]["worst_severity"] == "critical" and owasp["A05"]["top_cwes"] == ["CWE-89"]
    assert summary["frameworks"][0]["unclassified_findings"] == 1
    # Every open finding is a known vulnerability of the product, counted once
    assert (cra["a"]["status"], cra["a"]["open_findings"]) == ("findings", 4)
    assert cra["h"]["open_findings"] == 1 and cra["f"]["open_findings"] == 1


def test_a_requirement_without_finding_is_reviewed_only_when_it_was_checked():
    """No finding never means a requirement met: a full review linked to a code scan of the
    default branch must have judged its checklist items."""
    items = {
        item_id: item
        for item_id, (domain, item) in registry.checklist_index().items()
        if domain == "python"
    }
    results = [ChecklistResult(item_id=item_id, outcome="ok") for item_id in items]

    def review(branch: str, results: list[ChecklistResult]) -> None:
        services.save_report(
            "shop-api",
            "Whole repository",
            [],
            branch=branch,
            review_type=ReviewType.CODEBASE_REVIEW,
            review_group=GROUP,
            checklist_results=results,
        )

    review("main", results)
    access_control.set_default_branch("shop-api", "main", "user:alice")
    _, owasp, cra = _summary()
    # A report alone, without a scan of the Controller server, proves nothing
    assert {item["status"] for item in owasp.values()} == {"not_assessed"}
    assert cra["c"]["status"] == "manual"

    for review_type in (ReviewType.SCAN_CODEBASE, ReviewType.DEPENDENCY_SCAN):
        services.save_report(
            "shop-api",
            "Scan",
            [],
            branch="main",
            review_type=review_type,
            review_group=GROUP,
            from_scan=True,
        )
    review("main", results)
    summary, owasp, cra = _summary()
    assert summary["last_codebase_review_at"] and summary["last_dependency_scan_at"]
    assert owasp["A05"]["status"] == "reviewed" and cra["a"]["status"] == "reviewed"

    injection = next(i for i, item in items.items() if item.cwe == "CWE-89")
    review("main", [r for r in results if r.item_id != injection])
    _, owasp, _ = _summary()
    assert owasp["A05"]["status"] == "partial"
    assert owasp["A05"]["checks_done"] == owasp["A05"]["checks_total"] - 1

    with pytest.raises(services.NotFoundError):
        frameworks.project_frameworks("unknown")


def test_the_report_for_an_auditor_names_the_findings_without_their_details():
    """The report leaves the organization: a finding is named, dated and classified, never
    located, quoted nor linked to the person or the reason of its acceptance."""
    saved = services.save_report(
        "shop-api",
        "Review",
        [
            _finding("Weak hash", "high", cwe="CWE-327", file_path="private/a.py"),
            _finding("SQL injection", "critical", cwe="CWE-89", evidence="secret_table"),
            _finding("Observation", "info"),
        ],
        branch="main",
    )
    report_id = saved["report_id"]
    weak = next(f for f in services.get_report(report_id).findings if f.title == "Weak hash")
    services.update_finding_status(
        weak.id,
        FindingStatus.ACCEPTED,
        reason="Confidential business reason",
        approver="alice",
        expires_at=utcnow() + timedelta(days=30),
    )

    report = frameworks.project_frameworks("shop-api", details=True)

    assert [(f["title"], f["status"]) for f in report["findings"]] == [
        ("SQL injection", "open"),
        ("Weak hash", "accepted"),
    ]
    assert report["findings"][1]["accepted_until"]
    assert report["findings"][0]["requirements"] == {
        "owasp-top10-2025": ["A05"],
        "cra-annex-1": ["a", "f"],
    }
    assert report["open_findings_by_severity"]["critical"] == 1
    assert report["accepted_findings_total"] == 1
    assert report["risk"]["serious_findings"] == 2  # an accepted risk is still one
    for private in ("private/a.py", "secret_table", "Confidential business reason", "alice"):
        assert private not in str(report)


def test_the_report_names_the_vulnerable_components_with_their_cve_and_score(tmp_path):
    """The score of an advisory without a vector is that of its alias; a hygiene finding is no
    vulnerable component."""
    affected = {
        "package": {"ecosystem": "PyPI", "name": "requests"},
        "ranges": [
            {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.20.0"}]},
        ],
    }
    records = [
        {"id": "PYSEC-2018-28", "aliases": ["CVE-2018-18074", "GHSA-x"], "affected": [affected]},
        {
            "id": "GHSA-x",
            "aliases": ["CVE-2018-18074"],
            "database_specific": {"severity": "HIGH"},
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
            ],
            "affected": [{**affected, "package": {"ecosystem": "npm", "name": "other"}}],
        },
    ]
    (tmp_path / "osv.json").write_text(json.dumps(records), encoding="utf-8")
    advisories.import_advisories(tmp_path / "osv.json")
    depscan.save(
        depscan.scan_files([("requirements.txt", "requests==2.19.0\nflask\n")]), "shop-api"
    )

    report = frameworks.project_frameworks("shop-api", details=True)

    components = [f["component"] for f in report["findings"]]
    assert [c for c in components if c] == [
        {
            "package": "requests",
            "version": "2.19.0",
            "ecosystem": "PyPI",
            "advisory_id": "PYSEC-2018-28",
            "cves": ["CVE-2018-18074"],
            "cvss_score": 7.5,
            "fixed_version": "2.20.0",
        }
    ]
    assert None in components
    proofs = {proof["id"]: proof["state"] for proof in report["risk"]["proofs"]}
    assert proofs["dependency_scan"] == "met" and proofs["code_review"] == "missing"
