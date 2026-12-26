"""Summary of a project against security frameworks (reports.frameworks)."""

import pytest

from security_review.auth import access_control
from security_review.reports import frameworks, services
from security_review.rules import registry
from security_review.storage.models import ChecklistResult, FindingCreate, ReviewType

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
