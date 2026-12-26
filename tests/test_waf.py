"""WAF recommendations of a project (reports.waf)."""

from security_review.reports import project_profile, services, waf
from security_review.reports.project_profile import ProfileConfirmation
from security_review.storage.models import FindingCreate, Severity


def _finding(title: str, cwe: str, path: str, category: str = "code") -> FindingCreate:
    return FindingCreate(
        title=title,
        severity=Severity.HIGH,
        description="Details",
        cwe=cwe,
        file_path=path,
        category=category,
    )


def test_the_recommendations_follow_the_card_and_the_open_findings():
    """Only for an application served over HTTP on the Internet. The findings no rule filters
    are counted, the dependencies left out, and no finding is closed."""
    services.save_report(
        "shop-api",
        "Review",
        [
            _finding("SQL injection", "CWE-89", "app/db.py"),
            _finding("Other SQL injection", "CWE-89", "app/orders.py"),
            _finding("Java deserialization", "CWE-502", "src/Order.java"),
            _finding("Python deserialization", "CWE-502", "app/cache.py"),
            _finding("Missing owner check", "CWE-639", "app/api.py"),
            _finding("Vulnerable library", "CWE-79", "uv.lock", "dependency"),
        ],
    )

    def recommend(**facts) -> dict:
        project_profile.confirm_profile("shop-api", ProfileConfirmation(**facts))
        return waf.recommendations("shop-api")

    assert waf.recommendations("shop-api")["status"] == "unknown"
    assert recommend(exposure="internal")["measures"] == []
    assert recommend(exposure="internet", kinds=["cli"])["status"] == "no_http"

    result = recommend(exposure="internet", kinds=["api"], sensitive_data=["personal", "payment"])
    assert result["crs_families"] == [
        {"id": 942, "open_findings": 2},
        {"id": 944, "open_findings": 1},
    ]
    assert result["unfiltered_findings"] == 2
    assert result["paranoia_level"] == 3
    assert result["measures"][0] == waf.Measure.ADD_WAF
    assert waf.Measure.API_SCHEMA in result["measures"]
    assert services.evaluate_gate("shop-api")["passed"] is False

    result = recommend(exposure="internet", protections=["waf"], authentication=["none"])
    assert result["measures"][0] == waf.Measure.CHECK_WAF
    assert waf.Measure.RATE_LIMIT_LOGIN not in result["measures"]
