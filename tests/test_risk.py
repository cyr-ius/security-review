"""Inherent and residual risk of an application (reports.risk)."""

from datetime import timedelta

import pytest

from security_review.reports import risk
from security_review.storage.models import Severity, utcnow

NOW = utcnow()


def _card(source: str = "person", **values) -> dict:
    return {name: {"value": value, "source": source} for name, value in values.items()}


CARD = _card(
    exposure="internet",
    sensitive_data=["personal"],
    business_criticality="moderate",
    authentication=["oidc"],
    protections=["waf"],
)


def _assess(fields: dict, **changes) -> dict:
    """The risks with reviews that prove everything, but for ``changes``."""
    evidence = {
        "reviewed_at": NOW,
        "outcomes": ("ok",) * 9 + ("not_verifiable",),
        "scanned_at": NOW,
        "scan_complete": True,
        "findings": [(Severity.MEDIUM, 3)],
    }
    return risk.assess(fields, risk.Evidence(**evidence | changes), NOW)


@pytest.mark.parametrize(
    ("exposure", "data", "criticality", "level"),
    [
        ("internet", "personal", "low", "critical"),
        ("internal", "none", "critical", "high"),
        ("internal", "personal", "low", "moderate"),
        ("not_deployed", "none", "low", "low"),
    ],
)
def test_the_inherent_risk_is_the_exposure_times_the_worst_impact(
    exposure, data, criticality, level
):
    card = _card(exposure=exposure, sensitive_data=[data], business_criticality=criticality)
    # Without any proof, nothing lowers it
    result = _assess(card, reviewed_at=None, outcomes=())
    assert (result["inherent"], result["residual"]) == (level, level)


def test_a_value_nobody_confirmed_never_makes_an_application_look_safer():
    """The agent reads code that may be hostile: only its worst values count alone."""
    reported = _card("agent", exposure="internal", sensitive_data=["none"])
    result = _assess(reported)
    assert (result["inherent"], result["residual"]) == (None, None)
    assert result["missing"] == ["exposure", "sensitive_data", "business_criticality"]

    worst = _card("agent", exposure="internet", sensitive_data=["health"])
    assert _assess(worst)["inherent"] == "critical"

    barriers = CARD | _card("agent", authentication=["oidc"], protections=["waf"])
    result = _assess(barriers)
    assert result["residual"] == "high"
    assert {"id": "waf", "state": "unconfirmed"} in result["proofs"]


@pytest.mark.parametrize(
    ("changes", "proof", "state"),
    [
        ({"reviewed_at": None, "outcomes": ()}, "code_review", "missing"),
        ({"outcomes": ("ok", "not_covered")}, "code_review", "incomplete"),
        (
            {"scanned_at": NOW - timedelta(days=risk.FRESH_DAYS + 1)},
            "dependency_scan",
            "stale",
        ),
        ({"scan_complete": False}, "dependency_scan", "incomplete"),
        ({"findings": [(Severity.HIGH, 1)]}, "no_serious_finding", "missing"),
    ],
)
def test_the_risk_is_lowered_only_by_complete_recent_and_clean_reviews(changes, proof, state):
    proved = _assess(CARD)
    assert (proved["inherent"], proved["residual"]) == ("critical", "moderate")

    result = _assess(CARD, **changes)

    assert result["residual"] == "critical"
    assert {"id": proof, "state": state} in result["proofs"]
