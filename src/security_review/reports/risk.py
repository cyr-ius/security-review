"""Inherent and residual risk of an application, estimated from its identity card and its reviews.

The inherent risk is the exposure of the application times the impact of a compromise, whatever
protects it. The residual risk is the inherent one, lowered only by what is proved: recent and
complete reviews without any serious finding, then the barriers in front of the code.

Nothing favourable is assumed. A value that lowers the risk counts only once a person confirmed
it: an agent, which reads code that may be hostile, never makes a project look safer. What is
missing is named instead of guessed, and an accepted risk is still a risk. The estimate changes no
status, severity nor gate, and is not a risk assessment. This module imports nothing from the
controller.
"""

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from ..storage.models import ChecklistOutcome, Severity
from .project_profile import Authentication, BusinessCriticality, Exposure, Protection

# Days after which a review or a scan proves nothing on the current code
FRESH_DAYS = 180
# Share of the checklist items a full review must have judged to count as complete
MIN_COVERAGE = 0.8

_EXPOSURE_WEIGHT = {
    Exposure.NOT_DEPLOYED: 1,
    Exposure.INTERNAL: 2,
    Exposure.PARTNER: 3,
    Exposure.INTERNET: 4,
}
_DATA_WEIGHT = {"none": 1, "personal": 3, "payment": 4, "health": 4}
_CRITICALITY_WEIGHT = {
    BusinessCriticality.LOW: 1,
    BusinessCriticality.MODERATE: 2,
    BusinessCriticality.HIGH: 3,
    BusinessCriticality.CRITICAL: 4,
}
_MAX_WEIGHT = 4
_JUDGED = {ChecklistOutcome.OK, ChecklistOutcome.ISSUE, ChecklistOutcome.NOT_APPLICABLE}
_SERIOUS = {Severity.CRITICAL, Severity.HIGH}


class RiskLevel(StrEnum):
    """Level of a risk, from the lowest."""

    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


_LEVELS = tuple(RiskLevel)


class Proof(StrEnum):
    """What may lower the inherent risk."""

    CODE_REVIEW = "code_review"
    DEPENDENCY_SCAN = "dependency_scan"
    NO_SERIOUS_FINDING = "no_serious_finding"
    AUTHENTICATION = "authentication"
    WAF = "waf"


class ProofState(StrEnum):
    """Whether something is proved, else why it is not."""

    MET = "met"
    MISSING = "missing"
    STALE = "stale"
    INCOMPLETE = "incomplete"
    UNCONFIRMED = "unconfirmed"  # reported by the agent alone


@dataclass(frozen=True)
class Evidence:
    """What the reviews of the default branch say."""

    # Latest codebase review, and the outcome of its checklist items
    reviewed_at: datetime | None
    outcomes: tuple[str, ...]
    # Latest dependency scan; complete: every file was compared with the advisories
    scanned_at: datetime | None
    scan_complete: bool
    # Severity and number of the findings, open or accepted
    findings: Iterable[tuple[Severity, int]]


def _level(product: int) -> RiskLevel:
    """Level of an exposure times an impact, each from 1 to 4."""
    if product >= 12:
        return RiskLevel.CRITICAL
    if product >= 8:
        return RiskLevel.HIGH
    return RiskLevel.MODERATE if product >= 4 else RiskLevel.LOW


def _dated(at: datetime | None, complete: bool, now: datetime) -> ProofState:
    if at is None:
        return ProofState.MISSING
    if at < now - timedelta(days=FRESH_DAYS):
        return ProofState.STALE
    return ProofState.MET if complete else ProofState.INCOMPLETE


def _declared(field: dict[str, Any] | None, accepted: set[str]) -> ProofState:
    """State of a protection of the card: only a person proves it."""
    if field is None or not accepted & set(field["value"]):
        return ProofState.MISSING
    return ProofState.MET if field["source"] == "person" else ProofState.UNCONFIRMED


def _inherent(fields: dict[str, dict[str, Any]]) -> tuple[RiskLevel | None, list[str]]:
    """The inherent risk, else the fields a person must confirm to know it."""

    def weight(name: str, weights: dict) -> int | None:
        """Weight of a field; None when unknown, or when an agent alone gives a value that is
        not the worst one."""
        field = fields.get(name)
        if field is None or field["value"] == Exposure.UNKNOWN:
            return None
        values = field["value"] if isinstance(field["value"], list) else [field["value"]]
        found = max(weights[value] for value in values)
        return found if field["source"] == "person" or found == _MAX_WEIGHT else None

    exposure = weight("exposure", _EXPOSURE_WEIGHT)
    data = weight("sensitive_data", _DATA_WEIGHT)
    criticality = weight("business_criticality", _CRITICALITY_WEIGHT)
    missing = [] if exposure else ["exposure"]
    impact = max(data or 0, criticality or 0)
    if impact < _MAX_WEIGHT:
        # What is unknown could only raise the impact
        missing += ["sensitive_data"] if data is None else []
        missing += ["business_criticality"] if criticality is None else []
    if missing or exposure is None:
        return None, missing
    return _level(exposure * impact), []


def assess(fields: dict[str, dict[str, Any]], evidence: Evidence, now: datetime) -> dict[str, Any]:
    """The risks of an application, with what explains them.

    ``fields`` are those of its identity card (project_profile.row_state). ``inherent`` and
    ``residual`` are None while ``missing`` names fields to confirm. ``proofs`` gives the state of
    what may lower the inherent risk: the reviews together lower it by one level, then the
    barriers together by another one (the WAF is only expected on the Internet).
    ``serious_findings`` counts the critical and high findings, open or accepted.
    """
    inherent, missing = _inherent(fields)
    serious = sum(number for severity, number in evidence.findings if severity in _SERIOUS)
    judged = sum(outcome in _JUDGED for outcome in evidence.outcomes)
    complete = bool(evidence.outcomes) and judged >= MIN_COVERAGE * len(evidence.outcomes)
    reviews = {
        Proof.CODE_REVIEW: _dated(evidence.reviewed_at, complete, now),
        Proof.DEPENDENCY_SCAN: _dated(evidence.scanned_at, evidence.scan_complete, now),
        Proof.NO_SERIOUS_FINDING: ProofState.MISSING if serious else ProofState.MET,
    }
    methods = {method.value for method in Authentication} - {Authentication.NONE.value}
    barriers = {Proof.AUTHENTICATION: _declared(fields.get("authentication"), methods)}
    if fields.get("exposure", {}).get("value") == Exposure.INTERNET:
        barriers[Proof.WAF] = _declared(fields.get("protections"), {Protection.WAF.value})

    residual = inherent
    if inherent is not None and set(reviews.values()) == {ProofState.MET}:
        lowered = 2 if set(barriers.values()) == {ProofState.MET} else 1
        residual = _LEVELS[max(_LEVELS.index(inherent) - lowered, 0)]
    return {
        "inherent": inherent,
        "residual": residual,
        "missing": missing,
        "serious_findings": serious,
        "proofs": [{"id": key, "state": state} for key, state in (reviews | barriers).items()],
    }
