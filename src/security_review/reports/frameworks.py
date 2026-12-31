"""Summary of a project against security frameworks (OWASP Top 10, Cyber Resilience Act).

Each requirement of a framework is linked to the CWEs that break it. The summary is about the
code that ships: the findings known on the default branch of the project
(``Project.default_branch``; unknown: every branch counts) and the checklist results of its
latest codebase review.

A requirement without any finding is not a requirement met: it is ``reviewed`` only when the
latest codebase review checked every checklist item linked to it (or, for the dependencies, when
a dependency scan ran), else ``partial`` or ``not_assessed``. The requirements no code review can
judge are ``manual``. The summary guides a review; it is neither a certification nor a proof of
conformity. This module imports nothing from the controller.
"""

import json
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import case
from sqlmodel import Session, col, func, select

from ..deps import advisories
from ..rules import registry
from ..storage.database import session_scope
from ..storage.models import (
    DEPENDENCY_ALIASES,
    SEVERITY_RANK,
    ChecklistOutcome,
    Finding,
    FindingStatus,
    FindingStatusFilter,
    Project,
    ReviewType,
    ScanSummary,
    SecurityReport,
    Severity,
    UnbranchedReports,
    as_utc,
    effective_status,
    utcnow,
)
from ..storage.project_names import normalize_project
from . import project_profile, risk
from .services.core import NotFoundError, _branch_filter, _current, _lineage_filter
from .services.findings import _is_dependency, _status_filter

# Most frequent CWEs of the open findings given for each requirement
MAX_REQUIREMENT_CWES = 5
# Findings listed in the detailed report, the worst first (the totals count every one)
MAX_REPORT_FINDINGS = 500
# CVE ids given for one vulnerable component
MAX_COMPONENT_CVES = 5


class RequirementStatus(StrEnum):
    """What the reviews of the project say about one requirement."""

    FINDINGS = "findings"  # open findings break it
    REVIEWED = "reviewed"  # no open finding, and every linked check was done
    PARTIAL = "partial"  # no open finding, but some linked checks were not done
    NOT_ASSESSED = "not_assessed"  # no open finding, and nothing checked it
    MANUAL = "manual"  # out of reach of a code review: a person assesses it


@dataclass(frozen=True)
class Requirement:
    """One requirement (or category) of a framework, and the findings that break it."""

    id: str
    cwes: frozenset[int] = frozenset()
    # The findings of the dependencies break it, whatever their CWE (that of the library)
    dependencies: bool = False
    # Every open finding breaks it
    any_finding: bool = False
    # Labels of the ``owasp`` field of a finding that name it, for a finding without a known CWE
    labels: frozenset[str] = frozenset()
    manual: bool = False


@dataclass(frozen=True)
class Framework:
    """A security framework. Its texts are in the catalogs of the web interface, by id."""

    id: str
    url: str
    requirements: tuple[Requirement, ...]


# CWEs mapped by the OWASP to each category of the Top 10:2025 (lists "List of Mapped CWEs" of
# https://owasp.org/Top10/2025/)
_OWASP_2025: dict[str, set[int]] = {
    "A01": {
        *(22, 23, 36, 59, 61, 65, 200, 201, 219, 276, 281, 282, 283, 284, 285, 352, 359, 377),
        *(379, 402, 424, 425, 441, 497, 538, 540, 548, 552, 566, 601, 615, 639, 668, 732, 749),
        *(862, 863, 918, 922, 1275),
    },
    "A02": {5, 11, 13, 15, 16, 260, 315, 489, 526, 547, 611, 614, 776, 942, 1004, 1174},
    "A03": {447, 1035, 1104, 1329, 1357, 1395},
    "A04": {
        *(261, 296, 319, 320, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 332, 334),
        *(335, 336, 337, 338, 340, 342, 347, 523, 757, 759, 760, 780, 916, 1240, 1241),
    },
    "A05": {
        *(20, 74, 76, 77, 78, 79, 80, 83, 86, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 103),
        *(104, 112, 113, 114, 115, 116, 129, 159, 470, 493, 500, 564, 610, 643, 644, 917),
    },
    "A06": {
        *(73, 183, 256, 266, 269, 286, 311, 312, 313, 316, 362, 382, 419, 434, 436, 444, 451),
        *(454, 472, 501, 522, 525, 539, 598, 602, 628, 642, 646, 653, 656, 657, 676, 693, 799),
        *(807, 841, 1021, 1022, 1125),
    },
    "A07": {
        *(258, 259, 287, 288, 289, 290, 291, 293, 294, 295, 297, 298, 299, 300, 302, 303, 304),
        *(305, 306, 307, 308, 309, 346, 350, 384, 521, 613, 620, 640, 798, 940, 941, 1390, 1391),
        *(1392, 1393),
    },
    "A08": {345, 353, 426, 427, 494, 502, 506, 509, 565, 784, 829, 830, 915, 926},
    "A09": {117, 221, 223, 532, 778},
    "A10": {
        *(209, 215, 234, 235, 248, 252, 274, 280, 369, 390, 391, 394, 396, 397, 460, 476, 478),
        *(484, 550, 636, 703, 754, 755, 756),
    },
}

# CWEs the OWASP does not map, used by the default rules and checklists: each is in the category
# of its parent or of its closest mapped CWE. Those left out on purpose (memory safety: CWE-119;
# denial of service: CWE-400, 770, 789, 1333) are in no category of the Top 10:2025.
_OWASP_2025_ADDED: dict[str, set[int]] = {
    "A01": {204, 208, 212, 214, 530, 1230},  # disclosure of information, exposed files
    "A02": {1188},  # insecure default
    "A05": {134, 621, 943, 1336, 1427},  # format string, NoSQL, template, prompt injection
    "A06": {250},  # unnecessary privileges (child of CWE-269)
    "A07": {1385},  # origin of WebSockets (child of CWE-346)
    "A08": {348, 349, 1321},  # untrusted data taken as trusted, prototype pollution
}

# Category of the Top 10:2025 that took over each category of 2021
_OWASP_2021_TO_2025 = {
    "A01": "A01",
    "A02": "A04",
    "A03": "A05",
    "A04": "A06",
    "A05": "A02",
    "A06": "A03",
    "A07": "A07",
    "A08": "A08",
    "A09": "A09",
    "A10": "A01",
}


def _owasp_labels(category: str) -> frozenset[str]:
    """The labels ``A03:2025`` and ``A0x:2021`` that name a category of the Top 10:2025."""
    former = {f"{old}:2021" for old, new in _OWASP_2021_TO_2025.items() if new == category}
    return frozenset({f"{category}:2025", *former})


OWASP_TOP_10 = Framework(
    id="owasp-top10-2025",
    url="https://owasp.org/Top10/2025/",
    requirements=tuple(
        Requirement(
            id=category,
            cwes=frozenset(cwes | _OWASP_2025_ADDED.get(category, set())),
            dependencies=category == "A03",
            labels=_owasp_labels(category),
        )
        for category, cwes in _OWASP_2025.items()
    ),
)

# Essential cybersecurity requirements on the properties of the product: Regulation (EU)
# 2024/2847, Annex I, Part I, point (2). The regulation maps no CWE: these lists are an
# interpretation of the project, and one CWE may break several requirements.
CRA = Framework(
    id="cra-annex-1",
    url="https://eur-lex.europa.eu/eli/reg/2024/2847/oj",
    requirements=(
        # No known exploitable vulnerability: every open finding is a known one
        Requirement("a", dependencies=True, any_finding=True),
        # Secure by default configuration
        Requirement(
            "b",
            frozenset(
                {11, 16, 276, 319, 489, 614, 668, 732, 942, 1004, 1174, 1188, 1275, 1392, 1393}
            ),
        ),
        # Security updates
        Requirement("c", manual=True),
        # Protection from unauthorised access
        Requirement(
            "d",
            frozenset(
                {
                    *(250, 266, 269, 284, 285, 287, 288, 289, 290, 294, 302, 303, 304, 305, 306),
                    *(307, 308, 346, 352, 384, 425, 521, 566, 613, 620, 639, 640, 798, 862, 863),
                    *(1385, 1390, 1391, 1392, 1393),
                }
            ),
        ),
        # Confidentiality of the data
        Requirement(
            "e",
            frozenset(
                {
                    *(22, 200, 201, 204, 208, 209, 214, 215, 256, 260, 295, 297, 311, 312, 313),
                    *(315, 316, 319, 321, 322, 323, 326, 327, 328, 329, 330, 331, 335, 338, 359),
                    *(497, 522, 523, 526, 530, 532, 538, 540, 548, 552, 598, 611, 614, 615, 757),
                    *(759, 760, 780, 798, 916, 918, 922, 1230),
                }
            ),
        ),
        # Integrity of the data, commands, programs and configuration
        Requirement(
            "f",
            frozenset(
                {
                    *(15, 20, 22, 73, 74, 77, 78, 79, 80, 88, 89, 90, 91, 93, 94, 95, 96, 98, 113),
                    *(116, 134, 295, 345, 347, 348, 349, 353, 362, 377, 426, 427, 434, 470, 494),
                    *(502, 506, 565, 621, 643, 829, 830, 915, 917, 943, 1321, 1336, 1427),
                }
            ),
        ),
        # Minimisation of the data
        Requirement("g", frozenset({201, 212, 359, 532, 1230})),
        # Availability of the essential functions
        Requirement(
            "h",
            frozenset(
                {
                    *(248, 369, 400, 404, 407, 409, 476, 674, 703, 754, 755, 770, 772, 776, 789),
                    *(799, 835, 1333),
                }
            ),
        ),
        # Impact on the services of other devices or networks
        Requirement("i", manual=True),
        # Limited attack surface
        Requirement(
            "j", frozenset({306, 419, 441, 444, 489, 611, 668, 749, 829, 918, 926, 942, 1104})
        ),
        # Reduced impact of an incident (mitigations)
        Requirement(
            "k",
            frozenset(
                {
                    *(119, 120, 121, 122, 125, 190, 250, 266, 269, 415, 416, 636, 653, 693, 787),
                    *(1021, 1426),
                }
            ),
        ),
        # Recording and monitoring of the security events
        Requirement("l", frozenset({117, 221, 223, 778})),
        # Removal of the data and settings by the user
        Requirement("m", manual=True),
    ),
)

FRAMEWORKS: tuple[Framework, ...] = (OWASP_TOP_10, CRA)

_CWE_RE = re.compile(r"CWE-(\d{1,6})")
_OWASP_RE = re.compile(r"\b(A(?:0[1-9]|10)):(20\d\d)\b")


def _cwe_number(cwe: str | None) -> int | None:
    match = _CWE_RE.fullmatch((cwe or "").strip().upper())
    return int(match.group(1)) if match else None


def matching_requirements(
    framework: Framework, cwe: str | None, owasp: str | None, dependency: bool
) -> list[Requirement]:
    """The requirements of ``framework`` a finding breaks (several, or none).

    A finding of the dependencies only breaks the requirements on the dependencies: its CWE is
    that of a flaw of the library, not of the project. The ``owasp`` label, free text given by
    the agent, only counts when the CWE leads to no requirement.
    """
    if dependency:
        return [r for r in framework.requirements if r.dependencies]
    number = _cwe_number(cwe)
    found = [r for r in framework.requirements if number in r.cwes]
    if not found:
        labels = {":".join(m) for m in _OWASP_RE.findall((owasp or "").upper())}
        found = [r for r in framework.requirements if r.labels & labels]
    return [r for r in framework.requirements if r.any_finding] + found


@dataclass
class _Tally:
    """Findings counted for one requirement."""

    severities: Counter[Severity] = field(default_factory=Counter)
    cwes: Counter[str] = field(default_factory=Counter)
    accepted: int = 0


# Outcomes that tell the reviewer judged the checklist item
_CHECKED = (ChecklistOutcome.OK, ChecklistOutcome.ISSUE, ChecklistOutcome.NOT_APPLICABLE)


def _latest_review(
    session: Session, project: str, branch: str | None
) -> tuple[datetime, str, str | None] | None:
    """Date, checklist results (JSON) and commit of the latest codebase review of ``branch``
    (None: of any branch), as codebase_review.last_reviews counts them: linked to a code scan of the
    Controller server and dated by it, so that a report alone never proves a review."""
    scans = select(
        SecurityReport.review_group, func.max(SecurityReport.created_at).label("scanned_at")
    ).where(
        SecurityReport.project == project,
        SecurityReport.review_type == ReviewType.SCAN_CODEBASE,
        col(SecurityReport.review_group).is_not(None),
    )
    if branch is not None:
        scans = scans.where(SecurityReport.branch == branch)
    scanned = scans.group_by(SecurityReport.review_group).subquery()  # type: ignore[arg-type]
    return session.exec(
        select(scanned.c.scanned_at, SecurityReport.checklist_results, SecurityReport.commit_sha)
        .join(scanned, scanned.c.review_group == SecurityReport.review_group)
        .where(
            SecurityReport.project == project,
            SecurityReport.review_type == ReviewType.CODEBASE_REVIEW,
        )
        .order_by(
            scanned.c.scanned_at.desc(),
            col(SecurityReport.created_at).desc(),
            col(SecurityReport.id).desc(),
        )
        .limit(1)
    ).first()


def _checks(results: Iterable[dict]) -> list[tuple[int, bool]]:
    """CWE of each checklist item of a review, and whether the reviewer judged the item."""
    index = registry.checklist_index()
    checks = []
    for result in results:
        entry = index.get(result.get("item_id", ""))
        number = _cwe_number(entry[1].cwe) if entry else None
        if number is not None:
            checks.append((number, result.get("outcome") in _CHECKED))
    return checks


def _requirement_state(
    requirement: Requirement,
    tally: _Tally,
    checks: list[tuple[int, bool]],
    dependencies_scanned: bool,
) -> dict[str, Any]:
    """State of one requirement from its findings, then from what was checked."""
    done = [judged for cwe, judged in checks if cwe in requirement.cwes]
    if requirement.dependencies:
        done.append(dependencies_scanned)
    if requirement.any_finding:
        # Every check of the review looks for the vulnerabilities it is about
        done.extend(judged for _, judged in checks)
    total = tally.severities.total()
    if total:
        status = RequirementStatus.FINDINGS
    elif requirement.manual:
        status = RequirementStatus.MANUAL
    elif not any(done):
        status = RequirementStatus.NOT_ASSESSED
    else:
        status = RequirementStatus.REVIEWED if all(done) else RequirementStatus.PARTIAL
    return {
        "id": requirement.id,
        "status": status,
        "open_findings": total,
        "worst_severity": max(tally.severities, key=lambda s: SEVERITY_RANK[s], default=None),
        "accepted_findings": tally.accepted,
        "top_cwes": [
            cwe
            for cwe, _ in sorted(tally.cwes.items(), key=lambda item: (-item[1], item[0]))[
                :MAX_REQUIREMENT_CWES
            ]
        ],
        "checks_done": sum(done),
        "checks_total": len(done),
    }


# Component of a finding of a dependency scan, as depscan.to_findings writes its evidence
_COMPONENT_RE = re.compile(r"([\w.@/:+~-]{1,200})==([\w.+~!:-]{1,100}) \(([\w. -]{1,30})\)")


def _components(findings: Iterable[Finding], session: Session) -> dict[int | None, dict[str, Any]]:
    """The vulnerable component of each finding of the dependencies, by id of the finding: its
    package and version (None when an agent wrote the finding), and what the vulnerability
    database says of the advisory. The other findings are left out."""
    parsed = {}
    for finding in findings:
        if finding.category.strip().lower() in DEPENDENCY_ALIASES and finding.rule_id:
            match = _COMPONENT_RE.fullmatch(finding.evidence or "")
            ecosystem = advisories.canonical_ecosystem(match[3]) if match else None
            parsed[finding.id] = (finding.rule_id, match if ecosystem else None, ecosystem)
    facts = advisories.advisory_facts(session, {advisory for advisory, *_ in parsed.values()})
    components = {}
    for finding_id, (advisory, match, ecosystem) in parsed.items():
        known = facts.get(advisory)
        # Neither a component nor an advisory: a hygiene rule (DEP-001...)
        if known is None and match is None:
            continue
        upgrade = None
        if known and match and ecosystem:
            name = advisories.normalize_package(ecosystem, match[1])
            upgrade = advisories.recommended_upgrade(
                match[2], known["fixed"].get((ecosystem, name), [])
            )
        components[finding_id] = {
            "package": match[1] if match else None,
            "version": match[2] if match else None,
            "ecosystem": ecosystem,
            "advisory_id": advisory,
            "cves": known["cves"][:MAX_COMPONENT_CVES] if known else [],
            "cvss_score": known["cvss_score"] if known else None,
            "fixed_version": upgrade,
        }
    return components


def _report_finding(
    finding: Finding, reported_at: datetime, component: dict[str, Any] | None
) -> dict[str, Any]:
    """A finding of the detailed report: what names and dates it, never the code, its location,
    the reason of a decision nor a person, as the report leaves the organization."""
    is_dependency = finding.category.strip().lower() in DEPENDENCY_ALIASES
    status = effective_status(finding.status, finding.status_expires_at)
    return {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "cwe": finding.cwe,
        "dependency": is_dependency,
        "component": component,
        "status": status,
        "first_seen_at": as_utc(finding.first_seen_at or reported_at).isoformat(),
        "accepted_until": as_utc(finding.status_expires_at).isoformat()
        if finding.status_expires_at and status == FindingStatus.ACCEPTED
        else None,
        "requirements": {
            framework.id: [
                r.id
                for r in matching_requirements(framework, finding.cwe, finding.owasp, is_dependency)
            ]
            for framework in FRAMEWORKS
        },
    }


def project_frameworks(project: str, details: bool = False) -> dict[str, Any]:
    """Summary of a known project on its default branch, for each framework.

    ``open_findings`` counts the open risks (the ``info`` observations aside, an expired decision
    included), each issue once; ``accepted_findings`` the accepted risks still in force. A finding
    may count in several requirements of the CRA. ``unclassified_findings`` are the open findings
    that lead to no requirement of the framework. ``risk`` is the estimate of risk.assess.

    ``details`` adds what the report given to an auditor lists: the open and accepted findings
    (see _report_finding, at most MAX_REPORT_FINDINGS), their totals, and the checklist items of
    the latest codebase review with their outcome.

    Raises:
        NotFoundError: Unknown project.
    """
    project = normalize_project(project)
    now = utcnow()
    with session_scope() as session:
        row = session.exec(select(Project).where(Project.name == project)).first()
        if row is None:
            raise NotFoundError(f"Project '{project}' not found")
        branch = row.default_branch
        dependency = _is_dependency()

        def of_branch(query: Any, status: FindingStatusFilter) -> Any:
            """The findings of the branch with that status."""
            query = query.join(
                SecurityReport, col(SecurityReport.id) == col(Finding.report_id)
            ).where(SecurityReport.project == project, _current(), _status_filter(status, now))
            if branch is not None:
                # The issue counts even when its latest occurrence is on another branch
                query = query.where(_lineage_filter(project, None, branch))
            return query

        def grouped(status: FindingStatusFilter) -> list:
            """Findings of the branch with that status, counted by what classifies them."""
            query = select(Finding.cwe, Finding.owasp, dependency, Finding.severity, func.count())
            return list(
                session.exec(
                    of_branch(query, status).group_by(
                        Finding.cwe, Finding.owasp, dependency, Finding.severity
                    )
                ).all()
            )

        opened = grouped(FindingStatusFilter.OPEN)
        accepted = grouped(FindingStatusFilter.ACCEPTED)
        review = _latest_review(session, project, branch)
        scans = select(SecurityReport.created_at, SecurityReport.scan_summary).where(
            SecurityReport.project == project,
            SecurityReport.review_type == ReviewType.DEPENDENCY_SCAN,
        )
        by_branch = _branch_filter(branch, UnbranchedReports.INCLUDE)
        if by_branch is not None:
            scans = scans.where(by_branch)
        latest = session.exec(
            scans.order_by(
                col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc()
            ).limit(1)
        ).first()
        last_scan, scan_summary = latest or (None, None)
        card = project_profile.row_state(row, now)["fields"]
        findings: list[dict[str, Any]] = []
        if details:
            rank = case(*((Finding.severity == s, r) for s, r in SEVERITY_RANK.items()), else_=0)
            listed: list[tuple[Finding, datetime]] = []
            for status in (FindingStatusFilter.OPEN, FindingStatusFilter.ACCEPTED):
                listed += session.exec(
                    of_branch(select(Finding, SecurityReport.created_at), status)
                    .order_by(rank.desc(), col(Finding.id))
                    .limit(MAX_REPORT_FINDINGS - len(listed))
                ).all()
            components = _components((finding for finding, _ in listed), session)
            findings = [
                _report_finding(finding, at, components.get(finding.id)) for finding, at in listed
            ]

    results = json.loads(review[1]) if review else []
    checks = _checks(results)
    frameworks = []
    for framework in FRAMEWORKS:
        tallies = {r.id: _Tally() for r in framework.requirements}
        unclassified = 0
        for cwe, owasp, is_dependency, severity, number in opened:
            found = matching_requirements(framework, cwe, owasp, bool(is_dependency))
            if not found:
                unclassified += number
            for requirement in found:
                tally = tallies[requirement.id]
                tally.severities[severity] += number
                if cwe:
                    tally.cwes[cwe] += number
        for cwe, owasp, is_dependency, _, number in accepted:
            for requirement in matching_requirements(framework, cwe, owasp, bool(is_dependency)):
                tallies[requirement.id].accepted += number
        frameworks.append(
            {
                "id": framework.id,
                "url": framework.url,
                "unclassified_findings": unclassified,
                "requirements": [
                    _requirement_state(r, tallies[r.id], checks, last_scan is not None)
                    for r in framework.requirements
                ],
            }
        )
    summary = {
        "project": project,
        "branch": branch,
        "last_codebase_review_at": as_utc(review[0]).isoformat() if review else None,
        "last_dependency_scan_at": as_utc(last_scan).isoformat() if last_scan else None,
        "frameworks": frameworks,
        "risk": risk.assess(
            card,
            risk.Evidence(
                reviewed_at=as_utc(review[0]) if review else None,
                outcomes=tuple(result.get("outcome", "") for result in results),
                scanned_at=as_utc(last_scan) if last_scan else None,
                # Only a scan of the Controller server has a summary
                scan_complete=bool(scan_summary)
                and ScanSummary.model_validate_json(scan_summary).unchecked == 0,
                findings=[(Severity(s), n) for *_, s, n in (*opened, *accepted)],
            ),
            now,
        ),
    }
    if details:
        by_severity = {severity.value: 0 for severity in Severity if severity != Severity.INFO}
        for *_, severity, number in opened:
            by_severity[Severity(severity).value] += number
        summary |= {
            "generated_at": now.isoformat(),
            "last_codebase_review_commit": review[2] if review else None,
            "open_findings_by_severity": by_severity,
            "accepted_findings_total": sum(number for *_, number in accepted),
            "findings": findings,
            "checks": results,
        }
    return summary
