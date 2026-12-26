"""Recommendations to protect an application exposed on the Internet with a web application
firewall (WAF), from the identity card of its project and its open findings.

They follow the OWASP Core Rule Set (CRS), whose rule families the commercial WAFs also know:
the families that filter the open findings come first. A WAF is a second line of defense: it
fixes no finding, and nothing here changes a status, a severity or the gate. The findings no
rule filters (access control, business logic...) are counted, so that nobody relies on it.
This module imports nothing from the controller: the MCP server uses it.
"""

from collections import Counter
from enum import StrEnum
from typing import Any

from sqlalchemy import case
from sqlmodel import col, func, select

from ..storage.database import session_scope
from ..storage.models import Finding, FindingStatusFilter, Project, SecurityReport, utcnow
from ..storage.project_names import normalize_project
from . import project_profile
from .project_profile import AppKind, Authentication, Exposure, Protection, SensitiveData
from .services.core import NotFoundError, _current, _lineage_filter
from .services.findings import _is_dependency, _status_filter

# Rule families of the CRS (version 4), by the number their rule ids start with
CRS_FAMILIES = {
    921: "Protocol attacks (request smuggling, response splitting)",
    930: "Local file inclusion and path traversal",
    931: "Remote file inclusion",
    932: "Command injection",
    933: "PHP injection",
    934: "Generic attacks (Node.js, code injection)",
    941: "Cross-site scripting (XSS)",
    942: "SQL injection",
    943: "Session fixation",
    944: "Java attacks",
    950: "Data leakage in the responses",
}
_CWE_FAMILY = {
    **dict.fromkeys((93, 113, 444), 921),
    **dict.fromkeys((22, 23, 35, 36, 73), 930),
    98: 931,
    **dict.fromkeys((77, 78, 88), 932),
    **dict.fromkeys((94, 95, 1321), 934),
    **dict.fromkeys((79, 80, 83, 87), 941),
    **dict.fromkeys((89, 564), 942),
    384: 943,
    917: 944,
    **dict.fromkeys((209, 497), 950),
}
# CWEs filtered by another family, or only filtered, in the code of a language
_LANGUAGE_CWE_FAMILY = {
    "php": dict.fromkeys((94, 95), 933),
    "java": dict.fromkeys((94, 95, 502), 944),
    "node": {502: 934},
}
_LANGUAGE_SUFFIXES = {
    "php": (".php", ".phtml"),
    "java": (".java", ".kt", ".jsp"),
    "node": (".js", ".ts", ".mjs", ".cjs"),
}

# Paranoia level to reach once tuned, by the data handled (guidance of the CRS documentation)
_PARANOIA = {SensitiveData.PERSONAL: 2, SensitiveData.HEALTH: 3, SensitiveData.PAYMENT: 3}


class Measure(StrEnum):
    """A measure to take in front of the application (translated by the web interface)."""

    ADD_WAF = "add_waf"
    CHECK_WAF = "check_waf"
    DETECT_THEN_BLOCK = "detect_then_block"
    ORIGIN_LOCKDOWN = "origin_lockdown"
    API_SCHEMA = "api_schema"
    RATE_LIMIT_LOGIN = "rate_limit_login"
    RATE_LIMIT_ROUTES = "rate_limit_routes"
    RESTRICT_ADMIN = "restrict_admin"
    BODY_LIMITS = "body_limits"
    MASK_LOGS = "mask_logs"


# What each measure means, for the MCP agent
MEASURES = {
    Measure.ADD_WAF: "Put a WAF with the OWASP Core Rule Set in front of the application, "
    "starting at paranoia level 1 with the default anomaly thresholds (5 inbound, 4 outbound).",
    Measure.CHECK_WAF: "A WAF is declared: check that it blocks (SecRuleEngine On, not "
    "DetectionOnly), inspects the request bodies, and that its exclusions target one rule and "
    "one parameter.",
    Measure.DETECT_THEN_BLOCK: "Run it in detection only for a short tuning period, exclude the "
    "false positives one rule and one parameter at a time, then switch to blocking; raise the "
    "paranoia level one step at a time, the same way.",
    Measure.ORIGIN_LOCKDOWN: "Accept only the traffic of the WAF or CDN on the origin server "
    "(network filtering or mutual TLS): otherwise it is bypassed by calling the origin directly.",
    Measure.API_SCHEMA: "Allow only the routes, methods, content types and parameters of the "
    "OpenAPI description of the API, and refuse the rest.",
    Measure.RATE_LIMIT_LOGIN: "Limit the rate of the sign-in, password reset and token routes by "
    "account and by client address, well below the other routes.",
    Measure.RATE_LIMIT_ROUTES: "Limit the rate by client on the costly routes (search, export, "
    "upload), and answer 429.",
    Measure.RESTRICT_ADMIN: "Block the administration, debug, metrics and API documentation "
    "routes from the Internet, or restrict them to known networks.",
    Measure.BODY_LIMITS: "Bound the size of the requests, the number of parameters and the "
    "duration of the connections to what the application needs.",
    Measure.MASK_LOGS: "Mask the sensitive fields in the logs of the WAF, which record the "
    "requests it blocks, and limit who reads them and for how long.",
}


def _measures(state: dict[str, Any]) -> list[Measure]:
    """Measures that suit the card of an exposed application, the first to take first."""
    kinds = project_profile.value_of(state, "kinds") or []
    authentication = project_profile.value_of(state, "authentication")
    protections = project_profile.value_of(state, "protections") or []
    data = project_profile.value_of(state, "sensitive_data") or []
    has_waf = Protection.WAF in protections
    measures = [
        Measure.CHECK_WAF if has_waf else Measure.ADD_WAF,
        Measure.DETECT_THEN_BLOCK,
        Measure.ORIGIN_LOCKDOWN,
        Measure.RESTRICT_ADMIN,
    ]
    if AppKind.API in kinds:
        measures.append(Measure.API_SCHEMA)
    # Unknown authentication: assume there is one
    if authentication != [Authentication.NONE]:
        measures.append(Measure.RATE_LIMIT_LOGIN)
    measures += [Measure.RATE_LIMIT_ROUTES, Measure.BODY_LIMITS]
    if any(value != SensitiveData.NONE for value in data):
        measures.append(Measure.MASK_LOGS)
    return measures


def _family(cwe: str | None, language: str | None) -> int | None:
    """CRS family that filters the attacks on a finding, None when no rule does."""
    prefix, _, number = (cwe or "").strip().upper().partition("-")
    if prefix != "CWE" or not number.isdecimal():
        return None
    specific = _LANGUAGE_CWE_FAMILY.get(language or "", {})
    return specific.get(int(number), _CWE_FAMILY.get(int(number)))


def _open_findings(project: str, branch: str | None) -> list[tuple[str | None, str | None, int]]:
    """CWE, language and number of the open risks in the code of ``project`` on ``branch``
    (None: every branch); the dependencies are left out: they are fixed by an upgrade."""
    path = func.lower(col(Finding.file_path))
    language = case(
        *(
            (path.like(f"%{suffix}"), name)
            for name, suffixes in _LANGUAGE_SUFFIXES.items()
            for suffix in suffixes
        ),
        else_=None,
    ).label("language")
    query = (
        select(Finding.cwe, language, func.count())
        .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
        .where(
            SecurityReport.project == project,
            _current(),
            _status_filter(FindingStatusFilter.OPEN, utcnow()),
            ~_is_dependency(),
        )
    )
    if branch is not None:
        query = query.where(_lineage_filter(project, None, branch))
    with session_scope() as session:
        return [tuple(row) for row in session.exec(query.group_by(Finding.cwe, language)).all()]


def recommendations(project: str) -> dict[str, Any]:
    """WAF recommendations of a known project.

    ``status`` is ``recommended`` for a web application or an API exposed on the Internet, else
    ``not_exposed``, ``no_http`` (nothing a WAF filters) or ``unknown`` (exposure not known);
    the rest is only filled when ``recommended``. ``crs_families`` are the rule families that
    filter attacks on open findings, ``unfiltered_findings`` the open findings no rule filters.

    Raises:
        NotFoundError: Unknown project.
    """
    name = normalize_project(project)
    with session_scope() as session:
        row = session.exec(select(Project).where(Project.name == name)).first()
        if row is None:
            raise NotFoundError(f"Project '{name}' not found")
        state, branch = project_profile.row_state(row), row.default_branch
    exposure = project_profile.value_of(state, "exposure")
    kinds = project_profile.value_of(state, "kinds")
    if exposure in (None, Exposure.UNKNOWN):
        status = "unknown"
    elif not state["internet_exposed"]:
        status = "not_exposed"
    elif kinds and not {AppKind.API, AppKind.WEB_APP} & set(kinds):
        status = "no_http"
    else:
        status = "recommended"
    result: dict[str, Any] = {
        "project": name,
        "status": status,
        "paranoia_level": None,
        "crs_families": [],
        "unfiltered_findings": 0,
        "measures": [],
    }
    if status != "recommended":
        return result
    families: Counter[int] = Counter()
    for cwe, language, number in _open_findings(name, branch):
        family = _family(cwe, language)
        if family is None:
            result["unfiltered_findings"] += number
        else:
            families[family] += number
    data = project_profile.value_of(state, "sensitive_data") or []
    return result | {
        "paranoia_level": max((_PARANOIA.get(value, 1) for value in data), default=1),
        "crs_families": [
            {"id": family, "open_findings": number}
            for family, number in sorted(families.items(), key=lambda item: (-item[1], item[0]))
        ],
        "measures": _measures(state),
    }
