"""Identity card of a project: what its application is, whether it is reached from the Internet,
its URLs, authentication, sensitive data and upstream protections.

The MCP agent reports what the code shows (``project_profile`` of save_security_report) in
``Project.profile_reported``; a person confirms it in the web interface in
``Project.profile_confirmed``. Each side only writes its own column: an agent never overwrites
what a person confirmed, a difference is only shown.

The agent reads code that may be hostile: what it reports can make a review stricter, never
looser. It raises the exposure of a project, it never lowers it (a person does), and the agents
are told not to rely on a value nobody confirmed to skip a check. The URLs are data: nothing ever
connects to them nor resolves them. They reach other agents, so their characters are restricted;
the description is free text, so it never reaches one.
This module imports nothing from the controller: the MCP server uses it.
"""

import json
import re
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal
from unicodedata import category
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field
from sqlmodel import Session, col, or_, select

from ..observability import audit
from ..rules.scanner import redact_secrets, sanitize_untrusted
from ..storage.database import session_scope
from ..storage.models import Project, as_utc, utcnow
from ..storage.project_names import normalize_project
from .services.core import NotFoundError

MAX_URLS = 20
MAX_URL_CHARS = 300
MAX_EVIDENCE_CHARS = 200
MAX_REFERENCE_CHARS = 64
MAX_DESCRIPTION_CHARS = 500
# Days after which the agent is asked again to check what nobody confirmed
STALE_DAYS = 180


class AppKind(StrEnum):
    """What the repository contains."""

    API = "api"
    WEB_APP = "web_app"
    LIBRARY = "library"
    CLI = "cli"
    WORKER = "worker"
    MOBILE = "mobile"
    INFRASTRUCTURE = "infrastructure"


class Exposure(StrEnum):
    """From where the application is reached (the widest one when it has several parts)."""

    INTERNET = "internet"
    PARTNER = "partner"
    INTERNAL = "internal"
    NOT_DEPLOYED = "not_deployed"
    # Reported by an agent when neither the code nor the developer tells: not asked again
    UNKNOWN = "unknown"


class Authentication(StrEnum):
    """How the callers authenticate."""

    NONE = "none"
    SESSION = "session"
    OIDC = "oidc"
    API_KEY = "api_key"  # secreview:ignore GEN-001 (name of a method, not a key)
    MTLS = "mtls"


class SensitiveData(StrEnum):
    """Sensitive data the application handles."""

    NONE = "none"
    PERSONAL = "personal"
    PAYMENT = "payment"
    HEALTH = "health"


class BusinessCriticality(StrEnum):
    """What a compromise or an outage of the application would cost the company."""

    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"


class Protection(StrEnum):
    """What stands in front of the application."""

    NONE = "none"
    WAF = "waf"
    CDN = "cdn"
    API_GATEWAY = "api_gateway"


# From the least to the most exposed: an agent only raises it
_EXPOSURE_RANK = {
    exposure: rank
    for rank, exposure in enumerate(
        (
            Exposure.UNKNOWN,
            Exposure.NOT_DEPLOYED,
            Exposure.INTERNAL,
            Exposure.PARTNER,
            Exposure.INTERNET,
        )
    )
}

# A host name or an IPv4 address, and a path without anything that reads as text or markup
_HOST_RE = re.compile(
    r"(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*"
)
_PATH_RE = re.compile(r"(/[A-Za-z0-9._~{}-]*)*")
_REFERENCE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:#-]*")
_EVIDENCE_RE = re.compile(r"[\w./@+()\[\]-]+(:\d+(-\d+)?)?")


def clean_url(value: str) -> str:
    """The URL or domain name ``value`` as ``http(s)://host[:port][/path]`` (https for a bare
    domain name).

    Raises:
        ValueError: Another scheme, credentials, a query, a secret, or characters out of the
            allowed ones.
    """
    text = value.strip()
    if len(text) > MAX_URL_CHARS:
        raise ValueError(f"A URL has at most {MAX_URL_CHARS} characters")
    refused = ValueError(
        "Invalid URL: http(s)://host[:port][/path] or a domain name was expected, without "
        "credentials, query nor fragment"
    )
    try:
        parts = urlsplit(text if "://" in text else f"https://{text}")
        port = parts.port
    except ValueError:
        raise refused from None
    host = (parts.hostname or "").lower()
    if (
        parts.scheme not in ("http", "https")
        or "@" in parts.netloc
        or "?" in text
        or "#" in text
        or not _HOST_RE.fullmatch(host)
        or not _PATH_RE.fullmatch(parts.path)
    ):
        raise refused
    cleaned = f"{parts.scheme}://{host}{f':{port}' if port else ''}{parts.path.rstrip('/')}"
    if redact_secrets(cleaned) != cleaned:
        raise ValueError("Invalid URL: it holds a secret")
    return cleaned


def _clean_evidence(value: str) -> str:
    """``value``, the path of a file with an optional line, never a sentence."""
    if not _EVIDENCE_RE.fullmatch(value):
        raise ValueError("The evidence is a file path of the repository, as path or path:line")
    return redact_secrets(value)


def _clean_reference(value: str) -> str:
    """``value``, an identifier as APP-01234, never a sentence nor a secret."""
    text = value.strip()
    if not _REFERENCE_RE.fullmatch(text) or redact_secrets(text) != text:
        raise ValueError(
            "The internal reference is an identifier: letters, digits, '.', '_', '/', ':', '#' "
            "and '-', starting with a letter or a digit"
        )
    return text


def _clean_description(value: str | None) -> str | None:
    """``value`` as one paragraph, its secrets masked and its hidden characters revealed (None
    when it is empty)."""
    text = " ".join((value or "").split())
    # Before the secrets are masked: a control character could cut one in two
    text = sanitize_untrusted("".join(char for char in text if category(char) != "Cc"))
    # A mask or a marker may be longer than what it replaces
    return text[:MAX_DESCRIPTION_CHARS].rstrip() or None


def _unique(values: list | None) -> list | None:
    """The values once each, without ``none`` next to another one (None for an empty list)."""
    unique = list(dict.fromkeys(values or []))
    if len(unique) > 1:
        unique = [value for value in unique if value != "none"]
    return unique or None


CleanUrl = Annotated[str, Field(max_length=MAX_URL_CHARS), AfterValidator(clean_url)]
_Unique = AfterValidator(_unique)
# What the MCP agent reports and a person confirms
ReportedField = Literal[
    "description",
    "kinds",
    "exposure",
    "urls",
    "authentication",
    "sensitive_data",
    "protections",
]
ProfileField = Literal["reference", "business_criticality", ReportedField]


class ProfileFacts(BaseModel):
    """Identity card of a project; None: not known."""

    model_config = ConfigDict(extra="forbid")

    description: Annotated[
        str | None,
        Field(
            max_length=MAX_DESCRIPTION_CHARS,
            description="What the application does and for whom, in one or two plain sentences, "
            "in the report language: no secret, host name nor weakness",
        ),
        AfterValidator(_clean_description),
    ] = None
    kinds: Annotated[list[AppKind] | None, Field(max_length=10), _Unique] = None
    exposure: Annotated[
        Exposure | None,
        Field(description="Widest exposure of the application, from its deployment files"),
    ] = None
    urls: Annotated[
        list[CleanUrl] | None,
        Field(max_length=MAX_URLS, description="Production URLs or domain names, never an example"),
        _Unique,
    ] = None
    authentication: Annotated[list[Authentication] | None, Field(max_length=10), _Unique] = None
    sensitive_data: Annotated[list[SensitiveData] | None, Field(max_length=10), _Unique] = None
    protections: Annotated[
        list[Protection] | None,
        Field(max_length=10, description="What stands in front of the application"),
        _Unique,
    ] = None


class ProfileConfirmation(ProfileFacts):
    """Identity card as a person confirms it, with what no code shows."""

    # Identifier in the software inventory of the company (CMDB, application portfolio...):
    # neither asked from an agent nor given to it
    reference: Annotated[
        Annotated[str, Field(max_length=MAX_REFERENCE_CHARS), AfterValidator(_clean_reference)]
        | None,
        Field(description="Identifier in the software inventory of the company"),
    ] = None
    # Neither asked from an agent nor given to it: no code shows it
    business_criticality: Annotated[
        BusinessCriticality | None,
        Field(description="What a compromise or an outage would cost the company"),
    ] = None


class ProfileReport(ProfileFacts):
    """Identity card as the MCP agent reports it: only what the code or the developer tells."""

    evidence: Annotated[
        dict[
            ReportedField,
            Annotated[str, Field(max_length=MAX_EVIDENCE_CHARS), AfterValidator(_clean_evidence)],
        ]
        | None,
        Field(description="File that shows each field, as path or path:line"),
    ] = None


FIELDS: tuple[ReportedField, ...] = tuple(ProfileFacts.model_fields)  # type: ignore[assignment]
# What request_project gives to an agent: never the free text written by another one
AGENT_FIELDS: tuple[ReportedField, ...] = tuple(name for name in FIELDS if name != "description")
# With the fields only a person gives
ALL_FIELDS: tuple[ProfileField, ...] = ("reference", "business_criticality", *FIELDS)


def _load(stored: str | None) -> dict[str, Any]:
    """A stored side of the card: ``at`` and ``fields`` (``value`` and ``evidence`` of each)."""
    return json.loads(stored) if stored else {"at": None, "fields": {}}


def _dump(at: datetime, fields: dict[str, dict]) -> str:
    return json.dumps({"at": at.isoformat(), "fields": fields})


def _facts(facts: ProfileFacts) -> dict[str, Any]:
    """The known fields of ``facts``, as stored."""
    return facts.model_dump(mode="json", exclude_none=True, include=set(ALL_FIELDS))


def _locked(session: Session, project: str) -> Project:
    """The known project, locked until the end of the transaction.

    Raises:
        NotFoundError: Unknown project.
    """
    name = normalize_project(project)
    row = session.exec(select(Project).where(Project.name == name).with_for_update()).first()
    if row is None:
        raise NotFoundError(f"Project '{name}' not found")
    return row


def _audit(
    session: Session, row: Project, fields: list[str], source: str, actor: str | None
) -> None:
    """Audit the fields that changed; the URLs stay on the project, read by its readers only."""
    audit.record(
        session,
        audit.AuditAction.PROJECT_PROFILE_CHANGED,
        actor,
        "project",
        row.name,
        row.name,
        {"fields": fields, "source": source},
    )


def report_profile(project: str, report: ProfileReport, actor: str | None = None) -> list[str]:
    """Record what the MCP agent reports on a known project: the fields it gives replace the
    ones reported before, the others stay. An exposure lower than the reported one is ignored:
    only a person lowers it. A change of value is audited.

    Returns:
        The fields ignored.

    Raises:
        NotFoundError: Unknown project.
    """
    values = _facts(report)
    if not values:
        return []
    evidence = report.evidence or {}
    ignored: list[str] = []
    with session_scope() as session:
        row = _locked(session, project)
        fields = _load(row.profile_reported)["fields"]
        known = fields.get("exposure", {}).get("value", Exposure.UNKNOWN)
        if "exposure" in values and (
            _EXPOSURE_RANK[Exposure(values["exposure"])] < _EXPOSURE_RANK[Exposure(known)]
        ):
            del values["exposure"]
            ignored.append("exposure")
        changed = [name for name in values if fields.get(name, {}).get("value") != values[name]]
        for name, value in values.items():
            fields[name] = {"value": value, "evidence": evidence.get(name)}
        # Dated even without a change: the agent checked the card
        row.profile_reported = _dump(utcnow(), fields)
        session.add(row)
        if changed:
            _audit(session, row, changed, "agent", actor)
    return ignored


def confirm_profile(
    project: str, facts: ProfileConfirmation, actor: str | None = None
) -> dict[str, Any]:
    """Set what a person confirms on a known project, in the web interface: the whole card, a
    field left to None is no longer confirmed. A change is audited.

    Returns:
        The card (see row_state).

    Raises:
        ValueError: The exposure ``unknown``, which confirms nothing.
        NotFoundError: Unknown project.
    """
    if facts.exposure == Exposure.UNKNOWN:
        raise ValueError("An unknown exposure cannot be confirmed: leave it empty")
    values = _facts(facts)
    with session_scope() as session:
        row = _locked(session, project)
        fields = _load(row.profile_confirmed)["fields"]
        changed = [
            name for name in ALL_FIELDS if fields.get(name, {}).get("value") != values.get(name)
        ]
        if changed:
            stored = {name: {"value": value} for name, value in values.items()}
            row.profile_confirmed = _dump(utcnow(), stored) if stored else None
            session.add(row)
            _audit(session, row, changed, "person", actor)
        return row_state(row)


def row_state(row: Project, now: datetime | None = None) -> dict[str, Any]:
    """The card of a loaded project.

    ``fields`` gives, for each known field, its ``value``, its ``source`` (``person`` when
    confirmed, else ``agent``), the ``evidence`` of the agent, and ``reported_value`` when the
    agent reports another value than the confirmed one (never for the description, that each
    agent words its own way). ``missing`` lists what the agent is
    asked to report: the fields nobody confirmed, until it reported the card within STALE_DAYS;
    the exposure, until it is known or reported as ``unknown``. ``to_confirm`` tells that some
    values come from the agent alone; an unknown exposure has nothing to confirm.
    """
    reported, confirmed = _load(row.profile_reported), _load(row.profile_confirmed)
    fields: dict[str, dict[str, Any]] = {}
    for name in ALL_FIELDS:
        by_agent, by_person = reported["fields"].get(name), confirmed["fields"].get(name)
        if by_agent is None and by_person is None:
            continue
        value = (by_person or by_agent)["value"]
        other = by_agent["value"] if by_agent and by_person else None
        fields[name] = {
            "value": value,
            "source": "person" if by_person else "agent",
            "evidence": by_agent.get("evidence") if by_agent else None,
            "reported_value": other
            if name != "description" and other not in (None, value, Exposure.UNKNOWN)
            else None,
        }
    now = now or utcnow()
    checked = as_utc(datetime.fromisoformat(reported["at"])) if reported["at"] else None
    fresh = checked is not None and checked > now - timedelta(days=STALE_DAYS)
    return {
        "project": row.name,
        "fields": fields,
        "internet_exposed": fields.get("exposure", {}).get("value") == Exposure.INTERNET,
        "to_confirm": any(
            field["source"] == "agent" and field["value"] != Exposure.UNKNOWN
            for field in fields.values()
        ),
        "missing": [
            name
            for name in FIELDS
            if (
                name == "exposure" and name not in fields
                if fresh
                else fields.get(name, {}).get("source") != "person"
            )
        ],
        "reported_at": reported["at"],
        "confirmed_at": confirmed["at"],
    }


def project_state(project: str) -> dict[str, Any]:
    """The card of a known project (see row_state).

    Raises:
        NotFoundError: Unknown project.
    """
    name = normalize_project(project)
    with session_scope() as session:
        row = session.exec(select(Project).where(Project.name == name)).first()
        if row is None:
            raise NotFoundError(f"Project '{name}' not found")
        return row_state(row)


def value_of(state: dict[str, Any], name: ProfileField) -> Any:
    """Value of a field of a card, None when it is not known."""
    return state["fields"].get(name, {}).get("value")


def known_states(session: Session) -> dict[str, dict[str, Any]]:
    """The cards (see row_state) of the projects that have one, by project."""
    rows = session.exec(
        select(Project).where(
            or_(
                col(Project.profile_reported).is_not(None),
                col(Project.profile_confirmed).is_not(None),
            )
        )
    ).all()
    return {row.name: row_state(row) for row in rows}
