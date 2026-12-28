"""Security policies: the risk a project may carry before its gate fails.

A policy is written by a person holding ``policies.manage`` and given to projects (or made the
default one, for the projects given none). It limits, separately for the code (every finding
but those of the ``dependency`` category) and for the dependencies:

- ``max_open``: how many open findings of each severity are tolerated (0: none);
- ``max_age_days``: how many days a finding of each severity may stay open (a deadline to fix
  it, counted from its first occurrence);

and blocks at once any open finding of a listed category, CWE or rule. It may also ask for a
review of the whole repository every ``codebase_review_interval_days`` days: a reminder to the
agent (see reports.codebase_review), which never fails the gate.

With ``block_incomplete_scans``, the gate also fails while the latest code scan it judges is
incomplete: OpenGrep gave up rules for lack of memory or time, so findings may be missing.

The gate (services.evaluate_gate) and the verdict of a CI scan (services.scan_verdict) apply
the policy of the project, or its rules overridden for that project alone
(``Project.policy_rules``, ignored while no policy applies to it). A ``fail_on`` threshold
given by the caller (a pipeline, an agent) is applied on top of it: it can only make the gate
stricter, never looser. The findings to fix of a policy (``fix_min_severity``) also fail
its gate from that severity. Without a policy, the gate keeps a single threshold: the findings
to fix of the projects without a policy, else high (see gate_fail_on).

This module imports nothing from the controller: the MCP server uses it.
"""

import json
import logging
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, field_validator
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, col, select, update
from sqlmodel.sql.expression import SelectOfScalar

from ..observability import audit
from ..storage.database import session_scope
from ..storage.models import (
    DEPENDENCY_ALIASES,
    SEVERITY_RANK,
    Project,
    SecurityPolicy,
    Severity,
    as_utc,
    utcnow,
)
from ..storage.project_names import normalize_project
from .services.core import NotFoundError

logger = logging.getLogger("security_review")

MAX_POLICIES = 100
MAX_NAME_CHARS = 100
MAX_DESCRIPTION_CHARS = 500
# Entries of each list of blocked values, and length of one entry (that of Finding.rule_id)
MAX_BLOCKED_VALUES = 100
MAX_BLOCKED_VALUE_CHARS = 60
# Highest tolerated count of open findings, and longest deadline to fix one (ten years)
MAX_OPEN_LIMIT = 1_000_000
MAX_AGE_DAYS = 3650

Dimension = Literal["code", "dependencies"]

_Count = Annotated[int, Field(ge=0, le=MAX_OPEN_LIMIT)]
_Days = Annotated[int, Field(ge=1, le=MAX_AGE_DAYS)]
_Value = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=MAX_BLOCKED_VALUE_CHARS)
]


class SeverityCounts(BaseModel):
    """Most open findings tolerated for each severity (None: no limit, 0: none)."""

    model_config = ConfigDict(extra="forbid")

    critical: _Count | None = None
    high: _Count | None = None
    medium: _Count | None = None
    low: _Count | None = None
    info: _Count | None = None


class SeverityDays(BaseModel):
    """Most days a finding of each severity may stay open (None: no deadline)."""

    model_config = ConfigDict(extra="forbid")

    critical: _Days | None = None
    high: _Days | None = None
    medium: _Days | None = None
    low: _Days | None = None
    info: _Days | None = None


class DimensionRules(BaseModel):
    """Limits of one dimension of a policy (the code or the dependencies)."""

    model_config = ConfigDict(extra="forbid")

    max_open: SeverityCounts = Field(default_factory=SeverityCounts)
    max_age_days: SeverityDays = Field(default_factory=SeverityDays)


class PolicyRules(BaseModel):
    """What a policy tolerates: an empty policy blocks nothing."""

    model_config = ConfigDict(extra="forbid")

    code: DimensionRules = Field(default_factory=DimensionRules)
    dependencies: DimensionRules = Field(default_factory=DimensionRules)
    # An open finding of one of these categories, CWEs or rules blocks, whatever its severity
    blocked_categories: list[_Value] = Field(default_factory=list, max_length=MAX_BLOCKED_VALUES)
    blocked_cwes: list[_Value] = Field(default_factory=list, max_length=MAX_BLOCKED_VALUES)
    blocked_rule_ids: list[_Value] = Field(default_factory=list, max_length=MAX_BLOCKED_VALUES)
    # Lowest severity of the findings the agent must fix after a review of a project judged by
    # this policy (None: no instruction); replaces SECREVIEW_FIX_MIN_SEVERITY for its projects
    fix_min_severity: Severity | None = None
    # Most days between two codebase reviews (None: no periodic review asked by the policy). An
    # interval set on a project can only shorten it (see reports.codebase_review)
    codebase_review_interval_days: _Days | None = None
    # Fail the gate when OpenGrep gave up rules in the code scan it judges (see incomplete_scan)
    block_incomplete_scans: bool = False

    @field_validator("blocked_categories")
    @classmethod
    def _lower_categories(cls, values: list[str]) -> list[str]:
        """Categories are compared in lower case; duplicates are dropped."""
        return list(dict.fromkeys(value.lower() for value in values))

    @field_validator("blocked_cwes")
    @classmethod
    def _normalize_cwes(cls, values: list[str]) -> list[str]:
        """Accept '89', 'cwe-89' or 'CWE-89' and keep 'CWE-89', as Finding.cwe."""
        cleaned = []
        for value in values:
            digits = value.upper().removeprefix("CWE").lstrip("-: ")
            if not digits.isdigit():
                raise ValueError(f"'{value}' is not a CWE: write it as 'CWE-89'")
            cleaned.append(f"CWE-{int(digits)}")
        return list(dict.fromkeys(cleaned))

    @field_validator("blocked_rule_ids")
    @classmethod
    def _unique_rules(cls, values: list[str]) -> list[str]:
        """Rule ids are compared as written; duplicates are dropped."""
        return list(dict.fromkeys(values))


@dataclass(frozen=True)
class PolicyItem:
    """What a policy reads of one open finding: ``key`` identifies it in the verdict."""

    key: int
    severity: Severity
    category: str
    cwe: str | None
    rule_id: str | None
    first_seen_at: datetime | None


def dimension_of(category: str | None) -> Dimension:
    """Dimension of a finding: the dependencies for the ``dependency`` category (or one of its
    aliases, stored by a report saved before they were normalized), else the code."""
    return "dependencies" if (category or "").strip().lower() in DEPENDENCY_ALIASES else "code"


def _violation(
    rule: str,
    count: int,
    message: str,
    dimension: Dimension | None = None,
    severity: Severity | None = None,
    limit: int | None = None,
    value: str | None = None,
) -> dict[str, Any]:
    """One rule of a policy (or the ``fail_on`` threshold) that the findings break."""
    return {
        "rule": rule,
        "dimension": dimension,
        "severity": severity.value if severity else None,
        "limit": limit,
        "value": value,
        "count": count,
        "message": message,
    }


def evaluate(
    rules: PolicyRules | None,
    items: Sequence[PolicyItem],
    fail_on: Severity | None,
    now: datetime | None = None,
) -> tuple[list[dict[str, Any]], set[int]]:
    """Judge open findings against a policy (None: none) and a ``fail_on`` threshold (None:
    none): the rules they break, and the keys of the findings that block.

    A severity whose count exceeds ``max_open`` blocks with every finding of it; a finding open
    for longer than ``max_age_days`` blocks by itself, as one of a blocked category, CWE or rule.
    """
    now = now or utcnow()
    violations: list[dict[str, Any]] = []
    blocking: set[int] = set()

    def flag(found: list[PolicyItem], rule: str, message: str, **kwargs: Any) -> None:
        """Record a broken rule when ``found`` holds findings."""
        if found:
            violations.append(_violation(rule, len(found), message, **kwargs))
            blocking.update(item.key for item in found)

    if fail_on is not None:
        threshold = SEVERITY_RANK[fail_on]
        flag(
            [item for item in items if SEVERITY_RANK[item.severity] >= threshold],
            "fail_on",
            f"open findings at or above {fail_on.value}",
            severity=fail_on,
        )
    if rules is None:
        return violations, blocking
    for dimension in ("code", "dependencies"):
        limits: DimensionRules = getattr(rules, dimension)
        scoped = [item for item in items if dimension_of(item.category) == dimension]
        for severity in Severity:
            bucket = [item for item in scoped if item.severity == severity]
            most = getattr(limits.max_open, severity.value)
            if most is not None and len(bucket) > most:
                flag(
                    bucket,
                    "max_open",
                    f"{len(bucket)} open {severity.value} {dimension} finding(s), at most {most}",
                    dimension=dimension,
                    severity=severity,
                    limit=most,
                )
            days = getattr(limits.max_age_days, severity.value)
            if days is not None:
                deadline = now - timedelta(days=days)
                flag(
                    [
                        item
                        for item in bucket
                        if item.first_seen_at and as_utc(item.first_seen_at) < deadline
                    ],
                    "max_age",
                    f"open {severity.value} {dimension} finding(s) older than {days} days",
                    dimension=dimension,
                    severity=severity,
                    limit=days,
                )
    for value in rules.blocked_categories:
        found = [item for item in items if (item.category or "").lower() == value]
        flag(found, "blocked_category", f"open finding(s) of category {value}", value=value)
    for value in rules.blocked_cwes:
        found = [item for item in items if item.cwe == value]
        flag(found, "blocked_cwe", f"open finding(s) of {value}", value=value)
    for value in rules.blocked_rule_ids:
        found = [item for item in items if item.rule_id == value]
        flag(found, "blocked_rule", f"open finding(s) of rule {value}", value=value)
    return violations, blocking


def incomplete_scan(rules: PolicyRules | None, given_up: int) -> list[dict[str, Any]]:
    """The violation of a code scan where OpenGrep gave up rules ``given_up`` times, when the
    policy blocks incomplete scans: it holds no finding, those that miss are unknown."""
    if rules is None or not rules.block_incomplete_scans or not given_up:
        return []
    message = (
        "incomplete code scan: OpenGrep gave up rules for lack of memory or time "
        f"({given_up} time(s)), findings may be missing"
    )
    return [_violation("incomplete_scan", given_up, message)]


def lowest_limited_severity(rules: PolicyRules) -> Severity | None:
    """Lowest severity a policy limits, in either dimension (None: it limits none)."""
    limited = [
        severity
        for dimension in (rules.code, rules.dependencies)
        for severity in Severity
        if getattr(dimension.max_open, severity.value) is not None
        or getattr(dimension.max_age_days, severity.value) is not None
    ]
    return min(limited, key=lambda severity: SEVERITY_RANK[severity]) if limited else None


def unblocked_severities(rules: PolicyRules) -> list[dict[str, str]]:
    """Dimensions where a policy lets critical or high findings stay open without failing the
    gate: neither ``max_open`` nor ``max_age_days`` limits the severity, and the findings to fix
    stop below it. A policy replaces the default threshold of the gate, so these are a warning
    to show to whoever writes the policy, not an error."""
    fix_rank = SEVERITY_RANK[rules.fix_min_severity] if rules.fix_min_severity else None
    found = []
    for dimension in ("code", "dependencies"):
        limits: DimensionRules = getattr(rules, dimension)
        for severity in (Severity.CRITICAL, Severity.HIGH):
            if fix_rank is not None and SEVERITY_RANK[severity] >= fix_rank:
                continue
            if (
                getattr(limits.max_open, severity.value) is None
                and getattr(limits.max_age_days, severity.value) is None
            ):
                found.append({"dimension": dimension, "severity": severity.value})
    return found


# ── Storage ──────────────────────────────────────────────────────────────────


# What an unreadable policy enforces: no open finding at all, in either dimension (a gate
# fails closed rather than passing on a policy it cannot read)
_NONE_OPEN = {"max_open": {severity.value: 0 for severity in Severity}}
FAIL_CLOSED_RULES = PolicyRules.model_validate({"code": _NONE_OPEN, "dependencies": _NONE_OPEN})


def _rules_of(row: SecurityPolicy, fail_closed: bool = False) -> PolicyRules:
    """Rules of a stored policy. An unreadable value (never written by this module) is logged
    and gives empty rules to display, or FAIL_CLOSED_RULES to judge a gate (``fail_closed``)."""
    try:
        return PolicyRules.model_validate_json(row.rules)
    except ValueError:
        logger.error("Security policy %s has unreadable rules: its gates block", row.id)
        return FAIL_CLOSED_RULES if fail_closed else PolicyRules()


def _public(row: SecurityPolicy, projects: Iterable[str] = ()) -> dict[str, Any]:
    """A policy as the REST API returns it, with the projects it judges."""
    rules = _rules_of(row)
    return {
        "id": row.id,
        "name": row.name,
        "description": row.description,
        "is_default": row.is_default,
        "rules": rules.model_dump(mode="json"),
        "unblocked": unblocked_severities(rules),
        "projects": sorted(projects),
        "created_at": as_utc(row.created_at).isoformat(),
        "created_by": row.created_by,
        "updated_at": as_utc(row.updated_at).isoformat(),
        "updated_by": row.updated_by,
    }


def _clean_name(name: str) -> str:
    """Strip and check the name of a policy.

    Raises:
        ValueError: Empty, too long or with control characters.
    """
    name = name.strip()
    if not name or len(name) > MAX_NAME_CHARS or not name.isprintable():
        raise ValueError(f"name must hold 1 to {MAX_NAME_CHARS} printable characters")
    return name


def _clean_description(description: str) -> str:
    """Strip and check the description of a policy.

    Raises:
        ValueError: Too long.
    """
    description = description.strip()
    if len(description) > MAX_DESCRIPTION_CHARS:
        raise ValueError(f"description must hold at most {MAX_DESCRIPTION_CHARS} characters")
    return description


def _projects_of(session: Session, policy_ids: list[int]) -> dict[int, list[str]]:
    """Names of the projects given each policy."""
    rows = session.exec(
        select(Project.policy_id, Project.name).where(col(Project.policy_id).in_(policy_ids))
    ).all()
    found: dict[int, list[str]] = {}
    for policy_id, name in rows:
        found.setdefault(policy_id, []).append(name)
    return found


def _judged_projects(session: Session, rows: Sequence[SecurityPolicy]) -> dict[int, list[str]]:
    """Names of the projects each policy judges: those given it and, for the default policy,
    those given none."""
    found = _projects_of(session, [row.id for row in rows if row.id is not None])
    default = next((row.id for row in rows if row.is_default), None)
    if default is not None:
        followers = session.exec(select(Project.name).where(col(Project.policy_id).is_(None)))
        found.setdefault(default, []).extend(followers.all())
    return found


def _row(session: Session, policy_id: int) -> SecurityPolicy:
    """Stored policy ``policy_id``.

    Raises:
        NotFoundError: Unknown policy.
    """
    row = session.get(SecurityPolicy, policy_id)
    if row is None:
        raise NotFoundError(f"Policy {policy_id} not found")
    return row


def _check_unique(session: Session, name: str, policy_id: int | None = None) -> None:
    """Refuse a name another policy holds (compared case-insensitively).

    Raises:
        ValueError: The name is taken.
    """
    for row in session.exec(select(SecurityPolicy)).all():
        if row.id != policy_id and row.name.lower() == name.lower():
            raise ValueError(f"A policy named '{row.name}' already exists")


def _unset_default(session: Session, keep: int | None) -> None:
    """Make every policy but ``keep`` (None: every policy) a non-default one. Called before the
    new default policy is written: the unique index ``ix_securitypolicy_default`` refuses a
    second one, even within the transaction."""
    session.exec(
        update(SecurityPolicy)
        .where(col(SecurityPolicy.is_default).is_(True), col(SecurityPolicy.id) != keep)
        .values(is_default=False)
    )


@contextmanager
def _writing() -> Iterator[Session]:
    """Transaction that writes a policy. A concurrent change that breaks a unique index (two
    default policies, or the same name) fails it with a ValueError rather than a server error.
    """
    try:
        with session_scope() as session:
            yield session
    except IntegrityError:
        raise ValueError("The policies were changed at the same time: try again") from None


def _default_query() -> SelectOfScalar[SecurityPolicy]:
    """Query of the default policy. The unique index allows one at most; the order still makes
    the choice deterministic on a database migrated before it existed."""
    return (
        select(SecurityPolicy)
        .where(col(SecurityPolicy.is_default).is_(True))
        .order_by(col(SecurityPolicy.updated_at).desc(), col(SecurityPolicy.id).desc())
    )


def _drop_overrides(session: Session, policy_id: int | None) -> list[str]:
    """Drop the rules overridden for the projects given ``policy_id`` (None: the projects that
    follow the default policy): they were written for a policy that no longer judges them.
    Returns the names of these projects."""
    where = col(Project.policy_rules).is_not(None)
    where &= (
        col(Project.policy_id).is_(None)
        if policy_id is None
        else col(Project.policy_id) == policy_id
    )
    names = sorted(session.exec(select(Project.name).where(where)).all())
    if names:
        session.exec(update(Project).where(where).values(policy_rules=None))
    return names


def list_policies() -> list[dict[str, Any]]:
    """Every policy, the default one first, then by name, with the projects it judges."""
    with session_scope() as session:
        rows = session.exec(select(SecurityPolicy)).all()
        projects = _judged_projects(session, rows)
        rows = sorted(rows, key=lambda row: (not row.is_default, row.name.lower()))
        return [_public(row, projects.get(row.id or 0, [])) for row in rows]


def get_policy(policy_id: int) -> dict[str, Any]:
    """One policy with the projects it judges.

    Raises:
        NotFoundError: Unknown policy.
    """
    with session_scope() as session:
        row = _row(session, policy_id)
        return _public(row, _judged_projects(session, [row]).get(policy_id, []))


def create_policy(
    name: str,
    rules: PolicyRules,
    description: str = "",
    is_default: bool = False,
    actor: str | None = None,
) -> dict[str, Any]:
    """Create a policy (the default one with ``is_default``, which the previous one stops
    being). The creation is audited.

    Raises:
        ValueError: Invalid or taken name, too long description, MAX_POLICIES reached.
    """
    name, description = _clean_name(name), _clean_description(description)
    with _writing() as session:
        if len(session.exec(select(SecurityPolicy.id)).all()) >= MAX_POLICIES:
            raise ValueError(f"At most {MAX_POLICIES} policies may exist")
        _check_unique(session, name)
        if is_default:
            _unset_default(session, None)
        row = SecurityPolicy(
            name=name,
            description=description,
            rules=rules.model_dump_json(),
            is_default=is_default,
            created_by=actor,
            updated_by=actor,
        )
        session.add(row)
        session.flush()
        dropped = _drop_overrides(session, None) if is_default else []
        audit.record(
            session,
            audit.AuditAction.POLICY_CREATED,
            actor,
            "policy",
            row.id,
            details={
                "name": name,
                "is_default": is_default,
                "rules": rules.model_dump_json(),
                "overrides_dropped": dropped,
            },
        )
        return _public(row, _judged_projects(session, [row]).get(row.id or 0, []))


def update_policy(
    policy_id: int,
    name: str,
    rules: PolicyRules,
    description: str = "",
    is_default: bool = False,
    actor: str | None = None,
) -> dict[str, Any]:
    """Replace a policy: its projects are judged by the new rules at their next gate. The
    change is audited, with the rules before and after.

    Raises:
        NotFoundError: Unknown policy.
        ValueError: Invalid or taken name, too long description.
    """
    name, description = _clean_name(name), _clean_description(description)
    with _writing() as session:
        row = _row(session, policy_id)
        _check_unique(session, name, policy_id)
        before = {"name": row.name, "is_default": row.is_default, "rules": row.rules}
        becomes_default = is_default and not row.is_default
        if is_default:
            _unset_default(session, policy_id)
        row.name, row.description = name, description
        row.rules = rules.model_dump_json()
        row.is_default = is_default
        row.updated_at, row.updated_by = utcnow(), actor
        session.add(row)
        dropped = _drop_overrides(session, None) if becomes_default else []
        audit.record(
            session,
            audit.AuditAction.POLICY_UPDATED,
            actor,
            "policy",
            policy_id,
            details={
                "before": json.dumps(before),
                "name": name,
                "is_default": is_default,
                "rules": row.rules,
                "overrides_dropped": dropped,
            },
        )
        return _public(row, _judged_projects(session, [row]).get(policy_id, []))


def delete_policy(policy_id: int, actor: str | None = None) -> None:
    """Delete a policy: its projects fall back to the default policy (or to the severity
    threshold of the gate without one) and lose the rules overridden for it (as do the projects
    that follow it when it is the default one). The deletion is audited.

    Raises:
        NotFoundError: Unknown policy.
    """
    with session_scope() as session:
        row = _row(session, policy_id)
        projects = _projects_of(session, [policy_id]).get(policy_id, [])
        dropped = _drop_overrides(session, policy_id)
        if row.is_default:
            dropped += _drop_overrides(session, None)
        session.exec(
            update(Project).where(col(Project.policy_id) == policy_id).values(policy_id=None)
        )
        session.delete(row)
        audit.record(
            session,
            audit.AuditAction.POLICY_DELETED,
            actor,
            "policy",
            policy_id,
            details={"name": row.name, "projects": projects, "overrides_dropped": dropped},
        )


def _policy_of(session: Session, project: str) -> SecurityPolicy | None:
    """Policy that judges ``project`` (normalized): its own, else the default one."""
    row = session.exec(select(Project).where(Project.name == project)).first()
    if row is not None and row.policy_id is not None:
        policy = session.get(SecurityPolicy, row.policy_id)
        if policy is not None:
            return policy
    return session.exec(_default_query()).first()


def _override_of(row: Project | None, fail_closed: bool = False) -> PolicyRules | None:
    """Rules overridden for the project of ``row`` (None: none). An unreadable value is logged
    and gives empty rules, or FAIL_CLOSED_RULES with ``fail_closed``."""
    if row is None or row.policy_rules is None:
        return None
    try:
        return PolicyRules.model_validate_json(row.policy_rules)
    except ValueError:
        logger.error("Overridden policy of project %s is unreadable: its gate blocks", row.name)
        return FAIL_CLOSED_RULES if fail_closed else PolicyRules()


def _judging(
    session: Session, project: str, fail_closed: bool = False
) -> tuple[SecurityPolicy, PolicyRules, bool] | None:
    """Policy that judges ``project`` (normalized), the rules that apply (its overridden ones,
    if any) and whether they are overridden; None without a policy."""
    policy = _policy_of(session, project)
    if policy is None:
        return None
    row = session.exec(select(Project).where(Project.name == project)).first()
    override = _override_of(row, fail_closed)
    if override is not None:
        return policy, override, True
    return policy, _rules_of(policy, fail_closed), False


def project_policy(project: str) -> dict[str, Any]:
    """Policy of a project: its own (``assigned``), else the default one, else none, with its
    rules ``override`` for this project (None: none, and always None without a policy).

    Raises:
        ValueError: Invalid project name.
    """
    project = normalize_project(project)
    with session_scope() as session:
        row = session.exec(select(Project).where(Project.name == project)).first()
        policy = _policy_of(session, project)
        assigned = row is not None and policy is not None and row.policy_id == policy.id
        override = _override_of(row) if policy is not None else None
        return {
            "project": project,
            "assigned": assigned,
            "policy": _public(policy) if policy is not None else None,
            "override": override.model_dump(mode="json") if override is not None else None,
        }


def fix_min_severity(project: str | None = None) -> str | None:
    """Lowest severity to fix that the policy judging ``project`` sets ("": no instruction);
    without a project, that of the default policy. None when no policy applies: the setting
    of the projects without a policy (SECREVIEW_FIX_MIN_SEVERITY or the web interface) does.

    Raises:
        ValueError: Invalid project name.
    """
    with session_scope() as session:
        if project:
            judging = _judging(session, normalize_project(project))
            if judging is None:
                return None
            rules = judging[1]
        else:
            policy = session.exec(_default_query()).first()
            if policy is None:
                return None
            rules = _rules_of(policy)
        severity = rules.fix_min_severity
        return severity.value if severity else ""


def configured_fix_severity(project: str | None = None) -> str:
    """Lowest severity to fix set by the administrators: that of the policy judging ``project``
    (without a project: the default policy), else the setting of the projects without a policy
    (web interface, SECREVIEW_FIX_MIN_SEVERITY). "": no instruction."""
    from .. import app_settings  # shared module: imported where it is used

    from_policy = fix_min_severity(project)
    return app_settings.fix_min_severity() if from_policy is None else from_policy


def fallback_fail_on() -> Severity:
    """Lowest severity that fails the gate of a project judged by no security policy: the
    findings to fix of the projects without a policy (web interface,
    SECREVIEW_FIX_MIN_SEVERITY), else high."""
    from .. import app_settings  # shared module: imported where it is used

    return Severity(app_settings.fix_min_severity() or Severity.HIGH.value)


def gate_fail_on(
    rules: PolicyRules | None, fail_on: Severity | None, fallback: Severity | None = None
) -> Severity | None:
    """Severity threshold the gate applies on top of ``rules`` (None: the rules alone).

    With a policy, its findings to fix also fail the gate: a ``fail_on`` of the caller can only
    make it stricter, the lower of the two applies. Without a policy, the ``fail_on`` of the
    caller, else ``fallback`` or fallback_fail_on().
    """
    if rules is None:
        return fail_on or fallback or fallback_fail_on()
    implicit = rules.fix_min_severity
    if fail_on is None or implicit is None:
        return fail_on or implicit
    return min(fail_on, implicit, key=lambda severity: SEVERITY_RANK[severity])


def default_policy_name() -> str | None:
    """Name of the default policy, if any."""
    with session_scope() as session:
        policy = session.exec(_default_query()).first()
        return policy.name if policy is not None else None


def applied_policy(session: Session, project: str) -> tuple[dict[str, Any], PolicyRules] | None:
    """Reference (id, name, whether its rules are overridden for the project) and rules of the
    policy that judges ``project`` (normalized), for the gate; None without one."""
    judging = _judging(session, project, fail_closed=True)
    if judging is None:
        return None
    policy, rules, overridden = judging
    return {"id": policy.id, "name": policy.name, "overridden": overridden}, rules


def applied_policies(
    session: Session, projects: Sequence[str]
) -> dict[str, tuple[dict[str, Any], PolicyRules]]:
    """applied_policy of several projects (normalized) at once; a project without any policy
    is left out."""
    rows = session.exec(select(Project).where(col(Project.name).in_(projects))).all()
    known = {row.name: row for row in rows}
    assigned = {name: row.policy_id for name, row in known.items() if row.policy_id is not None}
    rows = session.exec(
        select(SecurityPolicy).where(
            col(SecurityPolicy.id).in_(set(assigned.values()))
            | col(SecurityPolicy.is_default).is_(True)
        )
    ).all()
    by_id = {row.id: row for row in rows}
    default = session.exec(_default_query()).first()
    found = {}
    for project in projects:
        policy = by_id.get(assigned.get(project)) or default
        if policy is None:
            continue
        override = _override_of(known.get(project), fail_closed=True)
        found[project] = (
            {"id": policy.id, "name": policy.name, "overridden": override is not None},
            override if override is not None else _rules_of(policy, fail_closed=True),
        )
    return found


def set_project_policy(
    project: str, policy_id: int | None, actor: str | None = None
) -> dict[str, Any]:
    """Give ``project`` its policy (None: the default one). A change is audited, a repeated
    one is not; it drops the rules overridden for the project (they changed another policy).

    Raises:
        ValueError: Invalid project name.
        NotFoundError: Unknown project or policy.
    """
    project = normalize_project(project)
    with session_scope() as session:
        row = session.exec(select(Project).where(Project.name == project)).first()
        if row is None:
            raise NotFoundError(f"Project '{project}' not found")
        if policy_id is not None:
            _row(session, policy_id)
        if row.policy_id != policy_id:
            before, dropped = row.policy_id, row.policy_rules is not None
            row.policy_id, row.policy_rules = policy_id, None
            session.add(row)
            audit.record(
                session,
                audit.AuditAction.PROJECT_POLICY_CHANGED,
                actor,
                "project",
                project,
                project,
                {"before": before, "policy_id": policy_id, "override_dropped": dropped},
            )
    return project_policy(project)


def set_project_override(
    project: str, rules: PolicyRules | None, actor: str | None = None
) -> dict[str, Any]:
    """Override the rules of the policy of ``project`` for this project alone (None: go back
    to the rules of its policy). A change is audited with the rules before and after, a
    repeated one is not.

    Raises:
        ValueError: Invalid project name, or rules given while no policy applies to it.
        NotFoundError: Unknown project.
    """
    project = normalize_project(project)
    with session_scope() as session:
        row = session.exec(select(Project).where(Project.name == project)).first()
        if row is None:
            raise NotFoundError(f"Project '{project}' not found")
        if rules is not None and _policy_of(session, project) is None:
            raise ValueError(f"No security policy applies to project '{project}'")
        stored = rules.model_dump_json() if rules is not None else None
        if row.policy_rules != stored:
            before = row.policy_rules
            row.policy_rules = stored
            session.add(row)
            audit.record(
                session,
                audit.AuditAction.PROJECT_POLICY_OVERRIDDEN,
                actor,
                "project",
                project,
                project,
                {"before": before, "rules": stored},
            )
    return project_policy(project)


def severity_counts(items: Iterable[PolicyItem]) -> dict[str, int]:
    """Open findings by severity, every severity present."""
    counts = Counter(item.severity.value for item in items)
    return {severity.value: counts.get(severity.value, 0) for severity in Severity}
