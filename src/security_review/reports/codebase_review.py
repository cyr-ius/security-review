"""Review of the whole repository asked of the MCP agent, per project.

A person asks for it in the web interface, once (``Project.codebase_review_requested_at``) or
every so many days (``Project.codebase_review_interval_days``), or the security policy of the
project does (``PolicyRules.codebase_review_interval_days``): the shorter interval applies, so
that a project never loosens its policy without an override of it. The MCP agent learns it from
``request_project`` and offers the developer the ``codebase-review`` prompt. It is a reminder:
the gate does not depend on it.

Nothing clears a request: it is met as soon as a codebase review is saved after it. Only a
review that went through the Controller server counts: a ``codebase-review`` report linked to
a code scan of its review group (see SecurityReport.review_group), dated by that scan, so that
an agent cannot meet a request with a report alone. Once the default branch of the project is
known (``Project.default_branch``), only a code scan of that branch counts: a review of a
feature branch does not meet a request about the code that ships. This module imports nothing
from the controller: the MCP server uses it.
"""

import re
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import or_
from sqlmodel import Session, col, func, select

from ..storage.models import (
    MAX_BRANCH_CHARS,
    Project,
    ReviewType,
    SecurityReport,
    as_utc,
    utcnow,
)
from . import policies

# Longest interval between two codebase reviews, in days (ten years)
MAX_INTERVAL_DAYS = 3650

# Name of a default branch: the characters of a git branch name that no shell interprets and
# that cannot break out of the text given to the agent (no space, quote nor newline)
_BRANCH_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*")


def clean_default_branch(branch: str) -> str:
    """The default branch ``branch`` stripped, a leading ``origin/`` removed.

    Raises:
        ValueError: Not a plain git branch name of at most MAX_BRANCH_CHARS characters.
    """
    cleaned = branch.strip().removeprefix("refs/remotes/").removeprefix("origin/")
    if (
        not cleaned
        or len(cleaned) > MAX_BRANCH_CHARS
        or not _BRANCH_NAME.fullmatch(cleaned)
        or ".." in cleaned
        or cleaned.endswith((".lock", "/", "."))
    ):
        raise ValueError(
            f"Invalid default branch: a git branch name of 1 to {MAX_BRANCH_CHARS} characters "
            "(letters, digits, '.', '_', '-', '/') was expected"
        )
    return cleaned


def last_reviews(session: Session, projects: list[str] | None = None) -> dict[str, datetime]:
    """Date of the latest codebase review of each project (of ``projects``, else of all) that
    has one: a ``codebase-review`` report whose review group holds a code scan of the project.

    The date is that of the code scan, saved by the Controller server with a single-use ticket:
    a new report that reuses the review group of an older review never makes it recent. When
    the default branch of the project is known, only a code scan of that branch counts."""
    scanned = (
        select(
            SecurityReport.review_group,
            SecurityReport.project,
            SecurityReport.branch,
            SecurityReport.created_at,
        )
        .where(
            SecurityReport.review_type == ReviewType.SCAN_CODEBASE,
            col(SecurityReport.review_group).is_not(None),
        )
        .subquery()
    )
    query = (
        select(SecurityReport.project, func.max(scanned.c.created_at))
        .join(
            scanned,
            (scanned.c.review_group == SecurityReport.review_group)
            & (scanned.c.project == SecurityReport.project),
        )
        .join(Project, col(Project.name) == SecurityReport.project, isouter=True)
        .where(
            SecurityReport.review_type == ReviewType.CODEBASE_REVIEW,
            or_(
                col(Project.default_branch).is_(None),
                scanned.c.branch == Project.default_branch,
            ),
        )
        .group_by(SecurityReport.project)  # type: ignore[arg-type]
    )
    if projects is not None:
        query = query.where(col(SecurityReport.project).in_(projects))
    return {name: as_utc(last) for name, last in session.exec(query).all()}


def review_state(
    row: Project,
    last_review: datetime | None,
    policy_interval: int | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Whether a codebase review of the project ``row`` is due, and why. ``policy_interval`` is
    the interval set by its security policy (see policy_intervals).

    ``reasons`` lists ``requested`` (asked by a person after the latest codebase review) and
    ``interval`` (the latest codebase review is older than the interval, or there is none).
    """
    now = now or utcnow()
    requested_at = row.codebase_review_requested_at
    requested_at = as_utc(requested_at) if requested_at else None
    own = row.codebase_review_interval_days
    # The shorter one applies: a project only makes its policy stricter
    interval = min((days for days in (own, policy_interval) if days is not None), default=None)
    reasons = []
    # A request is met by a codebase review saved after it
    pending = requested_at is not None and (last_review is None or last_review < requested_at)
    if pending:
        reasons.append("requested")
    next_due_at = None
    if interval is not None:
        next_due_at = last_review + timedelta(days=interval) if last_review else None
        if next_due_at is None or next_due_at <= now:
            reasons.append("interval")
    return {
        "project": row.name,
        "default_branch": row.default_branch,
        "default_branch_pinned": row.default_branch_pinned,
        "requested": pending,
        "requested_at": requested_at.isoformat() if pending and requested_at else None,
        "interval_days": own,
        "policy_interval_days": policy_interval,
        "effective_interval_days": interval,
        "last_review_at": last_review.isoformat() if last_review else None,
        "next_due_at": next_due_at.isoformat() if next_due_at else None,
        "due": bool(reasons),
        "reasons": reasons,
    }


def policy_intervals(session: Session, projects: list[str]) -> dict[str, int]:
    """Days between two codebase reviews set by the security policy that judges each project
    (its rules overridden for the project, if any); a project without any is left out."""
    return {
        name: rules.codebase_review_interval_days
        for name, (_, rules) in policies.applied_policies(session, projects).items()
        if rules.codebase_review_interval_days is not None
    }


def project_state(session: Session, project: str) -> dict[str, Any] | None:
    """State of the codebase review of a known project (None for an unknown one)."""
    row = session.exec(select(Project).where(Project.name == project)).first()
    if row is None:
        return None
    return row_state(session, row)


def row_state(session: Session, row: Project) -> dict[str, Any]:
    """review_state of a loaded project, with its latest review and its policy."""
    return review_state(
        row,
        last_reviews(session, [row.name]).get(row.name),
        policy_intervals(session, [row.name]).get(row.name),
    )


def due_projects(session: Session) -> set[str]:
    """Projects with a codebase review due (asked or periodic)."""
    known = session.exec(select(Project)).all()
    by_policy = policy_intervals(session, [row.name for row in known])
    rows = [
        row
        for row in known
        if row.codebase_review_requested_at is not None
        or row.codebase_review_interval_days is not None
        or row.name in by_policy
    ]
    if not rows:
        return set()
    last = last_reviews(session, [row.name for row in rows])
    now = utcnow()
    return {
        row.name
        for row in rows
        if review_state(row, last.get(row.name), by_policy.get(row.name), now)["due"]
    }
