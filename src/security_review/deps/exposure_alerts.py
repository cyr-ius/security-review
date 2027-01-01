"""Critical vulnerabilities that an update of the advisory database reveals in the projects.

The inventories of the projects are compared with the database before and after an update
(``watch_new_exposures``): the same inventories both times, so that only the advisories make the
difference, never a scan saved meanwhile. What is new is kept in ``VulnerabilityAlert``, which the
bell of the web interface shows (see observability.notifications).
"""

import logging
from collections import defaultdict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from sqlmodel import Session, select

from ..storage.database import session_scope
from ..storage.models import VulnerabilityAlert, utcnow
from ..storage.projects import known_projects
from . import advisories, exposure

logger = logging.getLogger("security_review.exposure_alerts")


@dataclass(frozen=True)
class _Snapshot:
    """Critical vulnerabilities of the projects before an update."""

    inventories: exposure.Inventories
    # Ids (aliases included) known to affect each project
    known: dict[str, set[str]]


def _snapshot() -> _Snapshot | None:
    """State before an update; None for an empty database: its first import tells nothing new."""
    if advisories.last_imported_at() is None:
        return None
    with session_scope() as session:
        inventories = exposure.load_inventories(session, None)
    known: dict[str, set[str]] = defaultdict(set)
    for project, _, ids in exposure.critical_exposures(inventories):
        known[project] |= ids
    return _Snapshot(inventories, known)


def _forget_settled(session: Session, current: dict[str, set[str]]) -> None:
    """Delete the alerts whose vulnerability no longer affects their project."""
    for alert in session.exec(select(VulnerabilityAlert)).all():
        if alert.advisory_id not in current.get(alert.project, ()):
            session.delete(alert)


def _record(before: _Snapshot) -> int:
    """Keep the critical vulnerabilities that were not known before; return their number."""
    found = exposure.critical_exposures(before.inventories)
    current: dict[str, set[str]] = defaultdict(set)
    for project, _, ids in found:
        current[project] |= ids
    now = utcnow()
    created = 0
    with session_scope() as session:
        _forget_settled(session, current)
        # A project deleted during the download is not created again
        projects = known_projects(session)
        alerted: dict[str, set[str]] = defaultdict(set)
        for project, advisory_id in session.exec(
            select(VulnerabilityAlert.project, VulnerabilityAlert.advisory_id)
        ).all():
            alerted[project].add(advisory_id)
        for project, advisory_id, ids in found:
            seen = before.known.get(project, set()) | alerted[project]
            if project not in projects or ids & seen:
                continue
            session.add(
                VulnerabilityAlert(project=project, advisory_id=advisory_id, created_at=now)
            )
            # The same issue found in another component of the project
            alerted[project] |= ids
            created += 1
    return created


@contextmanager
def watch_new_exposures() -> Iterator[None]:
    """Record the critical vulnerabilities that the update run in this context reveals.

    Even when the update fails half-way: the ecosystems imported before count. A failure of the
    comparison is only logged, it never makes an update fail.
    """
    before = None
    try:
        before = _snapshot()
    except Exception:
        logger.exception("Cannot read the vulnerabilities of the projects before the update")
    try:
        yield
    finally:
        if before is not None:
            try:
                if created := _record(before):
                    logger.warning("New critical vulnerabilities in the projects: %d", created)
            except Exception:
                logger.exception("Cannot compare the vulnerabilities of the projects")
