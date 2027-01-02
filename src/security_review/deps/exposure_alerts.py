"""Critical and exploited vulnerabilities that an update of the advisory database reveals in the
projects. One already known is announced again when it becomes exploited.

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
    """Critical and exploited vulnerabilities of the projects before an update."""

    inventories: exposure.Inventories
    # Ids (aliases included) known to affect each project
    known: dict[str, set[str]]
    exploited: dict[str, set[str]]


def _snapshot() -> _Snapshot | None:
    """State before an update; None for an empty database: its first import tells nothing new."""
    if advisories.last_imported_at() is None:
        return None
    with session_scope() as session:
        inventories = exposure.load_inventories(session, None)
    return _Snapshot(inventories, *_by_project(exposure.urgent_exposures(inventories)))


def _by_project(
    found: list[exposure.UrgentExposure],
) -> tuple[dict[str, set[str]], dict[str, set[str]]]:
    """Ids of the vulnerabilities of each project: all of them, and the exploited ones."""
    known: dict[str, set[str]] = defaultdict(set)
    exploited: dict[str, set[str]] = defaultdict(set)
    for item in found:
        known[item.project] |= item.ids
        if item.exploited:
            exploited[item.project] |= item.ids
    return known, exploited


def _forget_settled(session: Session, current: dict[str, set[str]]) -> None:
    """Delete the alerts whose vulnerability no longer affects their project."""
    for alert in session.exec(select(VulnerabilityAlert)).all():
        if alert.advisory_id not in current.get(alert.project, ()):
            session.delete(alert)


def _record(before: _Snapshot) -> int:
    """Keep the vulnerabilities that were not known before; return their number."""
    found = exposure.urgent_exposures(before.inventories)
    current, _ = _by_project(found)
    now = utcnow()
    created = 0
    with session_scope() as session:
        _forget_settled(session, current)
        # A project deleted during the download is not created again
        projects = known_projects(session)
        alerts: dict[str, list[VulnerabilityAlert]] = defaultdict(list)
        for alert in session.exec(select(VulnerabilityAlert)).all():
            alerts[alert.project].append(alert)
        for item in found:
            if item.project not in projects:
                continue
            alert = next((a for a in alerts[item.project] if a.advisory_id in item.ids), None)
            known = before.exploited if item.exploited else before.known
            if item.ids & known.get(item.project, set()):
                continue
            if alert is None:
                alert = VulnerabilityAlert(project=item.project, advisory_id=item.advisory_id)
                # The same issue may be found in another component of the project
                alerts[item.project].append(alert)
            elif alert.exploited or not item.exploited:
                continue
            alert.exploited = item.exploited
            alert.created_at = now
            session.add(alert)
            created += 1
    return created


@contextmanager
def watch_new_exposures() -> Iterator[None]:
    """Record the critical or exploited vulnerabilities revealed by the update run in this context.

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
                    logger.warning(
                        "New critical or exploited vulnerabilities in the projects: %d", created
                    )
            except Exception:
                logger.exception("Cannot compare the vulnerabilities of the projects")
