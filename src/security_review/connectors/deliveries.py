"""Sending of the notifications through the notification connectors (see api.Notifier).

At each round of the background thread of the controller (core.ExportDispatcher), every
notifier switched on gets the notifications at least as urgent as its lowest level:

- a state (failed OSV update, scan engines offline..., see observability.notifications) once, when
  it appears; its row is deleted once it is settled, so that it is sent again if it comes back;
- the critical or exploited vulnerabilities an OSV update revealed (``VulnerabilityAlert``) once per
  update: to the destination of the project when it has one, the other projects together in one
  message to the destination of the connection.

The row (NotificationDelivery) is inserted before the request: its unique constraint is the claim
of the controller that sends it, as for the exports. A message tells what happened and where to
look, never the details of a vulnerability: it leaves the application.
"""

import hashlib
import logging
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import urlencode

from sqlalchemy import delete, update
from sqlalchemy.exc import IntegrityError
from sqlmodel import col, func, select

from ..auth.access_control import Permission
from ..config import Settings, web_ui_url
from ..observability import notifications
from ..observability.notifications import NotificationKind, NotificationLevel
from ..storage.database import session_scope
from ..storage.models import (
    ConnectorTarget,
    ExportState,
    NotificationDelivery,
    VulnerabilityAlert,
    as_utc,
    utcnow,
)
from . import connections, core, registry
from .api import URL_FIELD, ConnectorError, NotificationContent, Notifier

logger = logging.getLogger("security_review.connectors")

# Vulnerabilities revealed longer ago are no longer sent (connector switched on later, tool
# unreachable): the web interface still shows them
ALERT_WINDOW = timedelta(days=1)
# Projects named in a message
MAX_NAMED_PROJECTS = 10

# Text and page of the web interface of each state; the vulnerabilities have their own
_STATES: dict[NotificationKind, tuple[str, str]] = {
    NotificationKind.SECURITY_UPDATE: (
        "Security Review {version} fixes a vulnerability of this server",
        "/about",
    ),
    NotificationKind.NEW_VERSION: ("Security Review {version} is available", "/about"),
    NotificationKind.ADVISORIES_FAILED: (
        "The OSV database update failed",
        "/settings/advisories",
    ),
    NotificationKind.ADVISORIES_PARTIAL: (
        "The OSV database update is incomplete: some ecosystems failed",
        "/settings/advisories",
    ),
    NotificationKind.ADVISORIES_STALE: (
        "The OSV database is out of date",
        "/settings/advisories",
    ),
    NotificationKind.SCAN_ENGINES_OFFLINE: ("No scan engine online", "/activity"),
    NotificationKind.EXPORTS_FAILED: (
        "Findings the connectors could not send: {count}",
        "/settings/connectors",
    ),
    NotificationKind.TOKENS_EXPIRING: ("Tokens about to expire: {count}", "/tokens"),
    NotificationKind.PROJECT_REQUESTS: (
        "Requested projects awaiting a decision: {count}",
        "/projects",
    ),
    NotificationKind.RULE_PROPOSALS: (
        "Proposed rules awaiting review: {count}",
        "/rules/opengrep",
    ),
    NotificationKind.ARTIFACT_REQUESTS: (
        "Requested Artifactory applications: {count}",
        "/settings/connectors",
    ),
    NotificationKind.STATUS_PROPOSALS: (
        "Findings with a proposed status: {count}",
        "/findings?view=proposals",
    ),
    NotificationKind.ACCEPTANCES_DUE: (
        "Risk acceptances expired or about to expire: {count}",
        "/findings?view=acceptances",
    ),
}
_LEVELS = list(NotificationLevel)


@dataclass(frozen=True)
class _Event:
    """Something to send once: ``project`` is empty for the destination of the connection, and
    ``ref`` tells apart two events of a kind (version, date of the OSV update)."""

    kind: NotificationKind
    level: NotificationLevel
    project: str
    ref: str
    count: int
    title: str
    path: str

    @property
    def key(self) -> tuple[str, str, str]:
        """Identity of the event for a connector."""
        return self.kind.value, self.project, self.ref


def _state_events() -> list[_Event]:
    """The states an administrator of every project would see."""
    everything = {permission.value: None for permission in Permission}
    return [
        _Event(
            item["kind"],
            item["level"],
            "",
            item["version"] or "",
            item["count"],
            _STATES[item["kind"]][0].format(count=item["count"], version=item["version"]),
            _STATES[item["kind"]][1],
        )
        for item in notifications.list_notifications(everything)
        # Neither the vulnerabilities (see _vulnerability_events) nor the failures to notify
        if item["kind"] in _STATES
    ]


# Date of an OSV update, and whether the vulnerabilities are known to be exploited
_Reveal = tuple[datetime, bool]


def _revealed() -> dict[_Reveal, dict[str, int]]:
    """Number of critical, or exploited, vulnerabilities revealed lately in each project."""
    found: dict[_Reveal, dict[str, int]] = defaultdict(dict)
    with session_scope() as session:
        rows = session.exec(
            select(
                VulnerabilityAlert.created_at,
                VulnerabilityAlert.exploited,
                VulnerabilityAlert.project,
                func.count(),
            )
            .where(col(VulnerabilityAlert.created_at) > utcnow() - ALERT_WINDOW)
            .group_by(
                col(VulnerabilityAlert.created_at),
                col(VulnerabilityAlert.exploited),
                col(VulnerabilityAlert.project),
            )
        ).all()
    for created_at, exploited, project, count in rows:
        found[as_utc(created_at), exploited][project] = count
    return found


def _vulnerability_event(reveal: _Reveal, project: str, counts: dict[str, int]) -> _Event:
    """The message about the projects of ``counts``, for the destination of ``project``."""
    names = sorted(counts)
    shown = ", ".join(names[:MAX_NAMED_PROJECTS])
    if len(names) > MAX_NAMED_PROJECTS:
        shown += f" and {len(names) - MAX_NAMED_PROJECTS} more"
    total = sum(counts.values())
    created_at, exploited = reveal
    query = [("exploited", "true") if exploited else ("severity", "critical")]
    kind = (
        NotificationKind.EXPLOITED_VULNERABILITIES
        if exploited
        else NotificationKind.NEW_VULNERABILITIES
    )
    what = "Actively exploited vulnerabilities" if exploited else "New critical vulnerabilities"
    if len(names) == 1:
        query.append(("project", names[0]))
    return _Event(
        kind,
        NotificationLevel.DANGER,
        project,
        created_at.isoformat(),
        total,
        f"{what} in {shown}: {total}",
        f"/vulnerabilities?{urlencode(query)}",
    )


def _vulnerability_events(
    revealed: dict[_Reveal, dict[str, int]], own: Collection[str]
) -> list[_Event]:
    """One event per project with its ``own`` destination, one for all the others."""
    events = []
    for reveal, counts in revealed.items():
        shared = {name: count for name, count in counts.items() if name not in own}
        if shared:
            events.append(_vulnerability_event(reveal, "", shared))
        events += [
            _vulnerability_event(reveal, name, {name: count})
            for name, count in counts.items()
            if name in own
        ]
    return events


def _forget_settled(kind: str, events: list[_Event]) -> None:
    """Delete the rows of what is settled (or no longer sent through this connector)."""
    current = {event.key for event in events}
    with session_scope() as session:
        for row in session.exec(
            select(NotificationDelivery).where(NotificationDelivery.connector == kind)
        ).all():
            if (row.kind, row.project, row.ref) not in current:
                session.delete(row)


def _due(row: NotificationDelivery, now: datetime) -> bool:
    """Whether a row already there must be tried again."""
    age = now - as_utc(row.updated_at)
    if row.state == ExportState.SENDING:
        return age > core.STALE_CLAIM
    return (
        row.state == ExportState.FAILED
        and row.attempts < core.MAX_ATTEMPTS
        and age > core.RETRY_DELAY * 2 ** max(row.attempts - 1, 0)
    )


def _claim(connector: str, event: _Event) -> int | None:
    """Insert (or take over) the row of an event; None when there is nothing to send now."""
    now = utcnow()
    kind, project, ref = event.key
    with session_scope() as session:
        row = session.exec(
            select(NotificationDelivery).where(
                NotificationDelivery.connector == connector,
                NotificationDelivery.kind == kind,
                NotificationDelivery.project == project,
                NotificationDelivery.ref == ref,
            )
        ).first()
        if row is not None:
            if not _due(row, now):
                return None
            # Unless another controller just took it
            taken = session.exec(  # type: ignore[call-overload]
                update(NotificationDelivery)
                .where(
                    col(NotificationDelivery.id) == row.id,
                    col(NotificationDelivery.state) == row.state,
                    col(NotificationDelivery.updated_at) == row.updated_at,
                )
                .values(state=ExportState.SENDING, updated_at=now)
            )
            return row.id if taken.rowcount == 1 else None
    try:
        with session_scope() as session:
            row = NotificationDelivery(
                connector=connector,
                kind=kind,
                project=project,
                ref=ref,
                created_at=now,
                updated_at=now,
            )
            session.add(row)
            session.flush()
            return row.id
    except IntegrityError:
        return None


def _finish(delivery_id: int, error: str | None) -> None:
    """Store the outcome of a sending."""
    with session_scope() as session:
        row = session.get(NotificationDelivery, delivery_id)
        if row is None:  # settled meanwhile
            return
        row.state = ExportState.SENT if error is None else ExportState.FAILED
        row.error = None if error is None else error[: core.MAX_STORED_ERROR_CHARS]
        row.attempts += 1
        row.updated_at = utcnow()
        session.add(row)


def _send(
    settings: Settings,
    notifier: Notifier,
    state: connections.ConnectionState,
    destination: str,
    event: _Event,
) -> None:
    """Send an event to the destination of its project, or of the connection ("").

    Raises:
        ConnectorError: If it cannot be sent.
    """
    if destination and notifier.destination_is_url:
        state = replace(state, values={**state.values, URL_FIELD: destination})
        destination = ""
    connection = core.connection_of(settings, state)
    web = web_ui_url(settings.controller_url)
    content = NotificationContent(
        notification_id=hashlib.sha256("\n".join(event.key).encode()).hexdigest()[:32],
        kind=event.kind.value,
        level=event.level.value,
        title=event.title,
        project=event.project or None,
        count=event.count,
        url=f"{web}{event.path}" if web else None,
    )
    core._guarded(
        notifier,
        connection,
        lambda: notifier.send_notification(connection, destination, content),
    )


def _destinations(kind: str) -> dict[str, str]:
    """Destination of each project that has its own."""
    with session_scope() as session:
        rows = session.exec(select(ConnectorTarget).where(ConnectorTarget.kind == kind)).all()
        return {row.project: row.destination for row in rows}


def dispatch(settings: Settings) -> dict[str, int]:
    """Send what is owed through each notifier switched on; return the number of notifications
    sent and of failures."""
    counts = {"sent": 0, "failed": 0}
    ready = {
        kind: (notifier, state)
        for kind, notifier in registry.notifiers(settings).items()
        if connections.enabled(notifier, settings)
        and (state := connections.resolve(notifier)).configured
    }
    if not ready:
        return counts
    states, revealed = _state_events(), _revealed()
    for kind, (notifier, state) in ready.items():
        own = _destinations(kind)
        lowest = _LEVELS.index(NotificationLevel(state.values[connections.LEVEL_FIELD]))
        events = [
            event
            for event in [*_vulnerability_events(revealed, own), *states]
            if _LEVELS.index(event.level) <= lowest
        ]
        _forget_settled(kind, events)
        for event in events:
            delivery_id = _claim(kind, event)
            if delivery_id is None:
                continue
            try:
                _send(settings, notifier, state, own.get(event.project, ""), event)
            except ConnectorError as exc:
                logger.warning("Notification %s not sent to %s: %s", event.kind, kind, exc)
                _finish(delivery_id, f"{exc.code}: {exc}")
                counts["failed"] += 1
            else:
                _finish(delivery_id, None)
                counts["sent"] += 1
    return counts


def forget_failures(connector: str) -> None:
    """Delete the failures of a connector whose settings changed: what it still has to send is
    tried again at the next round, its attempts starting over."""
    with session_scope() as session:
        session.exec(
            delete(NotificationDelivery).where(
                col(NotificationDelivery.connector) == connector,
                col(NotificationDelivery.state) == ExportState.FAILED,
            )
        )


def last_failures() -> dict[str, dict[str, Any]]:
    """Last failure of each connector whose notifications could not be sent."""
    with session_scope() as session:
        rows = session.exec(
            select(NotificationDelivery)
            .where(NotificationDelivery.state == ExportState.FAILED)
            .order_by(col(NotificationDelivery.updated_at))
        ).all()
        return {row.connector: {"error": row.error, "project": row.project or None} for row in rows}
