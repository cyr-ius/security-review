"""Closed records: a finding whose record (ticket) was closed is proposed as fixed.

Off by default, switched on per connection (field ``closed_records`` that the controller adds to
every connector able to read its records, see api.Connector.record_state). At each round of the
background thread (core.ExportDispatcher), the records whose finding is still open are read again,
each at most once per CHECK_INTERVAL.

A closed record never changes the status of a finding: it only stores a proposal, that a person
approves or rejects. One proposal per closing: a refused one does not come back until the record
is reopened then closed again, and a pending proposal is never replaced.
"""

import logging
from datetime import datetime, timedelta

from sqlalchemy import exists, update
from sqlmodel import Session, col, select

from ..config import Settings
from ..reports.services import _status_is, propose_finding_status
from ..rules.scanner import redact_secrets
from ..storage.database import session_scope
from ..storage.models import (
    ConnectorTarget,
    ExportState,
    Finding,
    FindingExport,
    FindingStatus,
    SecurityReport,
    utcnow,
)
from . import connections, registry
from .api import Connection, Connector, ConnectorError, ExportedFinding, RecordState
from .core import AUTO_ACTOR, _connection, _guarded

logger = logging.getLogger("security_review.connectors")

# Time between two readings of a record, and records read per connector and round
CHECK_INTERVAL = timedelta(hours=1)
BATCH_SIZE = 50
MAX_STATUS_CHARS = 100
# After one of these errors, the next records would fail the same way
STOPPING = frozenset({"auth", "unreachable"})


def _open_findings(now: datetime):  # type: ignore[no-untyped-def]
    """Ids of the findings, still open, of the issue an export is about: the occurrence sent, or
    the one a later report replaced it with."""
    return (
        select(Finding.id)
        .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
        .where(
            SecurityReport.project == FindingExport.project,
            Finding.fingerprint == FindingExport.fingerprint,
            col(Finding.superseded_by).is_(None),
            _status_is(FindingStatus.OPEN, now),
        )
    )


def _claim(kind: str, now: datetime) -> list[tuple[str, str, str]]:
    """Project, key and link of the records to read now, marked as read so that another
    controller does not read them too."""
    with session_scope() as session:
        rows = session.exec(
            select(FindingExport)
            .where(
                FindingExport.kind == kind,
                FindingExport.state == ExportState.SENT,
                col(FindingExport.external_key).is_not(None),
                col(FindingExport.checked_at).is_(None)
                | (col(FindingExport.checked_at) < now - CHECK_INTERVAL),
                exists(_open_findings(now).correlate(FindingExport)),
            )
            .order_by(
                col(FindingExport.checked_at).is_not(None),
                col(FindingExport.checked_at),
                col(FindingExport.id),
            )
            .limit(BATCH_SIZE)
        ).all()
        records = {}
        for row in rows:
            taken = session.exec(  # type: ignore[call-overload]
                update(FindingExport)
                .where(
                    col(FindingExport.id) == row.id,
                    col(FindingExport.checked_at).is_(None)
                    if row.checked_at is None
                    else col(FindingExport.checked_at) == row.checked_at,
                )
                .values(checked_at=now)
                .execution_options(synchronize_session=False)
            )
            if taken.rowcount == 1:
                records[row.project, row.external_key or "", row.url or ""] = None
        return list(records)


def _newly_closed(
    session: Session, kind: str, record: tuple[str, str, str], done: bool, now: datetime
) -> list[int]:
    """Store whether a record is closed; return the findings to propose when it just was."""
    project, key, _url = record
    of_record = (
        col(FindingExport.kind) == kind,
        col(FindingExport.project) == project,
        col(FindingExport.external_key) == key,
        col(FindingExport.state) == ExportState.SENT,
    )
    known = session.exec(
        select(FindingExport.id).where(*of_record, col(FindingExport.closed_at).is_not(None))
    ).first()
    if done and known is None:
        found = session.exec(
            select(Finding.id, Finding.proposed_status)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(
                SecurityReport.project == project,
                col(Finding.fingerprint).in_(select(FindingExport.fingerprint).where(*of_record)),
                col(Finding.superseded_by).is_(None),
                _status_is(FindingStatus.OPEN, now),
            )
        ).all()
        findings = [finding_id for finding_id, proposed in found if proposed is None]
    else:
        findings = []
    if done != (known is not None):
        session.exec(  # type: ignore[call-overload]
            update(FindingExport)
            .where(*of_record)
            .values(closed_at=now if done else None)
            .execution_options(synchronize_session=False)
        )
    return [finding_id for finding_id in findings if finding_id is not None]


def _reason(connector: Connector, key: str, state: RecordState) -> str:
    """Reason of a proposal; the status comes from the system: one bounded, masked line."""
    status = "".join(c if c.isprintable() else " " for c in str(state.status))
    status = redact_secrets(" ".join(status.split()))[:MAX_STATUS_CHARS]
    return f"{connector.name} record {key} closed" + (f" ({status})" if status else "")


def _follow(connector: Connector, connection: Connection, now: datetime) -> dict[str, int]:
    """Read the records of one connector; return the numbers of proposals and of failures."""
    counts = {"proposed": 0, "failed": 0}
    with session_scope() as session:
        targets = dict(
            session.exec(
                select(ConnectorTarget.project, ConnectorTarget.destination).where(
                    ConnectorTarget.kind == connector.kind
                )
            ).all()
        )
    for record in _claim(connector.kind, now):
        project, key, url = record
        destination = targets.get(project, "")
        try:
            state = _guarded(
                connector,
                connection,
                lambda place=destination, key=key, url=url: connector.record_state(
                    connection, place, ExportedFinding(key=key, url=url)
                ),
            )
        except ConnectorError as exc:
            logger.warning("%s record %s not read: %s", connector.name, key, exc)
            counts["failed"] += 1
            if exc.code in STOPPING:
                break
            continue
        if not isinstance(state, RecordState):
            continue
        with session_scope() as session:
            findings = _newly_closed(session, connector.kind, record, state.done is True, now)
        for finding_id in findings:
            try:
                propose_finding_status(
                    finding_id,
                    FindingStatus.FIXED,
                    _reason(connector, key, state),
                    proposed_by=connector.name,
                    actor=AUTO_ACTOR,
                )
                counts["proposed"] += 1
            except ValueError as exc:  # decided, replaced or deleted meanwhile
                logger.info("Finding %d of %s not proposed: %s", finding_id, project, exc)
    return counts


def follow_records(settings: Settings, now: datetime | None = None) -> dict[str, int]:
    """Propose as fixed the findings whose record was closed, for each connector switched on
    whose connection asks for it; return the numbers of proposals and of failures."""
    now = now or utcnow()
    total = {"proposed": 0, "failed": 0}
    for connector in registry.connectors(settings).values():
        if not connections.enabled(connector, settings):
            continue
        state = connections.resolve(connector)
        if not state.configured or not connections.follows_records(state):
            continue
        for name, count in _follow(connector, _connection(settings, connector), now).items():
            total[name] += count
    return total
