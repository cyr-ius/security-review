"""Queue of the codebase scans: each one gets its turn, whatever the client that asks first.

Without it, a scan refused because every OpenGrep slot is taken comes back a minute later and may
be overtaken forever by the scans that arrive meanwhile. ``security-review-ci`` now asks for a
place before it sends any file (``ask``, ``POST /api/v1/ci/scan/queue``), asks again until its
turn comes, then sends the files once with the id of its place (``slot``). The controller keeps no
file of a waiting scan, only a row of ``scanplace`` shared by its replicas.

- **Turns**: as many places have their turn or scan as there are slots (``_capacity``): those of
  the active scan engines, else those of the running controllers.
- **Order**: by rounds, one place per project in each round, by arrival within a round: a project
  that sends a hundred scans does not make the others wait for all of them.
- **Lost clients**: a place is deleted when it is not renewed before ``expires_at``: by the client
  while it waits, by the thread of ``slot`` while its scan runs (a controller that dies frees it).
- **Clients without a place** (older ones, or a full queue): scanned when a slot is free and
  nobody waits, else refused as busy, as before.

The id of a place is not a credential: it only works with the token, or the scan ticket, and the
project that took it. The fragments of scan_code have their own slots and never queue.
"""

import logging
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta

from sqlalchemy import delete, func
from sqlmodel import Session, col, select

from ..config import get_settings, secret_value
from ..storage import server_instances
from ..storage.database import get_engine, session_scope
from ..storage.models import (
    ScanEngine,
    ScanPlace,
    ScanPlaceState,
    ServerInstance,
    ServerKind,
    utcnow,
)
from .opengrep import OpenGrepBusyError

logger = logging.getLogger("security_review.engines")

# Bounds of the queue: a scan beyond is refused as busy
MAX_PLACES = 500
MAX_PLACES_PER_HOLDER = 100
# A place lives this long without news of its client, or three times the delay it was given to
# ask again when that is longer
ALIVE = timedelta(seconds=20)
# News of a running scan, and how long its place lives without any
RENEW_SECONDS = 15
SCAN_ALIVE = timedelta(seconds=60)
# Time to send the files once the client knows that its turn has come
SEND = timedelta(seconds=120)
# Delay before a client asks again: short for the next ones, growing with the position so that
# the clients behind one address stay below SECREVIEW_RATE_LIMIT_MAX_REQUESTS
_NEXT_POSITIONS = 3
_NEXT_ASK = 2
_LAST_ASK = 30
# Key of the PostgreSQL advisory lock that gives the turns one at a time (any constant)
_LOCK_KEY = 0x5EC_5CA9
_BUSY = "OpenGrep is busy with other scans; retry later"

# SQLite belongs to one process: this lock is enough there
_turns = threading.Lock()


@contextmanager
def _locked() -> Iterator[Session]:
    """A transaction that no other one of the queue overlaps, on any replica."""
    with _turns, session_scope() as session:
        if get_engine().dialect.name == "postgresql":
            session.execute(select(func.pg_advisory_xact_lock(_LOCK_KEY)))
        yield session


def _capacity() -> int | None:
    """Codebase scans that may run at once: None without limit (OpenGrep disabled), 0 when no
    scan engine is active and the controller must not scan itself."""
    settings = get_settings()
    now = utcnow()
    with session_scope() as session:
        if secret_value(settings.scan_engine_token):
            from ..auth.engine_clients import ACTIVE_SECONDS

            slots = session.exec(
                select(func.sum(ScanEngine.codebase_slots)).where(
                    col(ScanEngine.heartbeat_at) > now - timedelta(seconds=ACTIVE_SECONDS)
                )
            ).one()
            if slots:
                return slots
            from .. import app_settings

            if app_settings.scan_engine_fallback(settings) != "local":
                return 0
        if not settings.opengrep_enabled:
            return None
        controllers = session.exec(
            select(func.count())
            .select_from(ServerInstance)
            .where(
                ServerInstance.kind == ServerKind.CONTROLLER,
                col(ServerInstance.heartbeat_at)
                > now - timedelta(seconds=server_instances.ACTIVE_SECONDS),
            )
        ).one()
    return settings.opengrep_max_concurrent_scans * max(1, controllers)


def _waiting(session: Session) -> list[ScanPlace]:
    """The waiting places, the next one first."""
    return list(
        session.exec(
            select(ScanPlace)
            .where(ScanPlace.state == ScanPlaceState.WAITING)
            .order_by(col(ScanPlace.round), col(ScanPlace.created_at), col(ScanPlace.id))
        ).all()
    )


def _advance(session: Session, capacity: int | None, now: datetime) -> None:
    """Delete the places without news, then give their turn to the next ones."""
    session.execute(delete(ScanPlace).where(col(ScanPlace.expires_at) <= now))
    waiting = _waiting(session)
    if capacity is not None:
        waiting = waiting[: max(0, capacity - _held(session))]
    for place in waiting:
        place.state = ScanPlaceState.TURN
        session.add(place)
    session.flush()


def _held(session: Session) -> int:
    """Slots taken by a scan, or kept for the client whose turn has come."""
    return session.exec(
        select(func.count()).select_from(ScanPlace).where(ScanPlace.state != ScanPlaceState.WAITING)
    ).one()


def _join(session: Session, holder: str, project: str, now: datetime) -> ScanPlace:
    """A new place at the end of the round of its project.

    Raises:
        OpenGrepBusyError: If the queue, or the share of the holder, is full.
    """
    count = select(func.count()).select_from(ScanPlace)
    total = session.exec(count).one()
    if (
        total >= MAX_PLACES
        or session.exec(count.where(ScanPlace.holder == holder)).one() >= MAX_PLACES_PER_HOLDER
    ):
        raise OpenGrepBusyError("Too many scans are waiting for their turn; retry later")
    waiting = _waiting(session)
    last = max((place.round for place in waiting if place.project == project), default=None)
    if last is not None:
        turn = last + 1
    else:
        turn = waiting[0].round if waiting else 0
    place = ScanPlace(
        id=uuid.uuid4().hex,
        holder=holder,
        project=project,
        round=turn,
        created_at=now,
        expires_at=now + ALIVE,
    )
    session.add(place)
    session.flush()
    return place


def _find(session: Session, place_id: str | None, holder: str, project: str) -> ScanPlace | None:
    """The place ``place_id`` of this holder and project, unless it is already scanning."""
    place = session.get(ScanPlace, place_id) if place_id else None
    if place is None or (place.holder, place.project) != (holder, project):
        return None
    return place if place.state != ScanPlaceState.SCANNING else None


def ask(place_id: str | None, holder: str, project: str) -> dict:
    """Take a place, or keep ``place_id`` and tell whether its turn has come; a place that is
    gone (no news for too long) is replaced by a new one.

    Returns:
        ``place`` (its id), ``ready``, ``position`` (0 when ready) and ``retry_after`` (seconds
        before asking again, 0 when ready).

    Raises:
        OpenGrepBusyError: If the queue is full, or no scan engine is active.
    """
    capacity = _capacity()
    if capacity == 0:
        raise OpenGrepBusyError("No scan engine is available; retry later")
    now = utcnow()
    with _locked() as session:
        # Renewed before the places without news are deleted, never after: a late client that
        # comes back in time keeps its place
        place = _find(session, place_id, holder, project)
        if place is not None:
            place.expires_at = now + ALIVE
            session.add(place)
            session.flush()
        else:
            session.execute(delete(ScanPlace).where(col(ScanPlace.expires_at) <= now))
            place = _join(session, holder, project, now)
        _advance(session, capacity, now)
        if place.state == ScanPlaceState.TURN:
            place.expires_at = now + SEND
            session.add(place)
            return {"place": place.id, "ready": True, "position": 0, "retry_after": 0}
        position = [waiting.id for waiting in _waiting(session)].index(place.id) + 1
        delay = _NEXT_ASK if position <= _NEXT_POSITIONS else min(5 + position // 4, _LAST_ASK)
        place.expires_at = now + max(ALIVE, timedelta(seconds=3 * delay))
        session.add(place)
        return {"place": place.id, "ready": False, "position": position, "retry_after": delay}


def _start(place_id: str | None, holder: str, project: str) -> tuple[str, bool]:
    """Take a slot for a scan: the id of its place, and whether the client had taken it.

    Raises:
        OpenGrepBusyError: If its turn has not come, or without a place, when a slot is not free
            or other scans wait.
    """
    capacity = _capacity()
    now = utcnow()
    with _locked() as session:
        # No engine is active: the scan is refused, or run, by engines.backend as without queue
        _advance(session, capacity or None, now)
        place = _find(session, place_id, holder, project)
        if place is not None and place.state != ScanPlaceState.TURN:
            raise OpenGrepBusyError(_BUSY)
        queued = place is not None
        if place is None:
            if _waiting(session) or (capacity and _held(session) >= capacity):
                raise OpenGrepBusyError(_BUSY)
            place = _join(session, holder, project, now)
        place.state = ScanPlaceState.SCANNING
        place.expires_at = now + SCAN_ALIVE
        session.add(place)
        return place.id, queued


def _renew(place_id: str, done: threading.Event) -> None:
    """Keep the place of a running scan until ``done``."""
    while not done.wait(RENEW_SECONDS):
        try:
            with session_scope() as session:
                place = session.get(ScanPlace, place_id)
                if place is not None:
                    place.expires_at = utcnow() + SCAN_ALIVE
                    session.add(place)
        except Exception:  # noqa: BLE001 (database restarting: tried again at the next round)
            logger.warning("Could not renew the place of a running scan")


@contextmanager
def slot(place_id: str | None, holder: str, project: str) -> Iterator[None]:
    """Hold a slot of the queue while a codebase scan runs.

    A scan refused as busy all the same (the slot of the engine was not free yet) gives its turn
    back to the client, which sends the files again.

    Raises:
        OpenGrepBusyError: See ``_start``.
    """
    held, queued = _start(place_id, holder, project)
    done = threading.Event()
    renewal = threading.Thread(target=_renew, args=(held, done), name="scan-place", daemon=True)
    renewal.start()
    again = False
    try:
        yield
    except OpenGrepBusyError:
        again = queued
        raise
    finally:
        done.set()
        renewal.join()
        with _locked() as session:
            place = session.get(ScanPlace, held)
            if place is not None and again:
                place.state = ScanPlaceState.TURN
                place.expires_at = utcnow() + ALIVE
                session.add(place)
            elif place is not None:
                session.delete(place)


def counts() -> dict[str, int]:
    """Places by state, those without news excluded (Prometheus metrics)."""
    with session_scope() as session:
        rows = session.exec(
            select(ScanPlace.state, func.count())
            .where(col(ScanPlace.expires_at) > utcnow())
            .group_by(col(ScanPlace.state))
        ).all()
    found = {str(state): count for state, count in rows}
    return {state.value: found.get(state.value, 0) for state in ScanPlaceState}
