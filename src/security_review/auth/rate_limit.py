"""Rate limiting of the controller, shared by its workers and replicas through the database.

Each limit counts the events of a key (an address, a username and an address...) in fixed time
windows stored in ``ratelimitcounter``; the count of a key is estimated over a sliding window
from the current and the previous fixed windows. Two uses:

- ``LoginThrottle``: failed logins, a username locked for an address after a few failures, an
  address after more failures on any username;
- ``RateLimitMiddleware``: requests to the REST API per client address, with a stricter limit
  on the login routes; on the routes only one kind of token reaches (the scan engines), only
  the refused requests count.

The keys are stored as SHA-256 digests: neither usernames nor addresses are kept in clear.
"""

import hashlib
import logging
import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass

from fastapi.concurrency import run_in_threadpool
from sqlalchemy import delete, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, col, select
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from ..storage.database import session_scope
from ..storage.models import RateLimitCounter

logger = logging.getLogger("security_review.rate_limit")

# Seconds between two purges of the expired counters, in each process
PURGE_INTERVAL_SECONDS = 60
# Longest window a limit may have
MAX_WINDOW_SECONDS = 24 * 3600

_last_purge = 0.0
_purge_lock = threading.Lock()
# Longest window of the limits of this process: older counters are no longer read
_longest_window = 60


def _digest(*parts: str) -> str:
    """Stored key of the given parts (never the parts themselves)."""
    return hashlib.sha256("\x1f".join(parts).encode()).hexdigest()


def _upsert(session: Session, key: str, start: int) -> None:
    """Add one hit to the counter of a key and window (created at its first hit)."""
    table = RateLimitCounter.__table__  # type: ignore[attr-defined]
    dialect = session.get_bind().dialect.name
    if dialect in ("postgresql", "sqlite"):
        insert = postgresql.insert if dialect == "postgresql" else sqlite.insert
        statement = (
            insert(table)
            .values(key=key, window_start=start, hits=1)
            .on_conflict_do_update(
                index_elements=["key", "window_start"], set_={"hits": table.c.hits + 1}
            )
        )
        session.execute(statement)
        return
    # Other databases: read then write; a concurrent first hit is retried once
    row = session.get(RateLimitCounter, (key, start))
    if row is None:
        try:
            with session.begin_nested():
                session.add(RateLimitCounter(key=key, window_start=start, hits=1))
            return
        except IntegrityError:
            row = session.get(RateLimitCounter, (key, start))
    if row is not None:
        row.hits += 1
        session.add(row)


def _purge(now: float) -> None:
    """Delete the expired counters, at most once per PURGE_INTERVAL_SECONDS per process.

    A counter is expired once it is older than two of the longest windows in use (the previous
    window is still read).
    """
    global _last_purge
    with _purge_lock:
        if now - _last_purge < PURGE_INTERVAL_SECONDS:
            return
        _last_purge = now
    limit = int(now) - 2 * _longest_window
    with session_scope() as session:
        session.execute(delete(RateLimitCounter).where(col(RateLimitCounter.window_start) < limit))


class RateLimit:
    """Count the events of keys over a sliding ``window`` of seconds."""

    def __init__(self, name: str, window: float, clock: Callable[[], float] = time.time) -> None:
        if not 1 <= window <= MAX_WINDOW_SECONDS:
            raise ValueError(f"A rate limit window lasts 1 to {MAX_WINDOW_SECONDS} seconds")
        self.name = name
        self.window = int(window)
        self.clock = clock
        global _longest_window
        with _purge_lock:
            _longest_window = max(_longest_window, self.window)

    def _windows(self, now: float) -> tuple[int, int, float]:
        """Start of the current and the previous windows, and the elapsed part of the current."""
        start = math.floor(now / self.window) * self.window
        return start, start - self.window, (now - start) / self.window

    def _key(self, parts: tuple[str, ...]) -> str:
        """Stored key of an event of this limit."""
        return _digest(self.name, *parts)

    def count(self, *parts: str) -> float:
        """Estimated number of events of a key during the last window."""
        now = self.clock()
        current, previous, elapsed = self._windows(now)
        key = self._key(parts)
        with session_scope() as session:
            rows = session.exec(
                select(RateLimitCounter.window_start, RateLimitCounter.hits).where(
                    RateLimitCounter.key == key,
                    col(RateLimitCounter.window_start).in_([current, previous]),
                )
            ).all()
        hits = dict(rows)
        return hits.get(current, 0) + hits.get(previous, 0) * (1 - elapsed)

    def hit(self, *parts: str) -> float:
        """Record an event of a key; return the estimated number of events, this one included."""
        return self.reserve(*parts)[1]

    def reserve(self, *parts: str) -> tuple[int, float]:
        """Record an event of a key at once (atomic), before knowing whether it counts; return
        the window it was recorded in, for ``release``, and the estimated number of events,
        this one included."""
        now = self.clock()
        current, _, _ = self._windows(now)
        with session_scope() as session:
            _upsert(session, self._key(parts), current)
        _purge(now)
        return current, self.count(*parts)

    def release(self, window_start: int, *parts: str) -> None:
        """Take back an event recorded by ``reserve`` in the window starting at
        ``window_start``, once it turns out not to count."""
        with session_scope() as session:
            session.execute(
                update(RateLimitCounter)
                .where(
                    col(RateLimitCounter.key) == self._key(parts),
                    col(RateLimitCounter.window_start) == window_start,
                    col(RateLimitCounter.hits) > 0,
                )
                .values(hits=col(RateLimitCounter.hits) - 1)
            )

    def reset(self, *parts: str) -> None:
        """Forget the events of a key."""
        with session_scope() as session:
            session.execute(
                delete(RateLimitCounter).where(col(RateLimitCounter.key) == self._key(parts))
            )


@dataclass(frozen=True)
class LoginAttempt:
    """Places a login holds in the counts of LoginThrottle while its password is checked."""

    username: str
    address: str
    user_window: int
    address_window: int


class LoginThrottle:
    """Failed logins of the last ``window`` seconds, shared by every worker and replica.

    A username is locked for an address after ``max_per_user`` failures, an address after
    ``max_per_address`` failures on any username. An attempt counts as a failure from
    ``reserve``, before its password is checked, so that attempts sent at the same time cannot
    all read the counts under the limit; it is given back when it turns out not to be one.
    """

    def __init__(
        self,
        max_per_user: int = 5,
        max_per_address: int = 20,
        window: float = 15 * 60,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.max_per_user = max_per_user
        self.max_per_address = max_per_address
        self.window = window
        self._users = RateLimit("login-user", window, clock)
        self._addresses = RateLimit("login-address", window, clock)

    def reserve(self, username: str, address: str) -> LoginAttempt | None:
        """Count a login before its password is checked; None when it must be refused without
        checking the password (a refused login does not count). Nothing more to do when the
        password is wrong."""
        username = username.lower()
        user_window, user_count = self._users.reserve(username, address)
        address_window, address_count = self._addresses.reserve(address)
        attempt = LoginAttempt(username, address, user_window, address_window)
        # The counts include this attempt
        if user_count - 1 >= self.max_per_user or address_count - 1 >= self.max_per_address:
            self.release(attempt)
            return None
        return attempt

    def release(self, attempt: LoginAttempt) -> None:
        """Take back an attempt that is not a failed login (an error, a right password)."""
        self._users.release(attempt.user_window, attempt.username, attempt.address)
        self._addresses.release(attempt.address_window, attempt.address)

    def succeeded(self, attempt: LoginAttempt) -> None:
        """Take back a successful login and forget the failures of its username for its
        address."""
        self.release(attempt)
        self._users.reset(attempt.username, attempt.address)


class RateLimitMiddleware:
    """Refuse (429) the REST API requests of an address over its limit.

    Only ``/api/`` and the OAuth routes (``counted``) are counted (the files of the web
    interface are not); the login routes (``auth_prefix``, one or several prefixes) have their
    own, stricter, limit. On the ``failures_prefix`` routes (those of the scan engines, which
    only their access token reaches), only the refused requests (401, 403) count, against the
    stricter limit: an authenticated engine is never limited, guessing its token still is.
    """

    def __init__(
        self,
        app: ASGIApp,
        max_requests: int,
        max_auth_requests: int,
        window: float,
        auth_prefix: str | tuple[str, ...],
        clock: Callable[[], float] = time.time,
        counted: tuple[str, ...] = (),
        failures_prefix: tuple[str, ...] = (),
    ) -> None:
        self.app = app
        self.max_requests = max_requests
        self.max_auth_requests = max_auth_requests
        self.window = int(window)
        self.auth_prefix = auth_prefix
        self.counted = ("/api/", *counted)
        self.requests = RateLimit("api", window, clock)
        self.logins = RateLimit("auth", window, clock)
        self.failures_prefix = failures_prefix
        self.failures = RateLimit("refused", window, clock)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Count an API request of the client address, or refuse it."""
        path = scope.get("path", "")
        if scope["type"] != "http" or not path.startswith(self.counted):
            await self.app(scope, receive, send)
            return
        client = scope.get("client")
        address = client[0] if client else "unknown"
        if self.failures_prefix and path.startswith(self.failures_prefix):
            await self._count_failures(scope, receive, send, address)
            return
        if path.startswith(self.auth_prefix):
            limit, maximum = self.logins, self.max_auth_requests
        else:
            limit, maximum = self.requests, self.max_requests
        if await run_in_threadpool(limit.hit, address) > maximum:
            logger.warning("Too many requests from %s on %s: refused", address, limit.name)
            await _too_many(send, self.window)
            return
        await self.app(scope, receive, send)

    async def _count_failures(
        self, scope: Scope, receive: Receive, send: Send, address: str
    ) -> None:
        """Serve a request of which only a refusal (401, 403) counts; refuse it (429) when the
        address already reached the stricter limit with refused requests.

        A place is reserved (atomic hit) before the request is served and given back as soon as
        the answer is not a refusal: requests sent at the same time cannot all read the count
        under the limit, while an authenticated engine is still never limited.
        """
        start, used = await run_in_threadpool(self.failures.reserve, address)
        if used > self.max_auth_requests:
            await run_in_threadpool(self.failures.release, start, address)
            logger.warning("Too many refused requests from %s: refused", address)
            await _too_many(send, self.window)
            return
        settled = False

        async def watch(message: Message) -> None:
            nonlocal settled
            if message["type"] == "http.response.start" and not settled:
                settled = True
                if message["status"] not in (401, 403):
                    await run_in_threadpool(self.failures.release, start, address)
            await send(message)

        try:
            await self.app(scope, receive, watch)
        finally:
            if not settled:
                # No answer (an error): not a refusal
                await run_in_threadpool(self.failures.release, start, address)


async def _too_many(send: Send, retry_after: int) -> None:
    """Send a 429 answer."""
    body = b'{"detail":"Too many requests: try again later"}'
    await send(
        {
            "type": "http.response.start",
            "status": 429,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"retry-after", str(retry_after).encode()),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})
