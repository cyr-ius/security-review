"""Event streams of the editors (``GET /api/v1/ide/events``, Server-Sent Events).

The reports are saved by the MCP server, another process that never calls the controller: each
controller process reads the revision of the watched projects in the database, once per
POLL_SECONDS and per project whatever the number of streams.

A stream only carries an opaque revision, never a finding: the editor reads its findings again
with its token. The token and the projects are checked when the stream opens, so a stream is
closed after about LIFETIME_SECONDS.
"""

import logging
import random
import time
from collections import Counter
from collections.abc import AsyncIterator

import anyio
from fastapi.concurrency import run_in_threadpool
from sqlalchemy.exc import SQLAlchemyError
from sse_starlette import EventSourceResponse, ServerSentEvent

from ..config import get_settings
from ..reports import services

logger = logging.getLogger("security_review.web")

POLL_SECONDS = 2.0
# Spread, so that the editors do not all come back together after a restart
LIFETIME_SECONDS = (240.0, 300.0)
# Comment sent on a quiet stream: below the read timeout of the editors and of the proxies
PING_SECONDS = 15
# A client that no longer reads is dropped
SEND_TIMEOUT_SECONDS = 30.0
MAX_STREAMS_PER_CLIENT = 30


class EventsUnavailableError(Exception):
    """The streams are disabled, or too many are open."""


# State of the event loop of this process: open streams by client, and the revision of each
# watched project with the time it was read
_open: Counter[str] = Counter()
_revisions: dict[str, tuple[float, str]] = {}


async def _revision(project: str) -> str:
    """Revision of a project, read at most once per POLL_SECONDS for all its streams."""
    known = _revisions.get(project)
    now = time.monotonic()
    if known is not None and now - known[0] < POLL_SECONDS:
        return known[1]
    if known is not None:
        _revisions[project] = (now, known[1])  # the other streams wait for this read
    revision = await run_in_threadpool(services.project_revision, project)
    _revisions[project] = (now, revision)
    return revision


async def _events(project: str) -> AsyncIterator[ServerSentEvent]:
    """The current revision, then each new one, until the end of the stream."""
    lifetime = random.uniform(*LIFETIME_SECONDS)  # secreview:ignore PY-008 (spreading, no secret)
    end = time.monotonic() + lifetime
    sent = None
    while time.monotonic() < end:
        try:
            revision = await _revision(project)
        except SQLAlchemyError:
            # The answer has started: end the stream, the editor comes back later
            logger.warning("Event stream of %r closed: database unavailable", project)
            return
        if revision != sent:
            sent = revision
            yield ServerSentEvent(event="revision", data=revision, sep="\n")
        await anyio.sleep(POLL_SECONDS)


class _CountedResponse(EventSourceResponse):
    """A stream that counts in ``_open`` while it is served, however it ends."""

    def __init__(self, project: str, client: str) -> None:
        super().__init__(
            _events(project), ping=PING_SECONDS, sep="\n", send_timeout=SEND_TIMEOUT_SECONDS
        )
        self.client = client

    async def __call__(self, scope, receive, send) -> None:
        """Serve the stream, then free its place."""
        _open[self.client] += 1
        try:
            await super().__call__(scope, receive, send)
        finally:
            _open[self.client] -= 1
            if _open[self.client] <= 0:
                del _open[self.client]
            if not _open:
                _revisions.clear()


def project_events(project: str, client: str) -> EventSourceResponse:
    """Event stream of a project for a client (the label of its token).

    Raises:
        EventsUnavailableError: The streams are disabled, or too many are open.
    """
    limit = get_settings().ide_events_max_streams
    if limit == 0:
        raise EventsUnavailableError("The event streams are disabled")
    if _open.total() >= limit or _open[client] >= MAX_STREAMS_PER_CLIENT:
        raise EventsUnavailableError("Too many event streams are open")
    return _CountedResponse(project, client)
