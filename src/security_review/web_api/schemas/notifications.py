"""Schemas of the notifications of the web interface."""

from pydantic import BaseModel

from ...observability.notifications import NotificationKind, NotificationLevel


class Notification(BaseModel):
    """Something that deserves the attention of the caller."""

    kind: NotificationKind
    level: NotificationLevel
    # Number of items it is about
    count: int
    # Date it refers to: end of the failed update, last import, first expiry...
    at: str | None
    # Version available (``new_version``, ``security_update``)
    version: str | None
