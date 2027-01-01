"""Routes of the notifications of the web interface (bell of the top bar)."""

from fastapi import APIRouter, Request, status
from fastapi.concurrency import run_in_threadpool

from ..observability import notifications
from .deps import CurrentIdentity, web_user_id
from .schemas import Notification, NotificationsRead

router = APIRouter(tags=["notifications"])


@router.get("/notifications")
async def list_notifications(request: Request, identity: CurrentIdentity) -> list[Notification]:
    """What deserves the attention of the caller, the most urgent first: only what its
    permissions let it read or settle, in the projects it reaches. A web user no longer gets the
    new vulnerabilities it marked as read."""
    user_id = (request.scope.get("state") or {}).get("auth_user_id")
    found = await run_in_threadpool(notifications.list_notifications, identity.permissions, user_id)
    return [Notification.model_validate(item) for item in found]


@router.post("/notifications/read", status_code=status.HTTP_204_NO_CONTENT)
async def mark_notifications_read(
    request: Request, body: NotificationsRead, _: CurrentIdentity
) -> None:
    """Mark the new vulnerabilities shown to the logged-in web user as read, for it only (403
    for a token). The other notifications disappear once they are settled."""
    await run_in_threadpool(notifications.mark_read, web_user_id(request), body.until)
