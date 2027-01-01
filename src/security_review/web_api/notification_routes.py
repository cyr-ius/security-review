"""Route of the notifications of the web interface (bell of the top bar)."""

from fastapi import APIRouter
from fastapi.concurrency import run_in_threadpool

from ..observability import notifications
from .deps import CurrentIdentity
from .schemas import Notification

router = APIRouter(tags=["notifications"])


@router.get("/notifications")
async def list_notifications(identity: CurrentIdentity) -> list[Notification]:
    """What deserves the attention of the caller, the most urgent first: only what its
    permissions let it settle, in the projects it reaches."""
    found = await run_in_threadpool(notifications.list_notifications, identity.permissions)
    return [Notification.model_validate(item) for item in found]
