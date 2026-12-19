"""Routes of the security policies (``policies.manage``) and of the policy of a project."""

import logging
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Request, status
from fastapi.concurrency import run_in_threadpool

from ..reports import policies, services
from ..storage.project_names import ProjectName
from .deps import (
    CurrentIdentity,
    PoliciesManager,
    actor_of,
    scoped_project,
    unprocessable,
    web_user_id,
)
from .schemas import ProjectPolicy, ProjectPolicyUpdate, SecurityPolicy, SecurityPolicyWrite

logger = logging.getLogger("security_review.web")

router = APIRouter(tags=["policies"])

PolicyId = Annotated[int, Path(ge=1)]


@router.get("/policies")
async def list_policies(identity: PoliciesManager) -> list[SecurityPolicy]:
    """List the security policies, the default one first, with the projects given each."""
    return await run_in_threadpool(policies.list_policies)


@router.get("/policies/{policy_id}")
async def get_policy(policy_id: PolicyId, identity: PoliciesManager) -> SecurityPolicy:
    """One security policy."""
    try:
        return await run_in_threadpool(policies.get_policy, policy_id)
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc


@router.post("/policies", status_code=status.HTTP_201_CREATED)
async def create_policy(
    request: Request, body: SecurityPolicyWrite, identity: PoliciesManager
) -> SecurityPolicy:
    """Create a security policy (logged-in web user only: a token never changes what blocks
    a gate). A name already taken is refused (409)."""
    web_user_id(request)
    try:
        created = await run_in_threadpool(
            policies.create_policy,
            body.name,
            body.rules,
            body.description,
            body.is_default,
            actor_of(identity),
        )
    except ValueError as exc:
        if "already exists" in str(exc):
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        raise unprocessable(exc) from exc
    logger.info("Security policy %s created by %s", created["id"], identity.client)
    return created


@router.put("/policies/{policy_id}")
async def update_policy(
    request: Request, policy_id: PolicyId, body: SecurityPolicyWrite, identity: PoliciesManager
) -> SecurityPolicy:
    """Replace a security policy: its projects are judged by the new rules at their next gate
    (logged-in web user only)."""
    web_user_id(request)
    try:
        updated = await run_in_threadpool(
            policies.update_policy,
            policy_id,
            body.name,
            body.rules,
            body.description,
            body.is_default,
            actor_of(identity),
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    except ValueError as exc:
        if "already exists" in str(exc):
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        raise unprocessable(exc) from exc
    logger.info("Security policy %s updated by %s", policy_id, identity.client)
    return updated


@router.delete("/policies/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_policy(request: Request, policy_id: PolicyId, identity: PoliciesManager) -> None:
    """Delete a security policy: its projects fall back to the default policy (logged-in web
    user only)."""
    web_user_id(request)
    try:
        await run_in_threadpool(policies.delete_policy, policy_id, actor_of(identity))
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    logger.info("Security policy %s deleted by %s", policy_id, identity.client)


@router.get("/projects/{project}/policy")
async def project_policy(
    project: Annotated[ProjectName, Path()], identity: CurrentIdentity
) -> ProjectPolicy:
    """Security policy that judges the gate of a project the caller reads: its own, else the
    default one, else none. A project outside the scope of the caller is not found (404)."""
    cleaned = scoped_project(identity, project)
    return await run_in_threadpool(policies.project_policy, cleaned)


@router.put("/projects/{project}/policy")
async def set_project_policy(
    request: Request,
    project: Annotated[ProjectName, Path()],
    body: ProjectPolicyUpdate,
    identity: PoliciesManager,
) -> ProjectPolicy:
    """Give a project its security policy (``policy_id`` null: the default one), with
    ``policies.manage`` (logged-in web user only). An unknown project or policy is not found
    (404)."""
    web_user_id(request)
    try:
        changed = await run_in_threadpool(
            policies.set_project_policy, project, body.policy_id, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Security policy of project %s changed by %s", changed["project"], identity.client)
    return changed
