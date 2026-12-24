"""Routes of the security policies (``policies.manage``) and of the policy of a project."""

import logging
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path, Request, status
from fastapi.concurrency import run_in_threadpool

from .. import app_settings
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
from .schemas import (
    FallbackFixSeverity,
    FixSeverityUpdate,
    ProjectPolicy,
    ProjectPolicyOverride,
    ProjectPolicyUpdate,
    PublicProjectPolicy,
    SecurityPolicy,
    SecurityPolicyWrite,
)

logger = logging.getLogger("security_review.web")

router = APIRouter(tags=["policies"])

PolicyId = Annotated[int, Path(ge=1)]


@router.get("/policies")
async def list_policies(identity: PoliciesManager) -> list[SecurityPolicy]:
    """List the security policies, the default one first, with the projects each judges."""
    return await run_in_threadpool(policies.list_policies)


def _fallback_fix_severity() -> dict:
    """The severity to fix of the projects without a policy, with the default policy."""
    return app_settings.describe_fix_min_severity() | {
        "default_policy": policies.default_policy_name()
    }


@router.get("/policies/fix-severity")
async def fallback_fix_severity(identity: PoliciesManager) -> FallbackFixSeverity:
    """Lowest severity the agent must fix in the projects without a security policy (a policy
    sets its own). With a default policy, every project has one and this setting is unused."""
    return await run_in_threadpool(_fallback_fix_severity)


@router.put("/policies/fix-severity")
async def set_fallback_fix_severity(
    request: Request, body: FixSeverityUpdate, identity: PoliciesManager
) -> FallbackFixSeverity:
    """Set the lowest severity to fix of the projects without a security policy ("": no
    instruction, null removes the stored value; 422 when SECREVIEW_FIX_MIN_SEVERITY is set),
    logged-in web user only. Same setting as PUT /settings/fix-severity."""
    web_user_id(request)
    try:
        await run_in_threadpool(app_settings.set_fix_min_severity, body.value, actor_of(identity))
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Fix severity set to %r by %s", body.value, identity.client)
    return await run_in_threadpool(_fallback_fix_severity)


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
) -> PublicProjectPolicy:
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


async def _override(
    request: Request, project: str, rules: policies.PolicyRules | None, identity
) -> dict:
    """Store (or drop, with None) the rules overridden for a project."""
    web_user_id(request)
    try:
        changed = await run_in_threadpool(
            policies.set_project_override, project, rules, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info(
        "Security policy of project %s overridden by %s", changed["project"], identity.client
    )
    return changed


@router.put("/projects/{project}/policy/override")
async def override_project_policy(
    request: Request,
    project: Annotated[ProjectName, Path()],
    body: ProjectPolicyOverride,
    identity: PoliciesManager,
) -> ProjectPolicy:
    """Override the rules of the policy of a project for that project alone, with
    ``policies.manage`` (logged-in web user only). An unknown project is not found (404); a
    project that no policy judges cannot be overridden (422)."""
    return await _override(request, project, body.rules, identity)


@router.delete("/projects/{project}/policy/override")
async def drop_project_policy_override(
    request: Request, project: Annotated[ProjectName, Path()], identity: PoliciesManager
) -> ProjectPolicy:
    """Go back to the rules of the policy of a project, with ``policies.manage`` (logged-in web
    user only). An unknown project is not found (404)."""
    return await _override(request, project, None, identity)
