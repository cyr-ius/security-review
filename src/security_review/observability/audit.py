"""Audit log: who changed a finding status (or commented a finding), a token or an access, who
requested a project, and who logged in to the web interface (or failed to) and out.

Events are written by the business modules (services, token_store, access_control) in the same
transaction as the change they describe, so that an event exists exactly when the change was
committed. They are append-only: no tool nor route edits them, and only the daily purge of the
controller (SECREVIEW_AUDIT_RETENTION_DAYS and SECREVIEW_AUDIT_MAX_EVENTS, see retention) deletes
the old ones. The controller may also forward them to syslog (see audit_syslog).

``details`` never holds a secret: the values are bounded and masked with
``scanner.redact_secrets`` before they are stored.
"""

import json
import logging
from collections.abc import Collection
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Literal

from sqlalchemy import delete, or_
from sqlmodel import Session, col, func, select

from ..config import MAX_AUDIT_EVENTS, MAX_RETENTION_DAYS, get_settings
from ..rules.scanner import redact_secrets
from ..storage.database import session_scope
from ..storage.models import AuditEvent, as_utc, utcnow
from ..storage.project_names import normalize_project

logger = logging.getLogger("security_review.audit")

MAX_ACTOR_CHARS = 200
MAX_TARGET_CHARS = 200
MAX_DETAIL_VALUE_CHARS = 500
MAX_DETAILS_CHARS = 4000

CLI_ACTOR = "cli"
ANONYMOUS_ACTOR = "anonymous"


class AuditAction(StrEnum):
    """Kinds of audit events (stored as text: a new kind needs no migration)."""

    FINDING_STATUS_CHANGED = "finding.status_changed"
    FINDING_STATUS_PROPOSED = "finding.status_proposed"
    FINDING_PROPOSAL_REJECTED = "finding.proposal_rejected"
    FINDING_COMMENTED = "finding.commented"
    FINDING_SEVERITY_CHANGED = "finding.severity_changed"
    TOKEN_CREATED = "token.created"
    TOKEN_ROTATED = "token.rotated"
    TOKEN_REVOKED = "token.revoked"
    TOKEN_PROJECTS_CHANGED = "token.projects_changed"
    # A project requested by the MCP agent of a user (see access_control.request_project)
    ENROLLMENT_REQUESTED = "enrollment.requested"
    # Decisions on the project requests (approval, rejection or expiry)
    ENROLLMENT_APPROVED = "enrollment.approved"
    ENROLLMENT_REJECTED = "enrollment.rejected"
    ROLE_CREATED = "role.created"
    ROLE_UPDATED = "role.updated"
    ROLE_DELETED = "role.deleted"
    # Groups of web users, removed by revision 0039: kept for the history
    GROUP_CREATED = "group.created"
    GROUP_UPDATED = "group.updated"
    GROUP_DELETED = "group.deleted"
    GROUP_ROLES_CHANGED = "group.roles_changed"
    GROUP_MEMBERS_CHANGED = "group.members_changed"
    USER_GROUPS_CHANGED = "user.groups_changed"
    PROJECT_CREATED = "project.created"
    PROJECT_DELETED = "project.deleted"
    # A project renamed with everything that refers to it (see access_control.rename_project)
    PROJECT_RENAMED = "project.renamed"
    # A holder of projects.autojoin joined a project at once (see access_control.request_project)
    PROJECT_JOINED = "project.joined"
    # The autojoin of a project blocked or allowed again (see access_control.set_autojoin_blocked)
    PROJECT_AUTOJOIN_CHANGED = "project.autojoin_changed"
    # The codebase review asked of the MCP agent on a project (see
    # access_control.set_codebase_review)
    PROJECT_CODEBASE_REVIEW_CHANGED = "project.codebase_review_changed"
    # The default branch of a project reported by the MCP agent, or pinned by a person (see
    # access_control.report_default_branch and set_default_branch)
    PROJECT_DEFAULT_BRANCH_CHANGED = "project.default_branch_changed"
    # The identity card of a project reported by the MCP agent, or confirmed by a person (see
    # reports.project_profile)
    PROJECT_PROFILE_CHANGED = "project.profile_changed"
    # An application of Artifactory linked to a project or unlinked, or its versions imported (see
    # connectors.imports)
    PROJECT_ARTIFACTS_CHANGED = "project.artifacts_changed"
    # Roles of a user on every project, and on projects (see access_control)
    USER_ROLES_CHANGED = "user.roles_changed"
    USER_PROJECTS_CHANGED = "user.projects_changed"
    # The OIDC mappings of the roles claim (see access_control.set_oidc_mappings)
    OIDC_MAPPINGS_CHANGED = "oidc.mappings_changed"
    # A change of a protected permission refused to a caller that is not an administrator (see
    # access_control.PROTECTED_PERMISSIONS)
    ACCESS_DENIED = "access.denied"
    USER_LOGIN = "user.login"
    USER_LOGIN_FAILED = "user.login_failed"
    USER_LOGOUT = "user.logout"
    AUDIT_SYSLOG_CHANGED = "audit_syslog.changed"
    # Public URL of the controller, given to the clients without a token (see app_settings)
    CONTROLLER_URL_CHANGED = "controller_url.changed"
    # scan_code of the MCP server delegated to the controller URL, turned on or off in the web
    # interface (see app_settings.set_mcp_scan_delegation)
    MCP_SCAN_DELEGATION_CHANGED = "mcp_scan_delegation.changed"
    # Fallback of the scan engines (refuse or local) changed on the Activity page (see
    # app_settings.set_scan_engine_fallback)
    SCAN_ENGINE_FALLBACK_CHANGED = "scan_engine_fallback.changed"
    # Scans offered to the agents by the MCP server changed on the Activity page (see
    # app_settings.set_agent_scans)
    AGENT_SCANS_CHANGED = "agent_scans.changed"
    # OSV download of the controller turned on or off, or its interval changed, in the web
    # interface (see app_settings.set_osv_download)
    OSV_DOWNLOAD_CHANGED = "osv_download.changed"
    # Ecosystems of the OSV download chosen in the web interface, or the stored choice removed
    # (see app_settings.set_osv_ecosystems): removing one stops the updates of its advisories
    OSV_ECOSYSTEMS_CHANGED = "osv_ecosystems.changed"
    # Connectors (see connectors): a finding exported (record created or reused), the
    # destination of a project, the connection of a system
    FINDING_EXPORTED = "finding.exported"
    CONNECTOR_TARGET_CHANGED = "connector.target_changed"
    CONNECTOR_CHANGED = "connector.changed"
    # OAuth login of the MCP clients (see oauth_server): a client registered, an authorization
    # approved or denied by a web user, a grant revoked, a replaced refresh token presented again
    # (the grant is then revoked)
    OAUTH_CLIENT_REGISTERED = "oauth.client_registered"
    OAUTH_GRANT_APPROVED = "oauth.grant_approved"
    OAUTH_GRANT_DENIED = "oauth.grant_denied"
    OAUTH_GRANT_REVOKED = "oauth.grant_revoked"
    OAUTH_REFRESH_REUSED = "oauth.refresh_reused"
    # The OAuth login turned on or off, or its MCP endpoint changed, in the web interface
    MCP_OAUTH_CHANGED = "mcp_oauth.changed"
    # OpenGrep rules proposed by an agent (see opengrep_proposals), approved (the rule file is
    # installed) or rejected by a person logged in to the web interface
    OPENGREP_RULE_PROPOSED = "opengrep_rule.proposed"
    OPENGREP_RULE_APPROVED = "opengrep_rule.approved"
    OPENGREP_RULE_REJECTED = "opengrep_rule.rejected"
    # Single-use ticket of a codebase scan issued to an MCP agent (see scan_tickets)
    SCAN_TICKET_ISSUED = "scan_ticket.issued"
    # Scan engine enrolled with the shared secret, revoked by an administrator, gone by itself
    # when it stopped, or deleted after SECREVIEW_SCAN_ENGINE_RETENTION_DAYS without being seen
    # (see engine_clients)
    SCAN_ENGINE_ENROLLED = "scan_engine.enrolled"
    SCAN_ENGINE_REVOKED = "scan_engine.revoked"
    SCAN_ENGINE_LEFT = "scan_engine.left"
    SCAN_ENGINE_EXPIRED = "scan_engine.expired"
    # Security policies (see reports.policies) and the policy of a project
    POLICY_CREATED = "policy.created"
    POLICY_UPDATED = "policy.updated"
    POLICY_DELETED = "policy.deleted"
    PROJECT_POLICY_CHANGED = "project.policy_changed"
    PROJECT_POLICY_OVERRIDDEN = "project.policy_overridden"
    # Findings to fix of the projects without a security policy (see app_settings)
    FIX_SEVERITY_CHANGED = "fix_severity.changed"


def user_actor(username: str) -> str:
    """Actor of a change made by a web user logged in to the interface."""
    return f"user:{username}"


def token_actor(label: str) -> str:
    """Actor of a change made with a bearer token (agent, pipeline, API client)."""
    return f"token:{label}"


def _clean_value(value: Any) -> Any:
    """Bound and mask one detail value (lists are cleaned item by item)."""
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, list | tuple | set | frozenset):
        return [_clean_value(item) for item in list(value)[:50]]
    return redact_secrets(str(value))[:MAX_DETAIL_VALUE_CHARS]


def _details(details: dict[str, Any] | None) -> str:
    """Serialize the details of an event, masked and bounded."""
    cleaned = {str(key)[:50]: _clean_value(value) for key, value in (details or {}).items()}
    text = json.dumps(cleaned, sort_keys=True, default=str)
    if len(text) > MAX_DETAILS_CHARS:
        text = json.dumps({"truncated": text[: MAX_DETAILS_CHARS - 100]})
    return text


def record(
    session: Session,
    action: AuditAction,
    actor: str | None,
    target_type: str,
    target_id: str | int | None = None,
    project: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Add an audit event to ``session``: it is committed (or rolled back) with the change."""
    session.add(
        AuditEvent(
            action=action.value,
            actor=((actor or CLI_ACTOR).strip() or CLI_ACTOR)[:MAX_ACTOR_CHARS],
            target_type=target_type[:30],
            target_id=None if target_id is None else str(target_id)[:MAX_TARGET_CHARS],
            project=None if project is None else project[:200],
            details=_details(details),
        )
    )


def public_event(event: AuditEvent) -> dict[str, Any]:
    """An audit event as returned by the REST API and the CLI."""
    try:
        details = json.loads(event.details)
    except ValueError:
        details = {}
    return {
        "id": event.id,
        "created_at": as_utc(event.created_at).isoformat(),
        "action": event.action,
        "actor": event.actor,
        "target_type": event.target_type,
        "target_id": event.target_id,
        "project": event.project,
        "details": details,
    }


def list_events(
    action: str | Collection[str] | None = None,
    project: str | None = None,
    actor: str | None = None,
    since: datetime | None = None,
    limit: int = 50,
    offset: int = 0,
    search: str | None = None,
    sort_by: Literal["created_at", "action", "actor", "target", "project"] = "created_at",
    sort_direction: Literal["asc", "desc"] = "desc",
) -> dict[str, Any]:
    """Return audit events, newest first, and the number of matching events.

    ``action`` takes one kind of event or several (any of them matches; none: every kind).
    ``limit`` is capped by SECREVIEW_MAX_LIST_LIMIT.

    Raises:
        ValueError: If an ``action`` is not a known kind of event or a bound is negative.
    """
    actions = [action] if isinstance(action, str) else list(action or [])
    for unknown in set(actions) - {item.value for item in AuditAction}:
        allowed = ", ".join(item.value for item in AuditAction)
        raise ValueError(f"Unknown audit action '{unknown}' (allowed: {allowed})")
    if limit < 1 or offset < 0:
        raise ValueError("limit must be at least 1 and offset at least 0")
    limit = min(limit, get_settings().max_list_limit)
    conditions = []
    if actions:
        conditions.append(col(AuditEvent.action).in_(actions))
    if project is not None:
        conditions.append(AuditEvent.project == normalize_project(project))
    if actor is not None:
        conditions.append(AuditEvent.actor == actor)
    if since is not None:
        conditions.append(col(AuditEvent.created_at) >= as_utc(since))
    if search:
        escaped = search[:200].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        conditions.append(
            or_(
                col(AuditEvent.action).ilike(pattern, escape="\\"),
                col(AuditEvent.actor).ilike(pattern, escape="\\"),
                col(AuditEvent.target_type).ilike(pattern, escape="\\"),
                col(AuditEvent.target_id).ilike(pattern, escape="\\"),
                col(AuditEvent.project).ilike(pattern, escape="\\"),
                col(AuditEvent.details).ilike(pattern, escape="\\"),
            )
        )
    sort_columns = {
        "created_at": (col(AuditEvent.created_at),),
        "action": (col(AuditEvent.action),),
        "actor": (col(AuditEvent.actor),),
        "target": (col(AuditEvent.target_type), col(AuditEvent.target_id)),
        "project": (col(AuditEvent.project),),
    }
    sort_column = sort_columns[sort_by]
    primary_order = tuple(
        column.asc() if sort_direction == "asc" else column.desc() for column in sort_column
    )
    with session_scope() as session:
        total = session.exec(select(func.count()).select_from(AuditEvent).where(*conditions)).one()
        rows = session.exec(
            select(AuditEvent)
            .where(*conditions)
            .order_by(*primary_order, col(AuditEvent.id).desc())
            .offset(offset)
            .limit(limit)
        ).all()
        return {"total": total, "events": [public_event(row) for row in rows]}


def prune_events(
    retention_days: int | None = None, max_events: int | None = None
) -> dict[str, int]:
    """Delete the audit events older than ``retention_days`` days, then the oldest ones beyond
    ``max_events``.

    Defaults to SECREVIEW_AUDIT_RETENTION_DAYS and SECREVIEW_AUDIT_MAX_EVENTS; 0 disables each
    purge.

    Raises:
        ValueError: If a bound is negative or above its maximum.
    """
    settings = get_settings()
    days = settings.audit_retention_days if retention_days is None else retention_days
    limit = settings.audit_max_events if max_events is None else max_events
    if not 0 <= days <= MAX_RETENTION_DAYS:
        raise ValueError(f"retention_days must be between 0 and {MAX_RETENTION_DAYS}")
    if not 0 <= limit <= MAX_AUDIT_EVENTS:
        raise ValueError(f"max_events must be between 0 and {MAX_AUDIT_EVENTS}")
    deleted = 0
    with session_scope() as session:
        if days:
            cutoff = utcnow() - timedelta(days=days)
            result = session.execute(delete(AuditEvent).where(col(AuditEvent.created_at) < cutoff))
            deleted += result.rowcount or 0
        if limit:
            # Id of the newest event beyond the limit: it and every older one go
            newest_dropped = session.exec(
                select(AuditEvent.id).order_by(col(AuditEvent.id).desc()).offset(limit).limit(1)
            ).first()
            if newest_dropped is not None:
                result = session.execute(
                    delete(AuditEvent).where(col(AuditEvent.id) <= newest_dropped)
                )
                deleted += result.rowcount or 0
    if deleted:
        logger.info(
            "Deleted %d audit events (retention %d days, at most %d events)", deleted, days, limit
        )
    return {"retention_days": days, "max_events": limit, "deleted": deleted}
