"""Administration routes: audit log, settings of the web interface and OSV advisories."""

import logging
from datetime import UTC, date, datetime, time
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Query, status
from fastapi.concurrency import run_in_threadpool

from .. import app_settings
from ..config import get_settings
from ..deps import advisories, advisory_sync
from ..observability import audit
from ..storage.project_names import ProjectName
from .deps import AuditReader, SettingsManager, actor_of, unprocessable
from .schemas import (
    AdvisoryOverview,
    AdvisoryUpdateStarted,
    AgentScansUpdate,
    AppSettings,
    AuditPage,
    AuditSyslogSettings,
    AuditSyslogUpdate,
    ControllerUrlUpdate,
    FixSeverityUpdate,
    McpScanDelegationUpdate,
    OsvDownloadUpdate,
    OsvEcosystemsUpdate,
    ProxyUpdate,
    ReportLanguageUpdate,
)

logger = logging.getLogger("security_review.web")

router = APIRouter(tags=["administration"])


@router.get("/audit")
async def audit_events(
    identity: AuditReader,
    action: Annotated[
        list[audit.AuditAction] | None, Query(max_length=len(audit.AuditAction))
    ] = None,
    project: Annotated[ProjectName | None, Query()] = None,
    actor: Annotated[str | None, Query(min_length=1, max_length=audit.MAX_ACTOR_CHARS)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    sort_by: Literal["created_at", "action", "actor", "target", "project"] = "created_at",
    sort_direction: Literal["asc", "desc"] = "desc",
    since: date | None = None,
    limit: Annotated[int, Query(ge=1)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditPage:
    """Audit log, newest first: triage decisions, agent proposals, tokens and enrollments.

    ``action`` may be repeated (any of the kinds matches); ``since`` keeps the events from that
    day (00:00 UTC); limit is capped by SECREVIEW_MAX_LIST_LIMIT.
    """
    start = None if since is None else datetime.combine(since, time.min, UTC)
    return await run_in_threadpool(
        audit.list_events,
        [item.value for item in action or []],
        project,
        actor,
        start,
        limit,
        offset,
        search,
        sort_by,
        sort_direction,
    )


@router.get("/settings/audit-syslog")
async def get_audit_syslog(identity: SettingsManager) -> AuditSyslogSettings:
    """Return the syslog server of the audit log: stored values, variables, effective one."""
    return await run_in_threadpool(app_settings.describe_audit_syslog)


@router.put("/settings/audit-syslog")
async def set_audit_syslog(
    body: AuditSyslogUpdate, identity: SettingsManager
) -> AuditSyslogSettings:
    """Set the syslog server of the audit log (applied by the controller within seconds).

    Refused (422) for a value whose variable is set. The change is itself recorded in the audit
    log.
    """
    values = body.model_dump(exclude_unset=True)
    try:
        await run_in_threadpool(app_settings.set_audit_syslog, values, actor_of(identity))
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Syslog settings %s changed by %s", ", ".join(sorted(values)), identity.client)
    return await run_in_threadpool(app_settings.describe_audit_syslog)


@router.get("/settings")
async def get_app_settings(identity: SettingsManager) -> AppSettings:
    """Return the settings of the web interface, the variables and the effective values.

    Passwords of proxy URLs are replaced by ``***``.
    """
    return await run_in_threadpool(app_settings.describe)


@router.put("/settings/report-language")
async def set_report_language(body: ReportLanguageUpdate, identity: SettingsManager) -> AppSettings:
    """Set the language of the review reports (used by the MCP server for the next prompts)."""
    try:
        await run_in_threadpool(app_settings.set_report_language, body.value, identity.client)
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Report language set to %r by %s", body.value, identity.client)
    return await run_in_threadpool(app_settings.describe)


@router.put("/settings/fix-severity")
async def set_fix_severity(body: FixSeverityUpdate, identity: SettingsManager) -> AppSettings:
    """Set the lowest severity of the findings the agent must fix (used by the MCP server for the
    next prompts and tool calls)."""
    try:
        await run_in_threadpool(app_settings.set_fix_min_severity, body.value, actor_of(identity))
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Fix severity set to %r by %s", body.value, identity.client)
    return await run_in_threadpool(app_settings.describe)


@router.put("/settings/controller-url")
async def set_controller_url(body: ControllerUrlUpdate, identity: SettingsManager) -> AppSettings:
    """Set the public root URL of the controller (its web interface is given by the MCP server to
    the clients without a valid token, read again within a minute; recorded in the audit log)."""
    try:
        await run_in_threadpool(app_settings.set_controller_url, body.value, actor_of(identity))
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Controller URL set to %r by %s", body.value, identity.client)
    return await run_in_threadpool(app_settings.describe)


@router.put("/settings/mcp-scan-delegation")
async def set_mcp_scan_delegation(
    body: McpScanDelegationUpdate, identity: SettingsManager
) -> AppSettings:
    """Delegate scan_code of the MCP server to the public URL of the controller, or stop (read
    by the MCP server at each scan; recorded in the audit log)."""
    try:
        await run_in_threadpool(
            app_settings.set_mcp_scan_delegation, body.enabled, actor_of(identity)
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("scan_code delegation set to %s by %s", body.enabled, identity.client)
    return await run_in_threadpool(app_settings.describe)


@router.put("/settings/agent-scans")
async def set_agent_scans(body: AgentScansUpdate, identity: SettingsManager) -> AppSettings:
    """Choose the scans the MCP server offers to the agents: with security-review-ci on the
    workstation or not, and the size of the file scanned with scan_code (read by the MCP server at
    each connection, prompt and tool call; recorded in the audit log)."""
    values = body.model_dump(exclude_unset=True)
    try:
        await run_in_threadpool(app_settings.set_agent_scans, values, actor_of(identity))
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Agent scans set to %s by %s", values, identity.client)
    return await run_in_threadpool(app_settings.describe)


@router.put("/settings/proxy")
async def set_proxy(body: ProxyUpdate, identity: SettingsManager) -> AppSettings:
    """Set the proxy of the OSV download and of the OIDC provider (applied at the next download
    or login; the URL is never logged)."""
    values = body.model_dump(exclude_unset=True)
    try:
        await run_in_threadpool(app_settings.set_proxy, values, identity.client)
    except ValueError as exc:
        raise unprocessable(exc) from exc
    # Names only: the URL may hold credentials
    logger.info("Proxy settings %s changed by %s", ", ".join(sorted(values)), identity.client)
    return await run_in_threadpool(app_settings.describe)


@router.put("/settings/osv-ecosystems")
async def set_osv_ecosystems(body: OsvEcosystemsUpdate, identity: SettingsManager) -> AppSettings:
    """Choose the ecosystems downloaded by the controller (applied at the next OSV update).

    Refused (422) when SECREVIEW_OSV_ECOSYSTEMS is set: the variable takes precedence.
    """
    try:
        await run_in_threadpool(app_settings.set_osv_ecosystems, body.ecosystems, identity.client)
    except ValueError as exc:
        raise unprocessable(exc) from exc
    described = await run_in_threadpool(app_settings.describe)
    # The canonical names stored, never the raw body (it may hold line breaks)
    logger.info(
        "OSV ecosystems set to %s by %s", described["osv"]["ecosystems"]["value"], identity.client
    )
    return described


@router.put("/settings/osv-download")
async def set_osv_download(body: OsvDownloadUpdate, identity: SettingsManager) -> AppSettings:
    """Turn on or off the OSV download of the controller and that of the exploitation data, and
    set the interval (applied by its updater within 15 minutes; recorded in the audit log)."""
    try:
        await run_in_threadpool(
            app_settings.set_osv_download,
            body.enabled,
            body.update_interval_hours,
            actor_of(identity),
            exploit_data=body.exploit_data,
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info(
        "OSV download set to %s (interval %s h, exploitation data %s) by %s",
        body.enabled,
        body.update_interval_hours,
        body.exploit_data,
        identity.client,
    )
    return await run_in_threadpool(app_settings.describe)


def _advisory_overview(limit: int) -> dict:
    """State of the advisory database and history of its updates."""
    settings = app_settings.effective_settings()
    return {
        "database": advisories.advisory_status(),
        "download_enabled": settings.osv_auto_update,
        "running": advisory_sync.running_update() is not None,
        "updates": advisory_sync.list_updates(limit),
    }


@router.get("/advisories")
async def advisory_overview(
    identity: SettingsManager,
    limit: Annotated[int, Query(ge=1, le=advisory_sync.HISTORY_SIZE)] = 20,
) -> AdvisoryOverview:
    """Return the state of the advisory database and the latest OSV updates."""
    return await run_in_threadpool(_advisory_overview, limit)


@router.post("/advisories/update", status_code=status.HTTP_202_ACCEPTED)
async def start_advisory_update(identity: SettingsManager) -> AdvisoryUpdateStarted:
    """Start downloading the OSV exports in the background; follow it with GET /advisories.

    Refused (409) when the download is disabled (SECREVIEW_OSV_AUTO_UPDATE=false) or an update
    is already running.
    """
    try:
        update_id = await run_in_threadpool(
            advisory_sync.start_web_update, get_settings(), identity.client
        )
    except (advisory_sync.DownloadDisabled, advisory_sync.UpdateInProgress) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("OSV update %d started by %s", update_id, identity.client)
    return AdvisoryUpdateStarted(id=update_id)
