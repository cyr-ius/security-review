"""Notifications of the web interface (controller): what deserves the attention of a user.

They are states, computed at each request from what the database holds: a notification
disappears once its cause is settled, so nothing is stored nor marked as read. Each one is given
only to the callers who hold the permission of the page that settles it, and counts only the
projects they reach.
"""

from collections.abc import Collection, Mapping
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from sqlmodel import col, func, select

from .. import app_settings, update_check
from ..auth import access_control, engine_clients, token_store
from ..auth.access_control import Permission
from ..config import Settings, get_settings, secret_value
from ..connectors import connections, imports, registry
from ..deps import advisories, advisory_sync
from ..reports import services
from ..rules import opengrep_proposals
from ..storage.database import session_scope
from ..storage.models import ExportState, FindingExport, as_utc, utcnow

# A shared token (agent, pipeline...) that expires within this delay is announced
TOKEN_EXPIRY_WARNING = timedelta(days=14)
# A failed export is announced this long: a manual one is never tried again on its own
EXPORT_FAILURE_WINDOW = timedelta(days=7)

# Projects each permission of the caller reaches (None: every project), see schemas.Identity
Grants = Mapping[str, Collection[str] | None]


class NotificationKind(StrEnum):
    """What a notification is about; the web interface holds its text and its link."""

    SECURITY_UPDATE = "security_update"
    NEW_VERSION = "new_version"
    ADVISORIES_FAILED = "advisories_failed"
    ADVISORIES_PARTIAL = "advisories_partial"
    ADVISORIES_STALE = "advisories_stale"
    SCAN_ENGINES_OFFLINE = "scan_engines_offline"
    EXPORTS_FAILED = "exports_failed"
    TOKENS_EXPIRING = "tokens_expiring"
    PROJECT_REQUESTS = "project_requests"
    RULE_PROPOSALS = "rule_proposals"
    ARTIFACT_REQUESTS = "artifact_requests"
    STATUS_PROPOSALS = "status_proposals"
    ACCEPTANCES_DUE = "acceptances_due"


class NotificationLevel(StrEnum):
    """How urgent a notification is, the most urgent first."""

    DANGER = "danger"
    WARNING = "warning"
    INFO = "info"


_LEVEL_ORDER = list(NotificationLevel)


def _notification(
    kind: NotificationKind,
    level: NotificationLevel,
    count: int = 1,
    at: str | None = None,
    version: str | None = None,
) -> dict[str, Any]:
    """A notification as returned by the API."""
    return {"kind": kind, "level": level, "count": count, "at": at, "version": version}


def _version(settings: Settings) -> list[dict[str, Any]]:
    """A newer version of Security Review (only when its search is on)."""
    state = update_check.check(settings)
    if not state["update_available"]:
        return []
    if state["security_update"]:
        kind, level = NotificationKind.SECURITY_UPDATE, NotificationLevel.DANGER
    else:
        kind, level = NotificationKind.NEW_VERSION, NotificationLevel.INFO
    return [_notification(kind, level, version=state["latest"])]


def _advisories(settings: Settings) -> list[dict[str, Any]]:
    """The last OSV update when it failed, and a database too old to be trusted."""
    found = []
    imported_at = advisories.last_imported_at()
    last = next((u for u in advisory_sync.list_updates() if u["status"] != "running"), None)
    if last is not None and last["status"] != "success":
        at = last["finished_at"] or last["started_at"]
        # Settled by a later import of a file, or given up: the download was turned off
        settled = imported_at is not None and imported_at > as_utc(datetime.fromisoformat(at))
        if not settled and (settings.osv_auto_update or last["trigger"] == "cli"):
            partial = last["status"] == "partial"
            found.append(
                _notification(
                    NotificationKind.ADVISORIES_PARTIAL
                    if partial
                    else NotificationKind.ADVISORIES_FAILED,
                    NotificationLevel.WARNING if partial else NotificationLevel.DANGER,
                    at=at,
                )
            )
    if imported_at is not None and (utcnow() - imported_at).days > advisories.STALE_AFTER_DAYS:
        found.append(
            _notification(
                NotificationKind.ADVISORIES_STALE,
                NotificationLevel.WARNING,
                at=imported_at.isoformat(),
            )
        )
    return found


def _scan_engines(settings: Settings) -> list[dict[str, Any]]:
    """Scan engines in use but none online: the scans are refused, or run by the controller."""
    if secret_value(settings.scan_engine_token) is None or any(
        engine["active"] for engine in engine_clients.list_engines()
    ):
        return []
    refused = app_settings.scan_engine_fallback(settings) == "refuse"
    level = NotificationLevel.DANGER if refused else NotificationLevel.WARNING
    return [_notification(NotificationKind.SCAN_ENGINES_OFFLINE, level)]


def _failed_exports(settings: Settings) -> int:
    """Findings a connector in use could not send lately."""
    kinds = [
        kind
        for kind, connector in registry.connectors(settings).items()
        if connections.enabled(connector, settings)
    ]
    if not kinds:
        return 0
    with session_scope() as session:
        return session.exec(
            select(func.count())
            .select_from(FindingExport)
            .where(
                FindingExport.state == ExportState.FAILED,
                col(FindingExport.kind).in_(kinds),
                col(FindingExport.updated_at) > utcnow() - EXPORT_FAILURE_WINDOW,
            )
        ).one()


def _expiring_tokens(projects: Collection[str] | None) -> list[str]:
    """Expiry dates of the shared tokens about to expire, among those whose projects the caller
    reads (``projects``), as on the Tokens page."""
    now = utcnow()
    return sorted(
        token["expires_at"]
        for token in token_store.list_project_tokens()
        if token["expires_at"] is not None
        and now < as_utc(datetime.fromisoformat(token["expires_at"])) <= now + TOKEN_EXPIRY_WARNING
        and (
            projects is None
            or (token["projects"] is not None and set(token["projects"]) <= set(projects))
        )
    )


def _waiting(grants: Grants) -> dict[NotificationKind, int]:
    """Number of items that wait for a decision of the caller."""
    counts: dict[NotificationKind, int] = {}
    if Permission.PROJECTS_CREATE in grants:
        counts[NotificationKind.PROJECT_REQUESTS] = len(access_control.list_enrollments())
    if Permission.RULES_MANAGE in grants:
        counts[NotificationKind.RULE_PROPOSALS] = opengrep_proposals.count_proposals()
    if Permission.SETTINGS_MANAGE in grants:
        counts[NotificationKind.ARTIFACT_REQUESTS] = len(imports.list_requests())
    if Permission.FINDINGS_TRIAGE in grants:
        triaged = services.finding_view_counts(projects=grants[Permission.FINDINGS_TRIAGE])
        counts[NotificationKind.STATUS_PROPOSALS] = triaged["proposed"]
        counts[NotificationKind.ACCEPTANCES_DUE] = triaged["acceptances_due"]
    return counts


def list_notifications(grants: Grants) -> list[dict[str, Any]]:
    """The notifications of a caller who holds ``grants``, the most urgent first."""
    found: list[dict[str, Any]] = []
    if Permission.SETTINGS_MANAGE in grants:
        settings = app_settings.effective_settings(get_settings())
        found += _version(settings) + _advisories(settings) + _scan_engines(settings)
        if failed := _failed_exports(settings):
            found.append(
                _notification(NotificationKind.EXPORTS_FAILED, NotificationLevel.WARNING, failed)
            )
    if Permission.TOKENS_MANAGE in grants:
        if dates := _expiring_tokens(grants.get(Permission.REPORTS_READ, ())):
            found.append(
                _notification(
                    NotificationKind.TOKENS_EXPIRING,
                    NotificationLevel.WARNING,
                    len(dates),
                    at=dates[0],
                )
            )
    found += [
        _notification(
            kind,
            NotificationLevel.WARNING
            if kind is NotificationKind.ACCEPTANCES_DUE
            else NotificationLevel.INFO,
            count,
        )
        for kind, count in _waiting(grants).items()
        if count
    ]
    return sorted(found, key=lambda item: _LEVEL_ORDER.index(item["level"]))
