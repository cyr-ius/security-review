"""Settings changed by an administrator in the web interface (table ``appsetting``).

A stored value applies when its variable is not set, for both processes since they share the
database: the language of the review reports and the lowest severity the agent must fix (read
by the MCP server when it builds a review prompt), the public URL of the controller (read by
the MCP server for the clients without a token, and by the connectors; SECREVIEW_PUBLIC_URL set
on the controller is copied here at start, see sync_controller_url; the MCP server reads it
there only), the delegation of the scan_code tool to that URL or to the address given by
SECREVIEW_SCANCODE_DELEGATED (see set_mcp_scan_delegation and sync_mcp_scan_delegation), the
scans offered to the agents (read by the MCP server, see agent_scans), the
OAuth login of the MCP clients (see set_mcp_oauth), the proxy of the outgoing connections, the
OSV download (turned on, interval, ecosystems and exploitation data), the single sign-on settings
and the syslog server of the audit log (read by the controller, see effective_settings). A
variable that is set (environment or ``.env`` file) always wins: the web interface cannot change
it, and a value stored before is ignored (see env_set).

The proxy URL and the OIDC client secret are secrets: they are stored as given, but never
returned by the API nor logged (``masked_url``, PASSWORD_MASK).

The MCP server imports this module for the report language, the severity to fix and the
controller URL: the OIDC and syslog modules of the controller are imported in the functions that
use them, never at the top (tests/test_server.py checks that the MCP server does not load them).
"""

from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from mcp.shared.auth_utils import check_resource_allowed
from pydantic import SecretStr
from sqlmodel import Session, select

from .config import (
    Settings,
    check_controller_url,
    check_fix_min_severity,
    check_mcp_url,
    check_report_language,
    get_settings,
    web_ui_url,
)
from .deps import advisories
from .observability import audit
from .proxy import PASSWORD_MASK, check_no_proxy, check_proxy_url, describe_proxy, masked_url
from .storage.database import session_scope
from .storage.models import AppSetting, utcnow

REPORT_LANGUAGE = "report_language"
# Key of the lowest severity the agent must fix, also the name of its Settings field
FIX_MIN_SEVERITY = "fix_min_severity"
# Key of the public URL of the controller, also the name of its Settings field
CONTROLLER_URL = "controller_url"
# Key of the URL of the MCP endpoint while the OAuth login of the MCP clients is enabled (see
# sync_mcp_oauth): the MCP server then answers a client without a token with a 401 that starts it
MCP_OAUTH_RESOURCE = "mcp_oauth_resource"
# Keys of the OAuth login settings set in the web interface, also the names of their Settings
# fields (see set_mcp_oauth)
MCP_OAUTH_ENABLED = "mcp_oauth_enabled"
MCP_URL = "mcp_url"
# Key stored ("false") while SECREVIEW_PERSONAL_MCP_TOKENS is false (see sync_personal_mcp_tokens):
# the MCP server then no longer tells a client without a valid token to create one
PERSONAL_MCP_TOKENS = "personal_mcp_tokens"
# Key stored ("false") while SECREVIEW_PERSONAL_TOKENS_ENABLED is false (see
# sync_personal_mcp_tokens): the personal mcp and ci tokens and the OAuth grants are then refused
# by both processes (see token_store)
PERSONAL_TOKENS_ENABLED = "personal_tokens_enabled"
# Key stored ("true") while scan_code of the MCP server is delegated to the controller (see
# set_mcp_scan_delegation and sync_mcp_scan_delegation)
MCP_SCAN_DELEGATION = "mcp_scan_delegation"
# Key of the address of the controller as seen by the MCP server, stored with the delegation when
# SECREVIEW_SCANCODE_DELEGATED gives one; unset, scan_code goes to the stored controller URL
MCP_SCAN_URL = "mcp_scan_url"
# Name of the Settings field of SECREVIEW_SCANCODE_DELEGATED
SCANCODE_DELEGATED = "scancode_delegated"
# Author of the URL copied from SECREVIEW_PUBLIC_URL by the controller (see
# sync_controller_url)
ENV_ACTOR = "environment"
# Keys of the proxy settings, also the names of their Settings fields. A stored proxy "" means a
# direct connection (when HTTPS_PROXY and HTTP_PROXY are not set).
PROXY = "proxy"
NO_PROXY = "no_proxy"
# Key of the ecosystems of the OSV download (comma separated, canonical names), also the name of
# its Settings field (see set_osv_ecosystems); SECREVIEW_OSV_ECOSYSTEMS wins
OSV_ECOSYSTEMS = "osv_ecosystems"
# Keys of the OSV download turned on in the web interface ("true" / "false") and of its interval
# in hours, also the names of their Settings fields (see set_osv_download);
# SECREVIEW_OSV_AUTO_UPDATE and SECREVIEW_OSV_UPDATE_INTERVAL_HOURS win
OSV_AUTO_UPDATE = "osv_auto_update"
OSV_UPDATE_INTERVAL = "osv_update_interval_hours"
# Key of the exploitation data (CISA KEV, EPSS) downloaded with each OSV update ("true" /
# "false"), also the name of its Settings field; SECREVIEW_EXPLOIT_DATA_ENABLED wins
EXPLOIT_DATA = "exploit_data_enabled"
# Bounds of the interval set in the web interface: one hour to one year
MIN_OSV_INTERVAL_HOURS = 1
MAX_OSV_INTERVAL_HOURS = 8760
# Key of what the controller does when no scan engine scanned the files ("refuse" or "local"),
# also the name of its Settings field (see set_scan_engine_fallback);
# SECREVIEW_SCAN_ENGINE_FALLBACK wins
SCAN_ENGINE_FALLBACK = "scan_engine_fallback"
SCAN_ENGINE_FALLBACKS = ("refuse", "local")
# Keys of the scans offered to the agents by the MCP server, also the names of their Settings
# fields (see set_agent_scans); SECREVIEW_AGENT_CI_CLIENT_ENABLED and
# SECREVIEW_SCAN_CODE_MAX_LINES win
AGENT_CI_CLIENT = "agent_ci_client_enabled"
SCAN_CODE_MAX_LINES = "scan_code_max_lines"
# Bound of the lines set in the web interface
MAX_SCAN_CODE_LINES = 100_000
# Keys of the syslog settings of the audit log, also the names of their Settings fields
SYSLOG_ADDRESS = "audit_syslog_address"
SYSLOG_FACILITY = "audit_syslog_facility"


def env_set(settings: Settings, field: str) -> bool:
    """True when the variable of a Settings field is set (environment or ``.env`` file): it then
    wins over the value stored in the web interface. An empty proxy or syslog address variable
    counts as unset, as an empty SECREVIEW_PUBLIC_URL."""
    if field in (PROXY, NO_PROXY, SYSLOG_ADDRESS, CONTROLLER_URL, MCP_URL, SCANCODE_DELEGATED):
        return getattr(settings, field) is not None
    return field in settings.model_fields_set


def _check_not_env(settings: Settings, field: str, variable: str) -> None:
    """Refuse to store a value that its set variable would hide.

    Raises:
        ValueError: If the variable of ``field`` is set.
    """
    if env_set(settings, field):
        raise ValueError(f"{variable} is set: it takes precedence, change the variable instead")


def _stored() -> dict[str, str]:
    """Return every stored setting."""
    with session_scope() as session:
        return {row.key: row.value for row in session.exec(select(AppSetting)).all()}


def _apply(session: Session, values: dict[str, str | None], updated_by: str) -> None:
    """Add the given values to ``session``; None removes the setting (the variable applies
    again)."""
    for key, value in values.items():
        row = session.get(AppSetting, key)
        if value is None:
            if row is not None:
                session.delete(row)
            continue
        if row is None:
            row = AppSetting(key=key)
        row.value = value
        row.updated_at = utcnow()
        row.updated_by = updated_by[:64]
        session.add(row)


def _write(values: dict[str, str | None], updated_by: str) -> None:
    """Store the given values; None removes the setting (the variable applies again)."""
    with session_scope() as session:
        _apply(session, values, updated_by)


# ── Report language ──────────────────────────────────────────────────────────


def report_language(settings: Settings | None = None) -> str:
    """Language of the review reports: SECREVIEW_REPORT_LANGUAGE when set, else the stored one,
    else "" (the agent chooses)."""
    settings = settings or get_settings()
    if env_set(settings, REPORT_LANGUAGE):
        return settings.report_language
    return _stored().get(REPORT_LANGUAGE, settings.report_language)


def set_report_language(
    value: str | None, updated_by: str, settings: Settings | None = None
) -> None:
    """Store the report language; "" lets the agent choose, None removes the stored value.

    Raises:
        ValueError: If the value is not a plain language name or code, or if
            SECREVIEW_REPORT_LANGUAGE is set.
    """
    if value is not None:
        _check_not_env(settings or get_settings(), REPORT_LANGUAGE, "SECREVIEW_REPORT_LANGUAGE")
        value = check_report_language(value)
    _write({REPORT_LANGUAGE: value}, updated_by)


# ── Severity to fix ──────────────────────────────────────────────────────────


def fix_min_severity(settings: Settings | None = None) -> str:
    """Lowest severity the agent must fix: SECREVIEW_FIX_MIN_SEVERITY when set, else the stored
    one, else "" (no instruction)."""
    settings = settings or get_settings()
    if env_set(settings, FIX_MIN_SEVERITY):
        return settings.fix_min_severity
    return _stored().get(FIX_MIN_SEVERITY, settings.fix_min_severity)


def describe_fix_min_severity(settings: Settings | None = None, stored: dict | None = None) -> dict:
    """Describe the lowest severity to fix of the projects without a security policy: stored
    value, variable, whether it is set, effective value ("": no instruction)."""
    settings = settings or get_settings()
    stored = _stored() if stored is None else stored
    return {
        "value": stored.get(FIX_MIN_SEVERITY),
        "env": settings.fix_min_severity,
        "env_set": env_set(settings, FIX_MIN_SEVERITY),
        "effective": fix_min_severity(settings),
    }


def set_fix_min_severity(value: str | None, actor: str, settings: Settings | None = None) -> None:
    """Store the lowest severity to fix of the projects without a security policy; "" gives no
    instruction, None removes the stored value. A change is recorded in the audit log, in the
    same transaction (it tells the agents what to fix); a repeated one is not.

    Raises:
        ValueError: If the value is not a severity, or if SECREVIEW_FIX_MIN_SEVERITY is set.
    """
    if value is not None:
        _check_not_env(settings or get_settings(), FIX_MIN_SEVERITY, "SECREVIEW_FIX_MIN_SEVERITY")
        value = check_fix_min_severity(value)
    with session_scope() as session:
        row = session.get(AppSetting, FIX_MIN_SEVERITY)
        if (row.value if row is not None else None) == value:
            return
        _apply(session, {FIX_MIN_SEVERITY: value}, actor)
        audit.record(
            session,
            audit.AuditAction.FIX_SEVERITY_CHANGED,
            actor,
            "setting",
            FIX_MIN_SEVERITY,
            details={"value": value},
        )


# ── Public URL of the controller ─────────────────────────────────────────────


def controller_url() -> str | None:
    """Public root URL of the controller as stored: copied from SECREVIEW_PUBLIC_URL by the
    controller at start, or set in the web interface; None when unknown.

    The MCP server reads it here only: its own SECREVIEW_PUBLIC_URL is ignored.
    """
    with session_scope() as session:
        row = session.get(AppSetting, CONTROLLER_URL)
        return row.value if row is not None else None


def web_url() -> str | None:
    """Address of the web interface (stored controller URL + /ui); None: no link is given."""
    return web_ui_url(controller_url())


def _store_controller_url(value: str | None, actor: str) -> None:
    """Store the URL (None removes it) and record the change in the audit log, in the same
    transaction: the URL is shown to the clients without a token, every change leaves a trace.
    A change turns off the delegation of scan_code, which must be turned on again for the new
    URL: the tokens of the agents never follow a changed URL silently (a delegation to the
    address given by SECREVIEW_SCANCODE_DELEGATED does not use this URL and stays on)."""
    with session_scope() as session:
        row = session.get(AppSetting, CONTROLLER_URL)
        if (row.value if row is not None else None) == value:
            return
        _apply(session, {CONTROLLER_URL: value}, actor)
        audit.record(
            session,
            audit.AuditAction.CONTROLLER_URL_CHANGED,
            actor,
            "setting",
            CONTROLLER_URL,
            details={"url": value},
        )
        if (
            session.get(AppSetting, MCP_SCAN_DELEGATION) is not None
            and session.get(AppSetting, MCP_SCAN_URL) is None
        ):
            _record_scan_delegation(session, False, actor)


def set_controller_url(value: str | None, actor: str, settings: Settings | None = None) -> None:
    """Store the public root URL of the controller; None or "" removes the stored value.

    Raises:
        ValueError: If the value is not an http(s) root URL without credentials, or if
            SECREVIEW_PUBLIC_URL is set on the controller (it is copied at start).
    """
    _check_not_env(settings or get_settings(), CONTROLLER_URL, "SECREVIEW_PUBLIC_URL")
    _store_controller_url(check_controller_url(value), actor)


def sync_controller_url(settings: Settings | None = None) -> None:
    """Copy SECREVIEW_PUBLIC_URL, when set, to the database (controller start): the MCP
    server then reads it there and needs no variable. Unset: the stored value is kept."""
    settings = settings or get_settings()
    if env_set(settings, CONTROLLER_URL):
        _store_controller_url(settings.controller_url, ENV_ACTOR)


# ── scan_code delegated to the controller ────────────────────────────────────


def mcp_scan_delegated() -> bool:
    """True while the delegation of scan_code is turned on (SECREVIEW_SCANCODE_DELEGATED or the
    web interface): the controller only answers ``POST /api/v1/scan/content`` then."""
    with session_scope() as session:
        row = session.get(AppSetting, MCP_SCAN_DELEGATION)
        return row is not None and row.value == "true"


def mcp_scan_controller_url() -> str | None:
    """URL of the controller that scan_code delegates to: the address given by
    SECREVIEW_SCANCODE_DELEGATED, else the stored controller URL; None while the delegation is
    off or the URL unknown."""
    with session_scope() as session:
        row = session.get(AppSetting, MCP_SCAN_DELEGATION)
        if row is None or row.value != "true":
            return None
        url = session.get(AppSetting, MCP_SCAN_URL) or session.get(AppSetting, CONTROLLER_URL)
        return url.value if url is not None else None


def set_mcp_scan_delegation(enabled: bool, actor: str, settings: Settings | None = None) -> None:
    """Turn on or off the delegation of scan_code to the stored controller URL; the change is
    recorded in the audit log, in the same transaction (the MCP server then sends the token of
    its callers to that URL).

    Raises:
        ValueError: If turned on while the controller URL is unknown, or if
            SECREVIEW_SCANCODE_DELEGATED is set on the controller (it is copied at start).
    """
    _check_not_env(settings or get_settings(), SCANCODE_DELEGATED, "SECREVIEW_SCANCODE_DELEGATED")
    with session_scope() as session:
        row = session.get(AppSetting, MCP_SCAN_DELEGATION)
        if (row is not None and row.value == "true") == enabled:
            return
        if enabled and session.get(AppSetting, CONTROLLER_URL) is None:
            raise ValueError(
                "the delegation of scan_code needs the public URL of the controller: set "
                "SECREVIEW_PUBLIC_URL or the Controller server address in the settings"
            )
        _record_scan_delegation(session, enabled, actor)


def sync_mcp_scan_delegation(settings: Settings | None = None) -> None:
    """Copy SECREVIEW_SCANCODE_DELEGATED, when set, to the database (controller start, after
    sync_controller_url): the MCP server reads the delegation there and needs no variable.
    Unset: the delegation turned on in the web interface is kept, but one to an address given
    by the variable stops (the web interface does not manage that address).

    Raises:
        ValueError: If the variable is true while the public URL of the controller is unknown.
    """
    settings = settings or get_settings()
    value = settings.scancode_delegated if env_set(settings, SCANCODE_DELEGATED) else None
    with session_scope() as session:
        row = session.get(AppSetting, MCP_SCAN_DELEGATION)
        enabled = row is not None and row.value == "true"
        url_row = session.get(AppSetting, MCP_SCAN_URL)
        stored_url = url_row.value if url_row is not None else None
        if value is None:
            if stored_url is not None:
                _record_scan_delegation(session, False, ENV_ACTOR)
            return
        wanted = value != "false"
        url = value if wanted and value != "true" else None
        if wanted and url is None and session.get(AppSetting, CONTROLLER_URL) is None:
            raise ValueError(
                "SECREVIEW_SCANCODE_DELEGATED=true needs the public URL of the controller: set "
                "SECREVIEW_PUBLIC_URL, or give the address of the controller instead of true"
            )
        if (enabled, stored_url) != (wanted, url):
            _record_scan_delegation(session, wanted, ENV_ACTOR, url)


def _record_scan_delegation(
    session: Session, enabled: bool, actor: str, url: str | None = None
) -> None:
    """Store the delegation of scan_code (to ``url``, or to the stored controller URL when
    None) and record the change in the audit log."""
    _apply(
        session,
        {
            MCP_SCAN_DELEGATION: "true" if enabled else None,
            MCP_SCAN_URL: url if enabled else None,
        },
        actor,
    )
    details: dict[str, Any] = {"enabled": enabled}
    if url is not None:
        details["url"] = url
    audit.record(
        session,
        audit.AuditAction.MCP_SCAN_DELEGATION_CHANGED,
        actor,
        "setting",
        MCP_SCAN_DELEGATION,
        details=details,
    )


# ── Fallback of the scan engines ─────────────────────────────────────────────


def scan_engine_fallback(settings: Settings | None = None) -> str:
    """What the controller does when no scan engine scanned the files: ``refuse`` (503) or
    ``local`` (it scans them itself). SECREVIEW_SCAN_ENGINE_FALLBACK when set, else the value
    stored in the web interface, else ``refuse``."""
    settings = settings or get_settings()
    if env_set(settings, SCAN_ENGINE_FALLBACK):
        return settings.scan_engine_fallback
    with session_scope() as session:
        row = session.get(AppSetting, SCAN_ENGINE_FALLBACK)
        return row.value if row is not None else settings.scan_engine_fallback


def set_scan_engine_fallback(value: str, actor: str, settings: Settings | None = None) -> None:
    """Store the fallback of the scan engines and record the change in the audit log (nothing
    when it does not change).

    Raises:
        ValueError: If the value is neither ``refuse`` nor ``local``, or if
            SECREVIEW_SCAN_ENGINE_FALLBACK is set.
    """
    settings = settings or get_settings()
    _check_not_env(settings, SCAN_ENGINE_FALLBACK, "SECREVIEW_SCAN_ENGINE_FALLBACK")
    if value not in SCAN_ENGINE_FALLBACKS:
        raise ValueError("The fallback of the scan engines is refuse or local")
    with session_scope() as session:
        row = session.get(AppSetting, SCAN_ENGINE_FALLBACK)
        current = row.value if row is not None else settings.scan_engine_fallback
        if current == value:
            return
        _apply(session, {SCAN_ENGINE_FALLBACK: value}, actor)
        audit.record(
            session,
            audit.AuditAction.SCAN_ENGINE_FALLBACK_CHANGED,
            actor,
            "setting",
            SCAN_ENGINE_FALLBACK,
            details={"fallback": value},
        )


# ── Scans offered to the agents ──────────────────────────────────────────────


def _agent_scans_overrides(stored: dict[str, str]) -> dict[str, Any]:
    """Stored scans offered to the agents, keyed by Settings field."""
    overrides: dict[str, Any] = {}
    if AGENT_CI_CLIENT in stored:
        overrides[AGENT_CI_CLIENT] = stored[AGENT_CI_CLIENT] == "true"
    if stored.get(SCAN_CODE_MAX_LINES, "").isdigit():
        overrides[SCAN_CODE_MAX_LINES] = int(stored[SCAN_CODE_MAX_LINES])
    return overrides


def agent_scans(settings: Settings | None = None) -> tuple[bool, int]:
    """Scans the MCP server offers to the agents: whether they may run security-review-ci on the
    workstation, and the lines of the single file they scan with scan_code. For each one, its
    variable when set, else the value stored in the web interface, else the default."""
    settings = settings or get_settings()
    values = _agent_scans_overrides(_stored())
    ci_client, max_lines = (
        getattr(settings, key) if env_set(settings, key) else values.get(key, default)
        for key, default in (
            (AGENT_CI_CLIENT, settings.agent_ci_client_enabled),
            (SCAN_CODE_MAX_LINES, settings.scan_code_max_lines),
        )
    )
    return ci_client, max_lines


def set_agent_scans(
    values: dict[str, bool | int | None], actor: str, settings: Settings | None = None
) -> None:
    """Store the scans offered to the agents: ``ci_client_enabled`` and ``scan_code_max_lines``.
    None removes the stored value, a name left out is unchanged. A change is recorded in the
    audit log, in the same transaction; a repeated one is not.

    Raises:
        ValueError: If a name is unknown, a value is invalid or its variable is set; nothing is
            stored then.
    """
    settings = settings or get_settings()
    changes: dict[str, str | None] = {}
    for name, value in values.items():
        if name == "ci_client_enabled":
            key, variable = AGENT_CI_CLIENT, "SECREVIEW_AGENT_CI_CLIENT_ENABLED"
            valid = isinstance(value, bool)
        elif name == SCAN_CODE_MAX_LINES:
            key, variable = SCAN_CODE_MAX_LINES, "SECREVIEW_SCAN_CODE_MAX_LINES"
            valid = type(value) is int and 0 <= value <= MAX_SCAN_CODE_LINES
        else:
            raise ValueError(f"unknown setting of the agent scans: {name}")
        if value is not None:
            _check_not_env(settings, key, variable)
            if not valid:
                raise ValueError(f"{name} is not valid")
        changes[key] = None if value is None else str(value).lower()
    with session_scope() as session:
        rows = {key: session.get(AppSetting, key) for key in changes}
        if all((row.value if row else None) == changes[key] for key, row in rows.items()):
            return
        _apply(session, changes, actor)
        audit.record(
            session,
            audit.AuditAction.AGENT_SCANS_CHANGED,
            actor,
            "setting",
            "agent_scans",
            details=dict(values),
        )


def _describe_agent_scans(settings: Settings, stored: dict[str, str]) -> dict:
    """Describe the scans offered to the agents: stored values, variables, effective values."""
    values = _agent_scans_overrides(stored)
    ci_client, max_lines = agent_scans(settings)
    return {
        name: {
            "value": values.get(key),
            "env": getattr(settings, key),
            "env_set": env_set(settings, key),
            "effective": effective,
        }
        for name, key, effective in (
            ("ci_client_enabled", AGENT_CI_CLIENT, ci_client),
            ("scan_code_max_lines", SCAN_CODE_MAX_LINES, max_lines),
        )
    }


# ── OAuth login of the MCP clients ───────────────────────────────────────────


def mcp_oauth_resource() -> str | None:
    """URL of the MCP endpoint while the controller serves the OAuth login of the MCP clients,
    None otherwise. The MCP server reads it here (see server.OAuthDiscovery)."""
    with session_scope() as session:
        row = session.get(AppSetting, MCP_OAUTH_RESOURCE)
        return row.value if row is not None else None


def mcp_oauth_accepts(session: Session, resource: str | None) -> bool:
    """Whether the tokens of a grant issued for this resource (RFC 8707) are valid now: the
    OAuth login is on and the resource is the stored MCP endpoint or below it, so a grant issued
    for another URL of the endpoint needs a new login. While the login is off, the grants are
    kept but their tokens are refused."""
    row = session.get(AppSetting, MCP_OAUTH_RESOURCE)
    if row is None:
        return False
    return resource is None or check_resource_allowed(resource, row.value)


# Path of the resource the tokens of the ``ide`` scope are issued for (RFC 8707), below the
# controller URL: the routes of the editors (web_api.ide_routes)
IDE_RESOURCE_PATH = "/api/v1/ide"


def ide_resource_of(issuer: str | None) -> str | None:
    """Resource of the tokens of the ``ide`` scope for a controller URL (None when unknown)."""
    return None if issuer is None else issuer.rstrip("/") + IDE_RESOURCE_PATH


def ide_oauth_accepts(session: Session, resource: str | None) -> bool:
    """Whether the tokens of an ``ide`` grant issued for this resource are valid now: the OAuth
    login follows that of the MCP clients (on while MCP_OAUTH_RESOURCE is stored) and the
    resource is the ide resource of the stored controller URL or below it. While it is off, the
    grants are kept but their tokens are refused."""
    if resource is None or session.get(AppSetting, MCP_OAUTH_RESOURCE) is None:
        return False
    row = session.get(AppSetting, CONTROLLER_URL)
    target = ide_resource_of(row.value if row is not None else None)
    return target is not None and check_resource_allowed(resource, target)


def oauth_grant_accepts(session: Session, scope: str, resource: str | None) -> bool:
    """Whether the tokens of an OAuth grant of this scope and resource are valid now: an ``mcp``
    grant per mcp_oauth_accepts, an ``ide`` grant per ide_oauth_accepts."""
    if scope == "ide":
        return ide_oauth_accepts(session, resource)
    return scope == "mcp" and mcp_oauth_accepts(session, resource)


def _mcp_oauth_overrides(stored: dict[str, str]) -> dict[str, Any]:
    """Stored settings of the OAuth login, keyed by Settings field."""
    overrides: dict[str, Any] = {}
    if MCP_OAUTH_ENABLED in stored:
        overrides[MCP_OAUTH_ENABLED] = stored[MCP_OAUTH_ENABLED] == "true"
    if MCP_URL in stored:
        overrides[MCP_URL] = stored[MCP_URL]
    return overrides


def _oauth_resource_of(effective: Settings) -> str | None:
    """URL published for the MCP server (MCP_OAUTH_RESOURCE): the MCP endpoint while the login
    is on, None otherwise.

    Raises:
        ValueError: If the login is on without the URL of the MCP endpoint or of the controller,
            its issuer.
    """
    if not effective.mcp_oauth_enabled:
        return None
    if not effective.mcp_url:
        raise ValueError("the OAuth login of the MCP clients needs the URL of the MCP endpoint")
    if controller_url() is None:
        raise ValueError(
            "the OAuth login of the MCP clients needs the public URL of the controller: set "
            "SECREVIEW_PUBLIC_URL or the Controller server address in the settings"
        )
    return effective.mcp_url


def sync_mcp_oauth(settings: Settings | None = None) -> None:
    """Store the URL of the MCP endpoint while the OAuth login is on (SECREVIEW_MCP_OAUTH_ENABLED
    or the web interface), remove it otherwise (controller start): the MCP server follows the
    controller without a variable of its own.

    Raises:
        ValueError: If OAuth is enabled while the URL of the controller, its issuer, is unknown.
    """
    effective = effective_settings(settings)
    _write({MCP_OAUTH_RESOURCE: _oauth_resource_of(effective)}, ENV_ACTOR)


def set_mcp_oauth(
    values: dict[str, Any],
    actor: str,
    settings: Settings | None = None,
    check: Callable[[str, Settings], object] | None = None,
) -> bool:
    """Store the settings of the OAuth login of the MCP clients: ``enabled`` (bool) and
    ``mcp_url`` (URL of the MCP endpoint); None (or an empty URL) removes the stored value, the
    names left out are unchanged. The URL published for the MCP server follows, and the change is
    recorded in the audit log, in the same transaction. Turning the login off suspends the grants
    without revoking them: their access tokens are refused until it is turned on again (see
    oauth_server.revoke_all_grants to revoke them). ``check`` (the controller) is called with
    the issuer and the effective settings before a login turned on is stored.

    Return whether the login is on afterwards.

    Raises:
        ValueError: If a name is unknown, a value is invalid, its variable is set
            (SECREVIEW_MCP_OAUTH_ENABLED, SECREVIEW_MCP_URL), if the login would be on without
            the URL of the MCP endpoint or of the controller, or if ``check`` refuses the
            settings; nothing is stored then.
    """
    settings = settings or get_settings()
    changes: dict[str, str | None] = {}
    for name, value in values.items():
        if name == "enabled":
            if value is not None:
                _check_not_env(settings, MCP_OAUTH_ENABLED, "SECREVIEW_MCP_OAUTH_ENABLED")
                if not isinstance(value, bool):
                    raise ValueError("enabled must be true or false")
                value = "true" if value else "false"
            changes[MCP_OAUTH_ENABLED] = value
        elif name == "mcp_url":
            url = check_mcp_url(value) if value is not None else None
            if url is not None:
                _check_not_env(settings, MCP_URL, "SECREVIEW_MCP_URL")
            changes[MCP_URL] = url
        else:
            raise ValueError(f"unknown OAuth setting: {name}")
    if not changes:
        return effective_settings(settings).mcp_oauth_enabled
    stored = _stored()
    for key, value in changes.items():
        if value is None:
            stored.pop(key, None)
        else:
            stored[key] = value
    effective = settings.model_copy(update=_overrides(stored, settings))
    resource = _oauth_resource_of(effective)
    if resource is not None and check is not None:
        check(controller_url(), effective)  # type: ignore[arg-type]
    with session_scope() as session:
        _apply(session, changes | {MCP_OAUTH_RESOURCE: resource}, actor)
        audit.record(
            session,
            audit.AuditAction.MCP_OAUTH_CHANGED,
            actor,
            "setting",
            "mcp_oauth",
            details={key.removeprefix("mcp_oauth_"): value for key, value in changes.items()},
        )
    return effective.mcp_oauth_enabled


def describe_mcp_oauth(settings: Settings | None = None) -> dict:
    """Describe the settings of the OAuth login that the web interface may change: stored
    values, variables (and whether they are set) and effective values."""
    settings = settings or get_settings()
    raw = _stored()
    stored = _mcp_oauth_overrides(raw)
    effective = settings.model_copy(update=_overrides(raw, settings))
    return {
        name: {
            "value": stored.get(key),
            "env": getattr(settings, key),
            "env_set": env_set(settings, key),
            "effective": getattr(effective, key),
        }
        for name, key in (("enabled", MCP_OAUTH_ENABLED), ("mcp_url", MCP_URL))
    }


def personal_mcp_tokens() -> bool:
    """False while the controller offers no personal MCP token (SECREVIEW_PERSONAL_MCP_TOKENS or
    SECREVIEW_PERSONAL_TOKENS_ENABLED); the MCP server reads it here to advise the clients
    without a valid token."""
    with session_scope() as session:
        row = session.get(AppSetting, PERSONAL_MCP_TOKENS)
        return row is None or row.value != "false"


def personal_tokens_enabled(session: Session, settings: Settings | None = None) -> bool:
    """False while SECREVIEW_PERSONAL_TOKENS_ENABLED is false in this process or in the
    controller, which stores it (fail closed when the two processes disagree)."""
    settings = settings or get_settings()
    if not settings.personal_tokens_enabled:
        return False
    row = session.get(AppSetting, PERSONAL_TOKENS_ENABLED)
    return row is None or row.value != "false"


def sync_personal_mcp_tokens(settings: Settings | None = None) -> None:
    """Store SECREVIEW_PERSONAL_MCP_TOKENS=false and SECREVIEW_PERSONAL_TOKENS_ENABLED=false,
    remove them otherwise (controller start). No personal MCP token is offered when either one
    is false."""
    settings = settings or get_settings()
    offered = settings.personal_mcp_tokens and settings.personal_tokens_enabled
    _write(
        {
            PERSONAL_MCP_TOKENS: None if offered else "false",
            PERSONAL_TOKENS_ENABLED: None if settings.personal_tokens_enabled else "false",
        },
        ENV_ACTOR,
    )


# ── Proxy of the outgoing connections ────────────────────────────────────────


def _proxy_overrides(stored: dict[str, str]) -> dict[str, str]:
    """Stored proxy settings, keyed by Settings field."""
    return {key: stored[key] for key in (PROXY, NO_PROXY) if key in stored}


def _keep_password(url: str, previous: str | None) -> str:
    """Put back the stored password when ``url`` carries PASSWORD_MASK for the same proxy."""
    parts = urlsplit(url)
    if parts.password != PASSWORD_MASK:  # secreview:ignore PY-025 compared with the mask constant
        return url
    old = urlsplit(previous) if previous else None
    same_proxy = old is not None and (old.username, old.hostname, old.port) == (
        parts.username,
        parts.hostname,
        parts.port,
    )
    if not same_proxy or old.password is None:
        raise ValueError("enter the proxy password again")
    return previous  # type: ignore[return-value]


def set_proxy(
    values: dict[str, str | None], updated_by: str, settings: Settings | None = None
) -> None:
    """Store the proxy settings: ``url`` (``""``: direct connection) and ``no_proxy``; None
    removes the stored value, the names left out are unchanged. A URL sent back with the
    password masked (``***``) keeps the stored password.

    Raises:
        ValueError: If a name is unknown, a value is invalid, or its variable is set
            (HTTPS_PROXY / HTTP_PROXY, NO_PROXY); nothing is stored then.
    """
    settings = settings or get_settings()
    changes: dict[str, str | None] = {}
    for name, value in values.items():
        if name == "url":
            if value is not None:
                _check_not_env(settings, PROXY, "HTTPS_PROXY (or HTTP_PROXY)")
            if value is None or value.strip() == "":
                changes[PROXY] = None if value is None else ""
            else:
                url = check_proxy_url(value)
                changes[PROXY] = _keep_password(url, _stored().get(PROXY))
        elif name == NO_PROXY:
            if value is not None:
                _check_not_env(settings, NO_PROXY, "NO_PROXY")
            changes[NO_PROXY] = None if value is None else check_no_proxy(value)
        else:
            raise ValueError(f"unknown proxy setting: {name}")
    _write(changes, updated_by)


def _describe_proxy(settings: Settings, stored: dict[str, str], effective: Settings) -> dict:
    """Stored values, variables and effective proxy (passwords masked)."""
    url = describe_proxy(effective)
    if url is None:
        source = "none"
    else:
        source = "environment" if env_set(settings, PROXY) else "web"
    return {
        "url": {
            "value": masked_url(stored[PROXY]) if PROXY in stored else None,
            "env": masked_url(settings.proxy) if settings.proxy else None,
            "env_set": env_set(settings, PROXY),
        },
        "no_proxy": {
            "value": stored.get(NO_PROXY),
            "env": settings.no_proxy,
            "env_set": env_set(settings, NO_PROXY),
        },
        "effective": {
            "url": url,
            "no_proxy": effective.no_proxy if url is not None else None,
            "source": source,
        },
    }


# ── Ecosystems of the OSV download ──────────────────────────────────────────


def set_osv_ecosystems(
    values: list[str] | None, updated_by: str, settings: Settings | None = None
) -> None:
    """Store the ecosystems downloaded by the controller (applied at the next OSV update);
    None removes the stored value (SECREVIEW_OSV_ECOSYSTEMS, or its default, applies again).
    The change is recorded in the audit log, in the same transaction: removing an ecosystem
    stops the updates of its advisories.

    Raises:
        ValueError: If the list is empty, holds an unsupported ecosystem, or if
            SECREVIEW_OSV_ECOSYSTEMS is set.
    """
    settings = settings or get_settings()
    if values is None:
        _store_osv_ecosystems(None, updated_by, settings)
        return
    _check_not_env(settings, OSV_ECOSYSTEMS, "SECREVIEW_OSV_ECOSYSTEMS")
    canonical = []
    for name in values:
        ecosystem = advisories.canonical_ecosystem(name)
        if ecosystem is None:
            supported = sorted(advisories.SUPPORTED_ECOSYSTEMS.values())
            raise ValueError(f"unsupported ecosystem {name!r}; use {supported}")
        canonical.append(ecosystem)
    if not canonical:
        raise ValueError("choose at least one ecosystem")
    _store_osv_ecosystems(",".join(dict.fromkeys(canonical)), updated_by, settings)


def _store_osv_ecosystems(value: str | None, actor: str, settings: Settings) -> None:
    """Store the ecosystems (None removes them) and record the change in the audit log, with
    the effective ecosystems before and after it."""
    with session_scope() as session:
        row = session.get(AppSetting, OSV_ECOSYSTEMS)
        before = row.value if row is not None else settings.osv_ecosystems
        _apply(session, {OSV_ECOSYSTEMS: value}, actor)
        after = value if value is not None else settings.osv_ecosystems
        audit.record(
            session,
            audit.AuditAction.OSV_ECOSYSTEMS_CHANGED,
            actor,
            "setting",
            OSV_ECOSYSTEMS,
            details={"before": before.split(","), "after": after.split(",")},
        )


def set_osv_download(
    enabled: bool | None,
    interval_hours: int | None,
    actor: str,
    settings: Settings | None = None,
    exploit_data: bool | None = None,
) -> None:
    """Turn on or off the OSV download of the controller, set its interval (read by its
    updater within OSV_CHECK_SECONDS, see advisory_sync.AdvisoryUpdater) and choose whether each
    update downloads the exploitation data too (see deps.exploits); None leaves a value
    unchanged. The change is recorded in the audit log, in the same transaction: turning on an
    outgoing connection leaves a trace.

    Raises:
        ValueError: If the interval is out of bounds, if the download settings would be invalid
            once turned on, or if the variable of a given value is set
            (SECREVIEW_OSV_AUTO_UPDATE, SECREVIEW_OSV_UPDATE_INTERVAL_HOURS,
            SECREVIEW_EXPLOIT_DATA_ENABLED); nothing is stored then.
    """
    from .deps import advisory_sync  # controller only

    settings = settings or get_settings()
    changes: dict[str, str | None] = {}
    if enabled is not None:
        _check_not_env(settings, OSV_AUTO_UPDATE, "SECREVIEW_OSV_AUTO_UPDATE")
        changes[OSV_AUTO_UPDATE] = "true" if enabled else "false"
    if interval_hours is not None:
        _check_not_env(settings, OSV_UPDATE_INTERVAL, "SECREVIEW_OSV_UPDATE_INTERVAL_HOURS")
        if not MIN_OSV_INTERVAL_HOURS <= interval_hours <= MAX_OSV_INTERVAL_HOURS:
            raise ValueError(
                f"the interval must be between {MIN_OSV_INTERVAL_HOURS} and "
                f"{MAX_OSV_INTERVAL_HOURS} hours"
            )
        changes[OSV_UPDATE_INTERVAL] = str(interval_hours)
    if exploit_data is not None:
        _check_not_env(settings, EXPLOIT_DATA, "SECREVIEW_EXPLOIT_DATA_ENABLED")
        changes[EXPLOIT_DATA] = "true" if exploit_data else "false"
    if not changes:
        return
    stored = _stored() | {key: value for key, value in changes.items() if value is not None}
    candidate = settings.model_copy(update=_overrides(stored, settings))
    if candidate.osv_auto_update or candidate.exploit_data_enabled:
        # The variables of the URL, CA file and size are checked before anything is stored
        advisory_sync.validate_settings(candidate)
    with session_scope() as session:
        _apply(session, changes, actor)
        audit.record(
            session,
            audit.AuditAction.OSV_DOWNLOAD_CHANGED,
            actor,
            "setting",
            "osv_download",
            details={
                "enabled": candidate.osv_auto_update,
                "interval_hours": candidate.osv_update_interval_hours,
                "exploit_data": candidate.exploit_data_enabled,
            },
        )


# ── Effective settings ───────────────────────────────────────────────────────


def _overrides(stored: dict[str, str], settings: Settings) -> dict[str, Any]:
    """Every stored value (controller URL, OAuth login, proxy, OSV download, OIDC and syslog)
    whose variable is not set."""
    overrides = (
        _proxy_overrides(stored)
        | _oidc_overrides(stored)
        | _syslog_overrides(stored)
        | _mcp_oauth_overrides(stored)
    )
    for key in (CONTROLLER_URL, OSV_ECOSYSTEMS):
        if key in stored:
            overrides[key] = stored[key]
    for key in (OSV_AUTO_UPDATE, EXPLOIT_DATA):
        if key in stored:
            overrides[key] = stored[key] == "true"
    if stored.get(OSV_UPDATE_INTERVAL, "").isdigit():
        overrides[OSV_UPDATE_INTERVAL] = int(stored[OSV_UPDATE_INTERVAL])
    return {key: value for key, value in overrides.items() if not env_set(settings, key)}


def effective_settings(settings: Settings | None = None) -> Settings:
    """Return ``settings`` with the controller URL, proxy, OSV download, OIDC and syslog values
    stored in the web interface applied where their variable is not set (read by the controller
    at each OSV download, login, batch of audit events and export; the connections of the
    connectors are read by connectors.connections)."""
    settings = settings or get_settings()
    overrides = _overrides(_stored(), settings)
    effective = settings.model_copy(update=overrides) if overrides else settings
    if effective.mcp_oauth_enabled and not effective.mcp_url:
        # The OAuth login is suspended until the URL of the MCP endpoint is set
        effective = effective.model_copy(update={"mcp_oauth_enabled": False})
    return effective


# ── Single sign-on (OIDC) ────────────────────────────────────────────────────

# Settings of the OIDC login an administrator may change in the web interface, by short name
# (stored under the name of the Settings field, ``oidc_<name>``) and type. oidc_cafile (a file
# of the deployment) and the session settings stay variables only.
OIDC_FIELDS: dict[str, type] = {
    "enabled": bool,
    "issuer": str,
    "client_id": str,
    "client_secret": str,
    "redirect_uri": str,
    "scope": str,
    "roles_claim": str,
    "username_claim": str,
    "admin_groups": str,
    "auto_create_users": bool,
    "display_name": str,
}
OIDC_SECRET = "client_secret"
# Bound of a stored value (AppSetting.value)
MAX_OIDC_VALUE_CHARS = 500


def _oidc_key(name: str) -> str:
    """Key of an OIDC setting in the table, also the name of its Settings field."""
    return f"oidc_{name}"


def _oidc_overrides(stored: dict[str, str]) -> dict[str, Any]:
    """Typed values of the stored OIDC settings, keyed by Settings field."""
    overrides: dict[str, Any] = {}
    for name, kind in OIDC_FIELDS.items():
        key = _oidc_key(name)
        if key in stored:
            if kind is bool:
                overrides[key] = stored[key] == "true"
            elif name == OIDC_SECRET:
                overrides[key] = SecretStr(stored[key])
            else:
                overrides[key] = stored[key]
    return overrides


def _check_oidc_value(name: str, value: Any) -> str:
    """Return the stored form of one OIDC value, or raise ValueError."""
    if OIDC_FIELDS[name] is bool:
        if not isinstance(value, bool):
            raise ValueError(f"OIDC setting {name} must be true or false")
        return "true" if value else "false"
    if not isinstance(value, str):
        raise ValueError(f"OIDC setting {name} must be a string")
    text = value if name == OIDC_SECRET else value.strip()
    if len(text) > MAX_OIDC_VALUE_CHARS:
        raise ValueError(f"OIDC setting {name} too long (max {MAX_OIDC_VALUE_CHARS} chars)")
    if not text.isprintable():
        raise ValueError(f"OIDC setting {name} must not contain control characters")
    return text


def _oidc_changes(
    values: dict[str, Any], settings: Settings
) -> tuple[dict[str, str | None], Settings]:
    """Check ``values`` (see set_oidc); return the stored form of the changes and the effective
    settings they would give. Raise ValueError on an invalid value or a value whose variable is
    set."""
    changes: dict[str, str | None] = {}
    for name, value in values.items():
        if name == OIDC_SECRET and value == PASSWORD_MASK:
            continue
        if name not in OIDC_FIELDS:
            raise ValueError(f"unknown OIDC setting: {name}")
        key = _oidc_key(name)
        if value is not None:
            _check_not_env(settings, key, f"SECREVIEW_{key.upper()}")
        changes[key] = None if value is None else _check_oidc_value(name, value)
    stored = _stored()
    for key, value in changes.items():
        if value is None:
            stored.pop(key, None)
        else:
            stored[key] = value
    return changes, settings.model_copy(update=_overrides(stored, settings))


def _validate_oidc(effective: Settings) -> None:
    """Raise ValueError when ``effective`` cannot enable a login."""
    from .auth.oidc import validate_settings  # controller only, see the module docstring

    try:
        validate_settings(effective)
    except ValueError as exc:
        raise ValueError(f"invalid OIDC settings: {exc}") from None


def set_oidc(values: dict[str, Any], updated_by: str, settings: Settings | None = None) -> None:
    """Store OIDC settings: ``values`` maps short names to a value, or to None to remove the
    stored value; the names left out are unchanged. A client secret equal to PASSWORD_MASK
    (sent back as shown) keeps the stored one.

    Raises:
        ValueError: If a value is invalid, if its SECREVIEW_OIDC_* variable is set, or if the
            resulting settings enable an invalid login (nothing is stored then).
    """
    changes, effective = _oidc_changes(values, settings or get_settings())
    if effective.oidc_enabled:
        _validate_oidc(effective)
    _write(changes, updated_by)


def oidc_candidate(values: dict[str, Any], settings: Settings | None = None) -> Settings:
    """Return the effective settings ``values`` would give (see set_oidc), without storing
    them, to test the provider.

    Raises:
        ValueError: If a value is invalid or the settings cannot enable a login.
    """
    _, effective = _oidc_changes(values, settings or get_settings())
    _validate_oidc(effective)
    return effective


def _shown(name: str, value: Any) -> Any:
    """Value of an OIDC setting as returned by the API: a set client secret is masked."""
    if isinstance(value, SecretStr):
        value = value.get_secret_value()
    if name == OIDC_SECRET and value:
        return PASSWORD_MASK
    return value


def describe_oidc(settings: Settings | None = None) -> dict:
    """Describe each OIDC setting (stored value, variable, whether it is set, effective value),
    without secret."""
    from .auth.oidc import CALLBACK_PATH  # controller only, see the module docstring

    settings = settings or get_settings()
    raw = _stored()
    stored = _oidc_overrides(raw)
    effective = settings.model_copy(update=_overrides(raw, settings))
    fields = {
        name: {
            "value": _shown(name, stored[_oidc_key(name)]) if _oidc_key(name) in stored else None,
            "env": _shown(name, getattr(settings, _oidc_key(name))),
            "env_set": env_set(settings, _oidc_key(name)),
            "effective": _shown(name, getattr(effective, _oidc_key(name))),
        }
        for name in OIDC_FIELDS
    }
    return {
        "fields": fields,
        "cafile": settings.oidc_cafile,
        "callback_path": CALLBACK_PATH,
    }


# ── Syslog server of the audit log ───────────────────────────────────────────


def _syslog_overrides(stored: dict[str, str]) -> dict[str, Any]:
    """Stored syslog settings, keyed by Settings field."""
    return {key: stored[key] for key in (SYSLOG_ADDRESS, SYSLOG_FACILITY) if key in stored}


def set_audit_syslog(
    values: dict[str, str | None], actor: str, settings: Settings | None = None
) -> None:
    """Store the syslog settings of the audit log: ``address`` and ``facility``; None (or an
    empty address) removes the stored value, the names left out are unchanged.

    The change is recorded in the audit log, in the same transaction: stopping the forwarding
    leaves a trace. Only udp://, tcp:// and tls:// addresses may be set here; a Unix socket is a
    file of the deployment and stays a variable, as the CA file of tls://.

    Raises:
        ValueError: If a name is unknown, a value is invalid, or its variable is set
            (SECREVIEW_AUDIT_SYSLOG_ADDRESS, SECREVIEW_AUDIT_SYSLOG_FACILITY); nothing is stored
            then.
    """
    from .observability.audit_syslog import check_web_address, facility  # controller only

    settings = settings or get_settings()
    changes: dict[str, str | None] = {}
    for name, value in values.items():
        if name == "address":
            if value is None or value.strip() == "":
                changes[SYSLOG_ADDRESS] = None
            else:
                _check_not_env(settings, SYSLOG_ADDRESS, "SECREVIEW_AUDIT_SYSLOG_ADDRESS")
                changes[SYSLOG_ADDRESS] = check_web_address(value)
        elif name == "facility":
            if value is not None:
                _check_not_env(settings, SYSLOG_FACILITY, "SECREVIEW_AUDIT_SYSLOG_FACILITY")
                facility(value)
                value = value.strip().lower()
            changes[SYSLOG_FACILITY] = value
        else:
            raise ValueError(f"unknown syslog setting: {name}")
    if not changes:
        return
    with session_scope() as session:
        _apply(session, changes, actor)
        audit.record(
            session,
            audit.AuditAction.AUDIT_SYSLOG_CHANGED,
            actor,
            "setting",
            "audit_syslog",
            details={key.removeprefix("audit_syslog_"): value for key, value in changes.items()},
        )


def describe_audit_syslog(settings: Settings | None = None) -> dict:
    """Describe the syslog settings: stored values, variables (and whether they are set) and
    effective destination."""
    from .observability.audit_syslog import FACILITIES  # controller only

    settings = settings or get_settings()
    stored = _stored()
    effective = settings.model_copy(update=_overrides(stored, settings))
    if not effective.audit_syslog_address:
        source = "none"
    else:
        source = "environment" if env_set(settings, SYSLOG_ADDRESS) else "web"
    return {
        "address": {
            "value": stored.get(SYSLOG_ADDRESS),
            "env": settings.audit_syslog_address,
            "env_set": env_set(settings, SYSLOG_ADDRESS),
        },
        "facility": {
            "value": stored.get(SYSLOG_FACILITY),
            "env": settings.audit_syslog_facility,
            "env_set": env_set(settings, SYSLOG_FACILITY),
        },
        "effective": {
            "address": effective.audit_syslog_address,
            "facility": effective.audit_syslog_facility,
            "source": source,
        },
        "facilities": sorted(FACILITIES),
    }


# ── Description for the web interface ────────────────────────────────────────


def describe(settings: Settings | None = None) -> dict:
    """Describe the stored settings, the variables and the effective values (no password)."""
    settings = settings or get_settings()
    stored = _stored()
    effective = settings.model_copy(update=_overrides(stored, settings))
    return {
        "report_language": {
            "value": stored.get(REPORT_LANGUAGE),
            "env": settings.report_language,
            "env_set": env_set(settings, REPORT_LANGUAGE),
            "effective": report_language(settings),
        },
        "fix_min_severity": describe_fix_min_severity(settings, stored),
        "controller_url": {
            "value": stored.get(CONTROLLER_URL),
            "env": settings.controller_url,
            "env_set": env_set(settings, CONTROLLER_URL),
            "effective": effective.controller_url,
        },
        "mcp_scan_delegation": {
            "enabled": stored.get(MCP_SCAN_DELEGATION) == "true",
            "url": mcp_scan_controller_url(),
            "env_set": env_set(settings, SCANCODE_DELEGATED),
        },
        "agent_scans": _describe_agent_scans(settings, stored),
        "proxy": _describe_proxy(settings, stored, effective),
        "osv": {
            "download_enabled": effective.osv_auto_update,
            "update_interval_hours": effective.osv_update_interval_hours,
            "download": {
                "value": (stored[OSV_AUTO_UPDATE] == "true" if OSV_AUTO_UPDATE in stored else None),
                "env_set": env_set(settings, OSV_AUTO_UPDATE),
            },
            "interval": {
                "value": (
                    int(stored[OSV_UPDATE_INTERVAL])
                    if stored.get(OSV_UPDATE_INTERVAL, "").isdigit()
                    else None
                ),
                "env_set": env_set(settings, OSV_UPDATE_INTERVAL),
            },
            "exploit_data_enabled": effective.exploit_data_enabled,
            "exploit_data": {
                "value": stored[EXPLOIT_DATA] == "true" if EXPLOIT_DATA in stored else None,
                "env_set": env_set(settings, EXPLOIT_DATA),
            },
            "url": settings.osv_url,
            "ecosystems": {
                "value": stored[OSV_ECOSYSTEMS].split(",") if OSV_ECOSYSTEMS in stored else None,
                "env": settings.osv_ecosystems,
                "env_set": env_set(settings, OSV_ECOSYSTEMS),
                "effective": effective.osv_ecosystems,
                "supported": list(advisories.SUPPORTED_ECOSYSTEMS.values()),
            },
            "cafile": settings.osv_cafile,
            "max_download_mb": settings.osv_max_download_mb,
        },
    }
