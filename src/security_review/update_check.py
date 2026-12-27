"""Search for a newer release on GitHub, shown on the About page of the controller (optional).

Disabled by default (SECREVIEW_UPDATE_CHECK_ENABLED): it is an outgoing connection of the
controller, made only when a user opens the About page or an administrator the web interface, at
most once per CACHE_SECONDS per process. It requests the latest release of the GitHub repository
and, when it is newer, the published security advisories, over HTTPS only (redirects to
another scheme refused), through the proxy of the controller (see proxy), with a timeout and a
bounded answer. The MCP server never calls it.

A critical or high advisory that affects the running version and not the latest release is a
``security_update``: the web interface shows a banner to the administrators.

Only the tag and the URL of the release, and the id and severity of the advisories, are kept:
nothing from the answers is logged.
"""

import json
import logging
import re
import ssl
import threading
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from . import __version__
from .auth.oidc import _HttpsRedirectOnly
from .config import Settings
from .deps.versions import compare_versions
from .proxy import masked_url, proxy_handler

logger = logging.getLogger("security_review.update_check")

GITHUB_REPOSITORY = "sec-review/security-review"
LATEST_RELEASE_URL = f"https://api.github.com/repos/{GITHUB_REPOSITORY}/releases/latest"
RELEASES_PAGE = f"https://github.com/{GITHUB_REPOSITORY}/releases/"
HTTP_TIMEOUT = 10
MAX_RESPONSE_BYTES = 512 * 1024
# The most recent advisories; each one holds its whole description
ADVISORIES_URL = (
    f"https://api.github.com/repos/{GITHUB_REPOSITORY}/security-advisories"
    "?state=published&sort=published&direction=desc&per_page=30"
)
ADVISORIES_PAGE = f"https://github.com/{GITHUB_REPOSITORY}/security/advisories"
MAX_ADVISORIES_BYTES = 4 * 1024 * 1024
# Severities that need a quick update, the worst first
URGENT_SEVERITIES = ("critical", "high")
# Published by the same repository, but not what the controller runs
_CLIENT_PACKAGE = "security-review-ci"
# A successful answer is kept 6 hours, a failure 15 minutes
CACHE_SECONDS = 6 * 3600
FAILURE_CACHE_SECONDS = 15 * 60
# Tag of a release: vX.Y.Z, possibly with a pre-release suffix
_TAG = re.compile(r"v?(\d{1,4}\.\d{1,4}\.\d{1,4}(?:[-.+][0-9A-Za-z.-]{1,40})?)")
_GHSA_ID = re.compile(r"GHSA(?:-[0-9a-z]{4}){3}")
# One bound of a vulnerable range: ">= 1.0.0, <= 15.5.0"
_RANGE_BOUND = re.compile(r"(<=|>=|<|>|=)\s*v?(\d[0-9A-Za-z.+-]{0,60})")

_lock = threading.Lock()
_cache: dict[str, Any] | None = None
_cache_until = 0.0


class UpdateCheckError(Exception):
    """The latest release could not be read: ``code`` is shown, the message only logged."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _opener(settings: Settings) -> urllib.request.OpenerDirector:
    """HTTPS opener with the proxy of the controller."""
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
        _HttpsRedirectOnly(),
    ]
    if (handler := proxy_handler(settings)) is not None:
        handlers.append(handler)
    return urllib.request.build_opener(*handlers)


def _get_json(settings: Settings, url: str, max_bytes: int) -> Any:
    """Return the JSON document of a GitHub API URL, or raise UpdateCheckError."""
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": f"secreview/{__version__}",
        },
    )
    try:
        with _opener(settings).open(request, timeout=HTTP_TIMEOUT) as response:
            raw = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise UpdateCheckError("unreachable", f"GitHub answered HTTP {exc.code}") from None
    except (urllib.error.URLError, OSError) as exc:
        message = str(exc)
        if settings.proxy:
            # The error may name the proxy: never show its credentials
            message = message.replace(settings.proxy, masked_url(settings.proxy))
        raise UpdateCheckError("unreachable", f"GitHub unreachable: {message}") from None
    if len(raw) > max_bytes:
        raise UpdateCheckError("invalid", "GitHub answer too large")
    try:
        return json.loads(raw)
    except ValueError, RecursionError:
        raise UpdateCheckError("invalid", "GitHub sent invalid JSON") from None


def fetch_latest(settings: Settings) -> tuple[str, str]:
    """Return the version and the page URL of the latest release.

    Raises:
        UpdateCheckError: If GitHub cannot be reached or sends an unexpected answer.
    """
    document = _get_json(settings, LATEST_RELEASE_URL, MAX_RESPONSE_BYTES)
    tag = document.get("tag_name") if isinstance(document, dict) else None
    match = _TAG.fullmatch(tag) if isinstance(tag, str) else None
    if match is None:
        raise UpdateCheckError("invalid", "GitHub sent no release tag")
    version = match.group(1)
    page = document.get("html_url")
    # Only a link to the releases of this repository is passed on to the browser
    if not (isinstance(page, str) and page.startswith(RELEASES_PAGE) and urlsplit(page).netloc):
        page = f"{RELEASES_PAGE}tag/{tag}"
    return version, page


def _in_range(version: str, expression: object) -> bool:
    """Tell whether a version is in a vulnerable range (every bound must hold).

    A range that cannot be read matches nothing: the banner never relies on a guess.
    """
    if not isinstance(expression, str):
        return False
    bounds = [_RANGE_BOUND.fullmatch(part.strip()) for part in expression.split(",")]
    if None in bounds:
        logger.warning("A security advisory has a version range that cannot be read")
        return False
    holds = {
        "<": lambda order: order < 0,
        "<=": lambda order: order <= 0,
        ">": lambda order: order > 0,
        ">=": lambda order: order >= 0,
        "=": lambda order: order == 0,
    }
    return all(holds[b.group(1)](compare_versions(version, b.group(2))) for b in bounds if b)


def _affects(advisory: dict[str, Any], version: str) -> bool:
    """Tell whether an advisory affects a version of the server."""
    entries = advisory.get("vulnerabilities")
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict):
            continue
        package = entry.get("package")
        if isinstance(package, dict) and package.get("name") == _CLIENT_PACKAGE:
            continue
        if _in_range(version, entry.get("vulnerable_version_range")):
            return True
    return False


def fetch_security_update(settings: Settings, latest: str) -> dict[str, str] | None:
    """Return the worst severity and the link of the urgent advisories ``latest`` fixes.

    None when no published advisory of an urgent severity affects the running version, or when
    the latest release is affected too (updating would not help).

    Raises:
        UpdateCheckError: If GitHub cannot be reached or sends an unexpected answer.
    """
    document = _get_json(settings, ADVISORIES_URL, MAX_ADVISORIES_BYTES)
    if not isinstance(document, list):
        raise UpdateCheckError("invalid", "GitHub sent no list of advisories")
    found: list[tuple[str, str]] = []
    for advisory in document:
        if not isinstance(advisory, dict) or advisory.get("withdrawn_at"):
            continue
        severity, ghsa_id = advisory.get("severity"), advisory.get("ghsa_id")
        if (
            severity in URGENT_SEVERITIES
            and isinstance(ghsa_id, str)
            and _GHSA_ID.fullmatch(ghsa_id)
            and _affects(advisory, __version__)
            and not _affects(advisory, latest)
        ):
            found.append((severity, ghsa_id))
    if not found:
        return None
    return {
        "severity": min((severity for severity, _ in found), key=URGENT_SEVERITIES.index),
        # Built here: no link of the answer is passed on to the browser
        "advisory_url": f"{ADVISORIES_PAGE}/{found[0][1]}" if len(found) == 1 else ADVISORIES_PAGE,
    }


def check(settings: Settings, now: float | None = None) -> dict[str, Any]:
    """Describe the latest release against the running version, cached per process.

    ``latest`` and ``release_url`` are None while disabled or when GitHub cannot be reached
    (``error`` is then ``unreachable`` or ``invalid``; the detail is only logged).
    ``security_update`` is set when the latest release fixes an urgent vulnerability of the
    running version; advisories that cannot be read only leave it to None, and are asked again
    after FAILURE_CACHE_SECONDS.
    """
    global _cache, _cache_until
    result: dict[str, Any] = {
        "enabled": settings.update_check_enabled,
        "current": __version__,
        "latest": None,
        "update_available": False,
        "release_url": None,
        "security_update": None,
        "checked_at": None,
        "error": None,
    }
    if not settings.update_check_enabled:
        return result
    moment = time.monotonic() if now is None else now
    with _lock:
        if _cache is not None and moment < _cache_until:
            return result | _cache
        try:
            latest, page = fetch_latest(settings)
            found: dict[str, Any] = {
                "latest": latest,
                "update_available": compare_versions(latest, __version__) > 0,
                "release_url": page,
                "error": None,
            }
            ttl = CACHE_SECONDS
            if found["update_available"]:
                try:
                    found["security_update"] = fetch_security_update(settings, latest)
                except UpdateCheckError as exc:
                    logger.warning("Search for the security advisories failed: %s", exc)
                    ttl = FAILURE_CACHE_SECONDS
        except UpdateCheckError as exc:
            logger.warning("Search for a new version failed: %s", exc)
            found = {"error": exc.code}
            ttl = FAILURE_CACHE_SECONDS
        found["checked_at"] = datetime.now(UTC).isoformat()
        _cache, _cache_until = found, moment + ttl
        return result | found


def clear_cache() -> None:
    """Forget the last answer (tests, change of settings)."""
    global _cache, _cache_until
    with _lock:
        _cache, _cache_until = None, 0.0
