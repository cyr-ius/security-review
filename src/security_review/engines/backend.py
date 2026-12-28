"""Where the controller runs the rules and OpenGrep: in its own process, or on the scan engines.

Without SECREVIEW_SCAN_ENGINE_TOKEN (default) the controller scans itself (engines.local). With
it, the scan engines enroll with the controller, each one with its own URL, and the files go to
an active engine, the one with the most free OpenGrep slots first (engines.remote); an engine
busy or unreachable is replaced by the next one. When no engine scanned the files, the scan is
refused (``refuse``, default: 503 with Retry-After, the controller stays unloaded) or run here
(``local``): SECREVIEW_SCAN_ENGINE_FALLBACK, else the value set on the Activity page. Busy
engines are never replaced by a local scan: they are alive and ask the clients to come back
later.

A codebase scan of files, rules and settings already scanned recently is not run again
(engines.result_cache, SECREVIEW_SCAN_CACHE_TTL_SECONDS).
"""

import logging
from collections import Counter
from collections.abc import Sequence

from starlette.types import ASGIApp

from ..config import Settings, get_settings, secret_value
from ..storage import server_instances
from . import local, result_cache
from .local import Source

logger = logging.getLogger("security_review.engines")

# Outcomes of the scans sent to the engines by this process (secreview_scan_engine_requests_total)
ENGINE_OUTCOMES = ("scanned", "busy", "unavailable", "fallback", "refused")
ENGINE_REQUESTS: Counter[str] = Counter()
# Engines tried for one scan before giving up
MAX_ATTEMPTS = 3


def engine_routes(settings: Settings) -> dict[str, ASGIApp]:
    """Routes of the controller where the scan engines enroll and get their access tokens:
    none without SECREVIEW_SCAN_ENGINE_TOKEN (see engines.enrollment)."""
    token = secret_value(settings.scan_engine_token)
    if not token:
        return {}
    # Imported here: only the controller enrolls the engines
    from . import enrollment

    return enrollment.routes(token)


def scan(sources: Sequence[Source], fragment: bool = False) -> dict:
    """Scan ``sources`` here or on the scan engines (see the module docstring), or give the
    result of a recent scan of the same files, never for a ``fragment``.

    Returns:
        ``files`` (one entry per source, in the same order) and ``engines``, as local.scan.

    Raises:
        ValueError: If an engine refused the files.
        opengrep.OpenGrepError: If OpenGrep cannot run, is busy, or no engine scanned the files
            (remote.ScanEngineError, a busy error: 503 with Retry-After).
    """
    settings = get_settings()
    ttl = settings.scan_cache_ttl_seconds
    key = result_cache.scan_key(sources) if ttl and sources and not fragment else None
    if key is None:
        return _run(sources, fragment)[0]
    this_process = result_cache.local_executor(settings)
    cached = result_cache.CACHE.get(key, _executors(settings, this_process), ttl)
    if cached is not None:
        logger.info("Same %d file(s) as a recent scan: result reused", len(sources))
        return cached
    result, engine_id = _run(sources, fragment)
    if result_cache.storable(key, result, local=engine_id is None):
        result_cache.CACHE.put(key, engine_id or this_process, result, ttl)
    return result


def _executors(settings: Settings, this_process: str) -> list[str]:
    """Whose results may be reused: the active scan engines, or this process when it is the one
    that would scan (no engines, or none active and the ``local`` fallback)."""
    if not secret_value(settings.scan_engine_token):
        return [this_process]
    from .. import app_settings
    from ..auth import engine_clients

    if engines := engine_clients.active_engines(fragment=False):
        return [engine_id for engine_id, _ in engines]
    return [this_process] if app_settings.scan_engine_fallback(settings) == "local" else []


def _run(sources: Sequence[Source], fragment: bool) -> tuple[dict, str | None]:
    """Scan ``sources`` here or on the scan engines.

    Returns:
        The result (see scan) and the id of the engine that scanned (None: this process).

    Raises:
        ValueError: If an engine refused the files.
        opengrep.OpenGrepError: If OpenGrep cannot run, is busy, or no engine scanned the files
            (remote.ScanEngineError, a busy error: 503 with Retry-After).
    """
    settings = get_settings()
    token = secret_value(settings.scan_engine_token)
    if not token:
        return _local_scan(sources, fragment), None
    # Imported here: only the controller sends scans to the engines
    from ..auth import engine_clients
    from . import remote

    busy = False
    for engine_id, url in engine_clients.active_engines(fragment)[:MAX_ATTEMPTS]:
        try:
            result = remote.scan(
                url,
                token,
                sources,
                fragment,
                settings.scan_engine_timeout_seconds,
                settings.max_scan_request_mb * 1024 * 1024,
            )
        except ValueError:
            ENGINE_REQUESTS["refused"] += 1
            raise
        except remote.ScanEngineBusyError:
            busy = True
            continue
        except remote.ScanEngineUnavailableError:
            logger.warning("Scan engine %s did not scan the files: trying the next one", engine_id)
            continue
        ENGINE_REQUESTS["scanned"] += 1
        return result, engine_id
    if busy:
        ENGINE_REQUESTS["busy"] += 1
        raise remote.ScanEngineBusyError("The scan engines are busy with other scans; retry later")
    # Imported here: app_settings is shared by both processes, only the controller gets here
    from .. import app_settings

    if app_settings.scan_engine_fallback(settings) != "local":
        ENGINE_REQUESTS["unavailable"] += 1
        raise remote.ScanEngineUnavailableError(remote.UNAVAILABLE)
    ENGINE_REQUESTS["fallback"] += 1
    logger.warning("No scan engine scanned the files: scanning on the controller")
    return _local_scan(sources, fragment), None


def _local_scan(sources: Sequence[Source], fragment: bool) -> dict:
    """Scan ``sources`` in this process, OpenGrep with a copy of the rules of the database,
    counted in the heartbeat of this process (the activity diagram)."""
    with server_instances.scanning("fragment" if fragment else "codebase", len(sources)):
        return _scan_here(sources, fragment)


def _scan_here(sources: Sequence[Source], fragment: bool) -> dict:
    """Scan ``sources`` in this process (see _local_scan)."""
    settings = get_settings()
    if not settings.opengrep_enabled or (
        fragment and not settings.opengrep_max_concurrent_fragment_scans
    ):
        return local.scan(sources, fragment)
    # Imported here: the copy of the OpenGrep rules is written by the controller only
    from ..rules import opengrep_rule_store

    with opengrep_rule_store.local_snapshot() as rules_dir:
        return local.scan(sources, fragment, rules_dir)
