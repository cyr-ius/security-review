"""Results of the latest codebase scans, kept in the memory of the controller process.

A pipeline often scans files that did not change since the last scan (commit of documentation,
pipeline started again, merge): the rules and OpenGrep would give the same matches. The result is
kept under a SHA-256 of everything it depends on (see ScanKey) and of what ran the scan (its
*executor*):

- a scan engine is named by its client id: an engine enrolls again at each start, so that an id
  stands for one process, with one version of OpenGrep and one set of settings. The results of an
  engine are used while it is active, and never after it restarted;
- the controller by its SECREVIEW_OPENGREP_* settings and its OpenGrep executable.

No content of a file is kept, only the matches (secrets already masked in their excerpts), as JSON:
each use gets a copy of its own. The number, the size and the lifetime of the results are bounded.
An incomplete scan, or one whose rules are not those of the key, is never kept (see storable).
"""

import hashlib
import json
import shutil
import threading
import time
from collections import OrderedDict
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .. import __version__
from ..config import Settings
from ..rules import opengrep_rule_store, registry
from .local import Source
from .protocol import active_rule_set, manifest_digest

# Bounds of the cache, in this process: results, bytes of one result and of all of them
MAX_RESULTS = 256
MAX_RESULT_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024


@dataclass(frozen=True)
class ScanKey:
    """What the result of a scan depends on, whatever runs it."""

    # SHA-256 of the version, the rules and the files (paths, languages, contents)
    digest: str
    rules: registry.Snapshot
    rules_digest: str
    opengrep_rules_digest: str


def _add(digest, value: str) -> None:  # noqa: ANN001
    """Add a text to ``digest`` with its length, so that two lists of texts never collide."""
    data = value.encode("utf-8", errors="surrogatepass")
    digest.update(len(data).to_bytes(8, "big"))
    digest.update(data)


def scan_key(sources: Sequence[Source]) -> ScanKey | None:
    """The key of a codebase scan of ``sources`` with the current rules; None when the rules
    cannot be described (the scan is then not cached)."""
    rules = registry.snapshot()
    try:
        rules_digest = manifest_digest(active_rule_set(rules.rules)["rules"])
    except ValueError:
        return None
    opengrep_rules_digest = manifest_digest(opengrep_rule_store.manifest())
    digest = hashlib.sha256()
    for value in (__version__, rules_digest, opengrep_rules_digest):
        _add(digest, value)
    for source in sources:
        for value in (source.path, source.language, source.content):
            _add(digest, value)
    return ScanKey(digest.hexdigest(), rules, rules_digest, opengrep_rules_digest)


def local_executor(settings: Settings) -> str:
    """This process as an executor: its OpenGrep settings, and its OpenGrep executable by path,
    size and date (a new version replaces the file)."""
    names = {name for name in Settings.model_fields if name.startswith("opengrep_")}
    profile = settings.model_dump(mode="json", include=names)
    binary = shutil.which(settings.opengrep_binary) if settings.opengrep_enabled else None
    if binary:
        try:
            stat = Path(binary).stat()
        except OSError:
            pass
        else:
            profile["binary"] = [binary, stat.st_size, stat.st_mtime_ns]
    return "local:" + hashlib.sha256(json.dumps(profile, sort_keys=True).encode()).hexdigest()


def storable(key: ScanKey, result: dict, local: bool) -> bool:
    """True when ``result`` is complete and was found with the rules of ``key``.

    The rules may change during a scan, and an engine that cannot reach the controller keeps its
    previous ones: an engine tells which rules it used (one of an older version tells nothing, so
    that its results are never kept).
    """
    if not result.get("complete"):
        return False
    if local:
        if registry.snapshot() is not key.rules:
            return False
    elif result.get("rules_digest") != key.rules_digest:
        return False
    return (
        "opengrep" not in result["engines"]
        or result.get("opengrep_rules_digest") == key.opengrep_rules_digest
    )


class ResultCache:
    """The latest results, the least recently used dropped first."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # (digest, executor) → (time of the scan, result as JSON)
        self._results: OrderedDict[tuple[str, str], tuple[float, bytes]] = OrderedDict()
        self._bytes = 0

    def get(self, key: ScanKey, executors: Sequence[str], ttl: int) -> dict | None:
        """A copy of the result of ``key`` found by one of ``executors`` in the last ``ttl``
        seconds."""
        with self._lock:
            self._expire(ttl)
            for executor in executors:
                entry = self._results.get((key.digest, executor))
                if entry is not None:
                    self._results.move_to_end((key.digest, executor))
                    break
            else:
                return None
        return json.loads(entry[1])

    def put(self, key: ScanKey, executor: str, result: dict, ttl: int) -> None:
        """Keep a copy of ``result``, unless it is too large."""
        data = json.dumps(result).encode()
        if len(data) > MAX_RESULT_BYTES:
            return
        with self._lock:
            self._expire(ttl)
            self._drop((key.digest, executor))
            self._results[key.digest, executor] = (time.monotonic(), data)
            self._bytes += len(data)
            while len(self._results) > MAX_RESULTS or self._bytes > MAX_TOTAL_BYTES:
                self._drop(next(iter(self._results)))

    def clear(self) -> None:
        """Forget every result."""
        with self._lock:
            self._results.clear()
            self._bytes = 0

    def _expire(self, ttl: int) -> None:
        """Drop the results older than ``ttl`` seconds (the lock is held)."""
        limit = time.monotonic() - ttl
        for name in [name for name, (at, _) in self._results.items() if at <= limit]:
            self._drop(name)

    def _drop(self, name: tuple[str, str]) -> None:
        """Drop one result, if it is there (the lock is held)."""
        entry = self._results.pop(name, None)
        if entry is not None:
            self._bytes -= len(entry[1])


CACHE = ResultCache()
