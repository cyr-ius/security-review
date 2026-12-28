"""Cache of the codebase scans (engines/result_cache.py), through engines.backend."""

import json
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from security_review import __version__
from security_review.auth import engine_clients
from security_review.config import get_settings
from security_review.engines import backend, local, opengrep, remote, result_cache
from security_review.engines.local import Source
from security_review.engines.protocol import EngineHeartbeat, EngineResponse
from security_review.rules import opengrep_rule_store, registry

SECRET = "Sup3rSecret99"
SOURCES = [
    Source("app.py", "python", "eval(x)\nMARKER = 1\n"),
    Source("settings.properties", "config", f'password = "{SECRET}"\n'),
]


@pytest.fixture
def scans(monkeypatch):
    """Run OpenGrep as a fake whose scans are counted, ``complete`` or not."""
    state = SimpleNamespace(count=0, complete=True, during=lambda: None)

    def scan_files(files, fragment=False, rules_dir=None):
        state.count += 1
        state.during()
        found = opengrep.ScanMatches()
        found.complete = state.complete
        return found

    monkeypatch.setattr(get_settings(), "opengrep_enabled", True)
    monkeypatch.setattr(opengrep_rule_store, "validate_rule", lambda rule_id, content: "ok")
    monkeypatch.setattr(opengrep, "scan_files", scan_files)
    return state


def _save_rule(pattern: str, create: bool = False) -> None:
    rule = f"rules:\n  - id: acme.demo\n    pattern: {pattern}\n"
    opengrep_rule_store.save_rule("acme.demo", rule, create=create)


def test_identical_files_are_scanned_once_and_each_use_gets_its_own_copy(scans):
    first = backend.scan(SOURCES)
    expected = json.loads(json.dumps(first))
    assert first["files"][0]["matches"]
    # The callers add to the matches they receive
    first["files"][0]["matches"].clear()
    second = backend.scan(SOURCES)
    assert second == expected and scans.count == 1
    second["files"].clear()
    assert backend.scan(SOURCES) == expected and scans.count == 1

    # Matches only: neither the files nor an unmasked secret
    kept = b"".join(data for _, data in result_cache.CACHE._results.values())
    assert SECRET.encode() not in kept and b"MARKER" not in kept

    # A fragment of scan_code is never cached
    for _ in range(2):
        backend.scan(SOURCES[:1], fragment=True)
    assert scans.count == 3


def test_whatever_changes_the_matches_scans_again(scans, monkeypatch, import_pack):
    def scanned_again(sources=SOURCES) -> bool:
        before = scans.count
        backend.scan(sources)
        return scans.count > before

    assert scanned_again() and not scanned_again()
    app, other = SOURCES
    assert scanned_again([Source("lib.py", app.language, app.content), other])
    assert scanned_again([Source(app.path, "typescript", app.content), other])
    assert scanned_again([Source(app.path, app.language, app.content + " "), other])
    _save_rule("eval($X)", create=True)
    assert scanned_again()
    _save_rule("exec($X)")
    assert scanned_again()
    import_pack(
        '[[rules]]\nid = "ACME-900"\ntitle = "t"\nseverity = "low"\nlanguages = ["python"]\n'
        'pattern = "zzz"\nadvice = "a"\n'
    )
    assert scanned_again()
    monkeypatch.setattr(get_settings(), "opengrep_interfile_depth", 7)
    assert scanned_again()
    monkeypatch.setattr(result_cache, "__version__", __version__ + ".1")
    assert scanned_again() and not scanned_again()
    monkeypatch.setattr(get_settings(), "scan_cache_ttl_seconds", 0)
    assert scanned_again()


def test_an_incomplete_or_failed_scan_or_one_whose_rules_changed_is_not_kept(scans):
    scans.complete = False
    backend.scan(SOURCES)
    backend.scan(SOURCES)
    assert scans.count == 2

    def fail():
        raise opengrep.OpenGrepError("failed")

    scans.complete, scans.during = True, fail
    with pytest.raises(opengrep.OpenGrepError):
        backend.scan(SOURCES)
    # The rules are read again from the database during the scan
    scans.during = registry.reload
    backend.scan(SOURCES)
    scans.during = lambda: None
    backend.scan(SOURCES)
    assert scans.count == 5
    backend.scan(SOURCES)
    assert scans.count == 5


def test_the_cache_is_bounded_in_number_size_and_time(monkeypatch):
    now = 1000.0
    monkeypatch.setattr(result_cache.time, "monotonic", lambda: now)
    monkeypatch.setattr(result_cache, "MAX_RESULTS", 2)
    cache = result_cache.ResultCache()
    keys = [result_cache.ScanKey(str(n), registry.snapshot(), "", "") for n in range(3)]

    def kept() -> list[bool]:
        return [(key.digest, "e") in cache._results for key in keys]

    cache.put(keys[0], "e", {"n": 0}, 60)
    cache.put(keys[1], "e", {"n": 1}, 60)
    assert cache.get(keys[0], ["e"], 60) == {"n": 0}
    cache.put(keys[2], "e", {"n": 2}, 60)
    assert kept() == [True, False, True]  # the least recently used is dropped

    monkeypatch.setattr(result_cache, "MAX_TOTAL_BYTES", 20)
    cache.put(keys[1], "e", {"n": "x" * 8}, 60)
    assert kept() == [False, True, False]
    monkeypatch.setattr(result_cache, "MAX_RESULT_BYTES", 10)
    cache.put(keys[0], "e", {"n": "x" * 8}, 60)
    assert kept() == [False, True, False]

    now += 60  # reading a result does not extend its life
    assert cache.get(keys[1], ["e"], 60) is None and cache._bytes == 0


def test_the_result_of_an_engine_is_reused_while_it_is_active_with_the_same_rules(
    scans, monkeypatch
):
    """The id of an engine stands for its OpenGrep version and its settings: it changes at each
    start. An older engine, or one that kept its previous rules, gives nothing to keep."""
    monkeypatch.setattr(get_settings(), "scan_engine_token", SecretStr("t" * 32))
    answer: dict = {}

    def scan(url, token, sources, *args):
        with opengrep_rule_store.local_snapshot() as rules_dir:
            result = local.scan(sources, False, rules_dir)
        result["rules_digest"] = result_cache.scan_key(sources).rules_digest
        return EngineResponse.model_validate(result | answer).model_dump(mode="json")

    monkeypatch.setattr(remote, "scan", scan)

    def enroll() -> str:
        engine_id = engine_clients.enroll("engine", "1.0.0", "http://10.0.0.5:8000")["client_id"]
        beat = EngineHeartbeat(free_codebase_slots=1, free_fragment_slots=1)
        engine_clients.heartbeat(engine_id, beat)
        return engine_id

    engine_id = enroll()
    not_kept = ({"complete": False}, {"rules_digest": None}, {"opengrep_rules_digest": "0" * 64})
    for count, fields in enumerate(not_kept, start=1):
        answer = fields
        backend.scan(SOURCES)
        assert scans.count == count
    answer = {}
    backend.scan(SOURCES)
    backend.scan(SOURCES)
    assert scans.count == 4

    engine_clients.leave(engine_id)
    with pytest.raises(remote.ScanEngineUnavailableError):
        backend.scan(SOURCES)
    enroll()
    backend.scan(SOURCES)
    assert scans.count == 5
