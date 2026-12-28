"""Load test of the codebase scans: its figures must not hide a refused scan."""

import importlib.util
import sys
from argparse import Namespace
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts/load_test_scans.py"


def _load():
    spec = importlib.util.spec_from_file_location("load_test_scans", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # needed by its dataclass
    spec.loader.exec_module(module)
    return module


def test_a_busy_scan_is_retried_and_a_refused_one_counted_as_failed(monkeypatch):
    module = _load()
    waits = []
    monkeypatch.setattr(module.ci_client, "_sleep", waits.append)
    args = Namespace(busy_retries=1, queue_wait=0)

    def outcome(*answers):
        replies = iter(answers)
        return module.scan_once(
            lambda *_: next(replies), "http://localhost", "t", {"project": "x"}, args
        )

    busy, done = (503, "", b"", "7"), (200, "", b"{}", None)
    outcomes = [outcome(busy, done), outcome(busy, busy), outcome((500, "", b"", None))]
    assert waits == [7, 7]
    stage = module.summarize(3, outcomes, elapsed=36)
    assert (stage["succeeded"], stage["failed"], stage["busy_answers"]) == (1, 2, 3)
    assert stage["scans_per_hour"] == 100
    assert stage["errors"] == ["HTTP 500", "HTTP 503"]
