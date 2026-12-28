"""Queue of the codebase scans: order of the turns, lost clients, ownership of a place."""

from datetime import timedelta

import pytest

from security_review.config import get_settings
from security_review.engines import scan_queue
from security_review.engines.opengrep import OpenGrepBusyError
from security_review.storage.models import utcnow


@pytest.fixture
def clock(monkeypatch):
    """One slot on this controller, and a clock moved by the test."""
    monkeypatch.setattr(get_settings(), "opengrep_enabled", True)
    now = [utcnow()]
    monkeypatch.setattr(scan_queue, "utcnow", lambda: now[0])

    def advance(seconds: float) -> None:
        now[0] += timedelta(seconds=seconds)

    return advance


def _ask(project: str, place: str | None = None) -> dict:
    return scan_queue.ask(place, f"token:{project}", project)


def test_a_project_with_many_scans_does_not_delay_the_others(clock):
    first = _ask("big")
    assert first["ready"]
    waiting = {}
    for name in ("big1", "big2", "small1"):
        clock(0.1)
        waiting[name] = _ask(name[:-1])["place"]

    order = []
    held = (first["place"], "big")
    while waiting:
        with scan_queue.slot(held[0], f"token:{held[1]}", held[1]):
            # A slot frees only when the scan ends, and nobody overtakes the queue
            asked = {name: _ask(name[:-1], place) for name, place in waiting.items()}
            assert not any(answer["ready"] for answer in asked.values())
            with pytest.raises(OpenGrepBusyError):
                scan_queue.slot(None, "token:late", "late").__enter__()
        ready = [name for name, place in waiting.items() if _ask(name[:-1], place)["ready"]]
        assert len(ready) == 1
        order += ready
        held = (waiting.pop(ready[0]), ready[0][:-1])
    assert order == ["big1", "small1", "big2"]


def test_a_lost_client_gives_its_turn_to_the_next_one(clock):
    lost = _ask("lost")
    clock(1)
    waiting = _ask("next")
    assert (lost["ready"], waiting["ready"]) == (True, False)
    for _ in range(12):
        clock(scan_queue.ALIVE.total_seconds() / 2)
        answer = _ask("next", waiting["place"])
        assert answer["place"] == waiting["place"]
    assert answer["ready"]


def test_a_place_only_works_for_the_token_and_project_that_took_it(clock):
    place = _ask("shop")["place"]
    for holder, project in (("token:other", "shop"), ("token:shop", "other")):
        assert scan_queue.ask(place, holder, project)["place"] != place
        with pytest.raises(OpenGrepBusyError):
            scan_queue.slot(place, holder, project).__enter__()
    with scan_queue.slot(place, "token:shop", "shop"):
        pass
