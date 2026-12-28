"""Queue of the codebase scans: order of the turns, lost clients, ownership of a place."""

import multiprocessing
import os
import uuid
from concurrent.futures import ProcessPoolExecutor
from datetime import timedelta

import pytest
from sqlalchemy import text
from sqlmodel import create_engine

from security_review.config import Settings, get_settings
from security_review.engines import scan_queue
from security_review.engines.opengrep import OpenGrepBusyError
from security_review.storage.database import set_engine, upgrade_db
from security_review.storage.models import utcnow

# Disposable PostgreSQL server whose user may create databases (postgres job of tests.yml)
POSTGRES_URL = os.environ.get("TEST_POSTGRES_URL")
REPLICAS = 4
SLOTS = 2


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


@pytest.fixture
def postgres_url(database):
    """A migrated PostgreSQL database of its own, dropped at the end of the test."""
    if not POSTGRES_URL:
        pytest.skip("TEST_POSTGRES_URL is not set")
    server = create_engine(POSTGRES_URL, isolation_level="AUTOCOMMIT")
    name = f"secreview_test_{uuid.uuid4().hex}"
    with server.connect() as connection:
        connection.execute(text(f"CREATE DATABASE {name}"))
    url = server.url.set(database=name)
    engine = create_engine(url)
    try:
        set_engine(engine)
        upgrade_db()
        yield url.render_as_string(hide_password=False)
    finally:
        set_engine(database)
        engine.dispose()
        with server.connect() as connection:
            connection.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
        server.dispose()


def _start_replica(url: str, ready) -> None:
    """Make this process a controller of the database ``url``, and wait for the other ones."""
    Settings.model_config["env_file"] = None
    settings = get_settings()
    settings.opengrep_enabled = True
    settings.opengrep_max_concurrent_scans = SLOTS
    set_engine(create_engine(url))
    ready.wait(60)


def _scan_in_turn(project: str) -> int:
    """Wait for a turn, asking without a pause, then scan: the slots held meanwhile."""
    place = None
    for _ in range(5000):
        answer = _ask(project, place)
        place = answer["place"]
        if answer["ready"]:
            with scan_queue.slot(place, f"token:{project}", project):
                held = scan_queue.counts()
                return held.get("turn", 0) + held.get("scanning", 0)
    raise AssertionError("The turn never came")


def test_replicas_on_postgresql_never_give_more_turns_than_slots(postgres_url):
    """The lock of the queue holds between processes, which SQLite cannot show."""
    context = multiprocessing.get_context("spawn")
    ready = context.Barrier(REPLICAS)
    with ProcessPoolExecutor(REPLICAS, context, _start_replica, (postgres_url, ready)) as pool:
        held = list(pool.map(_scan_in_turn, [f"project{n}" for n in range(60)], timeout=120))
    assert max(held) == SLOTS
    assert not any(scan_queue.counts().values())
