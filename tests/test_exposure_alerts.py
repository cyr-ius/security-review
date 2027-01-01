"""Tests for the critical vulnerabilities revealed by an update of the advisory database."""

import json

import pytest
from sqlmodel import select
from test_advisories import osv
from test_exposure import scan

from security_review import cli
from security_review.deps import exposure_alerts
from security_review.storage.database import session_scope
from security_review.storage.models import VulnerabilityAlert


@pytest.fixture
def update(tmp_path):
    """Import advisories as the administrator does, from a file."""

    def _update(*records) -> None:
        path = tmp_path / "osv.json"
        path.write_text(json.dumps(records), encoding="utf-8")
        assert cli.advisories_command(["import", str(path)]) == 0

    return _update


def alerts() -> list[tuple[str, str]]:
    with session_scope() as session:
        rows = session.exec(select(VulnerabilityAlert).order_by(VulnerabilityAlert.project)).all()
        return [(row.project, row.advisory_id) for row in rows]


def critical(advisory_id, **fields):
    return osv(advisory_id, severity="CRITICAL", fixed="2.20.0", **fields)


def test_only_what_an_update_reveals_is_announced_once(update):
    scan("shop", "requests==2.19.0\n")
    scan("safe", "requests==2.31.0\n")
    # The first import of the database is the reference
    update(critical("GHSA-1", aliases=["CVE-1"]), osv("GHSA-2", severity="HIGH", fixed="2.20.0"))
    assert alerts() == []
    # A project scanned since, already vulnerable: not revealed by the next update
    scan("late", "requests==2.19.0\n")
    update(osv("GHSA-3", severity="HIGH", fixed="2.20.0"))
    assert alerts() == []
    # The same issue under another id is not new, whatever its severity was there
    update(critical("CVE-1"))
    assert alerts() == []

    # A new advisory, and one whose severity became critical
    update(critical("GHSA-4"), critical("GHSA-2"))
    both = [("late", "GHSA-2"), ("late", "GHSA-4"), ("shop", "GHSA-2"), ("shop", "GHSA-4")]
    assert sorted(alerts()) == both
    update(critical("GHSA-4"))
    assert sorted(alerts()) == both

    # Settled: one project upgraded, one advisory no longer critical
    scan("shop", "requests==2.31.0\n")
    update(osv("GHSA-2", severity="HIGH", fixed="2.20.0"))
    assert alerts() == [("late", "GHSA-4")]


def test_a_failed_comparison_never_fails_the_update(update, monkeypatch):
    scan("shop", "requests==2.19.0\n")
    update(osv("GHSA-1"))

    def broken(_inventories):
        raise RuntimeError("broken")

    monkeypatch.setattr(exposure_alerts.exposure, "critical_exposures", broken)
    update(critical("GHSA-4"))
    assert alerts() == []
