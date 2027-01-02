"""Tests for the notifications of the web interface."""

from datetime import datetime, timedelta

import pytest
from conftest import ADMIN_GRANTS, make_user
from test_advisories import osv
from test_depscan import load

from security_review import update_check
from security_review.auth import token_store
from security_review.config import Settings
from security_review.observability import notifications
from security_review.reports import services
from security_review.rules import opengrep_proposals
from security_review.storage.database import session_scope
from security_review.storage.models import (
    Advisory,
    AdvisoryUpdate,
    FindingCreate,
    FindingStatus,
    Severity,
    VulnerabilityAlert,
    utcnow,
)


def kinds(grants=ADMIN_GRANTS) -> dict[str, tuple[str, int]]:
    """Level and count of each notification of a caller."""
    return {
        item["kind"]: (item["level"], item["count"])
        for item in notifications.list_notifications(grants)
    }


def add_update(status: str, trigger: str = "cli") -> None:
    """Record a finished OSV update."""
    with session_scope() as session:
        session.add(AdvisoryUpdate(trigger=trigger, status=status, finished_at=utcnow()))


def propose_fix(project: str) -> None:
    """A finding of ``project`` whose agent proposes the status ``fixed``."""
    finding = FindingCreate(title="SQL injection", severity=Severity.HIGH, description="Concat")
    report = services.save_report(project, "Review", [finding])
    finding_id = services.get_report(report["report_id"]).findings[0].id
    services.propose_finding_status(
        finding_id, FindingStatus.FIXED, "Parameters are bound now", "agent"
    )


def test_a_caller_is_only_notified_of_what_it_may_settle(monkeypatch):
    assert kinds() == {}
    for project in ("shop", "secret"):
        propose_fix(project)
        token_store.create_project_token(f"ci-{project}", [project], "ci", 5)
    token_store.create_project_token("later", ["shop"], "ci", 90)
    monkeypatch.setattr(opengrep_proposals, "count_proposals", lambda: 3)
    add_update("failed")

    assert kinds() == {
        "advisories_failed": ("danger", 1),
        "tokens_expiring": ("warning", 2),
        "rule_proposals": ("info", 3),
        "status_proposals": ("info", 2),
    }
    # The most urgent first
    assert notifications.list_notifications(ADMIN_GRANTS)[0]["kind"] == "advisories_failed"
    # Only the projects the caller reaches are counted, whatever the permission
    shop = ["shop"]
    member = {"reports.read": shop, "findings.triage": shop, "tokens.manage": None}
    assert kinds(member) == {"status_proposals": ("info", 1), "tokens_expiring": ("warning", 1)}
    assert kinds({"reports.read": None}) == {}


def test_a_failed_osv_update_is_announced_until_it_is_settled(tmp_path):
    add_update("partial")
    assert kinds() == {"advisories_partial": ("warning", 1)}
    # Settled by the import of a file, which no update records
    load(osv("GHSA-1"), tmp_path=tmp_path)
    assert kinds() == {}
    add_update("failed")
    assert "advisories_failed" in kinds()
    add_update("success")
    assert kinds() == {}
    # The download of the controller was turned off since
    add_update("failed", trigger="schedule")
    assert kinds() == {}

    with session_scope() as session:
        session.get(Advisory, "GHSA-1").imported_at = utcnow() - timedelta(days=40)
    assert kinds() == {"advisories_stale": ("warning", 1)}


@pytest.mark.parametrize(
    ("security", "expected"),
    [(None, ("new_version", "info")), ({"severity": "high"}, ("security_update", "danger"))],
)
def test_a_new_version_is_announced(monkeypatch, security, expected):
    state = {"update_available": True, "latest": "99.0.0", "security_update": security}
    monkeypatch.setattr(update_check, "check", lambda settings: state)
    [found] = notifications.list_notifications(ADMIN_GRANTS)
    assert (found["kind"], found["level"], found["version"]) == (*expected, "99.0.0")


def test_scan_engines_in_use_but_none_online(monkeypatch):
    settings = Settings(_env_file=None, scan_engine_token="e" * 40)
    monkeypatch.setattr(notifications, "get_settings", lambda: settings)
    assert kinds() == {"scan_engines_offline": ("danger", 1)}


def add_alert(project: str, advisory_id: str) -> None:
    """Record a critical vulnerability revealed by an OSV update."""
    with session_scope() as session:
        session.add(VulnerabilityAlert(project=project, advisory_id=advisory_id))


def test_each_user_marks_the_new_vulnerabilities_of_its_projects_as_read():
    alice, bob = (make_user(name, "Correct horse battery 9")["id"] for name in ("alice", "bob"))
    add_alert("shop", "GHSA-1")
    add_alert("shop", "GHSA-2")
    add_alert("secret", "GHSA-1")
    member = {"reports.read": ["shop"]}

    [shown] = notifications.list_notifications(member, alice)
    assert (shown["kind"], shown["level"]) == ("new_vulnerabilities", "danger")
    assert (shown["project"], shown["count"]) == ("shop", 2)
    add_alert("shop", "GHSA-3")  # revealed after the list was shown
    notifications.mark_read(alice, datetime.fromisoformat(shown["at"]))
    [unread] = notifications.list_notifications(member, alice)
    assert unread["count"] == 1
    # Never for another user, nor beyond now
    assert notifications.list_notifications(member, bob)[0]["count"] == 3
    notifications.mark_read(bob, utcnow() + timedelta(days=365))
    assert notifications.list_notifications(member, bob) == []
    add_alert("shop", "GHSA-4")
    assert notifications.list_notifications(member, bob)[0]["count"] == 1

    # Many projects make a single line
    for index in range(notifications.MAX_PROJECT_LINES):
        add_alert(f"app-{index}", "GHSA-1")
    [grouped] = notifications.list_notifications({"reports.read": None})
    assert (grouped["project"], grouped["count"]) == (None, 5 + notifications.MAX_PROJECT_LINES)
