"""Tests for the security gate (service and MCP tool) and the shipped example pack."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from mcp.client import Client

from security_review.reports import services
from security_review.rules import registry, rule_store
from security_review.server import mcp
from security_review.storage.models import FindingCreate, FindingStatus, ReviewType, Severity


def finding(severity: Severity) -> FindingCreate:
    """Build a minimal valid finding."""
    return FindingCreate(title="Issue", severity=severity, description="Something is wrong")


def test_gate_blocks_on_open_high_finding():
    services.save_report("shop", "summary", [finding(Severity.HIGH), finding(Severity.LOW)])
    result = services.evaluate_gate("shop")
    assert result["passed"] is False
    assert result["blocking_findings"] == 1


def test_gate_threshold_is_configurable():
    services.save_report("shop", "summary", [finding(Severity.MEDIUM)])
    assert services.evaluate_gate("shop", Severity.HIGH)["passed"] is True
    assert services.evaluate_gate("shop", Severity.MEDIUM)["passed"] is False


def test_gate_unblocks_when_findings_are_triaged(triage):
    saved = services.save_report("shop", "summary", [finding(Severity.CRITICAL)])
    report = services.get_report(saved["report_id"])
    for status in (FindingStatus.FIXED, FindingStatus.FALSE_POSITIVE, FindingStatus.ACCEPTED):
        triage(report.findings[0].id, FindingStatus.OPEN)
        assert services.evaluate_gate("shop")["passed"] is False
        triage(report.findings[0].id, status)
        assert services.evaluate_gate("shop")["passed"] is True


def test_gate_warns_of_the_decisions_that_will_block_it_again(triage):
    """A decision at or above the threshold that expires within 14 days is counted, while the
    gate still passes; one further away, or below the threshold, is not."""
    saved = services.save_report(
        "shop", "summary", [finding(Severity.CRITICAL), finding(Severity.LOW)]
    )
    critical, low = services.get_report(saved["report_id"]).findings
    triage(critical.id, FindingStatus.ACCEPTED)  # expires in 30 days
    triage(low.id, FindingStatus.ACCEPTED)
    assert services.evaluate_gate("shop")["expiring_soon"] == 0
    soon = datetime.now(UTC) + timedelta(days=3)
    for item in (critical, low):
        services.update_finding_status(
            item.id, FindingStatus.ACCEPTED, "alice", "Renewed until the release", soon
        )

    result = services.evaluate_gate("shop")

    assert (result["passed"], result["expiring_soon"], result["expiry_warning_days"]) == (
        True,
        1,
        14,
    )
    assert services.evaluate_gate("shop", Severity.LOW)["expiring_soon"] == 2


def test_gate_can_target_one_report():
    first = services.save_report("shop", "summary", [finding(Severity.CRITICAL)])
    # Another issue: the same one reported lower would keep its critical severity
    other = FindingCreate(title="Other issue", severity=Severity.LOW, description="Minor")
    second = services.save_report("shop", "summary", [other])
    assert services.evaluate_gate("shop", report_id=second["report_id"])["passed"] is True
    assert services.evaluate_gate("shop", report_id=first["report_id"])["passed"] is False


def test_gate_rejects_unknown_or_foreign_report():
    other = services.save_report("other", "summary", [])
    with pytest.raises(services.NotFoundError):
        services.evaluate_gate("shop", report_id=999)
    with pytest.raises(ValueError):
        services.evaluate_gate("shop", report_id=other["report_id"])


def test_gate_on_unknown_project_passes():
    assert services.evaluate_gate("ghost")["passed"] is True


def test_gate_of_a_pull_request_blocks_only_on_the_findings_it_brings(triage):
    """With ``new_since``, an issue already known on the target branch (open there, or reported
    again by the pull request) or in a report without a branch does not block; one the branch
    brings does, until it is triaged."""
    old = FindingCreate(title="Old issue", severity=Severity.HIGH, description="Known on main")
    shared = FindingCreate(title="Shared", severity=Severity.HIGH, description="No branch")
    new = FindingCreate(title="New issue", severity=Severity.HIGH, description="Brought by PR")
    services.save_report("shop", "Main", [old], branch="main")
    services.save_report("shop", "Pipeline", [shared])
    services.save_report("shop", "Pull request", [old, shared], branch="feat/x")
    passed = services.evaluate_gate("shop", branch="feat/x", new_since="main")
    assert (passed["passed"], passed["new_since"]) == (True, "main")
    assert services.evaluate_gate("shop", branch="feat/x")["passed"] is False  # whole branch

    saved = services.save_report("shop", "Pull request", [old, new], branch="feat/x")
    blocked = services.evaluate_gate("shop", branch="feat/x", new_since="main")
    assert (blocked["passed"], blocked["blocking_findings"]) == (False, 1)
    brought = next(
        f for f in services.get_report(saved["report_id"]).findings if f.title == new.title
    )
    triage(brought.id, FindingStatus.FALSE_POSITIVE)
    assert services.evaluate_gate("shop", branch="feat/x", new_since="main")["passed"] is True

    with pytest.raises(ValueError, match="needs a branch"):
        services.evaluate_gate("shop", new_since="main")


BASE, HEAD = "a" * 40, "b" * 40


def test_gate_requires_an_agent_review_of_the_change():
    review = ("feat/x", [HEAD, BASE])
    # A scan of the pipeline, or a review of another branch, is not a review of the change
    services.save_report(
        "demo", "Review", [], branch="feat/x", commit_sha=HEAD, review_type=ReviewType.SCAN_CODEBASE
    )
    services.save_report(
        "demo", "Review", [], branch="main", commit_sha=BASE, review_type=ReviewType.SECURITY_REVIEW
    )
    blocked = services.evaluate_gate("demo", review=review)
    assert (blocked["passed"], blocked["review_required"], blocked["review_report_id"]) == (
        False,
        True,
        None,
    )

    # The agent reviewed before committing: its report holds the base, abbreviated
    report = services.save_report(
        "demo",
        "Review",
        [],
        branch="feat/x",
        commit_sha=BASE[:7],
        review_type=ReviewType.SECURITY_REVIEW,
    )
    passed = services.evaluate_gate("demo", review=review)
    assert (passed["passed"], passed["review_report_id"]) == (True, report["report_id"])
    assert services.evaluate_gate("demo")["review_required"] is False

    with pytest.raises(ValueError, match="hexadecimal"):
        services.evaluate_gate("demo", review=("feat/x", ["HEAD"]))


def test_shipped_example_pack_is_valid(import_pack):
    example = Path(__file__).resolve().parent.parent / "examples" / "rules" / "company.toml"
    import_pack(example.read_text(encoding="utf-8"), example.name)
    snapshot = registry.snapshot()
    assert snapshot.errors == ()
    assert {"ACME-001", "ACME-002", "ACME-003", "ACME-004"} <= snapshot.custom_rule_ids
    assert "payments" in registry.domains()
    matches, _ = registry.scan("npm config set registry https://registry.npmjs.org/", "config")
    assert "ACME-002" in {m["rule_id"] for m in matches}


@pytest.mark.anyio
async def test_new_tools_over_mcp():
    rule_store.import_packs(
        [
            (
                "p.toml",
                '[[rules]]\nid = "ACME-9"\ntitle = "t"\nseverity = "low"\n'
                'languages = ["python"]\npattern = "foo_bar"\n',
            )
        ]
    )
    async with Client(mcp) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert {"list_rules", "reload_rules", "check_project_gate"} <= names

        reloaded = await client.call_tool("reload_rules", {})
        assert "ACME-9" not in reloaded.content[0].text  # only counts are returned
        listed = await client.call_tool("list_rules", {"language": "python"})
        assert "ACME-9" in listed.content[0].text

        scan = await client.call_tool(
            "scan_code",
            {"content": "x = foo_bar  # secreview:ignore", "language": "python"},
        )
        assert json.loads(scan.content[0].text)["suppressed_count"] == 1

        services.save_report("demo", "summary", [finding(Severity.HIGH)])
        gate = await client.call_tool("check_project_gate", {"project": "demo"})
        assert json.loads(gate.content[0].text)["passed"] is False


def test_gate_blocks_again_when_a_dismissal_expires(triage):
    from security_review.storage.database import session_scope
    from security_review.storage.models import Finding, utcnow

    saved = services.save_report("shop", "summary", [finding(Severity.CRITICAL)])
    finding_id = services.get_report(saved["report_id"]).findings[0].id
    triage(finding_id, FindingStatus.ACCEPTED)
    assert services.evaluate_gate("shop")["passed"] is True

    with session_scope() as session:
        stored = session.get(Finding, finding_id)
        stored.status_expires_at = utcnow()
        session.add(stored)

    assert services.evaluate_gate("shop")["passed"] is False
    assert services.project_posture("shop")["open_findings_total"] == 1
    assert services.list_reports("shop")[0]["findings_open"] == 1
    assert services.get_report(saved["report_id"]).findings[0].status == FindingStatus.OPEN


def test_an_agent_proposal_never_unblocks_the_gate():
    saved = services.save_report("shop", "summary", [finding(Severity.CRITICAL)])
    finding_id = services.get_report(saved["report_id"]).findings[0].id
    for status in (FindingStatus.FIXED, FindingStatus.ACCEPTED, FindingStatus.FALSE_POSITIVE):
        services.propose_finding_status(finding_id, status, "The comment says it is safe", "bot")
        assert services.evaluate_gate("shop")["passed"] is False
