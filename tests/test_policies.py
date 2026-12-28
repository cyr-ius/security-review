"""Tests for the security policies: their rules, the gate and the scan verdict that apply them."""

from datetime import timedelta

import pytest
from sqlalchemy.exc import IntegrityError
from sqlmodel import select

from security_review.reports import policies, services
from security_review.reports.services.diff_gate import evaluate_diff_aware_gate
from security_review.storage.database import session_scope
from security_review.storage.models import (
    Finding,
    FindingCreate,
    IncompleteRule,
    ReviewType,
    ScannedFile,
    SecurityPolicy,
    Severity,
    utcnow,
)


def finding(severity: Severity, category: str = "code", **fields) -> FindingCreate:
    """Build a minimal valid finding."""
    fields = {"title": "Issue", "description": "Wrong"} | fields
    return FindingCreate(severity=severity, category=category, **fields)


def rules(**fields) -> policies.PolicyRules:
    return policies.PolicyRules.model_validate(fields)


def test_a_policy_limits_the_code_and_the_dependencies_separately():
    policy = policies.create_policy(
        "Strict code",
        rules(code={"max_open": {"high": 0}}, dependencies={"max_open": {"high": 2}}),
    )
    deps = [finding(Severity.HIGH, "dependency", title=f"Lib {n}") for n in range(2)]
    services.save_report("shop", "review", deps)
    policies.set_project_policy("shop", policy["id"])

    gate = services.evaluate_gate("shop")
    assert (gate["passed"], gate["policy"]["name"], gate["fail_on"]) == (True, "Strict code", None)

    services.save_report("shop", "review", [finding(Severity.HIGH, "dependency", title="Other")])
    services.save_report("shop", "review", [finding(Severity.HIGH, "api")])
    gate = services.evaluate_gate("shop")
    assert not gate["passed"]
    assert gate["blocking_findings"] == 4
    assert {(v["rule"], v["dimension"], v["count"]) for v in gate["violations"]} == {
        ("max_open", "dependencies", 3),
        ("max_open", "code", 1),
    }


def test_a_finding_left_open_too_long_or_of_a_blocked_kind_blocks():
    policies.create_policy(
        "Deadlines",
        rules(
            code={"max_age_days": {"low": 30}}, blocked_categories=["Secret"], blocked_cwes=["89"]
        ),
        is_default=True,
    )
    services.save_report("shop", "review", [finding(Severity.LOW)])
    assert services.evaluate_gate("shop")["passed"]

    with session_scope() as session:
        row = session.exec(select(Finding)).one()
        row.first_seen_at = utcnow() - timedelta(days=31)
        session.add(row)
    services.save_report(
        "shop",
        "review",
        [finding(Severity.INFO, "secret", title="Key"), finding(Severity.INFO, cwe="CWE-89")],
    )
    gate = services.evaluate_gate("shop")
    assert {(v["rule"], v["value"]) for v in gate["violations"]} == {
        ("max_age", None),
        ("blocked_category", "secret"),
        ("blocked_cwe", "CWE-89"),
    }


def test_the_threshold_of_a_caller_only_tightens_the_policy():
    """A policy replaces the default threshold (high): fail_on adds to it, never relaxes it.
    The projects of a deleted policy fall back to the default policy, then to the threshold."""
    tolerant = policies.create_policy("Tolerant", rules(code={"max_open": {"high": 5}}))
    strict = policies.create_policy("Strict", rules(code={"max_open": {"low": 0}}), is_default=True)
    services.save_report("shop", "review", [finding(Severity.HIGH)])
    policies.set_project_policy("shop", tolerant["id"])

    assert services.evaluate_gate("shop")["passed"]
    assert not services.evaluate_gate("shop", Severity.HIGH)["passed"]
    verdict = services.scan_verdict("shop", [finding(Severity.HIGH)], None)
    assert (verdict["blocked"], verdict["policy"]["name"]) == (False, "Tolerant")
    assert (
        services.scan_verdict("shop", [finding(Severity.HIGH)], Severity.CRITICAL)["blocked"]
        is False
    )

    policies.delete_policy(tolerant["id"])
    assert services.evaluate_gate("shop")["policy"]["name"] == "Strict"
    policies.delete_policy(strict["id"])
    gate = services.evaluate_gate("shop")
    assert (gate["policy"], gate["fail_on"], gate["passed"]) == (None, "high", False)


def test_policy_rules_and_names_are_validated():
    with pytest.raises(ValueError, match="not a CWE"):
        rules(blocked_cwes=["SQLi"])
    with pytest.raises(ValueError):
        rules(code={"max_age_days": {"high": 0}})
    with pytest.raises(ValueError):
        rules(unknown=True)
    policies.create_policy("Base", rules())
    with pytest.raises(ValueError, match="already exists"):
        policies.create_policy("base", rules())


def test_a_policy_that_lets_critical_or_high_findings_through_is_flagged():
    """A policy replaces the default threshold of the gate: the API flags the critical and
    high findings it limits in no way, unless its findings to fix cover them."""
    loose = policies.create_policy(
        "Loose", rules(code={"max_open": {"medium": 10}, "max_age_days": {"high": 30}})
    )
    assert loose["unblocked"] == [
        {"dimension": "code", "severity": "critical"},
        {"dimension": "dependencies", "severity": "critical"},
        {"dimension": "dependencies", "severity": "high"},
    ]
    assert policies.unblocked_severities(rules(fix_min_severity="high")) == []
    assert policies.unblocked_severities(rules(fix_min_severity="critical")) == [
        {"dimension": "code", "severity": "high"},
        {"dimension": "dependencies", "severity": "high"},
    ]


def test_a_single_policy_is_the_default_one():
    """Making a policy the default unsets the previous one, and the database refuses a second
    default policy written by a concurrent change."""
    first = policies.create_policy("First", rules(), is_default=True)
    second = policies.create_policy("Second", rules(), is_default=True)
    policies.update_policy(first["id"], "First", rules(), is_default=True)
    with session_scope() as session:
        defaults = session.exec(select(SecurityPolicy.id).where(SecurityPolicy.is_default)).all()
    assert defaults == [first["id"]]
    assert policies.get_policy(second["id"])["is_default"] is False

    with pytest.raises(IntegrityError), session_scope() as session:
        session.add(SecurityPolicy(name="Concurrent", is_default=True))


def test_a_policy_lists_the_projects_it_judges():
    """The default policy also counts the projects given none, and only while it is the default."""
    for project in ("shop", "blog"):
        services.save_report(project, "review", [])
    base = policies.create_policy("Base", rules(), is_default=True)
    own = policies.create_policy("Own", rules())
    policies.set_project_policy("shop", own["id"])

    assert base["projects"] == ["blog", "shop"]
    assert {row["name"]: row["projects"] for row in policies.list_policies()} == {
        "Base": ["blog"],
        "Own": ["shop"],
    }
    assert policies.update_policy(own["id"], "Own", rules(), is_default=True)["projects"] == [
        "blog",
        "shop",
    ]
    assert policies.get_policy(base["id"])["projects"] == []


def test_a_policy_whose_rules_cannot_be_read_blocks_the_gate():
    policy = policies.create_policy("Broken", rules(), is_default=True)
    services.save_report("shop", "review", [finding(Severity.INFO)])
    with session_scope() as session:
        row = session.get(SecurityPolicy, policy["id"])
        row.rules = "{not json"
        session.add(row)

    assert services.evaluate_gate("shop")["passed"] is False
    assert policies.get_policy(policy["id"])["rules"]["blocked_cwes"] == []


def test_a_policy_sets_the_findings_to_fix_of_its_projects():
    """The setting of the web interface applies to the projects without a policy only."""
    from security_review import app_settings

    app_settings.set_fix_min_severity("critical", "admin")
    services.save_report("shop", "review", [finding(Severity.LOW)])
    own = policies.create_policy("Own", rules(fix_min_severity="high"))
    policies.set_project_policy("shop", own["id"])

    assert policies.configured_fix_severity("shop") == "high"
    assert policies.configured_fix_severity("other") == "critical"
    assert policies.configured_fix_severity() == "critical"

    policies.create_policy("Default", rules(), is_default=True)
    assert policies.configured_fix_severity("other") == ""
    assert policies.configured_fix_severity() == ""
    assert policies.configured_fix_severity("shop") == "high"


def test_without_a_policy_the_gate_blocks_from_the_findings_to_fix():
    """The gate, the list of the projects and the scan verdict of a project without a policy
    block from the findings to fix of the projects without a policy, else from high."""
    from security_review import app_settings

    services.save_report("shop", "review", [finding(Severity.MEDIUM)])
    gate = services.evaluate_gate("shop")
    assert (gate["passed"], gate["fail_on"]) == (True, "high")

    app_settings.set_fix_min_severity("medium", "admin")
    gate = services.evaluate_gate("shop")
    assert (gate["passed"], gate["fail_on"]) == (False, "medium")
    assert services.gate_states(["shop"])["shop"] | {"policy": None} == {
        "passed": False,
        "blocking_findings": 1,
        "policy": None,
        "fail_on": Severity.MEDIUM,
    }
    assert services.scan_verdict("shop", [finding(Severity.MEDIUM)], None)["blocked"] is True
    # A threshold given by the caller still takes precedence
    assert services.evaluate_gate("shop", fail_on=Severity.HIGH)["passed"] is True


def test_the_findings_to_fix_of_a_policy_also_fail_its_gate():
    """A policy that limits neither critical nor high still blocks them from its findings to
    fix; a fail_on of the caller can make it stricter, never looser."""
    services.save_report("shop", "review", [finding(Severity.HIGH)])
    loose = policies.create_policy("Loose", rules(code={"max_open": {"medium": 10}}))
    policies.set_project_policy("shop", loose["id"])
    assert services.evaluate_gate("shop")["passed"] is True  # no findings to fix: rules alone

    policies.update_policy(
        loose["id"], "Loose", rules(code={"max_open": {"medium": 10}}, fix_min_severity="high")
    )
    gate = services.evaluate_gate("shop")
    assert (gate["passed"], gate["fail_on"]) == (False, "high")
    assert services.evaluate_gate("shop", fail_on=Severity.CRITICAL)["fail_on"] == "high"
    assert services.evaluate_gate("shop", fail_on=Severity.MEDIUM)["fail_on"] == "medium"
    assert services.gate_states(["shop"])["shop"]["fail_on"] == Severity.HIGH
    assert services.scan_verdict("shop", [finding(Severity.HIGH)], None)["blocked"] is True


def test_the_blocking_findings_are_those_the_policy_judges_not_the_most_severe():
    """A low finding of a blocked kind blocks, a high one the policy tolerates does not; the
    limit cuts the list, never the total."""
    policies.create_policy("CWEs", rules(blocked_cwes=["CWE-89"]), is_default=True)
    services.save_report(
        "shop",
        "review",
        [
            finding(Severity.HIGH, title="Tolerated"),
            finding(Severity.LOW, title="Low injection", cwe="CWE-89"),
            finding(Severity.MEDIUM, title="Injection", cwe="CWE-89"),
        ],
    )
    services.save_report("billing", "review", [finding(Severity.LOW, cwe="CWE-89")])

    blocking = services.gate_findings("shop")
    assert [f["title"] for f in blocking["findings"]] == ["Injection", "Low injection"]
    assert blocking["total"] == services.evaluate_gate("shop")["blocking_findings"] == 2
    first = services.gate_findings("shop", limit=1)
    assert (first["total"], [f["title"] for f in first["findings"]]) == (2, ["Injection"])


def test_a_project_overrides_the_rules_of_its_policy_for_itself_alone():
    """The override judges the gate and sets the findings to fix of its project only; giving
    the project another policy drops it, and no override exists without a policy."""
    services.save_report("shop", "review", [finding(Severity.HIGH)])
    services.save_report("billing", "review", [finding(Severity.HIGH)])
    with pytest.raises(ValueError, match="No security policy"):
        policies.set_project_override("shop", rules())
    policies.create_policy("Strict", rules(code={"max_open": {"high": 0}}), is_default=True)

    shown = policies.set_project_override(
        "shop", rules(code={"max_open": {"high": 1}}, fix_min_severity="critical")
    )
    assert shown["override"]["code"]["max_open"]["high"] == 1
    gate = services.evaluate_gate("shop")
    assert (gate["passed"], gate["policy"]["overridden"]) == (True, True)
    assert services.evaluate_gate("billing")["passed"] is False
    assert policies.configured_fix_severity("shop") == "critical"
    assert services.gate_states(["shop", "billing"])["shop"]["passed"] is True

    other = policies.create_policy("Other", rules())
    assert policies.set_project_policy("shop", other["id"])["override"] is None
    policies.set_project_policy("shop", None)
    assert services.evaluate_gate("shop")["passed"] is False

    # An override never outlives the policy it was written for.
    loose = rules(code={"max_open": {"high": 5}})
    policies.set_project_policy("shop", other["id"])
    policies.set_project_override("shop", loose)
    policies.delete_policy(other["id"])
    assert policies.project_policy("shop")["override"] is None
    assert services.evaluate_gate("shop")["passed"] is False
    policies.set_project_override("shop", loose)
    policies.create_policy("Stricter", rules(code={"max_open": {"high": 0}}), is_default=True)
    assert policies.project_policy("shop")["override"] is None


def test_an_incomplete_code_scan_blocks_only_when_the_policy_asks_for_it():
    """Rules OpenGrep gave up hide findings: every verdict must agree, and a complete scan of the
    same branch unblocks them."""

    def scan(commit: str, incomplete: bool = False, branch: str = "main") -> int:
        return services.save_report(
            "shop",
            "scan",
            [],
            branch=branch,
            commit_sha=commit * 40,
            review_type=ReviewType.SCAN_CODEBASE,
            from_scan=True,
            scanned_files=[ScannedFile(path="a.go")],
            incomplete_rules=given_up if incomplete else None,
        )["report_id"]

    def diff_gate(head: str) -> dict:
        return evaluate_diff_aware_gate("shop", "main", "main", "a" * 40, head * 40, [], None)

    given_up = [IncompleteRule(reason="timeout", rule_id="secreview.go.sqli", count=2)]
    scan("a")
    incomplete = scan("b", incomplete=True)
    policy = policies.create_policy("Lenient", rules(), is_default=True)
    assert services.evaluate_gate("shop")["passed"] and diff_gate("b")["passed"]
    assert diff_gate("b")["head_given_up_rules"] == 2
    assert not services.scan_verdict("shop", [], None, given_up)["blocked"]

    policies.update_policy(policy["id"], "Strict", rules(block_incomplete_scans=True), "", True)
    gate = services.evaluate_gate("shop", branch="main")
    assert (gate["passed"], gate["blocking_findings"]) == (False, 0)
    assert [(v["rule"], v["count"]) for v in gate["violations"]] == [("incomplete_scan", 2)]
    assert services.gate_states(["shop"])["shop"]["passed"] is False
    assert services.gate_to_unblock("shop")["passed"] is False
    assert services.scan_verdict("shop", [], None, given_up)["blocked"]
    assert not services.scan_verdict("shop", [], None)["blocked"]
    judged = diff_gate("b")
    assert (judged["passed"], judged["head_complete"]) == (False, True)
    assert [v["rule"] for v in judged["violations"]] == ["incomplete_scan"]

    # A complete scan of another branch says nothing of this one
    scan("c", branch="feature")
    assert not services.evaluate_gate("shop", branch="main")["passed"]
    scan("d")
    assert services.evaluate_gate("shop", branch="main")["passed"] and diff_gate("d")["passed"]
    assert services.gate_states(["shop"])["shop"]["passed"]
    assert not services.evaluate_gate("shop", report_id=incomplete)["passed"]
