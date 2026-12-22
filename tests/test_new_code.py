"""Tests for diff-aware New Code classification."""

import pytest

from security_review.reports.new_code import (
    ChangedRange,
    FindingClassification,
    FindingSnapshot,
    classify_finding,
    classify_findings,
)
from security_review.reports.services.diff_gate import (
    get_latest_diff_aware_evaluation,
    save_diff_aware_evaluation,
)


def test_finding_absent_from_base_is_new():
    result = classify_finding(
        FindingSnapshot("new"),
        [],
        [],
    )
    assert result.classification == FindingClassification.NEW
    assert result.method == "fingerprint"


def test_incomplete_base_is_indeterminate():
    result = classify_finding(
        FindingSnapshot("same"),
        [FindingSnapshot("same")],
        [],
        base_complete=False,
    )
    assert result.classification == FindingClassification.INDETERMINATE


def test_unchanged_taint_path_is_existing():
    trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [
            {"path": "app/source.py", "line": 10, "role": "source"},
            {"path": "app/db.py", "line": 24, "role": "sink"},
        ],
    }
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24, trace),
        [FindingSnapshot("same", "app/db.py", 24, trace)],
        [ChangedRange("README.md", 1, 4)],
    )
    assert result.classification == FindingClassification.EXISTING
    assert result.method == "taint_path"


def test_changed_intermediate_taint_location_is_new():
    base_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [
            {"path": "app/source.py", "line": 10, "role": "source"},
            {"path": "app/db.py", "line": 24, "role": "sink"},
        ],
    }
    head_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [
            {"path": "app/source.py", "line": 10, "role": "source"},
            {"path": "app/service.py", "line": 18, "role": "intermediate"},
            {"path": "app/db.py", "line": 24, "role": "sink"},
        ],
    }
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24, head_trace),
        [FindingSnapshot("same", "app/db.py", 24, base_trace)],
        [ChangedRange("app/service.py", 18, 19)],
    )
    assert result.classification == FindingClassification.NEW
    assert result.method == "taint_path"


def test_changed_finding_location_without_trace_is_indeterminate():
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24),
        [FindingSnapshot("same", "app/db.py", 24)],
        [ChangedRange("app/db.py", 22, 25)],
    )
    assert result.classification == FindingClassification.INDETERMINATE


def test_fingerprint_only_fallback_is_existing_when_other_code_changed():
    """A change elsewhere (another file, or other lines of the same file) leaves an untouched
    finding existing: otherwise every pull request is blocked by the whole backlog."""
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 30),
        [FindingSnapshot("same", "app/db.py", 24)],
        [
            ChangedRange("README.md", 1, 2, old_start_line=1, old_end_line=2),
            ChangedRange("app/db.py", 1, 6, old_start_line=1, old_end_line=1),
        ],
    )
    assert result.classification == FindingClassification.EXISTING
    assert result.method == "fingerprint_location"


def test_fingerprint_only_fallback_is_existing_without_a_diff():
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24),
        [FindingSnapshot("same", "app/db.py", 24)],
        [],
    )
    assert result.classification == FindingClassification.EXISTING


def test_invalid_changed_range_is_rejected():
    with pytest.raises(ValueError, match="valid"):
        ChangedRange("app.py", 0, 3)


def test_changed_trace_location_is_new_even_if_fingerprint_matches():
    trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/db.py", "line": 24, "role": "sink"}],
    }
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24, trace),
        [FindingSnapshot("same", "app/db.py", 24, trace)],
        [ChangedRange("app/db.py", 23, 24)],
    )
    assert result.classification == FindingClassification.NEW


def test_missing_base_taint_trace_is_indeterminate():
    head_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/db.py", "line": 24, "role": "sink"}],
    }
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24, head_trace),
        [FindingSnapshot("same", "app/db.py", 24)],
        [],
    )
    assert result.classification == FindingClassification.INDETERMINATE


def test_line_shift_without_changed_path_location_is_existing():
    base_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/db.py", "line": 24, "role": "sink"}],
    }
    head_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/db.py", "line": 25, "role": "sink"}],
    }
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 25, head_trace),
        [FindingSnapshot("same", "app/db.py", 24, base_trace)],
        [ChangedRange("app/db.py", 1, 1)],
    )
    assert result.classification == FindingClassification.EXISTING


def test_file_rename_preserves_taint_path_identity():
    base_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/old_db.py", "line": 24, "role": "sink"}],
    }
    head_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/db.py", "line": 24, "role": "sink"}],
    }
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24, head_trace),
        [FindingSnapshot("same", "app/old_db.py", 24, base_trace)],
        [ChangedRange("app/db.py", previous_path="app/old_db.py")],
    )
    assert result.classification == FindingClassification.EXISTING


def test_removed_intermediate_taint_step_is_detected():
    base_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [
            {"path": "app/service.py", "line": 18, "role": "intermediate"},
            {"path": "app/db.py", "line": 24, "role": "sink"},
        ],
    }
    head_trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/db.py", "line": 24, "role": "sink"}],
    }
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24, head_trace),
        [FindingSnapshot("same", "app/db.py", 24, base_trace)],
        [
            ChangedRange(
                "app/service.py",
                old_start_line=18,
                old_end_line=18,
            )
        ],
    )
    assert result.classification == FindingClassification.NEW


def test_analysis_evidence_survives_report_persistence():
    from security_review.reports import services
    from security_review.storage.models import FindingCreate, Severity

    evidence = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [
            {"path": "app/web.py", "line": 10, "role": "source"},
            {"path": "app/db.py", "line": 24, "role": "sink"},
        ],
    }
    saved = services.save_report(
        "taint-evidence",
        "Whole-codebase scan",
        [
            FindingCreate(
                title="SQL injection",
                severity=Severity.HIGH,
                description="Untrusted data reaches a SQL query.",
                analysis_evidence=evidence,
            )
        ],
    )
    report = services.get_report(saved["report_id"])
    assert report.findings[0].analysis_evidence == evidence


def test_new_code_evaluation_is_persisted_per_exact_comparison():
    result = {
        "project": "shop-api",
        "branch": "feature/login",
        "base_branch": "main",
        "base_commit": "a" * 40,
        "head_commit": "b" * 40,
        "base_report_id": 10,
        "head_report_id": 11,
        "base_complete": True,
        "head_complete": True,
        "fail_on": "high",
        "policy": None,
        "passed": False,
        "blocking_findings": 1,
        "new_findings": 1,
        "existing_findings": 2,
        "indeterminate_findings": 0,
        "violations": [],
        "changed_ranges": [{"path": "src/auth.py", "start_line": 4, "end_line": 8}],
        "classifications": [
            {
                "finding_id": 42,
                "fingerprint": "f" * 64,
                "classification": "new",
                "method": "fingerprint",
                "reason": "No finding with this fingerprint exists in the base snapshot.",
                "analysis_evidence": None,
            }
        ],
    }

    saved = save_diff_aware_evaluation(result)
    loaded = get_latest_diff_aware_evaluation("shop-api", "feature/login", "b" * 40)

    assert loaded is not None
    assert loaded["id"] == saved["id"]
    assert loaded["project"] == "shop-api"
    assert loaded["base_commit"] == "a" * 40
    assert loaded["head_commit"] == "b" * 40
    assert loaded["classifications"][0]["classification"] == "new"
    assert loaded["changed_ranges"][0]["path"] == "src/auth.py"
    assert loaded["created_at"] is not None


def test_old_new_code_evaluations_are_pruned_and_stored_diffs_bounded(monkeypatch):
    """A pipeline token stores one evaluation per run: its diff is bounded and old ones are
    deleted by the daily purge of the Controller server."""
    from datetime import timedelta

    from security_review.reports.services import diff_gate
    from security_review.storage.database import session_scope
    from security_review.storage.models import NewCodeEvaluation, utcnow

    monkeypatch.setattr(diff_gate, "MAX_STORED_CHANGED_RANGES", 2)
    result = {
        "project": "shop-api",
        "branch": "main",
        "base_branch": "main",
        "base_commit": "a" * 40,
        "head_commit": "b" * 40,
        "base_report_id": None,
        "head_report_id": None,
        "changed_ranges": [{"path": f"f{index}.py"} for index in range(5)],
    }
    old = save_diff_aware_evaluation(result)["id"]
    recent = save_diff_aware_evaluation(result)["id"]
    with session_scope() as session:
        session.get(NewCodeEvaluation, old).created_at = utcnow() - timedelta(days=100)

    assert diff_gate.prune_evaluations(90) == 1
    stored = get_latest_diff_aware_evaluation("shop-api", "main", "b" * 40)
    assert stored["id"] == recent
    assert (len(stored["changed_ranges"]), stored["changed_ranges_total"]) == (2, 5)


def test_new_code_response_drops_undeclared_fields():
    """The response model filters what the stored result holds beyond the declared fields."""
    from security_review.web_api.schemas import NewCodeEvaluationPublic

    public = NewCodeEvaluationPublic.model_validate(
        {
            "id": 1,
            "created_at": "2026-12-22T10:00:00Z",
            "project": "shop-api",
            "branch": "main",
            "base_branch": "main",
            "base_commit": "a" * 40,
            "head_commit": "b" * 40,
            "base_report_id": None,
            "head_report_id": None,
            "base_complete": True,
            "head_complete": True,
            "fail_on": "high",
            "policy": None,
            "passed": True,
            "blocking_findings": 0,
            "new_findings": 0,
            "existing_findings": 0,
            "indeterminate_findings": 0,
            "violations": [],
            "classifications": [],
            "internal": "not for the API",
        }
    )

    assert "internal" not in public.model_dump()


def test_new_code_evaluation_lookup_does_not_cross_branch_or_commit():
    result = {
        "project": "shop-api",
        "branch": "feature/login",
        "base_branch": "main",
        "base_commit": "a" * 40,
        "head_commit": "b" * 40,
        "base_report_id": None,
        "head_report_id": None,
        "base_complete": False,
        "head_complete": False,
        "fail_on": None,
        "policy": None,
        "passed": False,
        "blocking_findings": 0,
        "new_findings": 0,
        "existing_findings": 0,
        "indeterminate_findings": 0,
        "violations": [],
        "changed_ranges": [],
        "classifications": [],
    }
    save_diff_aware_evaluation(result)

    assert get_latest_diff_aware_evaluation("shop-api", "main", "b" * 40) is None
    assert get_latest_diff_aware_evaluation("shop-api", "feature/login", "c" * 40) is None
    assert get_latest_diff_aware_evaluation("other-project", "feature/login", "b" * 40) is None


def test_batch_classification_matches_single_classification_with_duplicate_fingerprints():
    trace = {
        "schema_version": 1,
        "engine": "opengrep",
        "trace": [{"path": "app/db.py", "line": 24, "role": "sink"}],
    }
    base = [
        FindingSnapshot("same", "app/db.py", 24, trace),
        FindingSnapshot("same", "app/db.py", 25, trace),
        FindingSnapshot("other"),
    ]
    heads = [
        FindingSnapshot("same", "app/db.py", 24, trace),
        FindingSnapshot("new"),
        FindingSnapshot("other"),
    ]
    ranges = [ChangedRange("README.md", 1, 2)]

    batch = classify_findings(heads, base, ranges)

    assert batch == [classify_finding(head, base, ranges) for head in heads]


def test_diff_aware_gate_judges_only_the_advisories_a_change_brings(tmp_path):
    """An advisory published since the base scan against an unchanged dependency, or still
    affecting an upgraded one, does not block; one brought by an added dependency does, and a
    missing dependency snapshot fails closed."""
    import json

    from test_advisories import osv

    from security_review.deps import advisories, depscan
    from security_review.reports import services
    from security_review.reports.services.diff_gate import evaluate_diff_aware_gate
    from security_review.storage.database import session_scope
    from security_review.storage.models import ReviewType, SecurityReport

    def load(name, *records):
        folder = tmp_path / name
        folder.mkdir()
        for index, record in enumerate(records):
            (folder / f"{index}.json").write_text(json.dumps(record), encoding="utf-8")
        advisories.import_advisories(folder)

    base, head, unscanned = "a" * 40, "b" * 40, "c" * 40
    for commit in (base, head, unscanned):
        saved = services.save_report(
            "shop-api",
            "Code scan",
            [],
            branch="main",
            commit_sha=commit,
            review_type=ReviewType.SCAN_CODEBASE,
        )
        with session_scope() as session:
            report = session.get(SecurityReport, saved["report_id"])
            report.scan_summary = json.dumps({"files": 1, "with_matches": 0, "skipped": 0})
            session.add(report)

    load("first", osv("PYSEC-1", "requests", fixed="2.20.0", severity="HIGH"))
    lock = "requests==2.18.0\nurllib3==1.0\n"
    depscan.save(
        depscan.scan_files([("requirements.txt", lock)]),
        "shop-api",
        branch="main",
        commit_sha=base,
    )
    # Published after the base scan: urllib3 1.0 is unchanged; flask is added by the change
    load(
        "later",
        osv("PYSEC-2", "urllib3", fixed="2.0", severity="HIGH"),
        osv("PYSEC-3", "flask", fixed="1.0", severity="HIGH"),
    )
    lock = "requests==2.19.0\nurllib3==1.0\nflask==0.12\n"
    depscan.save(
        depscan.scan_files([("requirements.txt", lock)]),
        "shop-api",
        branch="main",
        commit_sha=head,
    )
    ranges = [
        {
            "path": "requirements.txt",
            "start_line": 1,
            "end_line": 3,
            "old_start_line": 1,
            "old_end_line": 1,
        }
    ]

    result = evaluate_diff_aware_gate(
        "shop-api", "main", "main", base, head, ranges, include_dependencies=True
    )

    by_advisory = {
        item["advisory_id"]: (item["classification"], item["method"])
        for item in result["classifications"]
        if item["kind"] == "dependency"
    }
    assert by_advisory == {
        "PYSEC-1": ("existing", "version_changed_still_affected"),
        "PYSEC-2": ("existing", "dependency_unchanged"),
        "PYSEC-3": ("new", "dependency_added"),
    }
    assert (result["dependency_base_complete"], result["dependency_head_complete"]) == (True, True)
    assert result["dependency_changes"] == {"added": 1, "removed": 0, "changed": 1}
    assert (result["passed"], result["blocking_findings"]) == (False, 1)

    # No dependency scan of the head: the gate blocks whatever the findings
    missing = evaluate_diff_aware_gate(
        "shop-api", "main", "main", base, unscanned, ranges, include_dependencies=True
    )
    assert missing["dependency_head_complete"] is False
    assert (missing["passed"], missing["blocking_findings"]) == (False, 0)
    # Without the dependencies, the same comparison passes (older clients)
    assert evaluate_diff_aware_gate("shop-api", "main", "main", base, unscanned, ranges)["passed"]
