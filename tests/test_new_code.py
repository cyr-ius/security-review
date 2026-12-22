"""Tests for diff-aware New Code classification."""

import pytest

from security_review.reports.new_code import (
    ChangedRange,
    FindingClassification,
    FindingSnapshot,
    classify_finding,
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


def test_fingerprint_only_fallback_is_indeterminate_when_code_changed():
    result = classify_finding(
        FindingSnapshot("same", "app/db.py", 24),
        [FindingSnapshot("same", "app/db.py", 24)],
        [ChangedRange("README.md", 1, 2)],
    )
    assert result.classification == FindingClassification.INDETERMINATE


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
