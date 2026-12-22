"""Tests for the diff-aware classification of dependency findings."""

import json

import pytest

from security_review.reports.new_code import ChangedRange
from security_review.reports.new_code_deps import (
    DependencyFinding,
    Inventory,
    classify_dependency_findings,
    snapshot_complete,
)

LOCK = "svc/requirements.txt"


def advisory(package: str, version: str, advisory_id: str = "PYSEC-1") -> DependencyFinding:
    return DependencyFinding(
        rule_id=advisory_id,
        file_path=LOCK,
        line_start=1,
        title=f"{package} {version}: issue",
        evidence=f"{package}=={version} (PyPI)",
    )


@pytest.mark.parametrize(
    ("base_versions", "head_version", "affected", "expected"),
    [
        # Added by the change
        ((), "2.19.0", {}, ("new", "dependency_added")),
        # Same version: published since the base scan, not brought by the change
        (("2.19.0",), "2.19.0", {}, ("existing", "dependency_unchanged")),
        # Upgrade that is still affected by the advisory (the database decides, now)
        (
            ("2.18.0",),
            "2.19.0",
            {"2.18.0": {"PYSEC-1"}, "2.19.0": {"PYSEC-1"}},
            ("existing", "version_changed_still_affected"),
        ),
        # Upgrade or downgrade that brings the advisory
        (
            ("2.25.0",),
            "2.19.0",
            {"2.19.0": {"PYSEC-1"}},
            ("new", "version_changed_introduces_advisory"),
        ),
        # The database no longer lists it and the base did not report it: fail closed
        (("2.18.0",), "2.19.0", {}, ("indeterminate", "advisory_unknown")),
    ],
)
def test_advisory_classification_compares_the_versions_of_the_component(
    base_versions, head_version, affected, expected
):
    inventory = Inventory(
        True, {LOCK: {("PyPI", "requests"): frozenset(base_versions)}} if base_versions else {}
    )

    def lookup(queries):
        return {q: affected.get(q[2], set()) for q in queries}

    [result] = classify_dependency_findings(
        [advisory("Requests", head_version)], [], [], inventory, lookup
    )

    assert (result.result.classification.value, result.result.method) == expected
    assert result.advisory.package == "requests"


@pytest.mark.parametrize(
    ("scanned", "ranges", "complete"),
    [
        # A changed lockfile whose vulnerability check did not run cannot be judged
        ([{"path": LOCK, "vulnerability_check": "skipped"}], [(LOCK, 1, 1)], False),
        # The same lockfile untouched by the diff: its dependencies did not change
        ([{"path": LOCK, "vulnerability_check": "skipped"}], [("app.py", 1, 1)], True),
        # A changed lockfile the head scan did not send
        ([], [(LOCK, 1, 1)], False),
        # A lockfile deleted by the change (old lines only) needs no head scan
        ([], [(LOCK, None, None)], True),
    ],
)
def test_head_dependency_snapshot_must_check_the_changed_files(scanned, ranges, complete):
    changed = [
        ChangedRange(
            path,
            start,
            end,
            old_start_line=None if start else 1,
            old_end_line=None if start else 3,
        )
        for path, start, end in ranges
    ]

    state = snapshot_complete(json.dumps(scanned), Inventory(True, {}), changed, head=True)

    assert state is complete
    # Without a complete inventory, no snapshot can be compared
    assert snapshot_complete(json.dumps(scanned), Inventory(False, {}), changed, head=True) is False
