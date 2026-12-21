"""Diff-aware classification of findings using optional engine data-flow evidence.

The classifier is deliberately independent of Git, persistence and scan engines. Callers provide
base/head findings and the changed line ranges computed from their repository history.
"""

from dataclasses import dataclass
from enum import StrEnum
from pathlib import PurePosixPath
from typing import Any


class FindingClassification(StrEnum):
    """Relationship of a head finding to the base revision."""

    NEW = "new"
    EXISTING = "existing"
    INDETERMINATE = "indeterminate"


@dataclass(frozen=True)
class ChangedRange:
    """A changed line interval in the head revision."""

    path: str
    start_line: int
    end_line: int
    previous_path: str | None = None

    def __post_init__(self) -> None:
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValueError("A changed range needs a valid, one-based line interval")


@dataclass(frozen=True)
class FindingSnapshot:
    """The stable identity and optional analysis evidence of one finding."""

    fingerprint: str
    file_path: str | None = None
    line_start: int | None = None
    analysis_evidence: dict[str, Any] | None = None


@dataclass(frozen=True)
class ClassificationResult:
    """Classification together with an auditable method and reason."""

    classification: FindingClassification
    method: str
    reason: str


def _path(value: str) -> str:
    """Normalize a repository-relative path without resolving it on the host."""
    return PurePosixPath(value.replace("\\", "/")).as_posix().removeprefix("./")


def _trace_locations(finding: FindingSnapshot) -> set[tuple[str, int, str]]:
    """Read only location metadata from an engine-neutral trace payload."""
    evidence = finding.analysis_evidence
    if not isinstance(evidence, dict) or evidence.get("schema_version") != 1:
        return set()
    trace = evidence.get("trace")
    if not isinstance(trace, list):
        return set()
    locations: set[tuple[str, int, str]] = set()
    for node in trace:
        if not isinstance(node, dict):
            continue
        path, line, role = node.get("path"), node.get("line"), node.get("role")
        if (
            isinstance(path, str)
            and isinstance(line, int)
            and not isinstance(line, bool)
            and line > 0
            and isinstance(role, str)
        ):
            locations.add((_path(path), line, role))
    return locations


def _touches(
    locations: set[tuple[str, int, str]], changed_ranges: tuple[ChangedRange, ...]
) -> bool:
    return any(
        _path(path) == _path(changed.path)
        and start <= line <= end
        for path, line, _role in locations
        for changed in changed_ranges
        for start, end in ((changed.start_line, changed.end_line),)
    )


def classify_finding(
    head: FindingSnapshot,
    base_findings: list[FindingSnapshot],
    changed_ranges: list[ChangedRange],
    *,
    base_complete: bool = True,
) -> ClassificationResult:
    """Classify a head finding against the base snapshot and changed source ranges.

    Fingerprints identify recurring issues; optional trace locations determine whether a
    previously known taint path intersects the pull request. Missing base evidence is never
    silently interpreted as proof that a finding is existing.
    """
    if not base_complete:
        return ClassificationResult(
            FindingClassification.INDETERMINATE,
            "incomplete_base",
            "The base analysis is missing or incomplete.",
        )

    previous = [item for item in base_findings if item.fingerprint == head.fingerprint]
    if not previous:
        return ClassificationResult(
            FindingClassification.NEW,
            "fingerprint",
            "No finding with this fingerprint exists in the base snapshot.",
        )

    ranges = tuple(changed_ranges)
    head_trace = _trace_locations(head)
    base_trace = set().union(*(_trace_locations(item) for item in previous))

    if head_trace or base_trace:
        if not head_trace or not base_trace:
            return ClassificationResult(
                FindingClassification.INDETERMINATE,
                "taint_path",
                "Comparable taint-path evidence is unavailable in one of the snapshots.",
            )
        changed_trace = _touches(head_trace, ranges)
        head_nodes = {(path, role) for path, _line, role in head_trace}
        base_nodes = {(path, role) for path, _line, role in base_trace}
        changed_nodes = head_nodes - base_nodes
        if changed_trace or changed_nodes:
            return ClassificationResult(
                FindingClassification.NEW,
                "taint_path",
                "A taint-path location is changed or newly present in the head snapshot.",
            )
        return ClassificationResult(
            FindingClassification.EXISTING,
            "taint_path",
            "The finding fingerprint and recorded taint path are unchanged.",
        )

    # Without comparable path evidence, a changed finding location cannot be safely
    # attributed to an unrelated edit in the same file.
    if head.file_path and head.line_start:
        if any(
            (
                _path(head.file_path) == _path(change.path)
                or (change.previous_path and _path(head.file_path) == _path(change.previous_path))
            )
            and change.start_line <= head.line_start <= change.end_line
            for change in ranges
        ):
            return ClassificationResult(
                FindingClassification.INDETERMINATE,
                "fingerprint_fallback",
                "The finding location changed but comparable taint-path evidence is unavailable.",
            )

    return ClassificationResult(
        FindingClassification.EXISTING,
        "fingerprint_fallback",
        "The finding fingerprint exists in the base snapshot; no changed finding location "
        "could be established.",
    )
