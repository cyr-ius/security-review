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
    start_line: int | None = None
    end_line: int | None = None
    previous_path: str | None = None
    old_start_line: int | None = None
    old_end_line: int | None = None

    def __post_init__(self) -> None:
        for start, end in (
            (self.start_line, self.end_line),
            (self.old_start_line, self.old_end_line),
        ):
            if (start is None) != (end is None) or (
                start is not None and (start < 1 or end is None or end < start)
            ):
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


def normalize_path(value: str) -> str:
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
            locations.add((normalize_path(path), line, role))
    return locations


def _touches(
    locations: set[tuple[str, int, str]],
    changed_ranges: tuple[ChangedRange, ...],
    *,
    previous: bool = False,
) -> bool:
    """Whether a trace location intersects the old or new side of a changed range."""
    ranges_by_path: dict[str, list[tuple[int, int]]] = {}
    for changed in changed_ranges:
        start = changed.old_start_line if previous else changed.start_line
        end = changed.old_end_line if previous else changed.end_line
        changed_path = changed.previous_path if previous else changed.path
        if start is not None and end is not None:
            ranges_by_path.setdefault(normalize_path(changed_path or changed.path), []).append(
                (start, end)
            )

    for path, line, _role in locations:
        if any(start <= line <= end for start, end in ranges_by_path.get(normalize_path(path), ())):
            return True
    return False


def _classify_finding(
    head: FindingSnapshot,
    previous: list[FindingSnapshot],
    ranges: tuple[ChangedRange, ...],
    *,
    base_complete: bool,
) -> ClassificationResult:
    """Classify one finding after its base candidates have been selected."""
    if not base_complete:
        return ClassificationResult(
            FindingClassification.INDETERMINATE,
            "incomplete_base",
            "The base analysis is missing or incomplete.",
        )

    if not previous:
        return ClassificationResult(
            FindingClassification.NEW,
            "fingerprint",
            "No finding with this fingerprint exists in the base snapshot.",
        )

    head_trace = _trace_locations(head)
    base_trace = set().union(*(_trace_locations(item) for item in previous))

    if head_trace or base_trace:
        if not head_trace or not base_trace:
            return ClassificationResult(
                FindingClassification.INDETERMINATE,
                "taint_path",
                "Comparable taint-path evidence is unavailable in one of the snapshots.",
            )
        changed_trace = _touches(head_trace, ranges) or _touches(base_trace, ranges, previous=True)
        head_nodes = {(path, role) for path, _line, role in head_trace}
        renamed_paths = {
            normalize_path(change.previous_path): normalize_path(change.path)
            for change in ranges
            if change.previous_path
        }
        base_nodes = {(renamed_paths.get(path, path), role) for path, _line, role in base_trace}
        changed_nodes = head_nodes ^ base_nodes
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

    if not ranges:
        return ClassificationResult(
            FindingClassification.EXISTING,
            "fingerprint_fallback",
            "The finding fingerprint exists in the base snapshot and no source changes were "
            "supplied.",
        )
    if head.file_path is None or head.line_start is None:
        return ClassificationResult(
            FindingClassification.INDETERMINATE,
            "fingerprint_fallback",
            "The finding fingerprint exists in the base snapshot, but the finding has no "
            "location to compare with the changed code.",
        )
    # Without a taint path, the match location is the only evidence: a finding whose line is
    # untouched on both sides of the diff is the base finding, whatever else changed.
    head_location = {(normalize_path(head.file_path), head.line_start, "match")}
    base_locations = {
        (normalize_path(item.file_path), item.line_start, "match")
        for item in previous
        if item.file_path is not None and item.line_start is not None
    }
    if _touches(head_location, ranges) or _touches(base_locations, ranges, previous=True):
        return ClassificationResult(
            FindingClassification.INDETERMINATE,
            "fingerprint_location",
            "The finding fingerprint exists in the base snapshot, but its matched line is "
            "changed and the exploit path cannot be compared without taint-path evidence.",
        )
    return ClassificationResult(
        FindingClassification.EXISTING,
        "fingerprint_location",
        "The finding fingerprint exists in the base snapshot and its matched line is unchanged.",
    )


def classify_findings(
    head_findings: list[FindingSnapshot],
    base_findings: list[FindingSnapshot],
    changed_ranges: list[ChangedRange],
    *,
    base_complete: bool = True,
) -> list[ClassificationResult]:
    """Classify many findings using one fingerprint index of the base snapshot."""
    base_by_fingerprint: dict[str, list[FindingSnapshot]] = {}
    for item in base_findings:
        base_by_fingerprint.setdefault(item.fingerprint, []).append(item)

    ranges = tuple(changed_ranges)
    return [
        _classify_finding(
            head,
            base_by_fingerprint.get(head.fingerprint, []),
            ranges,
            base_complete=base_complete,
        )
        for head in head_findings
    ]


def classify_finding(
    head: FindingSnapshot,
    base_findings: list[FindingSnapshot],
    changed_ranges: list[ChangedRange],
    *,
    base_complete: bool = True,
) -> ClassificationResult:
    """Classify one finding against a base snapshot."""
    return classify_findings(
        [head],
        base_findings,
        changed_ranges,
        base_complete=base_complete,
    )[0]
