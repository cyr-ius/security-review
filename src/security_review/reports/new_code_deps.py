"""Diff-aware classification of dependency findings (advisories and hygiene issues).

An advisory is identified by its ecosystem, its normalized package, the path of its manifest or
lockfile and its id, never by the version: a dependency whose version is unchanged keeps its
advisories as existing ones, even when they were published after the base scan. When the
version changed, the advisory database tells whether the base version was already affected.
Hygiene issues (``DEP-*``) are tied to manifest lines and are classified like code findings.

Like new_code, the classifier is independent of Git and persistence: callers provide the
findings, the inventories of the snapshots and a lookup of the advisory database.
"""

import json
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any

from ..deps.advisories import normalize_package
from ..deps.dependencies import is_dependency_file
from .new_code import (
    ChangedRange,
    ClassificationResult,
    FindingClassification,
    FindingSnapshot,
    classify_findings,
    normalize_path,
)

# Version of the inventory of a dependency scan (depscan.dependency_inventory)
INVENTORY_SCHEMA = 1
# Evidence of an advisory finding, written by depscan.to_findings: "name==version (ecosystem)"
_EVIDENCE = re.compile(r"(?P<package>[^\s=]+)==(?P<version>\S+) \((?P<ecosystem>[^()\s]+)\)")
HYGIENE_PREFIX = "DEP-"

Component = tuple[str, str]  # ecosystem, normalized package name
Lookup = Callable[[list[tuple[str, str, str]]], dict[tuple[str, str, str], set[str]]]


@dataclass(frozen=True)
class Inventory:
    """Resolved versions of each component of each dependency file of a snapshot."""

    complete: bool
    files: dict[str, dict[Component, frozenset[str]]]


@dataclass(frozen=True)
class DependencyFinding:
    """What the classifier reads of a dependency finding."""

    rule_id: str | None
    file_path: str | None
    line_start: int | None
    title: str
    evidence: str | None = None


@dataclass(frozen=True)
class AdvisoryIdentity:
    """The component an advisory finding is about."""

    path: str
    ecosystem: str
    package: str
    version: str
    advisory_id: str

    @property
    def component(self) -> Component:
        """Ecosystem and normalized name, the key of an inventory."""
        return self.ecosystem, self.package


@dataclass(frozen=True)
class DependencyResult:
    """Classification of one dependency finding, with the versions it compared."""

    result: ClassificationResult
    advisory: AdvisoryIdentity | None = None
    base_versions: tuple[str, ...] = ()


def parse_inventory(raw: str | None) -> Inventory | None:
    """Read a stored inventory; None when absent or malformed (an older or a broken report)."""
    try:
        data = json.loads(raw) if raw else None
    except TypeError, ValueError:
        return None
    if (
        not isinstance(data, dict)
        or data.get("schema_version") != INVENTORY_SCHEMA
        or not isinstance(data.get("complete"), bool)
        or not isinstance(data.get("files"), dict)
    ):
        return None
    files: dict[str, dict[Component, frozenset[str]]] = {}
    for path, items in data["files"].items():
        if not isinstance(path, str) or not isinstance(items, list):
            return None
        versions: dict[Component, set[str]] = {}
        for item in items:
            if not (
                isinstance(item, list) and len(item) == 3 and all(isinstance(v, str) for v in item)
            ):
                return None
            ecosystem, name, version = item
            versions.setdefault((ecosystem, name), set()).add(version)
        files[normalize_path(path)] = {key: frozenset(v) for key, v in versions.items()}
    return Inventory(data["complete"], files)


def advisory_identity(finding: DependencyFinding) -> AdvisoryIdentity | None:
    """The component of an advisory finding, None for a hygiene issue or an unreadable one."""
    rule = (finding.rule_id or "").strip().upper()
    if not rule or rule.startswith(HYGIENE_PREFIX) or not finding.file_path:
        return None
    match = _EVIDENCE.fullmatch((finding.evidence or "").strip())
    if match is None:
        return None
    ecosystem = match["ecosystem"]
    return AdvisoryIdentity(
        path=normalize_path(finding.file_path),
        ecosystem=ecosystem,
        package=normalize_package(ecosystem, match["package"]),
        version=match["version"],
        advisory_id=rule,
    )


def _renames(ranges: Iterable[ChangedRange]) -> dict[str, str]:
    """Head path of each renamed file, by its base path."""
    return {
        normalize_path(r.previous_path): normalize_path(r.path) for r in ranges if r.previous_path
    }


def snapshot_complete(
    scanned_files: str | None,
    inventory: Inventory | None,
    ranges: list[ChangedRange],
    *,
    head: bool,
) -> bool:
    """Whether a dependency snapshot can judge the dependency files of the diff.

    It needs a complete inventory, and every dependency file the diff changes on this side
    must be in the scan with its vulnerability check performed. A file absent on this side
    (deleted in the head, added since the base) needs nothing; an unchanged manifest whose
    check did not run is harmless: its dependencies did not change.
    """
    if inventory is None or not inventory.complete:
        return False
    try:
        files = json.loads(scanned_files or "[]")
    except TypeError, ValueError:
        return False
    if not isinstance(files, list):
        return False
    checked = {
        normalize_path(item["path"]): item.get("vulnerability_check") == "performed"
        and not item.get("reason")
        for item in files
        if isinstance(item, dict) and isinstance(item.get("path"), str)
    }
    sides: dict[str, bool] = {}
    for changed in ranges:
        path = changed.path if head else (changed.previous_path or changed.path)
        if not is_dependency_file(path):
            continue
        start = changed.start_line if head else changed.old_start_line
        # A change without line ranges (rename, mode) keeps the file on both sides
        whole = changed.start_line is None and changed.old_start_line is None
        key = normalize_path(path)
        sides[key] = sides.get(key, False) or start is not None or whole
    return all(checked.get(path, False) for path, present in sides.items() if present)


def classify_dependency_findings(
    head: list[DependencyFinding],
    base: list[DependencyFinding],
    ranges: list[ChangedRange],
    base_inventory: Inventory | None,
    lookup: Lookup,
    *,
    base_complete: bool = True,
) -> list[DependencyResult]:
    """Classify the dependency findings of the head against the base snapshot.

    ``lookup`` returns, for (ecosystem, package, version) triples, the ids and aliases (upper
    case) of the advisories of the current database that affect each version.
    """
    renamed = _renames(ranges)
    base_path = {head_path: base_path for base_path, head_path in renamed.items()}
    identities = [advisory_identity(item) for item in head]
    base_reported = {
        (renamed.get(a.path, a.path), a.component, a.advisory_id)
        for a in (advisory_identity(item) for item in base)
        if a is not None
    }
    files = base_inventory.files if base_inventory else {}

    def versions_at_base(advisory: AdvisoryIdentity) -> frozenset[str]:
        path = base_path.get(advisory.path, advisory.path)
        return files.get(path, {}).get(advisory.component, frozenset())

    queries: set[tuple[str, str, str]] = set()
    for advisory in identities:
        if advisory is None:
            continue
        before = versions_at_base(advisory)
        if before and advisory.version not in before:
            queries.add((advisory.ecosystem, advisory.package, advisory.version))
            queries |= {(advisory.ecosystem, advisory.package, v) for v in before}
    affected = lookup(sorted(queries)) if queries and base_complete else {}

    hygiene = [i for i, a in enumerate(identities) if a is None]
    hygiene_results = _classify_hygiene(
        [head[i] for i in hygiene], base, ranges, renamed, base_complete=base_complete
    )
    results: list[DependencyResult] = []
    hygiene_iter = iter(hygiene_results)
    for advisory in identities:
        if advisory is None:
            results.append(DependencyResult(next(hygiene_iter)))
            continue
        before = versions_at_base(advisory)
        results.append(
            DependencyResult(
                _classify_advisory(
                    advisory, before, base_reported, affected, base_complete=base_complete
                ),
                advisory,
                tuple(sorted(before)),
            )
        )
    return results


def _classify_advisory(
    advisory: AdvisoryIdentity,
    before: frozenset[str],
    base_reported: set[tuple[str, Component, str]],
    affected: dict[tuple[str, str, str], set[str]],
    *,
    base_complete: bool,
) -> ClassificationResult:
    """Classify one advisory finding of the head."""
    if not base_complete:
        return ClassificationResult(
            FindingClassification.INDETERMINATE,
            "incomplete_base",
            "The base dependency scan is missing or incomplete.",
        )
    if not before:
        return ClassificationResult(
            FindingClassification.NEW,
            "dependency_added",
            "The dependency is not in the base snapshot of this file: the change adds it.",
        )
    if advisory.version in before:
        return ClassificationResult(
            FindingClassification.EXISTING,
            "dependency_unchanged",
            "The dependency has the same version in the base snapshot: the advisory is not "
            "brought by the change (it may have been published since).",
        )
    head_key = (advisory.ecosystem, advisory.package, advisory.version)
    if advisory.advisory_id not in affected.get(head_key, set()):
        # The current database no longer holds the advisory for this version (withdrawn,
        # re-keyed): only the base findings can tell whether it is older than the change
        if (advisory.path, advisory.component, advisory.advisory_id) in base_reported:
            return ClassificationResult(
                FindingClassification.EXISTING,
                "advisory_unknown",
                "The advisory database no longer lists this advisory, but the base snapshot "
                "reported it.",
            )
        return ClassificationResult(
            FindingClassification.INDETERMINATE,
            "advisory_unknown",
            "The advisory database no longer lists this advisory: the base version cannot "
            "be checked against it.",
        )
    if any(
        advisory.advisory_id in affected.get((advisory.ecosystem, advisory.package, v), set())
        for v in before
    ):
        return ClassificationResult(
            FindingClassification.EXISTING,
            "version_changed_still_affected",
            "The version changed, but the base version is affected by the same advisory.",
        )
    return ClassificationResult(
        FindingClassification.NEW,
        "version_changed_introduces_advisory",
        "The version changed and the base version is not affected: the change brings the advisory.",
    )


def _hygiene_key(finding: DependencyFinding, path: str | None = None) -> str:
    """Identity of a hygiene issue: its rule, its file and its title (which names the
    package), unlike issue_fingerprint which keeps the file name only."""
    file_path = normalize_path(path or finding.file_path or "")
    return f"{(finding.rule_id or '').upper()}|{file_path}|{finding.title.strip().lower()}"


def _classify_hygiene(
    head: list[DependencyFinding],
    base: list[DependencyFinding],
    ranges: list[ChangedRange],
    renamed: dict[str, str],
    *,
    base_complete: bool,
) -> list[ClassificationResult]:
    """Classify hygiene issues by their key and their manifest line, like code findings."""
    base_items = [
        FindingSnapshot(
            fingerprint=_hygiene_key(item, renamed.get(normalize_path(item.file_path or ""))),
            file_path=item.file_path,
            line_start=item.line_start,
        )
        for item in base
        if advisory_identity(item) is None
    ]
    head_items = [
        FindingSnapshot(
            fingerprint=_hygiene_key(item), file_path=item.file_path, line_start=item.line_start
        )
        for item in head
    ]
    return classify_findings(head_items, base_items, ranges, base_complete=base_complete)


def dependency_changes(
    base: Inventory | None, head: Inventory | None, ranges: list[ChangedRange]
) -> dict[str, int] | None:
    """Components added, removed or whose versions changed between the snapshots, for
    information only (never judged); None when an inventory is missing or incomplete."""
    if base is None or head is None or not base.complete or not head.complete:
        return None
    renamed = _renames(ranges)
    before: dict[tuple[str, Component], frozenset[str]] = {
        (renamed.get(path, path), comp): versions
        for path, comps in base.files.items()
        for comp, versions in comps.items()
    }
    after = {
        (path, comp): versions
        for path, comps in head.files.items()
        for comp, versions in comps.items()
    }
    return {
        "added": sum(1 for key in after if key not in before),
        "removed": sum(1 for key in before if key not in after),
        "changed": sum(1 for key, v in after.items() if key in before and before[key] != v),
    }


def resolved_advisories(
    head: list[DependencyFinding], base: list[DependencyFinding], ranges: list[ChangedRange]
) -> int:
    """Advisories of the base snapshot that the head no longer reports (fixed by the change
    or by a removed dependency), for information only."""
    renamed = _renames(ranges)
    after = {
        (a.path, a.component, a.advisory_id)
        for a in (advisory_identity(item) for item in head)
        if a is not None
    }
    before = {
        (renamed.get(a.path, a.path), a.component, a.advisory_id)
        for a in (advisory_identity(item) for item in base)
        if a is not None
    }
    return len(before - after)


def lookup_details(advisory: AdvisoryIdentity | None) -> dict[str, Any]:
    """Fields of a stored classification that name the component of an advisory."""
    if advisory is None:
        return {"package": None, "version": None, "ecosystem": None, "advisory_id": None}
    return {
        "package": advisory.package,
        "version": advisory.version,
        "ecosystem": advisory.ecosystem,
        "advisory_id": advisory.advisory_id,
    }
