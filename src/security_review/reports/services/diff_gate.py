"""Diff-aware gate over exact whole-codebase scan snapshots."""

import json
from datetime import timedelta
from typing import Any

from sqlmodel import Session, col, delete, select

from ...storage.database import session_scope
from ...storage.models import (
    Finding,
    FindingStatus,
    NewCodeEvaluation,
    ReviewType,
    SecurityReport,
    Severity,
    effective_status,
    utcnow,
)
from .. import coverage, new_code, new_code_deps, policies

# Most ancestors of a merge base a client may offer as base snapshot candidates
MAX_BASE_CANDIDATES = 200
# Most changed ranges kept in a stored evaluation (the request accepts up to 10000)
MAX_STORED_CHANGED_RANGES = 500
# Most recent scan reports of one commit searched for a snapshot: past them, the commit has no
# snapshot (fail closed) rather than an unbounded read
MAX_SNAPSHOT_REPORTS = 50


def _marked_inexact(scan_summary: str | None) -> bool:
    """Whether the client marked the scanned tree as not exactly the commit of the report (an
    agent's scan of a modified working tree): such a report is never a snapshot. A summary
    without the mark (older client, scan without git) is accepted."""
    try:
        summary = json.loads(scan_summary or "{}")
    except TypeError, ValueError:
        return False
    return isinstance(summary, dict) and summary.get("exact") is False


# Snapshot kinds a client may require of a base candidate (DiffAwareBaseRequest.scans)
SNAPSHOT_TYPES = {"code": ReviewType.SCAN_CODEBASE, "deps": ReviewType.DEPENDENCY_SCAN}


def _snapshot_report(
    session: Session,
    project: str,
    ref: str,
    commit: str,
    review_type: ReviewType = ReviewType.SCAN_CODEBASE,
) -> SecurityReport | None:
    """Latest scan report of a kind (whole codebase by default) of an exact project, branch
    and commit, among those not marked inexact."""
    rows = session.exec(
        select(SecurityReport.id, SecurityReport.scan_summary)
        .where(
            SecurityReport.project == project,
            SecurityReport.branch == ref,
            SecurityReport.commit_sha == commit,
            SecurityReport.review_type == review_type,
        )
        .order_by(col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc())
        .limit(MAX_SNAPSHOT_REPORTS)
    ).all()
    for report_id, scan_summary in rows:
        if not _marked_inexact(scan_summary):
            return session.get(SecurityReport, report_id)
    return None


def _scan_summary(scan_summary: str | None) -> dict[str, Any] | None:
    """The file counts of a scan report, None when absent or malformed."""
    try:
        summary = json.loads(scan_summary or "{}")
    except TypeError, ValueError:
        return None
    if not isinstance(summary, dict) or not isinstance(summary.get("files"), int):
        return None
    return summary


def _excludes(summary: dict[str, Any] | None) -> list[str] | None:
    """Normalized exclusion globs of a scan summary (``tests/`` and ``./tests`` are the same),
    sorted; None when the client did not record them (older client)."""
    excludes = summary.get("excludes") if summary else None
    if not isinstance(excludes, list):
        return None
    globs = (g.strip().removeprefix("./").rstrip("/") for g in excludes if isinstance(g, str))
    return sorted({glob for glob in globs if glob})


def _globs_text(globs: list[str] | None, shown: int = 5) -> str:
    """Short text of exclusion globs for a classification reason (the first ``shown``, cut)."""
    if not globs:
        return "none"
    text = ", ".join(glob[:80] for glob in globs[:shown])
    return text + (f" and {len(globs) - shown} more" if len(globs) > shown else "")


def _skipped_paths(report: SecurityReport) -> set[str] | None:
    """Paths of the files a scan could not analyze; None when the report does not list them."""
    try:
        files = json.loads(report.scanned_files or "[]")
    except TypeError, ValueError:
        return None
    if not isinstance(files, list):
        return None
    return {
        new_code.normalize_path(item["path"])
        for item in files
        if isinstance(item, dict) and isinstance(item.get("path"), str) and item.get("reason")
    }


def find_base_snapshot(
    project: str, base_branch: str, candidates: list[str], scans: tuple[str, ...] = ("code",)
) -> dict[str, Any] | None:
    """The first candidate commit (nearest ancestor first) with a saved scan of every kind of
    ``scans`` (``code``, ``deps``) on the base branch.

    A pull request rarely starts from a commit whose scans were saved: the client offers the
    ancestors of its merge base and diffs from the commit found here instead. ``report_id`` is
    the report of the first kind of ``scans``.
    """
    if len(candidates) > MAX_BASE_CANDIDATES:
        raise ValueError(f"At most {MAX_BASE_CANDIDATES} base candidates are accepted")
    if not scans or any(kind not in SNAPSHOT_TYPES for kind in scans):
        raise ValueError(f"scans must hold some of {', '.join(SNAPSHOT_TYPES)}")
    commits = [commit.lower() for commit in candidates]
    with session_scope() as session:
        # The snapshot of a commit is its latest report not marked inexact, as the gate reads
        # it; small columns only: a report row holds the (large) list of its scanned files
        snapshots: dict[str, dict[str, tuple[int | None, dict[str, Any] | None]]] = {}
        for kind in dict.fromkeys(scans):
            rows = session.exec(
                select(SecurityReport.commit_sha, SecurityReport.id, SecurityReport.scan_summary)
                .where(
                    SecurityReport.project == project,
                    SecurityReport.branch == base_branch,
                    col(SecurityReport.commit_sha).in_(commits),
                    SecurityReport.review_type == SNAPSHOT_TYPES[kind],
                )
                .order_by(col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc())
            ).all()
            found = snapshots.setdefault(kind, {})
            for commit_sha, report_id, scan_summary in rows:
                if commit_sha not in found and not _marked_inexact(scan_summary):
                    found[commit_sha] = (report_id, _scan_summary(scan_summary))
        for commit in commits:
            chosen = {kind: snapshots[kind].get(commit, (None, None)) for kind in scans}
            if any(summary is None or summary["files"] <= 0 for _, summary in chosen.values()):
                continue
            if "deps" in chosen:
                deps = session.get(SecurityReport, chosen["deps"][0])
                if deps is None or not _inventory_complete(deps):
                    continue  # saved by an older version, or too many components to compare
            report_id, summary = chosen[scans[0]]
            excludes = _excludes(chosen["code"][1]) if "code" in chosen else None
            return {"commit": commit, "report_id": report_id, "excludes": excludes}
    return None


def _inventory_complete(report: SecurityReport) -> bool:
    """Whether a dependency scan report keeps a complete inventory of its components."""
    inventory = new_code_deps.parse_inventory(report.dependency_inventory)
    return inventory is not None and inventory.complete


def _advisory_lookup(
    queries: list[tuple[str, str, str]],
) -> dict[tuple[str, str, str], set[str]]:
    """Ids and aliases (upper case) of the advisories of the current database that affect
    each (ecosystem, normalized package, version)."""
    # Imported here: the advisory database is read only when a version changed
    from ...deps.advisories import Query, find_vulnerabilities, normalize_package

    found: dict[tuple[str, str, str], set[str]] = {query: set() for query in queries}
    for item in find_vulnerabilities([Query(*query) for query in queries]):
        key = (
            item["ecosystem"],
            normalize_package(item["ecosystem"], item["package"]),
            item["version"],
        )
        ids = [item["advisory_id"], *item.get("also_known_as", [])]
        found.setdefault(key, set()).update(str(value).upper() for value in ids)
    return found


def _dependency_finding(row: Finding) -> new_code_deps.DependencyFinding:
    """What the dependency classifier reads of a stored finding."""
    return new_code_deps.DependencyFinding(
        rule_id=row.rule_id,
        file_path=row.file_path,
        line_start=row.line_start,
        title=row.title,
        evidence=row.evidence,
    )


def _dependency_side(
    session: Session,
    project: str,
    branch: str,
    base_branch: str,
    base_commit: str,
    head_commit: str,
    ranges: list[new_code.ChangedRange],
) -> dict[str, Any]:
    """Classify the open findings of the head dependency scan against the base one."""

    def snapshot(commit: str, ref: str, head: bool):  # noqa: ANN202
        report = _snapshot_report(session, project, ref, commit, ReviewType.DEPENDENCY_SCAN)
        if report is None:
            return None, None, None, [], False
        inventory = new_code_deps.parse_inventory(report.dependency_inventory)
        summary = _scan_summary(report.scan_summary)
        complete = (
            summary is not None
            and summary["files"] > 0
            and new_code_deps.snapshot_complete(report.scanned_files, inventory, ranges, head=head)
        )
        rows = list(session.exec(select(Finding).where(Finding.report_id == report.id)).all())
        return report.id, report.created_at, inventory, rows, complete

    base_id, _, base_inventory, base_rows, base_complete = snapshot(base_commit, base_branch, False)
    head_id, head_created_at, head_inventory, head_rows, head_complete = snapshot(
        head_commit, branch, True
    )
    open_rows = [
        row
        for row in head_rows
        if effective_status(row.status, row.status_expires_at) == FindingStatus.OPEN
    ]
    base_items = [_dependency_finding(row) for row in base_rows]
    results = new_code_deps.classify_dependency_findings(
        [_dependency_finding(row) for row in open_rows],
        base_items,
        ranges,
        base_inventory,
        _advisory_lookup,
        base_complete=base_complete,
    )
    if not head_complete:
        results = [
            new_code_deps.DependencyResult(
                new_code.ClassificationResult(
                    new_code.FindingClassification.INDETERMINATE,
                    "incomplete_head",
                    "The head dependency scan is missing or incomplete.",
                ),
                item.advisory,
                item.base_versions,
            )
            for item in results
        ]
    return {
        "base_report_id": base_id,
        "head_report_id": head_id,
        "head_created_at": head_created_at,
        "base_complete": base_complete,
        "head_complete": head_complete,
        "classified": list(zip(open_rows, results, strict=True)),
        "changes": new_code_deps.dependency_changes(base_inventory, head_inventory, ranges),
        "resolved": new_code_deps.resolved_advisories(
            [_dependency_finding(row) for row in head_rows], base_items, ranges
        )
        if base_complete and head_complete
        else None,
    }


def evaluate_diff_aware_gate(
    project: str,
    branch: str,
    base_branch: str,
    base_commit: str,
    head_commit: str,
    changed_ranges: list[dict[str, Any]],
    fail_on: Severity | None = None,
    include_overall: bool = False,
    merge_base_commit: str | None = None,
    include_dependencies: bool = False,
) -> dict[str, Any]:
    """Classify head findings against exact scan snapshots and gate on new/unknown risks.

    Missing or incomplete snapshots never pass: the result is indeterminate and blocks until
    both commits have complete codebase scans (and, with ``include_dependencies``, complete
    dependency scans: see new_code_deps for the classification of their findings). A report
    marked inexact (a modified working tree) is no snapshot, and two snapshots scanned with
    different exclusion globs are not compared: the findings are indeterminate and the gate
    blocks. A head scan where OpenGrep gave up rules only blocks when the policy blocks the
    incomplete scans (policies.incomplete_scan). ``merge_base_commit`` is the merge base the
    client resolved when it compares with an older scanned ancestor (``base_commit``): both are
    kept in the result, so that an evaluation tells which baseline it really used.
    """
    ranges = [new_code.ChangedRange(**item) for item in changed_ranges]
    with session_scope() as session:
        skipped_changed: set[str] = set()

        excludes: dict[str, list[str] | None] = {}
        given_up: dict[str, int] = {}

        def snapshot(
            commit: str, ref: str, changed_paths: set[str]
        ) -> tuple[int | None, Any, list[Finding], bool]:
            report = _snapshot_report(session, project, ref, commit)
            if report is None:
                return None, None, [], False
            report_id = report.id
            report_created_at = report.created_at
            summary = _scan_summary(report.scan_summary)
            excludes[commit] = _excludes(summary)
            given_up[commit] = coverage.given_up(report.scan_summary)
            complete = summary is not None and summary["files"] > 0
            if complete and summary.get("skipped", 0):
                # A file the scan skipped hides only its own findings: the snapshot is still
                # complete unless that file is part of the diff (its findings are the question).
                skipped = _skipped_paths(report)
                missed = changed_paths if skipped is None else skipped & changed_paths
                skipped_changed.update(missed)
                complete = skipped is not None and not missed
            findings = list(
                session.exec(select(Finding).where(Finding.report_id == report_id)).all()
            )
            return report_id, report_created_at, findings, complete

        base_paths = {new_code.normalize_path(r.previous_path or r.path) for r in ranges}
        head_paths = {new_code.normalize_path(r.path) for r in ranges}
        base_report_id, _, base_rows, base_complete = snapshot(base_commit, base_branch, base_paths)
        head_report_id, head_created_at, head_rows, head_complete = snapshot(
            head_commit, branch, head_paths
        )
        # Unknown exclusions (older client) are not compared; different ones hide findings on
        # one side only, which would look new or fixed
        base_excludes, head_excludes = excludes.get(base_commit), excludes.get(head_commit)
        exclusions_match = (
            base_excludes is None or head_excludes is None or base_excludes == head_excludes
        )
        # Repeated in every classification: short, the full lists are in the result once
        mismatch_reason = (
            "The base and head codebase scans excluded different paths "
            f"(base: {_globs_text(base_excludes)}; head: {_globs_text(head_excludes)})."
        )
        applied = policies.applied_policy(session, project)
        reference, rules = applied if applied is not None else (None, None)
        threshold = policies.gate_fail_on(rules, fail_on)

        base_items = [
            new_code.FindingSnapshot(
                fingerprint=row.fingerprint or "",
                file_path=row.file_path,
                line_start=row.line_start,
                analysis_evidence=row.analysis_evidence,
            )
            for row in base_rows
            if row.fingerprint
        ]
        open_rows = [
            row
            for row in head_rows
            if effective_status(row.status, row.status_expires_at) == FindingStatus.OPEN
        ]
        rows_with_fingerprints = [row for row in open_rows if row.fingerprint]
        head_items = [
            new_code.FindingSnapshot(
                fingerprint=row.fingerprint or "",
                file_path=row.file_path,
                line_start=row.line_start,
                analysis_evidence=row.analysis_evidence,
            )
            for row in rows_with_fingerprints
        ]
        results = new_code.classify_findings(
            head_items,
            base_items,
            ranges,
            base_complete=base_complete,
        )
        result_by_id = {
            row.id: result for row, result in zip(rows_with_fingerprints, results, strict=True)
        }
        classified: list[tuple[Finding, new_code.ClassificationResult]] = []
        for row in open_rows:
            if not row.fingerprint:
                result = new_code.ClassificationResult(
                    new_code.FindingClassification.INDETERMINATE,
                    "missing_fingerprint",
                    "The finding has no stable fingerprint.",
                )
            else:
                result = result_by_id[row.id]
            if not exclusions_match:
                result = new_code.ClassificationResult(
                    new_code.FindingClassification.INDETERMINATE,
                    "exclusions_mismatch",
                    mismatch_reason,
                )
            if not head_complete:
                result = new_code.ClassificationResult(
                    new_code.FindingClassification.INDETERMINATE,
                    "incomplete_head",
                    "The head codebase scan is missing or incomplete.",
                )
            classified.append((row, result))

        deps: dict[str, Any] | None = None
        dep_classified: list[tuple[Finding, new_code_deps.DependencyResult]] = []
        if include_dependencies:
            deps = _dependency_side(
                session, project, branch, base_branch, base_commit, head_commit, ranges
            )
            dep_classified = deps["classified"]
        judged = classified + [(row, item.result) for row, item in dep_classified]

        included = [
            row
            for row, result in judged
            if result.classification != new_code.FindingClassification.EXISTING
        ]
        items = []
        for row in included:
            items.append(
                policies.PolicyItem(
                    row.id or 0,
                    row.severity,
                    row.category,
                    row.cwe,
                    row.rule_id,
                    row.first_seen_at or head_created_at or utcnow(),
                )
            )
        violations, blocking = policies.evaluate(rules, items, threshold)
        incomplete = policies.incomplete_scan(rules, given_up.get(head_commit, 0))
        violations += incomplete
        overall_items = [
            policies.PolicyItem(
                row.id or 0,
                row.severity,
                row.category,
                row.cwe,
                row.rule_id,
                row.first_seen_at or head_created_at or utcnow(),
            )
            for row, _ in judged
        ]
        overall_violations, overall_blocking = policies.evaluate(rules, overall_items, threshold)
        overall_passed = not overall_blocking
        # Indeterminate findings are judged like new ones (included above): they block at the
        # threshold of the policy, while missing or incomplete snapshots block on their own.
        deps_complete = deps is None or (deps["base_complete"] and deps["head_complete"])
        new_code_passed = (
            not blocking
            and not incomplete
            and base_complete
            and head_complete
            and exclusions_match
            and deps_complete
        )
        passed = new_code_passed and (overall_passed if include_overall else True)
        counts = {
            kind.value: sum(result.classification == kind for _, result in judged)
            for kind in new_code.FindingClassification
        }
        dep_counts = {
            kind.value: sum(item.result.classification == kind for _, item in dep_classified)
            for kind in new_code.FindingClassification
        }
        details = [
            {
                "kind": "code",
                "finding_id": row.id,
                "fingerprint": row.fingerprint,
                "classification": result.classification.value,
                "method": result.method,
                "reason": result.reason,
                "file_path": row.file_path,
                "line_start": row.line_start,
                "analysis_evidence": row.analysis_evidence,
            }
            for row, result in classified
        ]
        details += [
            {
                "kind": "dependency",
                "finding_id": row.id,
                "fingerprint": row.fingerprint,
                "classification": item.result.classification.value,
                "method": item.result.method,
                "reason": item.result.reason,
                "file_path": row.file_path,
                "line_start": row.line_start,
                "analysis_evidence": None,
                **new_code_deps.lookup_details(item.advisory),
                "base_versions": list(item.base_versions[:20]),
            }
            for row, item in dep_classified
        ]

    return {
        "project": project,
        "branch": branch,
        "base_branch": base_branch,
        "base_commit": base_commit,
        "merge_base_commit": merge_base_commit or base_commit,
        "base_fallback": bool(merge_base_commit) and merge_base_commit != base_commit,
        "head_commit": head_commit,
        "base_report_id": base_report_id,
        "head_report_id": head_report_id,
        "base_complete": base_complete,
        "head_complete": head_complete,
        "base_given_up_rules": given_up.get(base_commit, 0),
        "head_given_up_rules": given_up.get(head_commit, 0),
        "skipped_changed_files": sorted(skipped_changed)[:100],
        "exclusions_match": exclusions_match,
        "base_excludes": base_excludes,
        "head_excludes": head_excludes,
        "fail_on": threshold.value if threshold else None,
        "policy": reference,
        "passed": passed,
        "new_code_passed": new_code_passed,
        "overall_evaluated": include_overall,
        "overall_passed": overall_passed if include_overall else None,
        "overall_blocking_findings": len(overall_blocking) if include_overall else None,
        "overall_violations": overall_violations if include_overall else [],
        "blocking_findings": len(blocking | (overall_blocking if include_overall else set())),
        "new_findings": counts["new"],
        "existing_findings": counts["existing"],
        "indeterminate_findings": counts["indeterminate"],
        "dependencies_evaluated": include_dependencies,
        "dependency_base_report_id": deps["base_report_id"] if deps else None,
        "dependency_head_report_id": deps["head_report_id"] if deps else None,
        "dependency_base_complete": deps["base_complete"] if deps else None,
        "dependency_head_complete": deps["head_complete"] if deps else None,
        "dependency_new_findings": dep_counts["new"] if deps else None,
        "dependency_existing_findings": dep_counts["existing"] if deps else None,
        "dependency_indeterminate_findings": dep_counts["indeterminate"] if deps else None,
        "dependency_changes": deps["changes"] if deps else None,
        "resolved_advisories": deps["resolved"] if deps else None,
        "violations": violations,
        "changed_ranges": changed_ranges,
        "classifications": details,
    }


def save_diff_aware_evaluation(result: dict[str, Any]) -> dict[str, Any]:
    """Persist one immutable evaluation without changing findings or their triage state.

    Only the first MAX_STORED_CHANGED_RANGES changed ranges are kept, with their total, so that
    a pipeline token cannot store an unbounded diff at every run.
    """
    ranges = result.get("changed_ranges") or []
    result = {
        **result,
        "changed_ranges": ranges[:MAX_STORED_CHANGED_RANGES],
        "changed_ranges_total": len(ranges),
    }
    with session_scope() as session:
        evaluation = NewCodeEvaluation(
            project=result["project"],
            branch=result["branch"],
            base_branch=result["base_branch"],
            base_commit=result["base_commit"],
            head_commit=result["head_commit"],
            base_report_id=result["base_report_id"],
            head_report_id=result["head_report_id"],
            result=result,
        )
        session.add(evaluation)
        session.flush()
        session.refresh(evaluation)
        return {"id": evaluation.id, "created_at": evaluation.created_at}


def prune_evaluations(retention_days: int) -> int:
    """Delete the New Code evaluations older than ``retention_days`` days (0: none)."""
    if not retention_days:
        return 0
    cutoff = utcnow() - timedelta(days=retention_days)
    with session_scope() as session:
        result = session.execute(
            delete(NewCodeEvaluation).where(col(NewCodeEvaluation.created_at) < cutoff)
        )
        return result.rowcount or 0


# Outcomes of secreview_new_code_evaluations, always exposed (0 until the first one)
EVALUATION_OUTCOMES = ("passed", "blocked", "incomplete")


def evaluation_counts() -> dict[str, Any]:
    """Stored New Code evaluations by outcome (``incomplete``: blocked by a missing or
    incomplete code or dependency snapshot), their indeterminate findings and their dependency
    findings by classification, for the Prometheus metrics.

    Only a few values of each stored result are read, not the result itself.
    """
    result = NewCodeEvaluation.result
    outcomes = dict.fromkeys(EVALUATION_OUTCOMES, 0)
    indeterminate = 0
    dependencies = dict.fromkeys(("new", "existing", "indeterminate"), 0)
    with session_scope() as session:
        rows = session.exec(
            select(
                result["passed"].as_boolean(),
                result["base_complete"].as_boolean(),
                result["head_complete"].as_boolean(),
                result["indeterminate_findings"].as_integer(),
                result["dependency_base_complete"].as_boolean(),
                result["dependency_head_complete"].as_boolean(),
                result["dependency_new_findings"].as_integer(),
                result["dependency_existing_findings"].as_integer(),
                result["dependency_indeterminate_findings"].as_integer(),
            )
        ).all()
    for passed, base_ok, head_ok, unknown, deps_base, deps_head, *deps in rows:
        if passed:
            outcomes["passed"] += 1
        elif False in (base_ok, head_ok, deps_base, deps_head):
            outcomes["incomplete"] += 1
        else:
            outcomes["blocked"] += 1
        indeterminate += unknown or 0
        for kind, count in zip(dependencies, deps, strict=True):
            dependencies[kind] += count or 0
    return {
        "outcomes": outcomes,
        "indeterminate_findings": indeterminate,
        "dependency_findings": dependencies,
    }


def get_latest_diff_aware_evaluation(
    project: str, branch: str, head_commit: str
) -> dict[str, Any] | None:
    """Read the latest evaluation for an exact project, branch and head commit."""
    with session_scope() as session:
        evaluation = session.exec(
            select(NewCodeEvaluation)
            .where(
                NewCodeEvaluation.project == project,
                NewCodeEvaluation.branch == branch,
                NewCodeEvaluation.head_commit == head_commit,
            )
            .order_by(
                col(NewCodeEvaluation.created_at).desc(),
                col(NewCodeEvaluation.id).desc(),
            )
            .limit(1)
        ).first()
        if evaluation is None:
            return None
        return {**evaluation.result, "id": evaluation.id, "created_at": evaluation.created_at}
