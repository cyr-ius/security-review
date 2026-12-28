"""Markdown renderings, gate evaluation and SARIF items."""

import re
from collections import Counter
from collections.abc import Collection, Sequence

from sqlalchemy import ColumnElement, func
from sqlmodel import Session, col, select

from ...config import get_settings
from ...prompts import fenced
from ...storage.database import session_scope
from ...storage.models import (
    MAX_BRANCH_CHARS,
    SEVERITY_RANK,
    Finding,
    FindingPublic,
    FindingStatus,
    FindingStatusFilter,
    ReviewType,
    SecurityReport,
    SecurityReportPublic,
    Severity,
    UnbranchedReports,
    as_utc,
    effective_status,
    utcnow,
)
from ...storage.project_names import normalize_project
from .. import coverage, policies
from .core import (
    DISMISSAL_EXPIRY_WARNING,
    NotFoundError,
    _branch_filter,
    _current,
    _expiring_dismissal,
    _lineage_filter,
    _new_code_filter,
    _status_is,
)
from .findings import _project_finding, list_project_findings, project_posture
from .scope import check_project_scope


def _files_markdown(report: SecurityReportPublic) -> list[str]:
    """Render the files a review read and the scan leads it left unread (counts, and the files
    with the most unread leads)."""
    lines: list[str] = []
    scans = [r for r in report.related_reports if r.scan_summary]
    for related in scans:
        summary = related.scan_summary
        kind = related.review_type.value if related.review_type else "scan"
        lines.append(
            f"Linked {kind} #{related.id}: {summary.files} file(s), "
            f"{summary.with_matches} with leads or findings."
        )
    if report.files_reviewed:
        lines.append(f"Files read by the reviewer: {len(report.files_reviewed)}.")
    if report.unreviewed_leads:
        first = report.unreviewed_leads[:MAX_UNREVIEWED_IN_MARKDOWN]
        more = len(report.unreviewed_leads) - len(first)
        lines.append(
            f"Files with scan leads not read ({len(report.unreviewed_leads)}): "
            + ", ".join(f"{lead.path} ({lead.matches})" for lead in first)
            + (f" and {more} more." if more else ".")
        )
    return ["", *lines] if lines else []


# Files with unread scan leads listed in the Markdown of a review
MAX_UNREVIEWED_IN_MARKDOWN = 20


def _coverage_markdown(report: SecurityReportPublic) -> list[str]:
    """Render the declared coverage of a report (nothing when none was declared)."""
    files = _files_markdown(report) if report.scanned_files == [] else []
    if not report.checklist_results and not report.scan_rules and not files:
        return []
    lines = ["", "## Coverage", *files]
    if report.checklist_results:
        counts = Counter(r.outcome.value for r in report.checklist_results)
        lines += [
            "",
            "Checklist: " + ", ".join(f"{n} {o}" for o, n in sorted(counts.items())) + ".",
            "",
            "| Item | Title | Outcome |",
            "|---|---|---|",
        ]
        lines += [
            f"| {r.item_id} | {r.title.replace('|', '/')} | {r.outcome.value} |"
            for r in report.checklist_results
        ]
    if report.scan_rules:
        confirmed = {f.rule_id.strip().upper() for f in report.findings if f.rule_id}
        dismissed = [x for x in report.scan_rules if x not in confirmed]
        lines += ["", f"Scan leads: {', '.join(report.scan_rules)}."]
        if dismissed:
            lines.append(f"Dismissed (no finding): {', '.join(dismissed)}.")
    return lines


def _finding_location(finding: FindingPublic) -> str:
    """Return ``path:start-end`` of a finding (empty without a file path)."""
    location = ""
    if finding.file_path:
        location = finding.file_path
        if finding.line_start:
            location += f":{finding.line_start}"
            if finding.line_end and finding.line_end != finding.line_start:
                location += f"-{finding.line_end}"
    return location


def _finding_markdown(finding: FindingPublic, report_line: str | None = None) -> list[str]:
    """Render one finding as a Markdown section (title, location, references, details)."""
    location = _finding_location(finding)
    refs = ", ".join(x for x in (finding.cwe, finding.owasp) if x)
    lines = [
        "",
        f"### [{finding.severity.value.upper()}] {finding.title} (#{finding.id}, "
        f"{finding.status.value})",
    ]
    if location:
        lines.append(f"- **Location**: `{location}`")
    if refs:
        lines.append(f"- **References**: {refs}")
    if report_line:
        lines.append(f"- **Report**: {report_line}")
    if finding.original_severity:
        # On one line: the justification is free text typed by a person
        reason = " ".join((finding.severity_reason or "").split())
        lines.append(
            f"- **Severity raised** from {finding.original_severity.value} by "
            f"{finding.severity_changed_by}: {reason}"
        )
    lines += ["", finding.description]
    if finding.evidence:
        # The evidence comes from the reviewed code: it must not close its block
        lines += ["", fenced(finding.evidence)]
    if finding.recommendation:
        lines += ["", f"**Recommendation**: {finding.recommendation}"]
    return lines


def format_duration(milliseconds: int) -> str:
    """Short human form of a duration: ``350 ms``, ``12 s``, ``3 min 5 s``, ``1 h 2 min``."""
    if milliseconds < 1000:
        return f"{milliseconds} ms"
    minutes, seconds = divmod(milliseconds // 1000, 60)
    if not minutes:
        return f"{seconds} s"
    hours, minutes = divmod(minutes, 60)
    return f"{hours} h {minutes} min" if hours else f"{minutes} min {seconds} s"


def render_report_markdown(report: SecurityReportPublic) -> str:
    """Render a stored report as Markdown (for humans, MRs and tickets)."""
    lines = [
        f"# Security report #{report.id} - {report.project}",
        "",
        f"- **Risk level**: {report.risk_level.value.upper()}",
        f"- **Date**: {report.created_at.isoformat()}",
    ]
    duration = None if report.duration_ms is None else format_duration(report.duration_ms)
    for label, value in (
        ("Duration", duration),
        ("Repository", report.repository),
        ("Branch", report.branch),
        ("Commit", report.commit_sha),
        ("Review type", report.review_type and report.review_type.value),
        ("Reviewer", report.reviewer),
        ("Author", report.author),
        ("Submitted by", report.submitted_by),
        ("Scope", report.scope),
        (
            "Related reports",
            ", ".join(
                f"#{r.id} ({r.review_type.value if r.review_type else 'review'})"
                for r in report.related_reports
            ),
        ),
    ):
        if value:
            lines.append(f"- **{label}**: {value}")
    lines += ["", "## Summary", "", report.summary]
    lines += _coverage_markdown(report)
    lines += ["", f"## Findings ({len(report.findings)})"]

    ordered = sorted(report.findings, key=lambda f: (-SEVERITY_RANK[f.severity], f.id))
    if not ordered:
        lines += ["", "No finding recorded."]
    for finding in ordered:
        lines += _finding_markdown(finding)
    return "\n".join(lines) + "\n"


# File name suggested to the developer for the findings report of a project
FINDINGS_REPORT_FILE = "SECURITY_REPORT.md"


def render_findings_markdown(
    project: str,
    include_resolved: bool = False,
    projects: Collection[str] | None = None,
    compact: bool = False,
) -> str:
    """Render the current findings of a project as one Markdown document (SECURITY_REPORT.md).

    Open findings by default (an expired decision counts as open), every status with
    ``include_resolved``; an issue reported again is listed once, worst severity first. At most
    SECREVIEW_MAX_LIST_LIMIT findings are detailed: the document says how many are left out.
    ``projects`` is the scope of a restricted caller. ``compact`` gives one line per finding
    (severity, title, location, id) instead of its details: a much smaller document.
    """
    project = normalize_project(project)
    check_project_scope(projects, project)
    statuses = (
        list(FindingStatusFilter)
        if include_resolved
        else [FindingStatusFilter.OPEN, FindingStatusFilter.UNREAD]
    )
    posture = project_posture(project)
    listed = list_project_findings(
        project, statuses, limit=get_settings().max_list_limit, projects=projects
    )
    counts = posture["open_findings_by_severity"]
    worst = posture["worst_open_severity"]
    lines = [
        f"# Security report - {project}",
        "",
        f"- **Generated**: {utcnow().replace(microsecond=0).isoformat()}",
        f"- **Reports**: {posture['reports_total']}",
        f"- **Open findings**: {posture['open_findings_total']}"
        + (f" (worst: {worst.upper()})" if worst else ""),
        f"- **Observations (info)**: {posture['open_observations']}",
        "",
        "| Severity | Open |",
        "|---|---|",
        *(f"| {severity.value} | {counts[severity.value]} |" for severity in Severity),
        "",
        f"## {'Findings' if include_resolved else 'Open findings'} ({listed['total']})",
    ]
    if not listed["findings"]:
        lines += ["", "No finding recorded." if include_resolved else "No open finding."]
    elif compact:
        lines.append("")
    for item in listed["findings"]:
        context = [f"#{item['report_id']}", as_utc(item["report_created_at"]).date().isoformat()]
        context += [value for value in (item["branch"], item["commit_sha"]) if value]
        finding = FindingPublic.model_validate(item)
        # An expired acceptance is listed as open, as the gate counts it
        finding.status = effective_status(finding.status, finding.status_expires_at)
        if compact:
            location = _finding_location(finding)
            lines.append(
                f"- [{finding.severity.value.upper()}] {finding.title}"
                + (f" - `{location}`" if location else "")
                + f" (#{finding.id}, {finding.status.value})"
            )
        else:
            lines += _finding_markdown(finding, ", ".join(context))
    if listed["total"] > len(listed["findings"]):
        lines += [
            "",
            f"_{listed['total'] - len(listed['findings'])} more findings are not listed here "
            "(SECREVIEW_MAX_LIST_LIMIT): see the web interface or export_sarif._",
        ]
    return "\n".join(lines) + "\n"


def _gate_threshold(fail_on: Severity | None, rules: policies.PolicyRules | None) -> int:
    """Rank of the lowest severity whose dismissals may block the gate again when they expire:
    that of ``fail_on`` or of the lowest severity the policy limits (every severity when the
    policy limits none but blocks categories, CWEs or rules)."""
    ranks = [SEVERITY_RANK[fail_on]] if fail_on is not None else []
    if rules is not None:
        lowest = policies.lowest_limited_severity(rules)
        ranks.append(SEVERITY_RANK[lowest] if lowest is not None else 0)
    return min(ranks) if ranks else SEVERITY_RANK[policies.fallback_fail_on()]


def _incomplete_scan(
    session: Session,
    project: str,
    rules: policies.PolicyRules | None,
    *where: ColumnElement[bool],
) -> list[dict]:
    """Violation of the latest code scan of ``project`` among the reports ``where`` selects,
    when it is incomplete and the policy blocks it (see policies.incomplete_scan)."""
    if rules is None or not rules.block_incomplete_scans:
        return []
    summary = session.exec(
        select(SecurityReport.scan_summary)
        .where(
            SecurityReport.project == project,
            SecurityReport.review_type == ReviewType.SCAN_CODEBASE,
            *where,
        )
        .order_by(col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc())
        .limit(1)
    ).first()
    return policies.incomplete_scan(rules, coverage.given_up(summary))


# Projects whose open findings one query of gate_states reads
_GATE_BATCH = 200


def gate_states(projects: Sequence[str]) -> dict[str, dict]:
    """Gate of several known projects (normalized) at once, as evaluate_gate judges it without
    ``fail_on``: ``passed``, ``blocking_findings``, the name of the ``policy`` and the
    ``fail_on`` severity threshold it applies (see policies.gate_fail_on). For the list
    of the projects: no violation details."""
    now = utcnow()
    states: dict[str, dict] = {}
    fallback = policies.fallback_fail_on()
    with session_scope() as session:
        for start in range(0, len(projects), _GATE_BATCH):
            batch = list(projects[start : start + _GATE_BATCH])
            applied = policies.applied_policies(session, batch)
            items: dict[str, list[policies.PolicyItem]] = {name: [] for name in batch}
            rows = session.exec(
                _open_items()
                .add_columns(SecurityReport.project)
                .where(col(SecurityReport.project).in_(batch), _current())
            ).all()
            for *fields, project in rows:
                items[project].append(_policy_item(fields))
            for name in batch:
                reference, rules = applied.get(name, (None, None))
                fail_on = policies.gate_fail_on(rules, None, fallback)
                _, blocking = policies.evaluate(rules, items[name], fail_on, now)
                states[name] = {
                    "passed": not blocking and not _incomplete_scan(session, name, rules),
                    "blocking_findings": len(blocking),
                    "policy": reference["name"] if reference else None,
                    "fail_on": fail_on,
                }
    return states


def _open_items():
    """Query of what a policy reads of the open findings (see _policy_item), with their
    reports joined."""
    return (
        select(
            Finding.id,
            Finding.severity,
            Finding.category,
            Finding.cwe,
            Finding.rule_id,
            Finding.first_seen_at,
            SecurityReport.created_at,
        )
        .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
        .where(_status_is(FindingStatus.OPEN))
    )


def _policy_item(fields: Sequence) -> policies.PolicyItem:
    """PolicyItem of a row of _open_items (first seen: else the date of its report)."""
    key, severity, category, cwe, rule_id, first_seen, created = fields
    return policies.PolicyItem(key, severity, category, cwe, rule_id, first_seen or created)


# Reports written by an agent (MCP prompts, security-review-ci report): the scans of a pipeline
# never count as a review
AGENT_REVIEW_TYPES = (
    ReviewType.SECURITY_REVIEW,
    ReviewType.API_SECURITY_REVIEW,
    ReviewType.CONFIGURATION_REVIEW,
    ReviewType.DEPENDENCY_REVIEW,
    ReviewType.CODEBASE_REVIEW,
)
# Commits a pipeline can give to find the review of a change (they travel in a query string)
MAX_REVIEW_COMMITS = 100
# Reports of the branch read to find the review (latest first)
MAX_REVIEW_CANDIDATES = 1000
# A full or abbreviated git commit id (SHA-1 or SHA-256)
_COMMIT_RE = re.compile(r"[0-9a-f]{7,64}")


def _review_commits(commits: Sequence[str]) -> set[str]:
    """Validate the commits of a change, lowercased.

    Raises:
        ValueError: If there is none, more than MAX_REVIEW_COMMITS, or one is not a commit id.
    """
    if not commits:
        raise ValueError("Give the commits of the change to find its review")
    if len(commits) > MAX_REVIEW_COMMITS:
        raise ValueError(f"Too many commits ({len(commits)}); the limit is {MAX_REVIEW_COMMITS}")
    wanted = {commit.strip().lower() for commit in commits}
    if not all(_COMMIT_RE.fullmatch(commit) for commit in wanted):
        raise ValueError("A commit must be 7 to 64 hexadecimal characters")
    return wanted


def find_agent_review(project: str, branch: str, commits: Sequence[str]) -> int | None:
    """Return the id of the latest review written by an agent for a change, or None.

    The review must be on ``branch`` and stored for one of ``commits``: the commits of the pull
    request and its base, since an agent often reviews before it commits. An abbreviated commit
    on either side matches the full one.

    Raises:
        ValueError: If the branch or the commits are invalid (see _review_commits).
    """
    if not branch or len(branch) > MAX_BRANCH_CHARS:
        raise ValueError(f"The branch must be 1 to {MAX_BRANCH_CHARS} characters")
    wanted = _review_commits(commits)
    statement = (
        select(SecurityReport.id, SecurityReport.commit_sha)
        .where(
            SecurityReport.project == normalize_project(project),
            SecurityReport.branch == branch,
            col(SecurityReport.review_type).in_(AGENT_REVIEW_TYPES),
            col(SecurityReport.commit_sha).is_not(None),
        )
        .order_by(col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc())
        .limit(MAX_REVIEW_CANDIDATES)
    )
    with session_scope() as session:
        for report_id, stored in session.exec(statement).all():
            stored = stored.strip().lower()
            if len(stored) >= 7 and any(
                stored.startswith(commit) or commit.startswith(stored) for commit in wanted
            ):
                return report_id
    return None


def evaluate_gate(
    project: str,
    fail_on: Severity | None = None,
    report_id: int | None = None,
    branch: str | None = None,
    review: tuple[str, Sequence[str]] | None = None,
    unbranched: UnbranchedReports = UnbranchedReports.EXCLUDE,
    base_branch: str | None = None,
    new_since: str | None = None,
) -> dict:
    """Decide whether a project (or one report) passes a security gate.

    The gate applies the security policy of the project (see reports.policies): its own, else
    the default one. ``fail_on`` adds a severity threshold: at least one open finding at or
    above it fails the gate. It can only make the policy stricter, whose findings to fix also
    block; without a policy nor ``fail_on``, the threshold is the findings to fix of the
    projects without a policy, else ``high`` (see policies.gate_fail_on). ``violations`` names
    each rule the open findings break, and the latest code scan when the policy blocks the
    incomplete ones. A triager unblocks the gate by marking findings
    ``fixed``, ``accepted`` or ``false_positive``; an expired acceptance or false positive
    blocks again. For the whole project, an issue reported again by a later report counts once
    (its latest occurrence). ``expiring_soon`` counts the decisions that may block (see
    _gate_threshold) and expire within DISMISSAL_EXPIRY_WARNING: the findings that will block
    again unless decided anew.

    Args:
        project: Project name.
        fail_on: Lowest severity that blocks, on top of the policy (None: the policy alone).
        report_id: Restrict the check to one report (it must belong to the project).
        branch: Restrict the check to the reports of that branch (whole project only).
        review: ``(branch, commits)`` of a change that needs a review written by an agent
            (see find_agent_review): without one, the gate fails whatever the findings.
        unbranched: What the branch filter does with the reports without a branch (whole
            project only, see _branch_filter).
        base_branch: Branch ``branch`` was created from: the issues known on either branch
            count, whatever the branch of their latest occurrence (whole project only, see
            _lineage_filter).
        new_since: Target branch of a pull request on ``branch``: only the issues the
            change brings count, those reported on ``branch`` but on neither ``new_since``
            nor a report without a branch (whole project only, see _new_code_filter).

    Raises:
        NotFoundError: If ``report_id`` does not exist.
        ValueError: If the report belongs to another project, ``review`` is invalid, or
            ``new_since`` is given without ``branch`` or with ``report_id``.
    """
    if new_since is not None and (not branch or report_id is not None):
        raise ValueError("Judging the new findings needs a branch and the whole project")
    project = normalize_project(project)
    review_report_id = find_agent_review(project, *review) if review is not None else None
    now = utcnow()
    with session_scope() as session:
        applied = policies.applied_policy(session, project)
        reference, rules = applied if applied is not None else (None, None)
        fail_on = policies.gate_fail_on(rules, fail_on)
        statement = _open_items().where(SecurityReport.project == project)
        if report_id is not None:
            report = session.get(SecurityReport, report_id)
            if report is None:
                raise NotFoundError(f"Report {report_id} not found")
            if report.project != project:
                raise ValueError(f"Report {report_id} belongs to project '{report.project}'")
            statement = statement.where(Finding.report_id == report_id)
        else:
            statement = statement.where(_current())
        if new_since is not None and branch:
            by_branch = _new_code_filter(project, branch, new_since)
        elif base_branch and report_id is None:
            by_branch = _lineage_filter(project, branch, base_branch, unbranched)
        else:
            by_branch = _branch_filter(branch, unbranched)
        if by_branch is not None:
            statement = statement.where(by_branch)
        items = [_policy_item(row) for row in session.exec(statement).all()]
        threshold = _gate_threshold(fail_on, rules)
        ranked = [s for s in Severity if SEVERITY_RANK[s] >= threshold]
        expiring = (
            select(func.count())
            .select_from(Finding)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(
                SecurityReport.project == project,
                _expiring_dismissal(now),
                col(Finding.severity).in_(ranked),
            )
        )
        expiring = (
            expiring.where(Finding.report_id == report_id)
            if report_id is not None
            else expiring.where(_current())
        )
        if by_branch is not None:
            expiring = expiring.where(by_branch)
        expiring_soon = session.exec(expiring).one()
        # The latest code scan of the judged reports: that of the branch for a pull request
        if report_id is not None:
            judged = col(SecurityReport.id) == report_id
        else:
            judged = _branch_filter(branch, unbranched)
        incomplete = _incomplete_scan(
            session, project, rules, *([] if judged is None else [judged])
        )

    violations, blocking = policies.evaluate(rules, items, fail_on, now)
    return {
        "project": project,
        "report_id": report_id,
        "branch": branch,
        "new_since": new_since,
        "fail_on": fail_on.value if fail_on is not None else None,
        "policy": reference,
        "passed": not blocking
        and not incomplete
        and (review is None or review_report_id is not None),
        "blocking_findings": len(blocking),
        "review_required": review is not None,
        "review_report_id": review_report_id,
        "violations": violations + incomplete,
        "open_findings_by_severity": policies.severity_counts(items),
        "expiring_soon": expiring_soon,
        "expiry_warning_days": DISMISSAL_EXPIRY_WARNING.days,
    }


def _judge_project(
    session: Session, project: str
) -> tuple[dict | None, list[policies.PolicyItem], list[dict], set[int]]:
    """Judge a whole project (normalized) as evaluate_gate does without ``fail_on``: its policy
    (id, name; None: none), the findings that block, the worst first, the rules they break and
    the ids of the blocking findings an agent proposed a status for."""
    applied = policies.applied_policy(session, project)
    reference, rules = applied if applied is not None else (None, None)
    rows = session.exec(
        _open_items()
        .add_columns(col(Finding.proposed_status).is_not(None))
        .where(SecurityReport.project == project, _current())
    ).all()
    items = [_policy_item(fields) for *fields, _ in rows]
    violations, blocking = policies.evaluate(rules, items, policies.gate_fail_on(rules, None))
    violations += _incomplete_scan(session, project, rules)
    worst = sorted(
        (item for item in items if item.key in blocking),
        key=lambda item: (-SEVERITY_RANK[item.severity], item.key),
    )
    proposed = {fields[0] for *fields, has_proposal in rows if has_proposal}
    return reference, worst, violations, proposed & blocking


def gate_findings(project: str, limit: int = 100) -> dict:
    """The findings that block the gate of a project, as evaluate_gate judges it without
    ``fail_on``: the worst first, then the oldest. ``total`` counts every one of them and
    ``limit`` is capped by SECREVIEW_MAX_LIST_LIMIT."""
    project = normalize_project(project)
    limit = max(1, min(limit, get_settings().max_list_limit))
    with session_scope() as session:
        _, blocking, _, _ = _judge_project(session, project)
        worst = blocking[:limit]
        found = session.exec(
            select(Finding, SecurityReport)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(col(Finding.id).in_([item.key for item in worst]))
        ).all()
        by_id = {finding.id: _project_finding(finding, report) for finding, report in found}
    return {
        "project": project,
        "total": len(blocking),
        "findings": [by_id[item.key] for item in worst if item.key in by_id],
    }


# Ids of blocking findings given to an agent at once (the worst first)
MAX_GATE_FINDING_IDS = 50


def gate_to_unblock(project: str) -> dict:
    """Gate of a project for the agent that must unblock it, as evaluate_gate judges it without
    ``fail_on``. ``total``, ``by_severity`` and ``finding_ids`` (the worst first, at most
    MAX_GATE_FINDING_IDS) are the blocking findings still to fix; ``proposed`` counts those
    carrying a status proposed by an agent, which block until a person decides. No text of a
    finding is returned: an agent wrote it."""
    project = normalize_project(project)
    with session_scope() as session:
        reference, blocking, violations, proposed = _judge_project(session, project)
    to_fix = [item for item in blocking if item.key not in proposed]
    return {
        "passed": not violations,
        "policy": reference["name"] if reference else None,
        "violations": violations,
        "total": len(to_fix),
        "by_severity": {k: n for k, n in policies.severity_counts(to_fix).items() if n},
        "finding_ids": [item.key for item in to_fix[:MAX_GATE_FINDING_IDS]],
        "proposed": len(proposed),
    }


def collect_sarif_items(
    report_id: int | None = None,
    project: str | None = None,
    branch: str | None = None,
    unbranched: UnbranchedReports = UnbranchedReports.EXCLUDE,
) -> tuple[str, list]:
    """Collect the findings to export as SARIF, with their report context.

    Give exactly one of ``report_id`` or ``project``. For a project, the findings of all its
    reports are merged and a finding reported several times is kept once (its current
    occurrence: two findings of one fingerprint, e.g. two lines of a file, are both kept);
    ``branch`` keeps only the reports of that branch (project only); ``unbranched`` adds the
    reports without a branch, or keeps them alone (see _branch_filter).

    Returns:
        ``(project_name, items)``.

    Raises:
        ValueError: If both or none of the arguments are given.
        NotFoundError: If the report does not exist.
    """
    from ..sarif import SarifItem

    if (report_id is None) == (project is None):
        raise ValueError("Provide exactly one of report_id or project")

    with session_scope() as session:
        statement = select(Finding, SecurityReport).join(
            SecurityReport, col(SecurityReport.id) == col(Finding.report_id)
        )
        if report_id is not None:
            report = session.get(SecurityReport, report_id)
            if report is None:
                raise NotFoundError(f"Report {report_id} not found")
            project = report.project
            statement = statement.where(Finding.report_id == report_id)
        else:
            project = normalize_project(str(project))
            statement = statement.where(SecurityReport.project == project, _current())
            if (by_branch := _branch_filter(branch, unbranched)) is not None:
                statement = statement.where(by_branch)
        statement = statement.order_by(col(SecurityReport.created_at), col(SecurityReport.id))

        items = [
            SarifItem(
                finding=FindingPublic.model_validate(finding, from_attributes=True),
                report_id=report.id,
                project=report.project,
                repository=report.repository,
                branch=report.branch,
                commit_sha=report.commit_sha,
                created_at=report.created_at,
            )
            for finding, report in session.exec(statement).all()
        ]
    return str(project), items
