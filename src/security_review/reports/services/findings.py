"""Projects, their findings, risk acceptances and comments."""

import json
import logging
import re
from collections.abc import Collection, Iterable
from datetime import datetime

from sqlalchemy import ColumnElement, and_, case, func, or_, true
from sqlmodel import col, select

from ...config import get_settings
from ...observability import audit
from ...rules.scanner import redact_secrets
from ...storage.database import session_scope
from ...storage.models import (
    DEPENDENCY_ALIASES,
    MAX_COMMENT_CHARS,
    SEVERITY_RANK,
    AcceptanceState,
    Finding,
    FindingComment,
    FindingCommentPublic,
    FindingDimension,
    FindingPublic,
    FindingStatus,
    FindingStatusFilter,
    ReviewType,
    SecurityReport,
    Severity,
    UnbranchedReports,
    as_utc,
    effective_status,
    utcnow,
)
from ...storage.project_names import normalize_project
from .core import (
    DISMISSAL_EXPIRY_WARNING,
    NotFoundError,
    _branch_filter,
    _check_current,
    _current,
    _expired_dismissal,
    _expiring_dismissal,
    _lineage_filter,
    _status_is,
    _values,
    compute_risk_level,
)
from .persistence import (
    _author_filter,
    _contains_pattern,
    _date_filter,
    _filter_of_word,
    _filter_word,
    _id_filter,
    _number_filter,
    _split_search,
    _typed_statuses,
)

logger = logging.getLogger("security_review.services")


def list_projects(known: Iterable[str] = ()) -> list[dict]:
    """List the projects that have reports, with their open findings by severity, and the
    ``known`` projects without any report yet.

    Sorted by the date of the latest report, most recent first; projects without a report last.
    """
    with session_scope() as session:
        report_rows = session.exec(
            select(
                SecurityReport.project,
                func.count(),
                func.max(SecurityReport.created_at),
            ).group_by(SecurityReport.project)  # type: ignore[arg-type]
        ).all()
        finding_rows = session.exec(
            select(SecurityReport.project, Finding.severity, func.count())
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(_status_is(FindingStatus.OPEN), _current())
            .group_by(SecurityReport.project, Finding.severity)  # type: ignore[arg-type]
        ).all()

    open_counts: dict[str, dict[str, int]] = {
        name: {severity.value: 0 for severity in Severity} for name, _, _ in report_rows
    }
    for name, severity, number in finding_rows:
        open_counts[name][severity.value] = number

    projects = []
    for name, reports_total, last_report_at in report_rows:
        projects.append(
            {
                "project": name,
                "reports_total": reports_total,
                "last_report_at": last_report_at.isoformat(),
                **_open_summary(open_counts[name]),
            }
        )
    with_reports = {item["project"] for item in projects}
    projects.sort(key=lambda p: p["last_report_at"], reverse=True)
    projects.extend(
        {
            "project": name,
            "reports_total": 0,
            "last_report_at": None,
            **_open_summary({severity.value: 0 for severity in Severity}),
        }
        for name in sorted(set(known) - with_reports)
    )
    return projects


def project_posture(project: str) -> dict:
    """Summarize open findings of a project across all its reports (useful as a CI gate).

    An issue reported again by a later report counts once (its latest occurrence)."""
    project = normalize_project(project)
    with session_scope() as session:
        rows = session.exec(
            select(Finding.severity, func.count())
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(SecurityReport.project == project, _status_is(FindingStatus.OPEN), _current())
            .group_by(Finding.severity)  # type: ignore[arg-type]
        ).all()
        reports_total = session.exec(
            select(func.count())
            .select_from(SecurityReport)
            .where(SecurityReport.project == project)
        ).one()

    by_severity = {severity.value: 0 for severity in Severity}
    for severity, number in rows:
        by_severity[severity.value] = number
    return {"project": project, "reports_total": reports_total, **_open_summary(by_severity)}


def findings_to_fix(project: str, min_severity: str) -> dict | None:
    """Open findings of a project at ``min_severity`` or above, still to fix in the code.

    Returns None when none is left to fix. ``by_severity`` counts those without a proposal,
    which the agent must fix; ``proposed`` those carrying a status proposed by an agent, which
    wait for a person (an expired acceptance counts as open, as in the gate).
    """
    project = normalize_project(project)
    wanted = [s for s in Severity if SEVERITY_RANK[s] >= SEVERITY_RANK[Severity(min_severity)]]
    with session_scope() as session:
        rows = session.exec(
            select(
                Finding.severity,
                col(Finding.proposed_status).is_not(None),
                func.count(),
            )
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(
                SecurityReport.project == project,
                _status_is(FindingStatus.OPEN),
                _current(),
                col(Finding.severity).in_(wanted),
            )
            .group_by(Finding.severity, col(Finding.proposed_status).is_not(None))  # type: ignore[arg-type]
        ).all()
    by_severity = {severity.value: 0 for severity in wanted}
    proposed = 0
    for severity, has_proposal, number in rows:
        if has_proposal:
            proposed += number
        else:
            by_severity[severity.value] += number
    total = sum(by_severity.values())
    if not total:
        return None
    return {
        "min_severity": min_severity,
        "total": total,
        "by_severity": by_severity,
        "proposed": proposed,
    }


def _open_summary(by_severity: dict[str, int]) -> dict:
    """Open findings of a project from its open counts by severity.

    The ``info`` findings are observations, not risks: ``open_findings_total`` and
    ``worst_open_severity`` leave them out and ``open_observations`` counts them;
    ``open_findings_by_severity`` keeps every severity.
    """
    risks = {k: v for k, v in by_severity.items() if k != Severity.INFO.value and v > 0}
    return {
        "open_findings_total": sum(risks.values()),
        "open_findings_by_severity": by_severity,
        "worst_open_severity": compute_risk_level([Severity(k) for k in risks]).value
        if risks
        else None,
        "open_observations": by_severity.get(Severity.INFO.value, 0),
    }


def _status_filter(value: FindingStatusFilter | str, now: datetime) -> ColumnElement[bool]:
    """SQL condition of a status filter: ``open`` and ``unread`` split the open findings into
    risks and ``info`` observations."""
    value = FindingStatusFilter(value)
    if value == FindingStatusFilter.OPEN:
        return and_(_status_is(FindingStatus.OPEN, now), Finding.severity != Severity.INFO)
    if value == FindingStatusFilter.UNREAD:
        return and_(_status_is(FindingStatus.OPEN, now), Finding.severity == Severity.INFO)
    return _status_is(FindingStatus(value.value), now)


# "#F12": one finding by its number (its status is not filtered then)
_EXACT_FINDING = re.compile(r"#[Ff]\d{1,18}")


def _search_word(word: str) -> ColumnElement[bool] | None:
    """The word ``#F12`` / ``#F1*`` (finding number), ``#R7`` / ``#R7*`` (report number), else
    ``#PY-004`` / ``#AI*`` (rule id); None for a word searched as text."""
    for by_number in (
        _number_filter(word, "F", Finding.id),
        _number_filter(word, "R", Finding.report_id),
    ):
        if by_number is not None:
            return by_number
    return _id_filter(word, Finding.rule_id)


def _is_dependency() -> ColumnElement[bool]:
    """True for a finding of the dependencies dimension (see policies.dimension_of)."""
    return func.lower(func.trim(col(Finding.category))).in_(sorted(DEPENDENCY_ALIASES))


def _project_names(project: str | Collection[str] | None) -> list[str]:
    """Normalized names of a project filter given as one name or several (empty: no filter)."""
    names = [project] if isinstance(project, str) else list(project or [])
    return sorted({normalize_project(name) for name in names})


def list_project_findings(
    project: str | Collection[str] | None,
    status: FindingStatusFilter | Collection[FindingStatusFilter] | None = FindingStatusFilter.OPEN,
    severity: Severity | Collection[Severity] | None = None,
    limit: int = 100,
    offset: int = 0,
    review_type: ReviewType | Collection[ReviewType] | None = None,
    projects: Collection[str] | None = None,
    search: str | None = None,
    report_id: int | None = None,
    proposed: bool = False,
    with_author: bool = False,
    branch: str | None = None,
    file_path: str | None = None,
    dimension: FindingDimension | None = None,
    unbranched: UnbranchedReports = UnbranchedReports.EXCLUDE,
    base_branch: str | None = None,
    sort_by: str = "severity",
    sort_direction: str = "desc",
    proposed_status: FindingStatus | Collection[FindingStatus] | None = None,
) -> dict:
    """List the findings of a project, of several (any of them matches) or of every project,
    across all reports, for a review.

    An issue reported again by a later report is listed once (its latest occurrence).
    Worst severity first, then newest report first. ``limit`` is capped by
    SECREVIEW_MAX_LIST_LIMIT; ``total`` counts every matching finding, for paging. Each finding
    carries the project, branch, commit, review type and date of its report; ``review_type``
    keeps only the findings of the reports of that type. ``status``, ``severity`` and
    ``review_type`` take one value or several (any of them matches; no status: open). The
    ``open`` status keeps the open risks and ``unread`` the open ``info`` findings. ``project``
    None (or empty) lists every project;
    ``projects`` (the scope of a restricted caller) keeps only the findings of these projects.
    ``search`` keeps the findings whose title, rule, CWE, file, description, project or branch
    contains it (case-insensitive, first 200 characters); ``#F12`` alone keeps the finding 12 (the
    link of a finding to the findings of its project), ``#F1*`` the findings whose number starts
    with 1, ``#R7`` / ``#R7*`` the findings of the reports so numbered, ``#PY-004`` / ``#AI*`` the
    findings of that rule or of the rules starting with AI; these words combine with each other
    and with the text (``scan code #GEN-007``). With ``#F12``, the status is not filtered: a
    link to a finding shows it whatever its status. The text is also searched in the token label
    of the report, and in its author with ``with_author`` (a caller who may see it), as for the
    reports; ``author:alice`` (or ``author:ali*``) then keeps the findings of that author.
    ``project:shop``, ``sev:high,critical`` and ``status:accepted`` typed in ``search`` filter
    too, the typed statuses replacing ``status``; ``date:2026-11``, ``date:>=2026-11-01`` keep
    the findings of the reports of that period (UTC).
    ``report_id`` keeps the findings of that report; ``proposed`` keeps the findings carrying a
    status proposed by an agent; ``branch`` keeps the findings of the reports of that branch and
    ``file_path`` those of that file (exact path), for an editor; ``unbranched`` adds the reports
    stored without a branch to those of ``branch``, or keeps them alone (see _branch_filter).
    ``base_branch`` (one project only) keeps instead the issues known on ``branch`` or on that
    branch, whatever the branch of their latest occurrence (see _lineage_filter).
    ``dimension`` keeps the findings of the code or of the dependencies (category
    ``dependency``); ``dimension_totals`` counts the matching findings of each dimension, the
    ``dimension`` filter aside, for the tabs of a list.
    ``sort_by`` (``severity``, ``title``, ``project``, ``location`` or ``reported``) and
    ``sort_direction`` (``asc`` or ``desc``) order the list; equal values stay worst first, then
    newest first, and the findings without a file come last.
    ``proposed_status`` (one value or several) keeps the findings an agent proposed that status for.
    """
    settings = get_settings()
    limit = max(1, min(limit, settings.max_list_limit))
    offset = max(0, offset)
    # "status:accepted" typed in the search replaces the status filter (the page keeps "open")
    statuses = _typed_statuses(search) or _values(status) or [FindingStatusFilter.OPEN]
    now = utcnow()
    names = _project_names(project)
    single = names[0] if len(names) == 1 else None
    filters = [_current()]
    # "#F12" names one finding: shown whatever its status (a link opens it there)
    if not any(_EXACT_FINDING.fullmatch(word) for word in (search or "")[:200].split()):
        filters.append(or_(*(_status_filter(s, now) for s in statuses)))
    if names:
        filters.append(col(SecurityReport.project).in_(names))
    if projects is not None:
        filters.append(col(SecurityReport.project).in_(list(projects)))
    if severities := _values(severity):
        filters.append(col(Finding.severity).in_(severities))
    if types := _values(review_type):
        filters.append(col(SecurityReport.review_type).in_(types))
    if report_id is not None:
        filters.append(Finding.report_id == report_id)
    if proposed_statuses := _values(proposed_status):
        filters.append(col(Finding.proposed_status).in_(proposed_statuses))
    if proposed:
        filters.append(col(Finding.proposed_status).is_not(None))
    if base_branch and single is not None:
        filters.append(_lineage_filter(single, branch, base_branch, unbranched))
    elif (by_branch := _branch_filter(branch, unbranched)) is not None:
        filters.append(by_branch)
    if file_path is not None:
        filters.append(Finding.file_path == file_path)

    def search_word(word: str) -> ColumnElement[bool] | None:
        found = _search_word(word)
        if found is None and with_author:
            found = _author_filter(word)
        if found is None:
            found = _filter_of_word(word, Finding.severity)
        if found is None:
            found = _date_filter(word, SecurityReport.created_at)
        if found is None and (typed := _filter_word(word)) and typed[0] == "status":
            # Applied above as the status filter, when its values are known
            found = true() if _typed_statuses(word) else None
        return found

    by_id, text = _split_search(search or "", search_word)
    filters.extend(by_id)
    if text:
        pattern = _contains_pattern(text)
        searched = [
            Finding.title,
            Finding.rule_id,
            Finding.cwe,
            Finding.file_path,
            Finding.description,
            SecurityReport.project,
            SecurityReport.branch,
            SecurityReport.submitted_by,
        ]
        if with_author:
            searched.append(SecurityReport.author)
        filters.append(or_(*(col(column).ilike(pattern, escape="\\") for column in searched)))
    rank = case(*((Finding.severity == s, r) for s, r in SEVERITY_RANK.items()), else_=0)

    sort_columns: dict[str, list[ColumnElement]] = {
        "severity": [rank],
        "title": [func.lower(col(Finding.title))],
        "project": [col(SecurityReport.project)],
        "location": [
            func.lower(col(Finding.file_path)),
            func.coalesce(col(Finding.line_start), 0),
        ],
        "reported": [col(SecurityReport.created_at)],
    }
    if sort_by not in sort_columns or sort_direction not in ("asc", "desc"):
        raise ValueError("Unknown sort of the findings")
    order: list[ColumnElement] = [
        column.desc() if sort_direction == "desc" else column.asc()
        for column in sort_columns[sort_by]
    ]
    if sort_by == "location":
        order.insert(0, case((col(Finding.file_path).is_(None), 1), else_=0))
    # Always unique at the end: a page never repeats or skips a finding
    order += [rank.desc(), col(SecurityReport.created_at).desc(), col(Finding.id).desc()]

    dependency = _is_dependency()
    with session_scope() as session:
        counted = session.exec(
            select(dependency, func.count())
            .select_from(Finding)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(*filters)
            .group_by(dependency)
        ).all()
        totals = {dim.value: 0 for dim in FindingDimension}
        for is_dependency, number in counted:
            dim = FindingDimension.DEPENDENCIES if is_dependency else FindingDimension.CODE
            totals[dim.value] += number
        if dimension is not None:
            dimension = FindingDimension(dimension)
            is_wanted = dependency if dimension == FindingDimension.DEPENDENCIES else ~dependency
            filters.append(is_wanted)
            total = totals[dimension.value]
        else:
            total = sum(totals.values())
        rows = session.exec(
            select(Finding, SecurityReport)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(*filters)
            .order_by(*order)
            .offset(offset)
            .limit(limit)
        ).all()
        findings = [_project_finding(finding, report) for finding, report in rows]
    return {
        "project": single,
        "total": total,
        "dimension_totals": totals,
        "findings": findings,
    }


def _project_finding(finding: Finding, report: SecurityReport) -> dict:
    """A finding with the context of its report (project, branch, commit, review type, date)."""
    return {
        **FindingPublic.model_validate(finding, from_attributes=True).model_dump(),
        "project": report.project,
        "branch": report.branch,
        "commit_sha": report.commit_sha,
        "review_type": report.review_type,
        "report_created_at": report.created_at,
    }


# Branches listed for an editor (the latest first) and scans of a branch read to tell which
# inherited findings it no longer reports
MAX_PROJECT_BRANCHES = 100
MAX_BRANCH_RESCANS = 50
# Reports of the scanners: a later scan of the same kind that covered the file and did not
# report the issue tells that the issue is gone from the branch (an agent review may skip it)
_RESCAN_TYPES = (ReviewType.SCAN_CODEBASE, ReviewType.DEPENDENCY_SCAN)


def list_project_branches(project: str, limit: int = MAX_PROJECT_BRANCHES) -> list[dict]:
    """Branches of the reports of a project, the latest report first (at most ``limit``): its
    date and the commit of its latest report that has one, so that an editor finds in its git
    history the branch its own branch was created from."""
    project = normalize_project(project)
    limit = max(1, min(limit, MAX_PROJECT_BRANCHES))
    named = (
        SecurityReport.project == project,
        col(SecurityReport.branch).is_not(None),
        SecurityReport.branch != "",
    )
    with session_scope() as session:
        latest = session.exec(
            select(SecurityReport.branch, func.max(SecurityReport.created_at))
            .where(*named)
            .group_by(SecurityReport.branch)
            .order_by(func.max(SecurityReport.created_at).desc(), SecurityReport.branch)
            .limit(limit)
        ).all()
        branches = []
        for branch, last_report_at in latest:
            commit = session.exec(
                select(SecurityReport.commit_sha)
                .where(*named, SecurityReport.branch == branch)
                .where(col(SecurityReport.commit_sha).is_not(None))
                .order_by(col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc())
                .limit(1)
            ).first()
            branches.append(
                {"branch": branch, "commit_sha": commit or None, "last_report_at": last_report_at}
            )
    return branches


def _scanned_paths(scanned_files: str) -> set[str]:
    """Paths of the files a scan report scanned (not those it skipped)."""
    try:
        items = json.loads(scanned_files or "[]")
    except ValueError:
        return set()
    if not isinstance(items, list):
        return set()
    return {
        item["path"]
        for item in items
        if isinstance(item, dict) and isinstance(item.get("path"), str) and not item.get("reason")
    }


def fixed_on_branch(project: str, branch: str, findings: Iterable[dict]) -> dict[int, datetime]:
    """Inherited findings that a later scan of ``branch`` no longer reports.

    ``findings`` are open current findings as list_project_findings returns them. One of
    another branch (or of a report without a branch) found by a scanner is likely fixed on
    ``branch`` when a later report of ``branch`` of the same kind scanned its file: had it found
    the issue again, its occurrence would have replaced this one (see
    persistence._match_occurrences). Return the date of the latest such scan by finding id. The
    findings stay open: only a person closes a finding.
    """
    candidates = [
        item
        for item in findings
        if item.get("branch") != branch
        and item.get("file_path")
        and item.get("review_type") in _RESCAN_TYPES
    ]
    if not candidates or not branch:
        return {}
    oldest = min(item["report_created_at"] for item in candidates)
    with session_scope() as session:
        rescans = session.exec(
            select(
                SecurityReport.review_type, SecurityReport.created_at, SecurityReport.scanned_files
            )
            .where(
                SecurityReport.project == normalize_project(project),
                SecurityReport.branch == branch,
                col(SecurityReport.review_type).in_(_RESCAN_TYPES),
                SecurityReport.created_at > oldest,
            )
            .order_by(col(SecurityReport.created_at).desc(), col(SecurityReport.id).desc())
            .limit(MAX_BRANCH_RESCANS)
        ).all()
    scans = [(kind, created_at, _scanned_paths(files)) for kind, created_at, files in rescans]
    fixed: dict[int, datetime] = {}
    for item in candidates:
        for kind, created_at, paths in scans:
            if (
                kind == item["review_type"]
                and created_at > item["report_created_at"]
                and item["file_path"] in paths
            ):
                fixed[item["id"]] = created_at
                break
    return fixed


def get_project_finding(finding_id: int, projects: Collection[str] | None = None) -> dict:
    """Return one finding with the context of its report.

    ``projects`` (the scope of a restricted caller) hides the findings of other projects, with
    the error of a missing finding.

    Raises:
        NotFoundError: If the finding does not exist or is outside ``projects``.
    """
    with session_scope() as session:
        row = session.exec(
            select(Finding, SecurityReport)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(Finding.id == finding_id)
        ).first()
        if row is None or (projects is not None and row[1].project not in projects):
            raise NotFoundError(f"Finding {finding_id} not found")
        return _project_finding(*row)


def finding_view_counts(
    project: str | Collection[str] | None = None, projects: Collection[str] | None = None
) -> dict[str, int]:
    """Count what waits for a person: the open risks of the ``code`` and of the
    ``dependencies`` (SCA), as the default list of findings counts them, the findings with a
    ``proposed`` status, the risk ``acceptances`` with an expiry date and, among them,
    ``acceptances_expired`` and ``acceptances_due``, expired or that expire within
    DISMISSAL_EXPIRY_WARNING.

    ``project`` and ``projects`` filter as in list_project_findings.
    """
    now = utcnow()
    is_open = _status_filter(FindingStatusFilter.OPEN, now)
    accepted = Finding.status == FindingStatus.ACCEPTED
    counted = {
        "code": and_(is_open, ~_is_dependency()),
        "dependencies": and_(is_open, _is_dependency()),
        "proposed": col(Finding.proposed_status).is_not(None),
        "acceptances": and_(accepted, col(Finding.status_expires_at).is_not(None)),
        "acceptances_expired": and_(accepted, _expired_dismissal(now)),
        "acceptances_due": and_(accepted, or_(_expired_dismissal(now), _expiring_dismissal(now))),
    }
    filters = [_current()]
    if names := _project_names(project):
        filters.append(col(SecurityReport.project).in_(names))
    if projects is not None:
        filters.append(col(SecurityReport.project).in_(list(projects)))
    with session_scope() as session:
        return {
            name: session.exec(
                select(func.count())
                .select_from(Finding)
                .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
                .where(condition, *filters)
            ).one()
            for name, condition in counted.items()
        }


def list_risk_acceptances(
    project: str | Collection[str] | None,
    projects: Collection[str] | None = None,
    limit: int | None = None,
    offset: int = 0,
    state: AcceptanceState | Collection[AcceptanceState] | None = None,
    severity: Severity | Collection[Severity] | None = None,
    search: str | None = None,
    dated: bool | None = None,
) -> dict:
    """List the accepted risks of a project, of several (any of them matches) or of every
    project, expired ones included.

    Nearest expiry first, the acceptances without expiry date last. Each acceptance carries the
    context of its report, ``expired`` (it counts as open again), ``expiring_soon`` (it expires
    within DISMISSAL_EXPIRY_WARNING) and its number of comments.
    ``limit`` is capped by SECREVIEW_MAX_LIST_LIMIT; ``total`` counts every matching
    acceptance, for paging.
    ``state`` and ``severity`` take one value or several (any of them matches). ``search`` keeps
    the acceptances whose title, rule, file, project, approver or reason contains it
    (case-insensitive, first 200 characters); ``#F12``, ``#R7`` and ``#PY-004`` read as in
    list_project_findings. ``dated`` keeps the acceptances with an expiry date (True) or without
    one (False).
    ``projects`` (the scope of a restricted caller) keeps only the acceptances of these projects.
    """
    settings = get_settings()
    limit = max(1, min(limit or settings.max_list_limit, settings.max_list_limit))
    offset = max(0, offset)
    now = utcnow()
    filters = [Finding.status == FindingStatus.ACCEPTED, _current()]
    names = _project_names(project)
    if names:
        filters.append(col(SecurityReport.project).in_(names))
    if projects is not None:
        filters.append(col(SecurityReport.project).in_(list(projects)))
    if dated is not None:
        expires_at = col(Finding.status_expires_at)
        filters.append(expires_at.is_not(None) if dated else expires_at.is_(None))
    if states := _values(state):
        conditions = {
            AcceptanceState.ACTIVE: ~_expired_dismissal(now),
            AcceptanceState.EXPIRING: _expiring_dismissal(now),
            AcceptanceState.EXPIRED: _expired_dismissal(now),
        }
        filters.append(or_(*(conditions[AcceptanceState(value)] for value in states)))
    if severities := _values(severity):
        filters.append(col(Finding.severity).in_(severities))
    by_id, text = _split_search(search or "", _search_word)
    filters.extend(by_id)
    if text:
        pattern = _contains_pattern(text)
        searched = [
            Finding.title,
            Finding.rule_id,
            Finding.file_path,
            SecurityReport.project,
            Finding.status_approver,
            Finding.status_reason,
        ]
        filters.append(or_(*(col(column).ilike(pattern, escape="\\") for column in searched)))
    comments = (
        select(func.count())
        .select_from(FindingComment)
        .where(FindingComment.finding_id == Finding.id)
        .scalar_subquery()
    )
    with session_scope() as session:
        total = session.exec(
            select(func.count())
            .select_from(Finding)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(*filters)
        ).one()
        rows = session.exec(
            select(Finding, SecurityReport, comments)
            .join(SecurityReport, col(SecurityReport.id) == col(Finding.report_id))
            .where(*filters)
            .order_by(
                col(Finding.status_expires_at).is_(None),
                col(Finding.status_expires_at),
                col(Finding.id),
            )
            .offset(offset)
            .limit(limit)
        ).all()
        acceptances = [
            {
                **FindingPublic.model_validate(finding, from_attributes=True).model_dump(),
                "project": report.project,
                "branch": report.branch,
                "commit_sha": report.commit_sha,
                "review_type": report.review_type,
                "report_created_at": report.created_at,
                "expired": effective_status(finding.status, finding.status_expires_at, now)
                == FindingStatus.OPEN,
                "expiring_soon": finding.status_expires_at is not None
                and now < as_utc(finding.status_expires_at) <= now + DISMISSAL_EXPIRY_WARNING,
                "comments_total": comment_count,
            }
            for finding, report, comment_count in rows
        ]
    single = names[0] if len(names) == 1 else None
    return {"project": single, "total": total, "acceptances": acceptances}


def list_finding_comments(finding_id: int) -> list[FindingCommentPublic]:
    """Return the comments of a finding, oldest first.

    Raises:
        NotFoundError: If the finding does not exist.
    """
    with session_scope() as session:
        if session.get(Finding, finding_id) is None:
            raise NotFoundError(f"Finding {finding_id} not found")
        rows = session.exec(
            select(FindingComment)
            .where(FindingComment.finding_id == finding_id)
            .order_by(col(FindingComment.created_at), col(FindingComment.id))
        ).all()
        return [FindingCommentPublic.model_validate(row, from_attributes=True) for row in rows]


def add_finding_comment(
    finding_id: int, author: str, body: str, actor: str | None = None
) -> FindingCommentPublic:
    """Add the comment of a person to a finding; secrets in the text are masked.

    Comments are append-only: nothing edits or deletes one. The comment is written to the
    audit log (``actor``, default the author).

    Raises:
        NotFoundError: If the finding does not exist.
        ValueError: If the author is missing or the text is empty or too long.
    """
    author = author.strip()
    if not author:
        raise ValueError("An author is required")
    body = body.strip()
    if not body:
        raise ValueError("The comment is empty")
    if len(body) > MAX_COMMENT_CHARS:
        raise ValueError(f"The comment must have at most {MAX_COMMENT_CHARS} characters")
    # The mask of a secret may be longer than the secret: keep the size of the column
    body = redact_secrets(body)[:MAX_COMMENT_CHARS]
    with session_scope() as session:
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise NotFoundError(f"Finding {finding_id} not found")
        _check_current(finding)
        comment = FindingComment(finding_id=finding_id, author=author[:200], body=body)
        session.add(comment)
        audit.record(
            session,
            audit.AuditAction.FINDING_COMMENTED,
            actor or author,
            "finding",
            finding_id,
            finding.report.project,
            {"comment": body},
        )
        session.flush()
        logger.info("Comment added to finding %s", finding_id)
        return FindingCommentPublic.model_validate(comment, from_attributes=True)
