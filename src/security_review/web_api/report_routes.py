"""Routes of the projects, reports and findings: posture, trend, SARIF export and triage."""

import json
import logging
from datetime import UTC, datetime, time
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import PlainTextResponse, Response
from pydantic import StringConstraints

from ..auth import access_control
from ..reports import codebase_review, frameworks, project_profile, services, trends, waf
from ..reports.sarif import build_sarif
from ..reports.services.diff_gate import get_latest_diff_aware_evaluation
from ..storage import projects as project_store
from ..storage.database import session_scope
from ..storage.models import (
    DISMISSED_STATUSES,
    MAX_AUTHOR_CHARS,
    MAX_BRANCH_CHARS,
    AcceptanceState,
    FindingCommentPublic,
    FindingDimension,
    FindingPublic,
    FindingStatus,
    FindingStatusFilter,
    ReviewType,
    SecurityReportPublic,
    Severity,
)
from ..storage.project_names import MAX_RAW_PROJECT_CHARS, ProjectName
from .deps import (
    CurrentIdentity,
    Permission,
    ProjectCreator,
    ProjectDeleter,
    Triager,
    UsersManager,
    actor_of,
    check_report_scope,
    ensure_report_scope,
    has_permission,
    in_scope,
    permission_scope,
    scoped_project,
    sees_authors,
    unprocessable,
    web_user_id,
)
from .schemas import (
    CodebaseReviewState,
    CodebaseReviewUpdate,
    DefaultBranchUpdate,
    FindingBulkStatusUpdate,
    FindingCommentCreate,
    FindingSeverityUpdate,
    FindingStatusUpdate,
    FindingViewCounts,
    GateFindings,
    GateResult,
    Granularity,
    Identity,
    NewCodeEvaluationPublic,
    PendingProject,
    PendingProjectApproved,
    ProjectAutojoin,
    ProjectAutojoinUpdate,
    ProjectCreate,
    ProjectDeleted,
    ProjectFinding,
    ProjectFindingPage,
    ProjectFrameworks,
    ProjectFrameworksReport,
    ProjectPosture,
    ProjectProfile,
    ProjectRename,
    ProjectRenamed,
    ProjectSummary,
    ReportSummary,
    RiskAcceptancePage,
    Trend,
    WafRecommendations,
)

logger = logging.getLogger("security_review.web")

router = APIRouter(tags=["reports"])

ProjectQuery = Annotated[ProjectName, Query()]
# Projects a list can be filtered by at once
MAX_FILTER_PROJECTS = 50
ProjectsFilter = Annotated[
    list[Annotated[str, StringConstraints(max_length=MAX_RAW_PROJECT_CHARS)]] | None,
    Query(max_length=MAX_FILTER_PROJECTS),
]
TrendDays = Annotated[int, Query(ge=1, le=1095)]
EnrollmentIdPath = Annotated[int, Path(ge=1)]


def sarif_response(name: str, items: list, include_resolved: bool, filename: str) -> Response:
    """SARIF 2.1.0 download of collected findings."""
    document = build_sarif(items, name, include_resolved)
    return Response(
        content=json.dumps(document, indent=2),
        media_type="application/sarif+json",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


async def project_trend(project: str, days: int, granularity: Granularity) -> dict:
    """Trend of a project in the scope of the caller (422 for invalid bounds)."""
    try:
        return await run_in_threadpool(trends.get_trend, project, days, granularity)
    except ValueError as exc:
        raise unprocessable(exc) from exc


def _known_projects() -> list[dict]:
    """Projects with reports, then the known projects without any report, with whether their
    autojoin is blocked, whether a codebase review is due, whether they are exposed on
    the Internet and whether their identity card waits for a confirmation."""
    with session_scope() as session:
        known = project_store.known_projects(session)
        blocked = access_control.autojoin_blocked_projects(session)
        due = codebase_review.due_projects(session)
        cards = project_profile.known_states(session)
    return [
        item
        | {
            "autojoin_blocked": item["project"] in blocked,
            "codebase_review_due": item["project"] in due,
            "internet_exposed": cards.get(item["project"], {}).get("internet_exposed", False),
            "profile_to_confirm": cards.get(item["project"], {}).get("to_confirm", False),
        }
        for item in services.list_projects(known)
    ]


def _with_gates(projects: list[dict]) -> list[dict]:
    """The projects with the state of their gate (see services.gate_states)."""
    gates = services.gate_states([item["project"] for item in projects])
    return [
        item
        | {
            "gate_passed": gates[item["project"]]["passed"],
            "gate_blocking_findings": gates[item["project"]]["blocking_findings"],
            "gate_policy": gates[item["project"]]["policy"],
            "gate_fail_on": gates[item["project"]]["fail_on"],
        }
        for item in projects
    ]


@router.get("/projects")
async def projects(identity: CurrentIdentity) -> list[ProjectSummary]:
    """List the projects with their open findings and the state of their gate, latest activity
    first (then the projects without any report yet)."""
    projects = await run_in_threadpool(_known_projects)
    visible = [item for item in projects if in_scope(identity, item["project"])]
    return await run_in_threadpool(_with_gates, visible)


@router.get("/projects/{project}/new-code", response_model=NewCodeEvaluationPublic)
async def project_new_code(
    project: Annotated[ProjectName, Path()],
    identity: CurrentIdentity,
    branch: Annotated[str, Query(min_length=1, max_length=MAX_BRANCH_CHARS)],
    head_commit: Annotated[str, Query(pattern=r"^[0-9a-fA-F]{40,64}$")],
) -> NewCodeEvaluationPublic:
    """Latest New Code evaluation for the exact branch and head commit of a project."""
    cleaned = scoped_project(identity, project)
    result = await run_in_threadpool(
        get_latest_diff_aware_evaluation, cleaned, branch, head_commit.lower()
    )
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No New Code evaluation for this commit")
    return NewCodeEvaluationPublic.model_validate(result)


@router.get("/projects/{project}/gate")
async def project_gate(
    project: Annotated[ProjectName, Path()], identity: CurrentIdentity
) -> GateResult:
    """Security gate of a project the caller reads, as the pipeline gets it without
    ``fail_on``: its security policy (else the threshold of the projects without a
    policy) and the rules its open findings
    break. A project outside the scope of the caller is not found (404)."""
    cleaned = scoped_project(identity, project)
    return await run_in_threadpool(services.evaluate_gate, cleaned)


@router.get("/projects/{project}/gate/findings")
async def project_gate_findings(
    project: Annotated[ProjectName, Path()],
    identity: CurrentIdentity,
    limit: Annotated[int, Query(ge=1)] = 100,
) -> GateFindings:
    """The findings that block the security gate of a project the caller reads (see
    ``/gate``), the worst first; none when it passes. limit is capped by
    SECREVIEW_MAX_LIST_LIMIT. A project outside the scope of the caller is not found (404)."""
    cleaned = scoped_project(identity, project)
    page = await run_in_threadpool(services.gate_findings, cleaned, limit)
    return GateFindings.model_validate(page)


@router.post("/projects", status_code=status.HTTP_201_CREATED)
async def create_project(
    request: Request, body: ProjectCreate, identity: ProjectCreator
) -> ProjectSummary:
    """Create a new project (``projects.create``, logged-in web user only): the controller
    creates it and gives the caller the ``reader`` role on it, so that the caller reads the
    project and its personal ``mcp`` token reaches it. A project already known is refused (409): the
    permission never opens an existing project."""
    user_id = web_user_id(request)
    try:
        created = await run_in_threadpool(
            access_control.create_project, user_id, body.project, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except ValueError as exc:
        if "already exists" in str(exc):
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        raise unprocessable(exc) from exc
    logger.info("Project %s created by %s", created["project"], identity.client)
    summary = {
        "project": created["project"],
        "reports_total": 0,
        "last_report_at": None,
        "open_findings_total": 0,
        "open_findings_by_severity": {severity.value: 0 for severity in Severity},
        "worst_open_severity": None,
    }
    # Its gate as the list of the projects shows it (the default policy, else the threshold)
    (summary,) = await run_in_threadpool(_with_gates, [summary])
    return ProjectSummary(**summary)


@router.get("/projects/pending")
async def pending_projects(identity: ProjectCreator) -> list[PendingProject]:
    """List the projects requested by an enrollment, oldest first (``projects.create``)."""
    return await run_in_threadpool(access_control.list_enrollments)


@router.post("/projects/pending/{enrollment_id}/approve")
async def approve_pending_project(
    enrollment_id: EnrollmentIdPath, identity: ProjectCreator
) -> PendingProjectApproved:
    """Approve a requested project (``projects.create``): the requesting user gets the
    ``reader`` role on it, created for a new project; the caller gains no access. Giving access
    to an existing project also takes ``users.manage``, as giving a role does."""
    try:
        approved = await run_in_threadpool(
            access_control.approve_enrollment,
            enrollment_id,
            actor_of(identity),
            may_grant_access=has_permission(identity, Permission.USERS_MANAGE),
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except access_control.AccessGrantDenied as exc:
        raise HTTPException(status.HTTP_403_FORBIDDEN, str(exc)) from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Project %s approved by %s", approved["project"], identity.client)
    return PendingProjectApproved.model_validate(approved)


@router.delete("/projects/pending/{enrollment_id}", status_code=status.HTTP_204_NO_CONTENT)
async def reject_pending_project(
    enrollment_id: EnrollmentIdPath, identity: ProjectCreator
) -> Response:
    """Reject a requested project (``projects.create``): the request is deleted."""
    try:
        rejected = await run_in_threadpool(
            access_control.reject_enrollment, enrollment_id, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    logger.info("Project %s rejected by %s", rejected["project"], identity.client)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put("/projects/{project}/autojoin")
async def set_project_autojoin(
    request: Request,
    project: Annotated[ProjectName, Path()],
    body: ProjectAutojoinUpdate,
    identity: UsersManager,
) -> ProjectAutojoin:
    """Block or allow again the autojoin of a project the caller reads (``users.manage``, as
    giving access to an existing project; logged-in web user only): while it is blocked, a
    holder of ``projects.autojoin`` who requests it waits for an approval. A project outside
    the scope of the caller is not found (404)."""
    web_user_id(request)
    cleaned = scoped_project(identity, project)
    try:
        changed = await run_in_threadpool(
            access_control.set_autojoin_blocked, cleaned, body.blocked, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info(
        "Autojoin of project %s %s by %s",
        changed["project"],
        "blocked" if changed["autojoin_blocked"] else "allowed",
        identity.client,
    )
    return ProjectAutojoin.model_validate(changed)


def _codebase_review_state(project: str) -> dict:
    """State of the codebase review of a known project (NotFoundError otherwise)."""
    with session_scope() as session:
        state = codebase_review.project_state(session, project)
    if state is None:
        raise services.NotFoundError(f"Project '{project}' not found")
    return state


@router.get("/projects/{project}/codebase-review")
async def project_codebase_review(
    project: Annotated[ProjectName, Path()], identity: CurrentIdentity
) -> CodebaseReviewState:
    """Whether a review of the whole repository is asked of the MCP agent on a project the
    caller reads, and its latest codebase review. A project outside the scope of the caller is
    not found (404)."""
    cleaned = scoped_project(identity, project)
    try:
        state = await run_in_threadpool(_codebase_review_state, cleaned)
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    return CodebaseReviewState.model_validate(state)


@router.get("/projects/{project}/frameworks")
async def project_frameworks(
    project: Annotated[ProjectName, Path()], identity: CurrentIdentity
) -> ProjectFrameworks:
    """A project the caller reads against the security frameworks (OWASP Top 10, Cyber
    Resilience Act), on its default branch: open findings and checks done per requirement. A
    guide for the reviews, not a proof of conformity. A project outside the scope of the caller
    is not found (404)."""
    cleaned = scoped_project(identity, project)
    try:
        summary = await run_in_threadpool(frameworks.project_frameworks, cleaned)
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    return ProjectFrameworks.model_validate(summary)


@router.get("/projects/{project}/frameworks/report")
async def project_frameworks_report(
    project: Annotated[ProjectName, Path()], identity: CurrentIdentity
) -> ProjectFrameworksReport:
    """The summary by framework of a project the caller reads, with what the PDF report of the
    web interface lists: the open and accepted findings (title, severity, CWE and dates; neither
    code, location, reason nor person) and the checklist items of the latest full codebase
    review. A project outside the scope of the caller is not found (404)."""
    cleaned = scoped_project(identity, project)
    try:
        report = await run_in_threadpool(frameworks.project_frameworks, cleaned, details=True)
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    return ProjectFrameworksReport.model_validate(report)


@router.put("/projects/{project}/codebase-review")
async def set_project_codebase_review(
    request: Request,
    project: Annotated[ProjectName, Path()],
    body: CodebaseReviewUpdate,
    identity: Triager,
) -> CodebaseReviewState:
    """Ask the MCP agent for a review of the whole repository of a project, once and/or every
    ``interval_days`` days (``findings.triage`` on the project, logged-in web user only: an
    agent never asks it of itself nor withdraws it). A project outside the scope of the caller
    is not found (404)."""
    web_user_id(request)
    cleaned = scoped_project(identity, project)
    if not has_permission(identity, Permission.FINDINGS_TRIAGE, cleaned):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission 'findings.triage' required")
    try:
        state = await run_in_threadpool(
            access_control.set_codebase_review,
            cleaned,
            body.requested,
            body.interval_days,
            actor_of(identity),
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Codebase review of project %s changed by %s", cleaned, identity.client)
    return CodebaseReviewState.model_validate(state)


@router.put("/projects/{project}/default-branch")
async def set_project_default_branch(
    request: Request,
    project: Annotated[ProjectName, Path()],
    body: DefaultBranchUpdate,
    identity: Triager,
) -> CodebaseReviewState:
    """Pin the default branch of a project, the only branch whose codebase reviews meet a
    request (``findings.triage`` on the project, logged-in web user only: the MCP agent reports
    it with request_project but never pins it). ``branch`` null unpins it. A project outside
    the scope of the caller is not found (404)."""
    web_user_id(request)
    cleaned = scoped_project(identity, project)
    if not has_permission(identity, Permission.FINDINGS_TRIAGE, cleaned):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission 'findings.triage' required")
    try:
        state = await run_in_threadpool(
            access_control.set_default_branch, cleaned, body.branch, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Default branch of project %s changed by %s", cleaned, identity.client)
    return CodebaseReviewState.model_validate(state)


@router.get("/projects/{project}/profile")
async def get_project_profile(
    project: Annotated[ProjectName, Path()], identity: CurrentIdentity
) -> ProjectProfile:
    """Identity card of a project the caller reads (kind, exposure, URLs, authentication,
    sensitive data, protections), as confirmed by a person, else as reported by the MCP agent.
    A project outside the scope of the caller is not found (404)."""
    cleaned = scoped_project(identity, project)
    try:
        state = await run_in_threadpool(project_profile.project_state, cleaned)
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    return ProjectProfile.model_validate(state)


@router.put("/projects/{project}/profile")
async def confirm_project_profile(
    request: Request,
    project: Annotated[ProjectName, Path()],
    body: project_profile.ProfileConfirmation,
    identity: Triager,
) -> ProjectProfile:
    """Confirm the identity card of a project (``findings.triage`` on the project, logged-in web
    user only: the MCP agent reports it but never confirms it). A null field is no longer
    confirmed. A project outside the scope of the caller is not found (404)."""
    web_user_id(request)
    cleaned = scoped_project(identity, project)
    if not has_permission(identity, Permission.FINDINGS_TRIAGE, cleaned):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Permission 'findings.triage' required")
    try:
        state = await run_in_threadpool(
            project_profile.confirm_profile, cleaned, body, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Identity card of project %s changed by %s", cleaned, identity.client)
    return ProjectProfile.model_validate(state)


@router.get("/projects/{project}/waf")
async def project_waf_recommendations(
    project: Annotated[ProjectName, Path()], identity: CurrentIdentity
) -> WafRecommendations:
    """WAF recommendations of a project the caller reads, from its identity card and its open
    findings (OWASP Core Rule Set). A project outside the scope of the caller is not found
    (404)."""
    cleaned = scoped_project(identity, project)
    try:
        result = await run_in_threadpool(waf.recommendations, cleaned)
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    return WafRecommendations.model_validate(result)


@router.post("/projects/{project}/rename")
async def rename_project(
    request: Request,
    project: Annotated[ProjectName, Path()],
    body: ProjectRename,
    identity: ProjectDeleter,
) -> ProjectRenamed:
    """Rename a project with everything that refers to it (``projects.delete``, logged-in web
    user only): its reports and findings (whose triage carries on), its members, the project in
    the OIDC mappings and in the tokens. A name already known is refused (409)."""
    web_user_id(request)
    try:
        renamed = await run_in_threadpool(
            access_control.rename_project, project, body.name, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except ValueError as exc:
        if "already exists" in str(exc):
            raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
        raise unprocessable(exc) from exc
    logger.info(
        "Project %s renamed to %s by %s",
        renamed["previous_name"],
        renamed["project"],
        identity.client,
    )
    return ProjectRenamed.model_validate(renamed)


@router.delete("/projects/{project}")
async def delete_project(
    request: Request, project: Annotated[ProjectName, Path()], identity: ProjectDeleter
) -> ProjectDeleted:
    """Delete a project and everything that refers to it (``projects.delete``, logged-in web
    user only): its reports, findings and comments, the roles of the users on it, the project
    in the OIDC mappings and in the tokens (a token left without project is revoked)."""
    web_user_id(request)
    try:
        deleted = await run_in_threadpool(
            access_control.delete_project, project, actor_of(identity)
        )
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Project %s deleted by %s", deleted["project"], identity.client)
    return ProjectDeleted(**deleted)


@router.get("/posture")
async def posture(project: ProjectQuery, identity: CurrentIdentity) -> ProjectPosture:
    """Open findings of a project across all its reports."""
    return await run_in_threadpool(services.project_posture, scoped_project(identity, project))


@router.get("/findings")
async def project_findings(
    identity: CurrentIdentity,
    project: ProjectsFilter = None,
    finding_status: Annotated[
        list[FindingStatusFilter] | None,
        Query(alias="status", max_length=len(FindingStatusFilter)),
    ] = None,
    severity: Annotated[list[Severity] | None, Query(max_length=len(Severity))] = None,
    review_type: Annotated[list[ReviewType] | None, Query(max_length=len(ReviewType))] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    report_id: Annotated[int | None, Query(ge=1, le=2**53 - 1)] = None,
    proposed: Annotated[bool, Query()] = False,
    proposed_status: Annotated[
        list[FindingStatus] | None, Query(max_length=len(FindingStatus))
    ] = None,
    dimension: Annotated[FindingDimension | None, Query()] = None,
    sort_by: Literal["severity", "title", "project", "location", "reported"] = "severity",
    sort_direction: Literal["asc", "desc"] = "desc",
    limit: Annotated[int, Query(ge=1)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ProjectFindingPage:
    """Findings of a project across all its reports (open by default), worst first.

    Gives an expert the whole list to review; without ``project``, lists the findings of every
    project in the scope of the caller (``project`` may be repeated, any of the values
    matches). ``open`` keeps the open risks, ``unread`` the open
    ``info`` findings (observations). ``status``, ``severity`` and ``review_type`` may be
    repeated (any of the values matches); ``search`` keeps the findings whose title, rule, CWE,
    file, description, project, branch or token label contains it (and the author of the report
    for a manager of the users or of the tokens); ``report_id`` keeps the findings of one
    report and ``proposed`` those carrying a status proposed by an agent (``proposed_status``,
    which may be repeated: that status). ``dimension`` keeps
    the findings of the code or of the dependencies (SCA); ``dimension_totals`` counts both, for
    the filter of the page. ``sort_by`` and ``sort_direction`` order the list. limit is
    capped by SECREVIEW_MAX_LIST_LIMIT.
    """
    names = [scoped_project(identity, name) for name in project or []]
    return await run_in_threadpool(
        services.list_project_findings,
        names,
        finding_status,
        severity,
        limit,
        offset,
        review_type,
        identity.projects,
        search,
        report_id,
        proposed,
        sees_authors(identity),
        dimension=dimension,
        sort_by=sort_by,
        sort_direction=sort_direction,
        proposed_status=proposed_status,
    )


@router.get("/finding-counts")
async def finding_counts(
    identity: CurrentIdentity, project: ProjectsFilter = None
) -> FindingViewCounts:
    """Count what waits for a person in the projects of the caller (or in ``project``, which
    may be repeated): open risks, proposals of the agents, risk acceptances and those to renew."""
    names = [scoped_project(identity, name) for name in project or []]
    return await run_in_threadpool(services.finding_view_counts, names, identity.projects)


@router.get("/findings/{finding_id}")
async def project_finding(finding_id: int, identity: CurrentIdentity) -> ProjectFinding:
    """Return one finding with the context of its report (404 outside the scope of the caller)."""
    return await run_in_threadpool(services.get_project_finding, finding_id, identity.projects)


@router.get("/risk-acceptances")
async def risk_acceptances(
    identity: CurrentIdentity,
    project: ProjectsFilter = None,
    state: Annotated[list[AcceptanceState] | None, Query(max_length=len(AcceptanceState))] = None,
    severity: Annotated[list[Severity] | None, Query(max_length=len(Severity))] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    dated: Annotated[bool | None, Query()] = None,
    limit: Annotated[int, Query(ge=1)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> RiskAcceptancePage:
    """Accepted risks of a project (or of every project in the scope of the caller), expired
    ones included, nearest expiry first. ``project`` may be repeated (any of the values
    matches), as ``state`` and ``severity``; ``search`` keeps the acceptances whose title, rule,
    file, project, approver or reason contains it and ``dated`` those with (true) or without
    (false) an expiry date. limit is capped by SECREVIEW_MAX_LIST_LIMIT."""
    names = [scoped_project(identity, name) for name in project or [] if name]
    return await run_in_threadpool(
        services.list_risk_acceptances,
        names,
        identity.projects,
        limit,
        offset,
        state,
        severity,
        search,
        dated,
    )


@router.get("/trend")
async def trend(
    project: ProjectQuery,
    identity: CurrentIdentity,
    days: TrendDays = 90,
    granularity: Granularity = "week",
) -> Trend:
    """Evolution of the security posture of a project."""
    return await project_trend(scoped_project(identity, project), days, granularity)


@router.get("/sarif", response_class=Response)
async def sarif(
    identity: CurrentIdentity,
    project: Annotated[ProjectName | None, Query()] = None,
    report_id: Annotated[int | None, Query(ge=1)] = None,
    include_resolved: bool = False,
) -> Response:
    """Download the findings of a project or of a report as SARIF 2.1.0."""
    if identity.projects is not None:
        if project is not None:
            scoped_project(identity, project)
        if report_id is not None:
            await check_report_scope(identity, report_id)
        elif project is None and len(identity.projects) == 1:
            project = identity.projects[0]
    try:
        name, items = await run_in_threadpool(services.collect_sarif_items, report_id, project)
    except ValueError as exc:
        raise unprocessable(exc) from exc
    filename = f"report-{report_id}.sarif" if report_id else "project.sarif"
    return sarif_response(name, items, include_resolved, filename)


@router.get("/reports")
async def reports(
    identity: CurrentIdentity,
    project: Annotated[
        list[Annotated[str, StringConstraints(max_length=MAX_RAW_PROJECT_CHARS)]] | None,
        Query(max_length=MAX_FILTER_PROJECTS),
    ] = None,
    risk_level: Annotated[list[Severity] | None, Query(max_length=len(Severity))] = None,
    review_type: Annotated[list[ReviewType] | None, Query(max_length=len(ReviewType))] = None,
    author: Annotated[str | None, Query(max_length=MAX_AUTHOR_CHARS)] = None,
    search: Annotated[str | None, Query(max_length=200)] = None,
    sort_by: Literal[
        "created_at",
        "project",
        "risk_level",
        "review_type",
        "branch",
        "author",
        "submitted_by",
        "summary",
    ] = "created_at",
    sort_direction: Literal["asc", "desc"] = "desc",
    limit: Annotated[int, Query(ge=1)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> list[ReportSummary]:
    """List reports, newest first (limit is capped by SECREVIEW_MAX_LIST_LIMIT).

    ``project``, ``risk_level`` and ``review_type`` may be repeated (any of the values matches).
    The author is returned, filtered, searched and sorted only for a manager of the users or
    of the tokens."""
    names = [scoped_project(identity, name) for name in project or [] if name]
    return await run_in_threadpool(
        services.list_reports,
        names,
        risk_level,
        limit,
        offset,
        identity.projects,
        review_type,
        author or None,
        search,
        sort_by,
        sort_direction,
        sees_authors(identity),
    )


async def _visible_report(report_id: int, identity: CurrentIdentity) -> SecurityReportPublic:
    """A report of the caller's scope, without its author unless the caller may see it."""
    stored = await run_in_threadpool(services.get_report, report_id)
    ensure_report_scope(identity, stored)
    if not sees_authors(identity):
        stored = stored.model_copy(update={"author": None})
    return stored


@router.get("/reports/{report_id}")
async def report(report_id: int, identity: CurrentIdentity) -> SecurityReportPublic:
    """Return a report with its findings."""
    return await _visible_report(report_id, identity)


@router.get("/reports/{report_id}/markdown", response_class=PlainTextResponse)
async def report_markdown(report_id: int, identity: CurrentIdentity) -> PlainTextResponse:
    """Download a report as Markdown."""
    stored = await _visible_report(report_id, identity)
    return PlainTextResponse(
        services.render_report_markdown(stored),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="report-{report_id}.md"'},
    )


def _check_dismissal_session(identity: Identity, finding_status: FindingStatus) -> None:
    """Refuse an acceptance, a false positive or an acknowledged observation decided with a
    bearer token (an agent may hold one): only a person logged in to the web interface may
    make them."""
    person_only = finding_status in DISMISSED_STATUSES or (
        finding_status == FindingStatus.ACKNOWLEDGED
    )
    if person_only and identity.auth_source is None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only a person logged in to the web interface can accept a risk, mark a "
            "false positive or acknowledge an observation",
        )


def _expiry(body: FindingStatusUpdate) -> datetime | None:
    """Expiry of a decision: 00:00 UTC of its day."""
    return None if body.expires_on is None else datetime.combine(body.expires_on, time.min, UTC)


@router.patch("/findings")
async def update_findings(body: FindingBulkStatusUpdate, identity: Triager) -> list[FindingPublic]:
    """Record the same triage decision on several findings at once, all or nothing.

    Same rules as PATCH /findings/{id} for each finding (a bearer token never accepts a risk
    nor marks a false positive), one audit event per finding. A finding out of the scope of
    the caller counts as missing (404); nothing is saved when one finding is refused.
    """
    _check_dismissal_session(identity, body.status)
    try:
        findings = await run_in_threadpool(
            services.update_findings_status,
            body.finding_ids,
            body.status,
            identity.client,
            body.reason,
            _expiry(body),
            actor_of(identity),
            permission_scope(identity, Permission.FINDINGS_TRIAGE),
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("%s findings set to %s by %s", len(findings), body.status, identity.client)
    return findings


@router.patch("/findings/{finding_id}")
async def update_finding(
    finding_id: int,
    body: FindingStatusUpdate,
    identity: Triager,
) -> FindingPublic:
    """Record a triage decision; the caller is stored as its approver and logged.

    Only a person logged in to the web interface may accept a risk, mark a false positive or
    acknowledge an observation: a bearer token, which an agent may hold, is refused.
    """
    _check_dismissal_session(identity, body.status)
    await run_in_threadpool(
        services.check_finding_scope,
        permission_scope(identity, Permission.FINDINGS_TRIAGE),
        finding_id,
    )
    expires_at = _expiry(body)
    try:
        finding = await run_in_threadpool(
            services.update_finding_status,
            finding_id,
            body.status,
            identity.client,
            body.reason,
            expires_at,
            actor_of(identity),
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Finding %s set to %s by %s", finding_id, body.status, identity.client)
    return finding


@router.patch("/findings/{finding_id}/severity")
async def update_finding_severity(
    finding_id: int,
    body: FindingSeverityUpdate,
    identity: Triager,
) -> FindingPublic:
    """Raise the severity of a finding with a justification; the caller is stored and logged.

    Only a person logged in to the web interface may change a severity: a bearer token, which
    an agent may hold, is refused.
    """
    if identity.auth_source is None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only a person logged in to the web interface can change the severity of a finding",
        )
    await run_in_threadpool(
        services.check_finding_scope,
        permission_scope(identity, Permission.FINDINGS_TRIAGE),
        finding_id,
    )
    try:
        finding = await run_in_threadpool(
            services.update_finding_severity,
            finding_id,
            body.severity,
            identity.client,
            body.reason,
            actor_of(identity),
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Finding %s severity set to %s by %s", finding_id, body.severity, identity.client)
    return finding


@router.delete("/findings/{finding_id}/proposal")
async def reject_finding_proposal(finding_id: int, identity: Triager) -> FindingPublic:
    """Reject the status proposed by an agent; the status of the finding does not change."""
    await run_in_threadpool(
        services.check_finding_scope,
        permission_scope(identity, Permission.FINDINGS_TRIAGE),
        finding_id,
    )
    finding = await run_in_threadpool(
        services.clear_finding_proposal, finding_id, actor_of(identity)
    )
    logger.info("Proposal for finding %s rejected by %s", finding_id, identity.client)
    return finding


@router.get("/findings/{finding_id}/comments")
async def finding_comments(
    finding_id: int, identity: CurrentIdentity
) -> list[FindingCommentPublic]:
    """Comments of a finding, oldest first."""
    await run_in_threadpool(services.check_finding_scope, identity.projects, finding_id)
    return await run_in_threadpool(services.list_finding_comments, finding_id)


@router.post("/findings/{finding_id}/comments", status_code=status.HTTP_201_CREATED)
async def add_finding_comment(
    finding_id: int, body: FindingCommentCreate, identity: Triager
) -> FindingCommentPublic:
    """Comment a finding (its risk acceptance); the caller is stored as its author and logged.

    Only a person logged in to the web interface may comment: a bearer token is refused. A
    comment is never edited nor deleted (no route does it).
    """
    if identity.auth_source is None:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "Only a person logged in to the web interface can comment a finding",
        )
    await run_in_threadpool(
        services.check_finding_scope,
        permission_scope(identity, Permission.FINDINGS_TRIAGE),
        finding_id,
    )
    try:
        comment = await run_in_threadpool(
            services.add_finding_comment,
            finding_id,
            identity.client,
            body.body,
            actor_of(identity),
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info("Finding %s commented by %s", finding_id, identity.client)
    return comment
