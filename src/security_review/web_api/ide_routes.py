"""Routes of the editors (``/api/v1/ide``): the LSP server of ``security-review-ci`` reads the
open findings and the gate of a project and scans one file without saving it.

They accept the OAuth access token of an editor (role ``ide``, scope ``ide``, see
auth.oauth_server) and the web roles (session, ``api`` and ``admin`` tokens), never an ``mcp``
or ``ci`` token; an ``ide`` token reaches nothing else (http_server.role_allowed). Scoped to the
projects the caller reads. No route writes: the scan never stores a report and no route changes
or proposes the status of a finding.
"""

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from sse_starlette import EventSourceResponse

from ..config import get_settings
from ..engines.opengrep import OpenGrepBusyError, OpenGrepError
from ..reports import services
from ..reports.services.diff_gate import get_latest_diff_aware_evaluation
from ..storage import server_instances
from ..storage.database import session_scope
from ..storage.models import (
    MAX_BRANCH_CHARS,
    FindingStatusFilter,
    Severity,
    UnbranchedReports,
    effective_status,
)
from ..storage.projects import project_exists
from .ci_routes import _code_scan_in_turn, _holder
from .deps import IdeIdentity, ide_identity, scoped_project, unprocessable
from .ide_events import EventsUnavailableError, project_events
from .report_routes import ProjectQuery, _codebase_review_state
from .schemas import (
    CodebaseReviewState,
    CodeScanRequest,
    CodeScanResult,
    GateResult,
    IdeBranch,
    IdeBranches,
    IdeFinding,
    IdeFindingsPage,
    Identity,
    IdeScanRequest,
    NewCodeEvaluationPublic,
    ScanFile,
)
from .schemas.scans import MAX_SCAN_PATH_CHARS

logger = logging.getLogger("security_review.web")

router = APIRouter(prefix="/api/v1/ide", tags=["ide"], dependencies=[Depends(ide_identity)])

# Page of a finding in the web interface, relative to the controller URL
FINDING_URL = "/ui/findings/{id}"
BranchQuery = Annotated[str | None, Query(max_length=MAX_BRANCH_CHARS)]
# The reports without a branch (dependency scans, older reports) describe the whole project:
# an editor shows them with those of its branch unless it asks otherwise
UnbranchedQuery = Annotated[UnbranchedReports, Query()]
# The branch the editor's branch was created from: the issues known on either one are shown
BaseQuery = Annotated[str | None, Query(max_length=MAX_BRANCH_CHARS)]


def _known_project(identity: Identity, requested: str) -> str:
    """Normalized project of a route that reads it, refused (404) when the caller does not read
    it or when no such project exists: an editor whose project setting (or repository name)
    names no project would otherwise show no finding and a passed gate."""
    project = scoped_project(identity, requested)
    with session_scope() as session:
        known = project_exists(session, project)
    if not known:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found")
    return project


def _open_findings(
    project: str,
    branch: str | None,
    base: str | None,
    unbranched: UnbranchedReports,
    file: str | None,
    limit: int,
    offset: int,
    projects: list[str] | None,
) -> dict:
    """Open findings (risks and observations, expired decisions included) of a project, and
    the number of its open findings that the branch filter leaves out (``other_branches``);
    each inherited finding a later scan of ``branch`` no longer reports carries the date of
    that scan (``fixed_on_branch_at``)."""
    statuses = [FindingStatusFilter.OPEN, FindingStatusFilter.UNREAD]
    listed = services.list_project_findings(
        project,
        statuses,
        limit=limit,
        offset=offset,
        projects=projects,
        branch=branch,
        file_path=file,
        unbranched=unbranched,
        base_branch=base,
    )
    other_branches = 0
    if branch is not None or base or unbranched == UnbranchedReports.ONLY:
        every = services.list_project_findings(
            project, statuses, limit=1, projects=projects, file_path=file
        )
        other_branches = max(0, every["total"] - listed["total"])
    fixed = services.fixed_on_branch(project, branch, listed["findings"]) if branch else {}
    findings = [
        item
        | {
            "status": effective_status(item["status"], item["status_expires_at"]),
            "url": FINDING_URL.format(id=item["id"]),
            "fixed_on_branch_at": fixed.get(item["id"]),
        }
        for item in listed["findings"]
    ]
    return {"total": listed["total"], "other_branches": other_branches, "findings": findings}


@router.get("/findings")
async def ide_findings(
    project: ProjectQuery,
    identity: IdeIdentity,
    branch: BranchQuery = None,
    base: BaseQuery = None,
    unbranched: UnbranchedQuery = UnbranchedReports.INCLUDE,
    file: Annotated[str | None, Query(max_length=MAX_SCAN_PATH_CHARS)] = None,
    limit: Annotated[int, Query(ge=1)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> IdeFindingsPage:
    """Open findings of a project (an expired acceptance counts as open, an issue reported again
    once), optionally only those of the reports of ``branch`` and of the file ``file`` (its path
    as stored in the findings), worst first; ``limit`` is capped by SECREVIEW_MAX_LIST_LIMIT.
    ``unbranched`` adds the reports without a branch to those of ``branch`` (``include``, the
    default), leaves them out (``exclude``) or keeps them alone (``only``, ``branch`` ignored);
    ``base`` is the branch ``branch`` was created from: the issues known on either branch are
    listed, whatever the branch of their latest occurrence, and an inherited finding that a
    later scan of ``branch`` covered without finding it again carries ``fixed_on_branch_at``
    (it stays open); ``other_branches`` counts the open findings the filter leaves out."""
    project = await run_in_threadpool(_known_project, identity, project)
    limit = min(limit, get_settings().max_list_limit)
    base = base or None
    listed = await run_in_threadpool(
        _open_findings, project, branch, base, unbranched, file, limit, offset, identity.projects
    )
    return IdeFindingsPage(
        project=project,
        branch=branch,
        base=base,
        unbranched=unbranched,
        file=file,
        limit=limit,
        offset=offset,
        total=listed["total"],
        other_branches=listed["other_branches"],
        findings=[IdeFinding.model_validate(item) for item in listed["findings"]],
    )


@router.get("/gate")
async def ide_gate(
    project: ProjectQuery,
    identity: IdeIdentity,
    fail_on: Severity | None = None,
    branch: BranchQuery = None,
    base: BaseQuery = None,
    unbranched: UnbranchedQuery = UnbranchedReports.INCLUDE,
) -> GateResult:
    """Security gate of a project, as /api/v1/ci/gate, optionally on the reports of ``branch``
    (with the reports without a branch and the issues of ``base``, as ide/findings: see
    ``unbranched`` and ``base``)."""
    project = await run_in_threadpool(_known_project, identity, project)
    try:
        return await run_in_threadpool(
            services.evaluate_gate, project, fail_on, None, branch, None, unbranched, base or None
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc


@router.get("/new-code")
async def ide_new_code(
    project: ProjectQuery,
    identity: IdeIdentity,
    branch: Annotated[str, Query(min_length=1, max_length=MAX_BRANCH_CHARS)],
    head_commit: Annotated[str, Query(pattern=r"^[0-9a-fA-F]{40,64}$")],
) -> NewCodeEvaluationPublic:
    """Latest New Code evaluation of the diff-aware gate for the branch and head commit of the
    editor, as GET /api/v1/projects/{project}/new-code: the verdict the pipeline applied
    (404 when the commit was not evaluated)."""
    project = await run_in_threadpool(_known_project, identity, project)
    result = await run_in_threadpool(
        get_latest_diff_aware_evaluation, project, branch, head_commit.lower()
    )
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "No New Code evaluation for this commit")
    return NewCodeEvaluationPublic.model_validate(result)


@router.get("/branches")
async def ide_branches(project: ProjectQuery, identity: IdeIdentity) -> IdeBranches:
    """Branches of the reports of a project, the latest report first (at most
    services.MAX_PROJECT_BRANCHES), each with the commit of its latest report: the editor finds
    in its git history the branch its own branch was created from."""
    project = await run_in_threadpool(_known_project, identity, project)
    branches = await run_in_threadpool(services.list_project_branches, project)
    return IdeBranches(
        project=project, branches=[IdeBranch.model_validate(item) for item in branches]
    )


@router.get("/events", response_class=EventSourceResponse)
async def ide_events(project: ProjectQuery, identity: IdeIdentity) -> EventSourceResponse:
    """Server-Sent Events telling an editor to read its findings again: ``revision`` events whose
    data is an opaque value, the current one first, then each new one (report, triage decision,
    New Code evaluation). No finding goes through the stream. It ends after a few minutes: the
    editor opens it again, which checks its token and its projects again. 503 when the streams
    are disabled or too many are open (SECREVIEW_IDE_EVENTS_MAX_STREAMS)."""
    project = await run_in_threadpool(_known_project, identity, project)
    try:
        return project_events(project, identity.client)
    except EventsUnavailableError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc


@router.get("/codebase-review")
async def ide_codebase_review(project: ProjectQuery, identity: IdeIdentity) -> CodebaseReviewState:
    """Whether a review of the whole repository is asked of the agent on a project the caller
    reads, as GET /api/v1/projects/{project}/codebase-review (read only; unknown project: 404)."""
    project = scoped_project(identity, project)
    try:
        state = await run_in_threadpool(_codebase_review_state, project)
    except services.NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found") from exc
    return CodebaseReviewState.model_validate(state)


@router.post("/scan")
async def ide_scan(
    request: IdeScanRequest, identity: IdeIdentity, http_request: Request
) -> CodeScanResult:
    """Pattern-scan one file of the editor, as /api/v1/ci/scan/code with one file, never saved.

    Its language is detected from its path (a file of an unsupported type is counted in
    ``files_unsupported``); a file above SECREVIEW_MAX_SCAN_FILE_CHARS is skipped.
    """
    project = scoped_project(identity, request.project)
    scan = CodeScanRequest(
        project=project,
        fail_on=request.fail_on,
        save=False,
        root=".",
        listing="walk",
        files=[ScanFile(path=request.path, content=request.content)],
    )
    try:
        with server_instances.track("pipeline"):
            # Without a place: never ahead of the scans that wait for their turn
            holder = _holder(http_request, identity.client)
            result = await run_in_threadpool(
                _code_scan_in_turn, None, holder, scan, identity.client, None
            )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    except OpenGrepError as exc:
        headers = {"Retry-After": "60"} if isinstance(exc, OpenGrepBusyError) else None
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), headers) from exc
    logger.info(
        "Editor scan of %r by %s: %d match(es)", project, identity.client, result["matches_count"]
    )
    return CodeScanResult.model_validate(result)
