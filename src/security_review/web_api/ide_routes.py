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

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.concurrency import run_in_threadpool

from ..config import get_settings
from ..engines.opengrep import OpenGrepBusyError, OpenGrepError
from ..reports import services
from ..storage import server_instances
from ..storage.models import (
    MAX_BRANCH_CHARS,
    FindingStatusFilter,
    Severity,
    UnbranchedReports,
    effective_status,
)
from .ci_routes import _code_scan
from .deps import IdeIdentity, ide_identity, scoped_project, unprocessable
from .report_routes import ProjectQuery, _codebase_review_state
from .schemas import (
    CodebaseReviewState,
    CodeScanRequest,
    CodeScanResult,
    GateResult,
    IdeFinding,
    IdeFindingsPage,
    IdeScanRequest,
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


def _open_findings(
    project: str,
    branch: str | None,
    unbranched: UnbranchedReports,
    file: str | None,
    limit: int,
    offset: int,
    projects: list[str] | None,
) -> dict:
    """Open findings (risks and observations, expired decisions included) of a project, and
    the number of its open findings that the branch filter leaves out (``other_branches``)."""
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
    )
    other_branches = 0
    if branch is not None or unbranched == UnbranchedReports.ONLY:
        every = services.list_project_findings(
            project, statuses, limit=1, projects=projects, file_path=file
        )
        other_branches = max(0, every["total"] - listed["total"])
    findings = [
        item
        | {
            "status": effective_status(item["status"], item["status_expires_at"]),
            "url": FINDING_URL.format(id=item["id"]),
        }
        for item in listed["findings"]
    ]
    return {"total": listed["total"], "other_branches": other_branches, "findings": findings}


@router.get("/findings")
async def ide_findings(
    project: ProjectQuery,
    identity: IdeIdentity,
    branch: BranchQuery = None,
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
    ``other_branches`` counts the open findings the filter leaves out."""
    project = scoped_project(identity, project)
    limit = min(limit, get_settings().max_list_limit)
    listed = await run_in_threadpool(
        _open_findings, project, branch, unbranched, file, limit, offset, identity.projects
    )
    return IdeFindingsPage(
        project=project,
        branch=branch,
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
    unbranched: UnbranchedQuery = UnbranchedReports.INCLUDE,
) -> GateResult:
    """Security gate of a project, as /api/v1/ci/gate, optionally on the reports of ``branch``
    (with the reports without a branch, as ide/findings: see ``unbranched``)."""
    project = scoped_project(identity, project)
    try:
        return await run_in_threadpool(
            services.evaluate_gate, project, fail_on, None, branch, None, unbranched
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc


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
async def ide_scan(request: IdeScanRequest, identity: IdeIdentity) -> CodeScanResult:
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
            result = await run_in_threadpool(_code_scan, scan, identity.client, None)
    except ValueError as exc:
        raise unprocessable(exc) from exc
    except OpenGrepError as exc:
        headers = {"Retry-After": "60"} if isinstance(exc, OpenGrepBusyError) else None
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), headers) from exc
    logger.info(
        "Editor scan of %r by %s: %d match(es)", project, identity.client, result["matches_count"]
    )
    return CodeScanResult.model_validate(result)
