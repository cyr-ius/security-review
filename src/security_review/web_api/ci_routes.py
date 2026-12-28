"""Pipeline routes (``/api/v1/ci``, ci tokens, see ci_client): gate, SARIF, trend, scans and
reviews.

Scoped to the projects of the token; a ci token reaches nothing else. The gate, SARIF and trend
only read. The scans (``/scan/code``, ``/scan/deps``) receive the content of the files of a
pipeline, scan it with the rules or the advisory database of the controller and, with ``save``,
store the result as a report: they need a ``ci`` or ``admin`` token (see deps.scan_identity),
a personal one saving only on the projects of ``reports.write`` of its user, and their body is
bounded by http_server.BodyLimit (see body_limit) before it is parsed. A scan ticket of the MCP
tool scan_codebase (see auth.scan_tickets) reaches them too, as a ``ci`` token of its
project, once each. A code scan waits for its turn in the queue (``/scan/queue``, see
engines.scan_queue) before its files are sent. ``/reports`` stores a whole review written by an
agent without MCP (see clients.skill_bundle), with the checks of a scan that saves; a scan ticket
never reaches it.
"""

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from ..auth import scan_tickets
from ..deps import depscan
from ..engines import scan_queue
from ..engines.opengrep import OpenGrepBusyError, OpenGrepError
from ..reports import services, trends
from ..reports.services.diff_gate import (
    evaluate_diff_aware_gate,
    find_base_snapshot,
    save_diff_aware_evaluation,
)
from ..rules import codescan
from ..storage import server_instances
from ..storage.models import MAX_BRANCH_CHARS, IncompleteRule, Severity, UnbranchedReports, utcnow
from .deps import (
    PipelineIdentity,
    ScanIdentity,
    TokenOwner,
    WriteProjects,
    check_report_scope,
    ensure_write_scope,
    pipeline_identity,
    scoped_project,
    unprocessable,
)
from .report_routes import ProjectQuery, TrendDays, project_trend, sarif_response
from .schemas import (
    CodeScanRequest,
    CodeScanResult,
    DependencyScanRequest,
    DependencyScanResult,
    DiffAwareBaseRequest,
    DiffAwareBaseResult,
    DiffAwareGateRequest,
    DiffAwareGateResult,
    GateResult,
    Granularity,
    ReviewReportRequest,
    ReviewReportSaved,
    ScanQueuePlace,
    ScanQueueRequest,
    Trend,
)

logger = logging.getLogger("security_review.web")

# Bound of the commits of a change given to the gate: MAX_REVIEW_COMMITS full SHA-256 ids
MAX_REVIEW_COMMITS_CHARS = services.MAX_REVIEW_COMMITS * 65

_TICKET_USED = "This scan ticket was already used or has expired: ask the agent for a new one"

router = APIRouter(prefix="/api/v1/ci", tags=["ci"], dependencies=[Depends(pipeline_identity)])


@router.get("/gate")
async def ci_gate(
    project: ProjectQuery,
    identity: PipelineIdentity,
    fail_on: Severity | None = None,
    report_id: Annotated[int | None, Query(ge=1)] = None,
    review_branch: Annotated[str | None, Query(max_length=MAX_BRANCH_CHARS)] = None,
    review_commits: Annotated[str | None, Query(max_length=MAX_REVIEW_COMMITS_CHARS)] = None,
    branch: Annotated[str | None, Query(max_length=MAX_BRANCH_CHARS)] = None,
    base_branch: Annotated[str | None, Query(max_length=MAX_BRANCH_CHARS)] = None,
    new_only: bool = False,
) -> GateResult:
    """Security gate of a project: ``passed`` is false while its open findings break its
    security policy or reach ``fail_on``, which can only make the policy stricter (without a
    policy nor ``fail_on``: the findings to fix of the projects without a policy, web interface
    or SECREVIEW_FIX_MIN_SEVERITY, else high).

    ``report_id`` judges one report of the project only. ``review_branch`` and
    ``review_commits`` (comma separated: the commits of the pull request and its base) also
    require a review written by an agent for that change: without one, ``passed`` is false.

    ``branch`` judges the reports of that branch and those without a branch. With
    ``new_only``, only the findings ``branch`` brings against ``base_branch`` (the target of the
    pull request) count: an issue already reported on ``base_branch`` does not block.
    """
    project = scoped_project(identity, project)
    if report_id is not None:
        await check_report_scope(identity, report_id)
    if (review_branch is None) != (review_commits is None):
        raise unprocessable(ValueError("Give both review_branch and review_commits"))
    if (new_only or base_branch is not None) and not (new_only and branch and base_branch):
        raise unprocessable(ValueError("new_only needs both branch and base_branch"))
    if branch is not None and report_id is not None:
        raise unprocessable(ValueError("Give either branch or report_id"))
    review = None
    if review_branch is not None and review_commits is not None:
        review = (review_branch, [c for c in review_commits.split(",") if c.strip()])
    try:
        return await run_in_threadpool(
            services.evaluate_gate,
            project,
            fail_on,
            report_id,
            branch or None,
            review,
            UnbranchedReports.INCLUDE,
            None,
            base_branch if new_only else None,
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc


@router.post("/gate/new-code", response_model=DiffAwareGateResult)
async def ci_diff_aware_gate(
    request: DiffAwareGateRequest,
    identity: PipelineIdentity,
) -> DiffAwareGateResult:
    """Evaluate findings against exact base/head whole-codebase scan snapshots and, with
    ``dependencies``, dependency-scan snapshots: only an advisory a change brings (added
    dependency, new version) is new.

    Missing or incomplete snapshots and indeterminate findings fail closed.
    """
    project = scoped_project(identity, request.project)
    try:
        result = await run_in_threadpool(
            evaluate_diff_aware_gate,
            project,
            request.branch,
            request.base_branch,
            request.base_commit.lower(),
            request.head_commit.lower(),
            [item.model_dump() for item in request.changed_ranges],
            request.fail_on,
            request.overall,
            request.merge_base_commit.lower() if request.merge_base_commit else None,
            request.dependencies,
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    await run_in_threadpool(save_diff_aware_evaluation, result)
    return DiffAwareGateResult.model_validate(result)


@router.post("/gate/new-code/base", response_model=DiffAwareBaseResult)
async def ci_diff_aware_base(
    request: DiffAwareBaseRequest,
    identity: PipelineIdentity,
) -> DiffAwareBaseResult:
    """The nearest ancestor of a merge base whose scans of ``scans`` (whole codebase,
    dependencies) are saved on the base branch: the diff-aware gate compares with it when the
    merge base itself was not scanned."""
    project = scoped_project(identity, request.project)
    try:
        found = await run_in_threadpool(
            find_base_snapshot,
            project,
            request.base_branch,
            request.candidates,
            tuple(dict.fromkeys(request.scans)),
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    return DiffAwareBaseResult(**(found or {"commit": None, "report_id": None}))


@router.get("/sarif", response_class=Response)
async def ci_sarif(
    project: ProjectQuery,
    identity: PipelineIdentity,
    include_resolved: bool = False,
    branch: Annotated[str | None, Query(max_length=MAX_BRANCH_CHARS)] = None,
    unbranched: UnbranchedReports = UnbranchedReports.EXCLUDE,
) -> Response:
    """Findings of a project as SARIF 2.1.0 (open ones only by default), optionally only those
    of the reports of one branch; ``unbranched`` adds the reports without a branch to them
    (``include``) or keeps those alone (``only``), for the language server of an editor."""
    project = scoped_project(identity, project)
    name, items = await run_in_threadpool(
        services.collect_sarif_items, None, project, branch, unbranched
    )
    return sarif_response(name, items, include_resolved, "project.sarif")


@router.get(
    "/trend",
    response_model=Trend,
    responses={200: {"content": {"text/markdown": {}}}},
)
async def ci_trend(
    project: ProjectQuery,
    identity: PipelineIdentity,
    days: TrendDays = 90,
    granularity: Granularity = "week",
    output: Annotated[Literal["json", "markdown"], Query(alias="format")] = "json",
) -> Response:
    """Evolution of the security posture of a project, as JSON or Markdown."""
    result = await project_trend(scoped_project(identity, project), days, granularity)
    if output == "markdown":
        return PlainTextResponse(
            trends.render_trend_markdown(result), media_type="text/markdown; charset=utf-8"
        )
    return JSONResponse(Trend.model_validate(result).model_dump(mode="json"))


# ── Scans (security-review-ci scan-codebase and scan-deps) ───────────────────────


@asynccontextmanager
async def _ticket_use(request: Request, kind: scan_tickets.Kind) -> AsyncIterator[None]:
    """Use the scan ticket of the request, if any, for one scan of this ``kind``: 401 when it
    was already used for it; given back when the scan fails (the client may retry)."""
    ticket_id = _ticket_id(request)
    if ticket_id is None:
        yield
        return
    if not await run_in_threadpool(scan_tickets.consume, ticket_id, kind):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _TICKET_USED)
    try:
        yield
    except BaseException:
        await run_in_threadpool(scan_tickets.release, ticket_id, kind)
        raise


def _verdict(
    findings: list,
    request: CodeScanRequest | DependencyScanRequest,
    incomplete_rules: list[IncompleteRule] | None = None,
) -> dict:
    """Verdict fields of a scan answer: its findings judged by the security policy of the
    project and the ``fail_on`` threshold of the request (see services.scan_verdict)."""
    return services.scan_verdict(request.project, findings, request.fail_on, incomplete_rules)


def _ticket_id(request: Request) -> str | None:
    """Id of the scan ticket that authenticated the request (scan_codebase), if any: the
    review group of the report it saves."""
    return (request.scope.get("state") or {}).get("auth_ticket_id")


def _holder(request: Request, client: str) -> str:
    """Who takes a place in the queue of the code scans: the scan ticket or the token of the
    request, else (a token that is not stored) its label."""
    state = request.scope.get("state") or {}
    for kind in ("ticket", "token"):
        if identifier := state.get(f"auth_{kind}_id"):
            return f"{kind}:{identifier}"[:250]
    return f"client:{client}"[:250]


def _busy(exc: OpenGrepError) -> HTTPException:
    """503 with the generic message of the error, never the output of OpenGrep; a busy engine
    can be retried."""
    headers = {"Retry-After": "60"} if isinstance(exc, OpenGrepBusyError) else None
    return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc), headers)


def _code_scan_in_turn(place: str | None, holder: str, *args) -> dict:
    """Run a code scan in its slot of the queue."""
    with scan_queue.slot(place, holder, args[0].project):
        return _code_scan(*args)


def _code_scan(
    request: CodeScanRequest, client: str, owner: str | None, group: str | None = None
) -> dict:
    """Scan the files of a code scan request, store the report with ``save`` (authored by the
    ``owner`` of a personal token, else by the declared author)."""
    if request.save and request.context:
        # Not a snapshot of the codebase: the gate would take the other files as fixed
        raise ValueError("A scan of the changed files only (context) cannot be saved")
    started_at = utcnow()
    result = codescan.scan_files(
        [codescan.SourceFile(f.path, f.content) for f in request.files],
        [(s.file, s.reason) for s in request.skipped],
        request.listing,
        request.root,
        request.excluded,
        request.unsupported,
        request.context,
    )
    fields = {
        "repository": request.repository,
        "branch": request.branch,
        "commit_sha": request.commit_sha,
    }
    saved = None
    if request.save:
        saved = codescan.save(
            result,
            request.project,
            author=owner or request.author,
            submitted_by=client,
            review_group=group,
            exact=request.exact,
            excludes=request.excludes,
            started_at=started_at,
            **fields,
        )
    log = codescan.to_sarif(result, request.project, saved, **fields) if request.sarif else None
    verdict = _verdict(codescan.to_findings(result), request, codescan.incomplete_rules(result))
    return result | verdict | {"saved_report": saved, "sarif": log}


def _dependency_scan(
    request: DependencyScanRequest, client: str, owner: str | None, group: str | None = None
) -> dict:
    """Scan the files of a dependency scan request, store the report with ``save`` (authored by
    the ``owner`` of a personal token, else by the declared author)."""
    started_at = utcnow()
    results = depscan.scan_files(
        [(f.path, f.content) for f in request.files], request.require_database
    )
    saved = None
    if request.save:
        saved = depscan.save(
            results,
            request.project,
            repository=request.repository,
            branch=request.branch,
            commit_sha=request.commit_sha,
            author=owner or request.author,
            submitted_by=client,
            review_group=group,
            exact=request.exact,
            started_at=started_at,
        )
    verdict = _verdict([f for r in results for f in depscan.to_findings(r)], request)
    slim = [{k: v for k, v in r.items() if k not in ("components", "inventory")} for r in results]
    return verdict | {"saved_report": saved, "files": slim}


@router.post("/scan/queue")
async def ci_scan_queue(
    request: ScanQueueRequest, identity: ScanIdentity, http_request: Request
) -> ScanQueuePlace:
    """Take a place in the queue of the code scans, or keep it, before sending the files.

    Ask again with ``place`` after ``retry_after`` seconds until ``ready``, then send the scan
    with ``place`` in the ``X-Scan-Place`` header. 503 when the queue is full or no scan engine
    is active.
    """
    project = scoped_project(identity, request.project)
    ticket_id = _ticket_id(http_request)
    if ticket_id is not None and not await run_in_threadpool(scan_tickets.keep, ticket_id):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, _TICKET_USED)
    holder = _holder(http_request, identity.client)
    try:
        place = await run_in_threadpool(scan_queue.ask, request.place, holder, project)
    except OpenGrepBusyError as exc:
        raise _busy(exc) from exc
    return ScanQueuePlace.model_validate(place)


@router.post("/scan/code")
async def ci_code_scan(
    request: CodeScanRequest,
    identity: ScanIdentity,
    owner: TokenOwner,
    writable: WriteProjects,
    http_request: Request,
    x_scan_place: Annotated[str | None, Header(max_length=32)] = None,
) -> CodeScanResult:
    """Pattern-scan the files of a codebase sent by ``security-review-ci scan-codebase``.

    The matches are leads to verify. With ``save``, they are stored as a ``scan-codebase`` report of
    the project (the most severe ones, up to SECREVIEW_MAX_FINDINGS_PER_REPORT); ``sarif`` also
    returns them as a SARIF 2.1.0 log. Files above SECREVIEW_MAX_SCAN_FILE_CHARS are skipped.
    ``X-Scan-Place`` is the place whose turn has come (``/scan/queue``); without it, the scan
    only runs when a slot is free and nobody waits.
    """
    project = scoped_project(identity, request.project)
    if request.save:
        ensure_write_scope(writable, project)
    try:
        async with _ticket_use(http_request, "code"):
            with server_instances.track("pipeline"):
                result = await run_in_threadpool(
                    _code_scan_in_turn,
                    x_scan_place,
                    _holder(http_request, identity.client),
                    request,
                    identity.client,
                    owner,
                    _ticket_id(http_request),
                )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    except OpenGrepError as exc:
        raise _busy(exc) from exc
    logger.info(
        "Code scan of %r by %s: %d file(s), %d match(es), report %s",
        project,
        identity.client,
        result["files_scanned"],
        result["matches_count"],
        result["saved_report"]["report_id"] if result["saved_report"] else "not saved",
    )
    return CodeScanResult.model_validate(result)


@router.post("/scan/deps")
async def ci_dependency_scan(
    request: DependencyScanRequest,
    identity: ScanIdentity,
    owner: TokenOwner,
    writable: WriteProjects,
    http_request: Request,
) -> DependencyScanResult:
    """Scan the manifests and lockfiles sent by ``security-review-ci scan-deps``.

    Vulnerable versions are found with the advisory database of the controller, hygiene issues
    without it. With ``save``, they are stored as a ``dependency-scan`` report of the project;
    ``require_database`` refuses the scan (422) when the vulnerability check cannot run.
    """
    project = scoped_project(identity, request.project)
    if request.save:
        ensure_write_scope(writable, project)
    try:
        async with _ticket_use(http_request, "deps"):
            with server_instances.track("pipeline"):
                result = await run_in_threadpool(
                    _dependency_scan, request, identity.client, owner, _ticket_id(http_request)
                )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info(
        "Dependency scan of %r by %s: %d file(s), report %s",
        project,
        identity.client,
        len(result["files"]),
        result["saved_report"]["report_id"] if result["saved_report"] else "not saved",
    )
    return DependencyScanResult.model_validate(result)


# ── Reviews (security-review-ci report) ──────────────────────────────────────


@router.post("/reports")
async def ci_review_report(
    request: ReviewReportRequest,
    identity: ScanIdentity,
    owner: TokenOwner,
    writable: WriteProjects,
) -> ReviewReportSaved:
    """Store a whole review sent by ``security-review-ci report``: the summary, findings,
    checklist results and scan leads of an agent that cannot call the MCP tool
    save_security_report (an Agent Skill). Same checks as the scans that save: a ``ci`` or
    ``admin`` token (never a scan ticket), a personal one only on the projects of
    ``reports.write`` of its user, who is then the author."""
    project = scoped_project(identity, request.project)
    ensure_write_scope(writable, project)
    fields = request.model_dump(exclude={"project", "findings", "checklist_results", "author"})
    try:
        saved = await run_in_threadpool(
            lambda: services.save_report(
                project=project,
                findings=request.findings,
                checklist_results=request.checklist_results,
                author=owner or request.author,
                submitted_by=identity.client,
                **fields,
            )
        )
    except ValueError as exc:
        raise unprocessable(exc) from exc
    logger.info(
        "Review report %s of %r saved by %s: %d finding(s)",
        saved["report_id"],
        project,
        identity.client,
        saved["findings_count"],
    )
    return ReviewReportSaved.model_validate(saved)
