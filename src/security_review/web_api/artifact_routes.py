"""Routes of the import from Artifactory and Harbor (see connectors.imports): an administrator
links the applications to the projects, the members who may save reports import the version in
production."""

import logging
from collections.abc import Callable
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response, status
from fastapi.concurrency import run_in_threadpool

from .. import app_settings
from ..config import Settings, get_settings
from ..connectors import ConnectorError, artifactory, imports
from ..reports.services import NotFoundError
from ..storage.project_names import ProjectName
from .deps import (
    CurrentIdentity,
    Permission,
    SettingsManager,
    actor_of,
    has_permission,
    require,
    unprocessable,
)
from .schemas import (
    ArtifactApplication,
    ArtifactImported,
    ArtifactImportRequest,
    ArtifactLinkCreate,
    ArtifactLinkPublic,
    ArtifactLinkUpdate,
    ArtifactNamesRequest,
    ArtifactRepositoryName,
    ArtifactRequestPublic,
    ArtifactSource,
    ArtifactSourceKind,
    ArtifactStatus,
    ArtifactVersion,
    Identity,
    ProjectArtifacts,
    UnlinkedApplications,
)

logger = logging.getLogger("security_review.web")

router = APIRouter(tags=["artifacts"])

ProjectPath = Annotated[ProjectName, Path()]
ReportWriter = Annotated[Identity, Depends(require(Permission.REPORTS_WRITE))]
# The source of the applications
SourceQuery = Annotated[ArtifactSourceKind, Query()]
# The configuration or another import is at fault, not the source
_CONFLICT_CODES = frozenset({"disabled", "not_configured", "in_progress"})
# This application or version cannot be imported
_CONTENT_CODES = frozenset({"not_listed", "not_indexed", "no_dependency"})


async def _call[T](function: Callable[..., T], *args: object) -> T:
    """Run a function of ``imports`` and turn its errors into HTTP errors (404, 409, 422, 502)."""
    try:
        return await run_in_threadpool(function, *args)
    except NotFoundError as exc:
        raise HTTPException(status.HTTP_404_NOT_FOUND, str(exc)) from exc
    except ConnectorError as exc:
        code = status.HTTP_502_BAD_GATEWAY
        if exc.code in _CONFLICT_CODES:
            code = status.HTTP_409_CONFLICT
        elif exc.code in _CONTENT_CODES:
            code = status.HTTP_422_UNPROCESSABLE_CONTENT
        raise HTTPException(code, f"{exc.code}: {exc}") from exc
    except ValueError as exc:
        raise unprocessable(exc) from exc


async def _settings() -> Settings:
    """Settings with those of the web interface (outgoing proxy)."""
    return await run_in_threadpool(app_settings.effective_settings, get_settings())


def _reachable(identity: Identity, permission: Permission, project: str) -> None:
    """Refuse (404) a project outside the permission of the caller, like an unknown one."""
    if not has_permission(identity, permission, project):
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Not found")


@router.get("/artifacts/applications")
async def search_applications(
    identity: SettingsManager,
    search: Annotated[str, Query(pattern=f"^{artifactory.SEARCH.pattern}$", max_length=100)],
    source: SourceQuery = "artifactory",
) -> list[ArtifactApplication]:
    """Applications of the allowed repositories whose path contains ``search`` (50 at most)."""
    found = await _call(imports.search, await _settings(), search, source)
    return [ArtifactApplication.model_validate(item) for item in found]


@router.get("/artifacts/links")
async def artifact_links(identity: SettingsManager) -> list[ArtifactLinkPublic]:
    """Applications linked to every project."""
    found = await run_in_threadpool(imports.list_links)
    return [ArtifactLinkPublic.model_validate(item) for item in found]


@router.get("/artifacts/unlinked")
async def unlinked_applications(
    identity: SettingsManager, source: SourceQuery = "artifactory"
) -> UnlinkedApplications:
    """Applications of the allowed repositories linked to no project (500 at most), each with a
    suggested project name, to link them all at once."""
    found = await _call(imports.unlinked, await _settings(), source)
    return UnlinkedApplications.model_validate(found)


@router.post("/artifacts/repository-names")
async def repository_names(
    body: ArtifactNamesRequest, identity: SettingsManager
) -> list[ArtifactRepositoryName]:
    """Name of the Git repository that built each version, read from its build-info
    (Artifactory only)."""
    found = await _call(imports.suggest_names, await _settings(), body.versions)
    return [ArtifactRepositoryName.model_validate(item) for item in found]


@router.get("/artifacts/requests")
async def artifact_requests(identity: SettingsManager) -> list[ArtifactRequestPublic]:
    """Applications the members ask to link to their projects."""
    found = await run_in_threadpool(imports.list_requests)
    return [ArtifactRequestPublic.model_validate(item) for item in found]


@router.post("/artifacts/requests/{request_id}/approve")
async def approve_request(request_id: int, identity: SettingsManager) -> ArtifactLinkPublic:
    """Link the application of a request to its project; 422 when it has no version."""
    link = await _call(imports.approve_request, await _settings(), request_id, actor_of(identity))
    logger.info("Artifact request %s approved by %s", request_id, identity.client)
    return ArtifactLinkPublic.model_validate(link)


@router.delete("/artifacts/requests/{request_id}", status_code=status.HTTP_204_NO_CONTENT)
async def reject_request(request_id: int, identity: SettingsManager) -> Response:
    """Reject a request."""
    await _call(imports.reject_request, request_id, actor_of(identity))
    logger.info("Artifact request %s rejected by %s", request_id, identity.client)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/projects/{project}/artifacts", status_code=status.HTTP_201_CREATED)
async def link_application(
    project: ProjectPath, body: ArtifactLinkCreate, identity: SettingsManager
) -> ArtifactLinkPublic:
    """Link an application of a source to a project: its members may then import it."""
    link = await _call(
        imports.add_link,
        await _settings(),
        project,
        body.application,
        actor_of(identity),
        body.source,
    )
    logger.info("Application linked to %s by %s", project, identity.client)
    return ArtifactLinkPublic.model_validate(link)


@router.put("/projects/{project}/artifacts/{link_id}")
async def update_link(
    project: ProjectPath, link_id: int, body: ArtifactLinkUpdate, identity: SettingsManager
) -> ArtifactLinkPublic:
    """Set how the version in production of an application is recognized."""
    link = await _call(
        imports.set_production_rule, project, link_id, body.production_rule, actor_of(identity)
    )
    logger.info("Production rule changed for %s by %s", project, identity.client)
    return ArtifactLinkPublic.model_validate(link)


@router.post("/projects/{project}/artifacts/requests", status_code=status.HTTP_201_CREATED)
async def request_link(
    project: ProjectPath, body: ArtifactLinkCreate, identity: ReportWriter
) -> ArtifactRequestPublic:
    """Ask an administrator to link an application to a project."""
    _reachable(identity, Permission.REPORTS_WRITE, project)
    row = await _call(
        imports.request_link,
        await _settings(),
        project,
        body.application,
        actor_of(identity),
        body.source,
    )
    logger.info("Application requested for %s by %s", project, identity.client)
    return ArtifactRequestPublic.model_validate(row)


@router.delete("/projects/{project}/artifacts/{link_id}", status_code=status.HTTP_204_NO_CONTENT)
async def unlink_application(
    project: ProjectPath, link_id: int, identity: SettingsManager
) -> Response:
    """Unlink an application of a project (the reports already imported are kept)."""
    await _call(imports.delete_link, project, link_id, actor_of(identity))
    logger.info("Application unlinked from %s by %s", project, identity.client)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/projects/{project}/artifacts")
async def project_artifacts(project: ProjectPath, identity: CurrentIdentity) -> ProjectArtifacts:
    """Applications linked to a project, their last version imported, and whether the caller may
    import one now."""
    _reachable(identity, Permission.REPORTS_READ, project)
    links = await run_in_threadpool(imports.list_links, project)
    pending = await run_in_threadpool(imports.list_requests, project)
    available = await run_in_threadpool(imports.available, await _settings())
    return ProjectArtifacts(
        importable=bool(available) and has_permission(identity, Permission.REPORTS_WRITE, project),
        sources=[ArtifactSource.model_validate(item) for item in available],
        applications=[ArtifactLinkPublic.model_validate(link) for link in links],
        requests=[ArtifactRequestPublic.model_validate(row) for row in pending],
    )


@router.get("/projects/{project}/artifacts/status")
async def artifact_status(project: ProjectPath, identity: CurrentIdentity) -> list[ArtifactStatus]:
    """Whether another version than the one imported is in production, or was delivered since
    (read from the source at most every 5 minutes)."""
    _reachable(identity, Permission.REPORTS_READ, project)
    found = await _call(imports.status, await _settings(), project)
    return [ArtifactStatus.model_validate(item) for item in found]


@router.get("/projects/{project}/artifacts/{link_id}/versions")
async def artifact_versions(
    project: ProjectPath, link_id: int, identity: ReportWriter
) -> list[ArtifactVersion]:
    """Versions delivered of an application linked to a project, the most recent first."""
    _reachable(identity, Permission.REPORTS_WRITE, project)
    found = await _call(imports.versions, await _settings(), project, link_id)
    return [ArtifactVersion.model_validate(item) for item in found]


@router.post("/projects/{project}/artifacts/import", status_code=status.HTTP_201_CREATED)
async def import_artifacts(
    project: ProjectPath, body: ArtifactImportRequest, identity: ReportWriter
) -> ArtifactImported:
    """Save the dependency scan of the version in production of every application of a project.

    409 when the import is switched off or another one runs, 422 when a version has no SBOM or no
    application dependency (nothing is saved then), 502 when the source cannot be read.
    """
    _reachable(identity, Permission.REPORTS_WRITE, project)
    author = identity.client if identity.auth_source is not None else None
    result = await _call(
        imports.import_versions,
        await _settings(),
        project,
        body.versions,
        actor_of(identity),
        author,
    )
    logger.info("Report %s of %s imported by %s", result["report_id"], project, identity.client)
    return ArtifactImported.model_validate(result)
