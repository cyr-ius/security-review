"""Import of the delivered versions of a project from Artifactory (see artifactory).

An administrator links a project to the applications it delivers: the token of the connection reads
every listed repository, so the members of a project only see the versions of its own applications.
A member who may save reports then chooses the version in production of each application, which
gives one dependency scan of the project, the inventory of the Vulnerabilities page.

The applications of a project are always imported together: only the last scan is its inventory.
Nothing is saved when one of them fails, since a partial inventory would look like a complete one.
"""

import json
import threading
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlmodel import Session, col, select

from ..config import Settings
from ..deps import depscan
from ..observability import audit
from ..reports.services import NotFoundError
from ..storage.database import session_scope
from ..storage.models import ArtifactLink, utcnow
from ..storage.project_names import normalize_project
from ..storage.projects import project_exists
from . import artifactory, connections, core
from .api import Connection, ConnectorError
from .registry import source

MAX_LINKS = 10  # applications of a project
BRANCH = "production"
REVIEWER = "Artifactory import"
# An import holds SBOMs of several tens of megabytes in memory: one at a time per process
_import_lock = threading.Lock()


def available(settings: Settings) -> bool:
    """True when the source is switched on and configured."""
    connector = source("artifactory")
    return connections.enabled(connector, settings) and connections.resolve(connector).configured


def _connection(settings: Settings) -> Connection:
    """The connection to Artifactory (ConnectorError when switched off or not configured)."""
    connector = source("artifactory")
    if not connections.enabled(connector, settings):
        raise ConnectorError("disabled", "the Artifactory import is switched off")
    return core.connection_of(settings, connections.resolve(connector))


def _public(link: ArtifactLink) -> dict[str, Any]:
    """A link as returned by the API."""
    return link.model_dump()


def list_links(project: str | None = None) -> list[dict[str, Any]]:
    """Applications linked to a project, or to every project."""
    with session_scope() as session:
        query = select(ArtifactLink).order_by(
            col(ArtifactLink.project), col(ArtifactLink.application)
        )
        if project is not None:
            query = query.where(ArtifactLink.project == project)
        return [_public(link) for link in session.exec(query).all()]


def search(settings: Settings, text: str) -> list[dict[str, str]]:
    """Applications of the allowed repositories whose path contains ``text``."""
    return artifactory.search(_connection(settings), text)


def add_link(settings: Settings, project: str, application: str, actor: str) -> dict[str, Any]:
    """Link an application of Artifactory to a project; the change is audited.

    Raises:
        ValueError: If the project or the application is invalid, already linked, or if the
            project has too many applications.
        NotFoundError: If the project does not exist.
        ConnectorError: If the application is outside the repositories of the connection.
    """
    project = normalize_project(project)
    if not artifactory.APPLICATION.fullmatch(application) or len(application) > 500:
        raise ValueError("invalid application: expected repository/path/name")
    artifactory.check_allowed(_connection(settings), application)
    with session_scope() as session:
        # A mistyped name would link a project nobody sees: creating one takes projects.create
        if not project_exists(session, project):
            raise NotFoundError(f"Project '{project}' does not exist: create it first")
        links = _links(session, project)
        if any(link.application == application for link in links):
            raise ValueError(f"{application} is already linked to {project}")
        if len(links) >= MAX_LINKS:
            raise ValueError(f"a project has at most {MAX_LINKS} applications")
        link = ArtifactLink(project=project, application=application, created_by=actor[:200])
        session.add(link)
        _audit(session, actor, project, {"application": application})
        session.flush()
        return _public(link)


def delete_link(project: str, link_id: int, actor: str) -> None:
    """Unlink an application (the reports already imported are kept); the change is audited."""
    with session_scope() as session:
        link = _link(session, project, link_id)
        session.delete(link)
        _audit(session, actor, project, {"application": link.application, "deleted": True})


def versions(settings: Settings, project: str, link_id: int) -> list[dict[str, str]]:
    """Versions delivered of an application linked to a project, the most recent first."""
    with session_scope() as session:
        application = _link(session, project, link_id).application
    return artifactory.versions(_connection(settings), application)


def import_versions(
    settings: Settings, project: str, paths: Sequence[str], actor: str, author: str | None
) -> dict[str, Any]:
    """Save the dependency scan of the versions in production of a project, one per application.

    Raises:
        ValueError: If ``paths`` is not one version of each application linked to the project, or
            if the scan is refused.
        ConnectorError: If Artifactory or Xray cannot give the dependencies of one of them.
    """
    started_at = datetime.now(UTC)
    with session_scope() as session:
        expected = {link.application for link in _links(session, project)}
    chosen = {
        artifactory.application_of(path): path
        for path in paths
        if artifactory.VERSION.fullmatch(path)
    }
    # Also what keeps a member away from the applications of the other projects
    if not expected or len(paths) != len(chosen) or set(chosen) != expected:
        raise ValueError("choose one version of each application linked to the project")
    connection = _connection(settings)
    if not _import_lock.acquire(blocking=False):
        raise ConnectorError("in_progress", "another import is running, try again in a moment")
    try:
        # The name of the file has no version: a finding is the same from one version to the next
        files = [
            (f"{name}/bom.json", json.dumps(artifactory.sbom(connection, path)))
            for name, path in sorted(chosen.items())
        ]
        results = depscan.scan_files(files, require_database=True)
    finally:
        _import_lock.release()
    saved = depscan.save(
        results,
        project,
        branch=BRANCH,
        author=author,
        submitted_by=REVIEWER,
        started_at=started_at,
        reviewer=REVIEWER,
    )
    with session_scope() as session:
        for link in _links(session, project):
            if link.application in chosen:
                link.imported_path = chosen[link.application]
                link.imported_at = utcnow()
                link.imported_by = actor[:200]
                session.add(link)
        _audit(session, actor, project, {"imported": sorted(chosen.values())})
    return {
        "report_id": saved["report_id"],
        "components": sum(result["components_total"] for result in results),
        "vulnerabilities": sum(result["vulnerabilities_count"] for result in results),
    }


def _links(session: Session, project: str) -> Sequence[ArtifactLink]:
    """Links of a project."""
    return session.exec(select(ArtifactLink).where(ArtifactLink.project == project)).all()


def _link(session: Session, project: str, link_id: int) -> ArtifactLink:
    """A link of a project; NotFoundError for one of another project."""
    link = session.get(ArtifactLink, link_id)
    if link is None or link.project != project:
        raise NotFoundError(f"Project {project} has no application {link_id}")
    return link


def _audit(session: Session, actor: str, project: str, details: dict[str, Any]) -> None:
    """Record a change of the applications of a project, or an import."""
    audit.record(
        session,
        audit.AuditAction.PROJECT_ARTIFACTS_CHANGED,
        actor,
        "project",
        project,
        project=project,
        details=details,
    )
