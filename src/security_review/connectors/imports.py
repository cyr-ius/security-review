"""Import of the delivered versions of a project from a source (see artifactory and harbor).

An administrator links a project to the applications it delivers: the token of the connection reads
every listed repository, so the members of a project only see the versions of its own applications.
Without that link, a member may only ask for it: an administrator approves the request.
A member who may save reports then chooses the version in production of each application, which
gives one dependency scan of the project, the inventory of the Vulnerabilities page.

The applications of a project are always imported together: only the last scan is its inventory.
Nothing is saved when one of them fails, since a partial inventory would look like a complete one.
"""

import json
import threading
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime
from types import ModuleType
from typing import Any

from sqlmodel import Session, col, select

from ..config import Settings
from ..deps import depscan
from ..observability import audit
from ..reports.services import NotFoundError
from ..storage.database import session_scope
from ..storage.models import ArtifactLink, ArtifactRequest, utcnow
from ..storage.project_names import normalize_project
from ..storage.projects import project_exists
from . import artifactory, connections, core, harbor
from .api import Connection, ConnectorError
from .registry import source, sources

# What reads each source: the same functions in each module
_READERS: dict[str, ModuleType] = {"artifactory": artifactory, "harbor": harbor}
DEFAULT_SOURCE = "artifactory"
MAX_LINKS = 10  # applications of a project, and its pending requests
MAX_SUGGESTIONS = 20  # builds read by a request
STATUS_TTL_SECONDS = 300
BRANCH = "production"
# An import holds SBOMs of several tens of megabytes in memory: one at a time per process
_import_lock = threading.Lock()
# Last and production versions of the applications, for the page of the projects: every visit would
# otherwise query the source. By base URL, application and rule
_status_cache: dict[tuple[str, str, str | None], tuple[float, dict[str, Any]]] = {}


def available(settings: Settings) -> list[dict[str, str]]:
    """Sources switched on and configured: their kind and name."""
    return [
        {"kind": kind, "name": connector.name}
        for kind, connector in sources().items()
        if connections.enabled(connector, settings) and connections.resolve(connector).configured
    ]


def _connection(settings: Settings, kind: str) -> Connection:
    """The connection to a source (ConnectorError when switched off or not configured)."""
    try:
        connector = source(kind)
    except LookupError as exc:
        raise ValueError(str(exc)) from None
    if not connections.enabled(connector, settings):
        raise ConnectorError("disabled", f"the {connector.name} import is switched off")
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


def search(settings: Settings, text: str, kind: str = DEFAULT_SOURCE) -> list[dict[str, str]]:
    """Applications of a source, among those allowed, whose path contains ``text``."""
    connection = _connection(settings, kind)
    return _READERS[kind].search(connection, text)


def add_link(
    settings: Settings, project: str, application: str, actor: str, kind: str = DEFAULT_SOURCE
) -> dict[str, Any]:
    """Link an application of a source to a project; the change is audited.

    Raises:
        ValueError: If the project or the application is invalid, already linked, or if the
            project has too many applications.
        NotFoundError: If the project does not exist.
        ConnectorError: If the application is outside the repositories of the connection.
    """
    project = normalize_project(project)
    _check_application(settings, kind, application)
    with session_scope() as session:
        _check_linkable(session, project, application)
        return _add(session, project, kind, application, actor)


def set_production_rule(project: str, link_id: int, rule: str | None, actor: str) -> dict[str, Any]:
    """Set how the version in production of an application is recognized: ``latest``, a property
    (``env=prod``; of Harbor, a label: ``label=prod``), or None when only a person knows it; the
    change is audited."""
    with session_scope() as session:
        link = _link(session, project, link_id)
        if rule is not None and not _READERS[link.source].PRODUCTION_RULE.fullmatch(rule):
            expected = (
                "a label (label=name)" if link.source == "harbor" else "a property (key=value)"
            )
            raise ValueError(f"invalid rule: expected 'latest' or {expected}")
        link.production_rule = rule
        session.add(link)
        details = {"application": link.application, "production_rule": rule}
        _audit(session, actor, project, details)
        session.flush()
        return _public(link)


def unlinked(settings: Settings, kind: str = DEFAULT_SOURCE) -> dict[str, Any]:
    """Applications of a source linked to no project, each with a suggested project name.

    The suggestion is the last folder of the application, with its parent when several
    applications end the same way: the applications of two teams must not share a project by
    accident. See suggest_names for the names of the Git repositories.
    """
    connection = _connection(settings, kind)
    found = _READERS[kind].applications(connection)
    with session_scope() as session:
        linked = set(
            session.exec(select(ArtifactLink.application).where(ArtifactLink.source == kind)).all()
        )
    names = Counter(item["application"].rsplit("/", 1)[1].lower() for item in found)
    missing = []
    for item in found:
        if item["application"] in linked:
            continue
        folders = item["application"].split("/")
        name = folders[-1] if names[folders[-1].lower()] == 1 else "-".join(folders[-2:])
        missing.append(item | {"suggested_project": _project_name(name)})
    return {
        "applications": missing[: artifactory.MAX_LISTED],
        "truncated": len(missing) > artifactory.MAX_LISTED,
    }


def suggest_names(settings: Settings, paths: Sequence[str]) -> list[dict[str, str | None]]:
    """Name of the Git repository of each version, from its build-info (None without
    one): of Artifactory only."""
    if not all(artifactory.VERSION.fullmatch(path) for path in paths):
        raise ValueError("invalid version path")
    connection = _connection(settings, "artifactory")
    return [
        {"path": path, "repository": artifactory.repository_name(connection, path)}
        for path in paths[:MAX_SUGGESTIONS]
    ]


def list_requests(project: str | None = None) -> list[dict[str, Any]]:
    """Pending requests of a project, or of every project, the oldest first."""
    with session_scope() as session:
        query = select(ArtifactRequest).order_by(col(ArtifactRequest.id))
        if project is not None:
            query = query.where(ArtifactRequest.project == project)
        return [row.model_dump() for row in session.exec(query).all()]


def request_link(
    settings: Settings, project: str, application: str, actor: str, kind: str = DEFAULT_SOURCE
) -> dict[str, Any]:
    """Ask an administrator to link an application to a project; the request is audited.

    Whether the application exists is not told: a member does not explore the repositories.

    Raises:
        ValueError: If the application is invalid, already linked or requested, or if the project
            has too many of them.
        NotFoundError: If the project does not exist.
        ConnectorError: If the application is outside the repositories of the connection.
    """
    _check_application(settings, kind, application)
    with session_scope() as session:
        _check_linkable(session, project, application)
        pending = session.exec(
            select(ArtifactRequest).where(ArtifactRequest.project == project)
        ).all()
        if any(row.application == application for row in pending):
            raise ValueError(f"{application} is already requested for {project}")
        if len(pending) >= MAX_LINKS:
            raise ValueError(f"a project has at most {MAX_LINKS} pending requests")
        row = ArtifactRequest(
            project=project, source=kind, application=application, created_by=actor[:200]
        )
        session.add(row)
        _audit(session, actor, project, {"requested": application, "source": kind})
        session.flush()
        return row.model_dump()


def approve_request(settings: Settings, request_id: int, actor: str) -> dict[str, Any]:
    """Link the application of a request to its project (ValueError when it has no version)."""
    with session_scope() as session:
        row = _request(session, request_id)
        kind, application = row.source, row.application
    if not _READERS[kind].versions(_connection(settings, kind), application):
        raise ValueError(f"no version of {application} in {source(kind).name}: check its path")
    with session_scope() as session:
        row = _request(session, request_id)
        _check_linkable(session, row.project, row.application)
        return _add(session, row.project, row.source, row.application, actor)


def reject_request(request_id: int, actor: str) -> None:
    """Delete a request without linking its application; the decision is audited."""
    with session_scope() as session:
        row = _request(session, request_id)
        session.delete(row)
        _audit(session, actor, row.project, {"rejected": row.application})


def status(settings: Settings, project: str) -> list[dict[str, Any]]:
    """Last version delivered and version in production of the applications of a project, and
    whether the inventory of the project is behind (answers kept STATUS_TTL_SECONDS)."""
    links = list_links(project)
    readable = {item["kind"] for item in available(settings)} if links else set()
    opened = {kind: _connection(settings, kind) for kind in readable}
    found = []
    for link in links:
        if link["source"] not in opened:
            continue
        state = _state(
            opened[link["source"]], link["source"], link["application"], link["production_rule"]
        )
        # With a rule, the version in production is known; else only that a newer one exists
        expected = state["production"] if link["production_rule"] else state["latest"]
        imported = link["imported_path"]
        found.append(
            {
                "id": link["id"],
                "latest": state["latest"],
                "production": state["production"],
                "outdated": bool(
                    imported and expected and expected["version"] != imported.split("/")[-2]
                ),
            }
        )
    return found


def _state(connection: Connection, kind: str, application: str, rule: str | None) -> dict[str, Any]:
    """Last version and version in production of an application, from the cache when recent."""
    key = (connection.http.base_url, application, rule)
    now = time.monotonic()
    cached = _status_cache.get(key)
    if cached and now - cached[0] < STATUS_TTL_SECONDS:
        return cached[1]
    reader = _READERS[kind]
    delivered = reader.versions(connection, application)
    latest = delivered[0] if delivered else None
    designated = latest if rule == artifactory.LATEST else None
    if rule and rule != artifactory.LATEST:
        designated = reader.production(connection, application, rule)
    if len(_status_cache) >= 1000:
        _status_cache.clear()
    state = {"latest": latest, "production": designated}
    _status_cache[key] = (now, state)
    return state


def delete_link(project: str, link_id: int, actor: str) -> None:
    """Unlink an application (the reports already imported are kept); the change is audited."""
    with session_scope() as session:
        link = _link(session, project, link_id)
        session.delete(link)
        _audit(session, actor, project, {"application": link.application, "deleted": True})


def versions(settings: Settings, project: str, link_id: int) -> list[dict[str, Any]]:
    """Versions delivered of an application linked to a project, the most recent first; the one
    its rule designates is marked ``production``."""
    with session_scope() as session:
        link = _link(session, project, link_id)
        kind, application, rule = link.source, link.application, link.production_rule
    connection = _connection(settings, kind)
    found = _READERS[kind].versions(connection, application)
    current = _READERS[kind].production(connection, application, rule) if rule else None
    if current and all(item["path"] != current["path"] for item in found):
        found.append(current)  # older than the last MAX_VERSIONS
    return [
        item | {"production": bool(current) and item["path"] == current["path"]} for item in found
    ]


def import_versions(
    settings: Settings, project: str, paths: Sequence[str], actor: str, author: str | None
) -> dict[str, Any]:
    """Save the dependency scan of the versions in production of a project, one per application.

    Raises:
        ValueError: If ``paths`` is not one version of each application linked to the project, or
            if the scan is refused.
        ConnectorError: If a source cannot give the dependencies of one of them.
    """
    started_at = datetime.now(UTC)
    with session_scope() as session:
        expected = {link.application: link.source for link in _links(session, project)}
    chosen = {
        artifactory.application_of(path): path
        for path in paths
        if artifactory.VERSION.fullmatch(path)
    }
    # Also what keeps a member away from the applications of the other projects
    if not expected or len(paths) != len(chosen) or set(chosen) != set(expected):
        raise ValueError("choose one version of each application linked to the project")
    opened = {kind: _connection(settings, kind) for kind in sorted(set(expected.values()))}
    if not _import_lock.acquire(blocking=False):
        raise ConnectorError("in_progress", "another import is running, try again in a moment")
    try:
        # The name of the file has no version: a finding is the same from one version to the next
        files = [
            (f"{name}/bom.json", json.dumps(_READERS[kind].sbom(opened[kind], path)))
            for name, path in sorted(chosen.items())
            for kind in (expected[name],)
        ]
        results = depscan.scan_files(files, require_database=True)
    finally:
        _import_lock.release()
    reviewer = f"{', '.join(source(kind).name for kind in opened)} import"
    saved = depscan.save(
        results,
        project,
        branch=BRANCH,
        author=author,
        submitted_by=reviewer,
        started_at=started_at,
        reviewer=reviewer,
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


def _check_application(settings: Settings, kind: str, application: str) -> None:
    """Refuse an invalid application, or one outside what the connection of its source lists."""
    if not artifactory.APPLICATION.fullmatch(application) or len(application) > 500:
        raise ValueError("invalid application: expected repository/path/name")
    connection = _connection(settings, kind)
    _READERS[kind].check_allowed(connection, application)


def _check_linkable(session: Session, project: str, application: str) -> None:
    """Refuse an unknown project, an application it already has, or one more than MAX_LINKS."""
    # A mistyped name would link a project nobody sees: creating one takes projects.create
    if not project_exists(session, project):
        raise NotFoundError(f"Project '{project}' does not exist: create it first")
    links = _links(session, project)
    if any(link.application == application for link in links):
        raise ValueError(f"{application} is already linked to {project}")
    if len(links) >= MAX_LINKS:
        raise ValueError(f"a project has at most {MAX_LINKS} applications")


def _add(session: Session, project: str, kind: str, application: str, actor: str) -> dict[str, Any]:
    """Add a link already checked; a request for the same one is fulfilled."""
    link = ArtifactLink(
        project=project, source=kind, application=application, created_by=actor[:200]
    )
    session.add(link)
    pending = select(ArtifactRequest).where(
        ArtifactRequest.project == project, ArtifactRequest.application == application
    )
    for row in session.exec(pending).all():
        session.delete(row)
    _audit(session, actor, project, {"application": application, "source": kind})
    session.flush()
    return _public(link)


def _project_name(name: str) -> str:
    """The normalized project name, or an empty one when it has no letter nor digit."""
    try:
        return normalize_project(name)
    except ValueError:
        return ""


def _request(session: Session, request_id: int) -> ArtifactRequest:
    """A pending request."""
    row = session.get(ArtifactRequest, request_id)
    if row is None:
        raise NotFoundError(f"Request {request_id} not found")
    return row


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
