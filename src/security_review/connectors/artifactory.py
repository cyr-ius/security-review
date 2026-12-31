"""Import source: applications delivered to JFrog Artifactory, read with the SBOMs of Xray.

Unlike the connectors, which send findings, a source reads: the registry keeps it apart (see
registry.sources) and nothing is ever sent to it. It shares their connection (fields, switch, test,
HTTP client) and their guarantees. Only the repositories listed in the connection are read.

An *application* is the folder that holds its versions (``docker-prod/acme/orders``), a *version*
the path of a delivered file (``docker-prod/acme/orders/1.4.2/manifest.json`` for an image). A
compiled front end keeps no trace of its npm packages: they are read from the build-info of its
image, which otherwise tells the Git commit to scan.
"""

import io
import json
import re
import zipfile
import zlib
from collections.abc import Iterator, Mapping
from typing import Any, cast
from urllib.parse import quote

from ..storage.project_names import normalize_project
from .api import (
    Connection,
    Connector,
    ConnectorError,
    ConnectorField,
    ExportedFinding,
    FindingContent,
)
from .transport import ConnectionClient

MAX_SEARCH_RESULTS = 1000  # delivered files read by a search
MAX_APPLICATIONS = 50
MAX_LISTED_FILES = 10_000  # delivered files read to list every application
MAX_LISTED = 500
MAX_VERSIONS = 100
MAX_ANSWER_BYTES = 20 * 1024 * 1024
MAX_SBOM_BYTES = 50 * 1024 * 1024  # once unzipped
TIMEOUT = 60

REPOSITORY = r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
# No segment starts with a dot: neither ".." nor a hidden file
APPLICATION = re.compile(rf"{REPOSITORY}(?:/[A-Za-z0-9_][A-Za-z0-9._+-]*){{1,20}}")
VERSION = re.compile(
    rf"{REPOSITORY}(?:/[A-Za-z0-9_][A-Za-z0-9._+:-]*){{2,21}}"
    r"/(?:manifest\.json|[A-Za-z0-9_][A-Za-z0-9._+-]*\.(?:jar|war|ear))"
)
# The version in production: the last one of the folder (a repository versions are promoted to),
# or the last one with a property (key=value)
LATEST = "latest"
PRODUCTION_RULE = re.compile(rf"{LATEST}|[A-Za-z0-9._-]{{1,64}}=[A-Za-z0-9._-]{{1,64}}")
SEARCH = re.compile(r"[A-Za-z0-9._/-]{2,100}")
_NOT_AN_APPLICATION = re.compile(r"-(?:sources|javadoc|tests)\.jar$")
_FILE_NAMES: list[dict[str, Any]] = [
    {"name": "manifest.json"},
    *({"name": {"$match": f"*.{kind}"}} for kind in ("war", "ear", "jar")),
]
# The components Security Review checks: the system packages of an image are left out
_APPLICATION_PURLS = tuple(
    f"pkg:{kind}/" for kind in "maven npm pypi golang cargo nuget composer gem pub hex".split()
)
_COMPONENT_FIELDS = ("type", "name", "version", "purl", "scope")


class ArtifactorySource(Connector):
    """Connection to the JFrog platform (Artifactory and Xray), read only."""

    kind = "artifactory"
    name = "Artifactory"
    url_help = "Address of the JFrog platform, without /artifactory nor /xray, HTTPS only."
    url_placeholder = "https://acme.jfrog.io"
    url_translations = {
        "fr": {"help": "Adresse de la plateforme JFrog, sans /artifactory ni /xray, en HTTPS."},
        "es": {"help": "Dirección de la plataforma JFrog, sin /artifactory ni /xray, solo HTTPS."},
    }
    fields = (
        ConnectorField(
            name="token",
            label="Access token",
            secret=True,
            required=True,
            help="Token with the Read permission on these repositories and their builds.",
            translations={
                "fr": {
                    "label": "Jeton d'accès",
                    "help": "Jeton avec la permission Read sur ces dépôts et leurs builds.",
                },
                "es": {
                    "label": "Token de acceso",
                    "help": "Token con el permiso Read sobre estos repositorios y sus builds.",
                },
            },
        ),
        ConnectorField(
            name="repositories",
            label="Repositories",
            required=True,
            placeholder="docker-prod-local, libs-release-local",
            pattern=rf"{REPOSITORY}(?:\s*,\s*{REPOSITORY}){{0,19}}",
            help="Repositories of the versions put into production, separated by commas: "
            "no other one is read.",
            translations={
                "fr": {
                    "label": "Dépôts",
                    "help": "Dépôts des versions mises en production, séparés par des virgules : "
                    "aucun autre n'est lu.",
                },
                "es": {
                    "label": "Repositorios",
                    "help": "Repositorios de las versiones en producción, separados por comas: "
                    "no se lee ningún otro.",
                },
            },
        ),
    )
    destination = ConnectorField(name="destination", label="Application")

    def auth_headers(self, values: Mapping[str, str]) -> dict[str, str]:
        """Access token of the JFrog platform."""
        return {"Authorization": f"Bearer {values.get('token', '')}"}

    def export_finding(
        self, connection: Connection, destination: str, content: FindingContent
    ) -> ExportedFinding:
        """Never called: a source is not in the registry of the connectors."""
        raise ConnectorError("invalid", "Artifactory only imports")

    def test_connection(self, connection: Connection) -> None:
        """Read one delivered file of the repositories, and the version of Xray."""
        if not _find(connection, {}, 1):
            raise ConnectorError(
                "refused", "Artifactory: no image nor file to read in these repositories"
            )
        connection.http.request("GET", "/xray/api/v1/system/version")


def repositories(connection: Connection) -> list[str]:
    """Repositories the connection may read."""
    names = connection.values.get("repositories", "").split(",")
    return [name.strip() for name in names if name.strip()]


def check_allowed(connection: Connection, path: str) -> None:
    """Refuse an application or a version outside the repositories of the connection."""
    if path.partition("/")[0] not in repositories(connection):
        raise ConnectorError("not_listed", "repository not listed in the connection")


def application_of(version: str) -> str:
    """The application of a version: the folder above the one of the version."""
    return version.rsplit("/", 2)[0]


def search(connection: Connection, text: str) -> list[dict[str, str]]:
    """Applications whose path contains ``text``, with their last version, by name.

    Raises:
        ConnectorError: If the text is invalid or Artifactory cannot be read.
    """
    if not SEARCH.fullmatch(text):
        raise ConnectorError("invalid", "search: 2 to 100 letters, digits, '.', '_', '-' or '/'")
    found = _find(connection, {"path": {"$match": f"*{text}*"}}, MAX_SEARCH_RESULTS)
    return _applications(found)[:MAX_APPLICATIONS]


def applications(connection: Connection) -> list[dict[str, str]]:
    """Every application of the repositories, among their last MAX_LISTED_FILES files.

    Raises:
        ConnectorError: If Artifactory cannot be read.
    """
    return _applications(_find(connection, {}, MAX_LISTED_FILES))


def _applications(files: list[dict[str, str]]) -> list[dict[str, str]]:
    """The applications of delivered files, with their last version, by name."""
    latest: dict[str, dict[str, str]] = {}
    # The most recent first: the first one of an application is its last version
    for item in files:
        latest.setdefault(application_of(item["path"]), item)
    return [
        {
            "application": name,
            "latest": item["version"],
            "delivered_at": item["delivered_at"],
            "path": item["path"],
        }
        for name, item in sorted(latest.items())
    ]


def production(connection: Connection, application: str, rule: str) -> dict[str, str] | None:
    """The version of an application its rule designates (see PRODUCTION_RULE), None without any.

    Raises:
        ConnectorError: If the application is outside the connection or cannot be read.
    """
    if rule == LATEST:
        return next(iter(versions(connection, application)), None)
    check_allowed(connection, application)
    repository, _, folder = application.partition("/")
    key, _, value = rule.partition("=")
    criteria = {
        "repo": repository,
        "path": {"$match": f"{folder}/*"},
        f"@{key}": {"$eq": value},
    }
    found = _find(connection, criteria, MAX_VERSIONS)
    return next((item for item in found if application_of(item["path"]) == application), None)


def repository_name(connection: Connection, version: str) -> str | None:
    """Name of the Git repository that built a version, from its build-info; None without one.

    Raises:
        ConnectorError: If Artifactory cannot be reached or refuses the token.
    """
    check_allowed(connection, version)
    try:
        build = _build_info(connection, version)
    except ConnectorError as exc:
        if exc.code in ("refused", "invalid"):  # no properties, or no such build any more
            return None
        raise
    for vcs in _dicts(build.get("vcs"))[:1]:
        try:
            return normalize_project(str(vcs.get("url", "")))
        except ValueError:
            return None
    return None


def versions(connection: Connection, application: str) -> list[dict[str, str]]:
    """Versions delivered of an application, the most recent first.

    Raises:
        ConnectorError: If the application is outside the connection or cannot be read.
    """
    check_allowed(connection, application)
    repository, _, folder = application.partition("/")
    found = _find(
        connection, {"repo": repository, "path": {"$match": f"{folder}/*"}}, MAX_SEARCH_RESULTS
    )
    return [item for item in found if application_of(item["path"]) == application][:MAX_VERSIONS]


def sbom(connection: Connection, version: str) -> dict[str, Any]:
    """CycloneDX SBOM of a version, reduced to its application dependencies.

    Raises:
        ConnectorError: ``not_indexed`` by Xray, ``no_dependency`` (an empty inventory would look
            like a safe project), or a failure of the connection.
    """
    check_allowed(connection, version)
    answer = connection.http.request(
        "POST", "/xray/api/v1/summary/artifact", json_body={"paths": [f"default/{version}"]}
    )
    artifacts = _dicts(answer.get("artifacts"))
    if not artifacts:
        raise ConnectorError("not_indexed", f"Xray has not indexed {version}")
    general = artifacts[0].get("general")
    general = general if isinstance(general, dict) else {}
    archive = _client(connection).fetch(
        "POST",
        "/xray/api/v2/component/exportDetails",
        json_body={
            "package_type": str(general.get("pkg_type", "")).lower(),
            "component_name": general.get("name"),
            "path": version,
            "cyclonedx": True,
            "cyclonedx_format": "json",
        },
        max_bytes=MAX_ANSWER_BYTES,
        timeout=TIMEOUT,
    )
    components = _application_components(_unzip(archive).get("components"))
    return _document(components or _build_packages(connection, version))


def _client(connection: Connection) -> ConnectionClient:
    """The client of the connection, which also returns raw answers (see transport.fetch)."""
    return cast(ConnectionClient, connection.http)


def _dicts(value: object) -> list[dict[str, Any]]:
    """The objects of a JSON list, [] for anything else."""
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else []


def _find(connection: Connection, criteria: Mapping[str, Any], limit: int) -> list[dict[str, str]]:
    """Delivered files of the allowed repositories (AQL), the most recent first."""
    allowed = [{"repo": name} for name in repositories(connection)]
    # json.dumps quotes every value: none can leave its string
    query = json.dumps({"$and": [{"$or": allowed}, {"$or": _FILE_NAMES}, dict(criteria)]})
    if not criteria:
        query = json.dumps({"$and": [{"$or": allowed}, {"$or": _FILE_NAMES}]})
    aql = (
        f'items.find({query}).include("repo","path","name","created")'
        f'.sort({{"$desc":["created"]}}).limit({limit})'
    )
    raw = _client(connection).fetch(
        "POST",
        "/artifactory/api/search/aql",
        text_body=aql,
        max_bytes=MAX_ANSWER_BYTES,
        timeout=TIMEOUT,
    )
    found = []
    for item in _dicts(_json(raw).get("results")):
        path = f"{item.get('repo')}/{item.get('path')}/{item.get('name')}"
        if VERSION.fullmatch(path) and not _NOT_AN_APPLICATION.search(path) and len(path) <= 1000:
            found.append(
                {
                    "path": path,
                    "version": path.rsplit("/", 2)[1],
                    "delivered_at": str(item.get("created", ""))[:40],
                }
            )
    return found


def _json(raw: bytes) -> dict[str, Any]:
    """Parse a JSON object."""
    try:
        document = json.loads(raw)
    except ValueError, RecursionError:
        document = None
    if not isinstance(document, dict):
        raise ConnectorError("invalid", "Artifactory sent an unexpected answer")
    return document


def _unzip(raw: bytes) -> dict[str, Any]:
    """The CycloneDX document of an export of Xray, read in memory (nothing is extracted)."""
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            for member in archive.infolist()[:50]:
                if not member.filename.endswith(".json"):
                    continue
                if member.file_size > MAX_SBOM_BYTES:
                    raise ConnectorError("invalid", "Xray: SBOM too large")
                document = _json(archive.read(member))
                if document.get("bomFormat") == "CycloneDX":
                    return document
    except zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError, RuntimeError:
        raise ConnectorError("invalid", "Xray: unexpected export, not a ZIP archive") from None
    raise ConnectorError("invalid", "Xray: no CycloneDX SBOM in the export")


def _components(value: object) -> Iterator[dict[str, Any]]:
    """Every component of an SBOM, nested ones included."""
    pending = _dicts(value)
    while pending:
        item = pending.pop()
        yield item
        pending.extend(_dicts(item.get("components")))


def _application_components(value: object) -> list[dict[str, Any]]:
    """The application dependencies of an SBOM, with the only fields the parser reads."""
    kept = {
        item["purl"]: {key: item[key] for key in _COMPONENT_FIELDS if key in item}
        for item in _components(value)
        if isinstance(item.get("purl"), str) and item["purl"].startswith(_APPLICATION_PURLS)
    }
    return [kept[purl] for purl in sorted(kept)]


def _document(components: list[dict[str, Any]]) -> dict[str, Any]:
    """A CycloneDX document of these components."""
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "components": components}


def _build_packages(connection: Connection, version: str) -> list[dict[str, Any]]:
    """The npm packages listed by the build-info of a version.

    Raises:
        ConnectorError: ``no_dependency``, with the Git commit to scan when the build-info has it.
    """
    try:
        build = _build_info(connection, version)
    except ConnectorError as exc:
        raise ConnectorError(
            "no_dependency", f"no application dependency in {version}, nor build-info ({exc})"
        ) from None
    packages = [
        _npm_component(dependency)
        for module in _dicts(build.get("modules"))
        if module.get("type") == "npm"
        for dependency in _dicts(module.get("dependencies"))
    ]
    if packages:
        return _application_components(packages)
    source = "of its repository"
    for vcs in _dicts(build.get("vcs"))[:1]:
        # The URL may hold the credentials of the pipeline
        url = re.sub(r"//[^/]*@", "//", str(vcs.get("url", "")))
        source = f"of {url[:300]} at commit {str(vcs.get('revision', ''))[:64]}"
    source = "".join(c for c in source if c.isprintable())
    raise ConnectorError(
        "no_dependency",
        f"no application dependency in {version} nor in its build-info: scan the lockfile {source}",
    )


def _build_info(connection: Connection, version: str) -> dict[str, Any]:
    """The build-info of the build that published a version, found from its properties."""
    answer = connection.http.request(
        "GET",
        f"/artifactory/api/storage/{quote(version)}",
        query={"properties": "build.name,build.number"},
    )
    properties = answer.get("properties")
    properties = properties if isinstance(properties, dict) else {}
    try:
        name, number = (str(properties[key][0]) for key in ("build.name", "build.number"))
    except KeyError, IndexError, TypeError:
        raise ConnectorError("refused", "no build.name and build.number properties") from None
    raw = _client(connection).fetch(
        "GET",
        f"/artifactory/api/build/{quote(name, safe='')}/{quote(number, safe='')}",
        max_bytes=MAX_ANSWER_BYTES,
        timeout=TIMEOUT,
    )
    build = _json(raw).get("buildInfo")
    return build if isinstance(build, dict) else {}


def _npm_component(dependency: Mapping[str, Any]) -> dict[str, Any]:
    """The component of a dependency of a build-info (``@angular/core:17.0.0``)."""
    name, _, number = str(dependency.get("id", "")).rpartition(":")
    component = {
        "type": "library",
        "name": name,
        "version": number,
        "purl": f"pkg:npm/{quote(name)}@{quote(number)}",
    }
    scopes = dependency.get("scopes")
    scopes = scopes if isinstance(scopes, list) else []
    # Marked as a development dependency by the parser of the SBOMs
    return component | ({"scope": "excluded"} if "dev" in scopes and "prod" not in scopes else {})
