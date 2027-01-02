"""Import source: images delivered to Harbor, read with the SBOMs it generated (REST API v2.0).

Same role and guarantees as the other source (see artifactory), whose paths and rules it follows:
only the projects listed in the connection are read, and nothing is ever sent.

An *application* is a repository (``prod/acme/orders``), a *version* one of its tags, written
``prod/acme/orders/1.4.2/manifest.json`` like an image of Artifactory. Harbor (2.11 or later)
generates the SPDX SBOM of an image when it is pushed or on request, never by itself when it is
read: a version without one is refused.
"""

import base64
import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from .api import (
    Connection,
    Connector,
    ConnectorError,
    ConnectorField,
    ExportedFinding,
    FindingContent,
)
from .artifactory import (
    APPLICATION,
    LATEST,
    MAX_APPLICATIONS,
    MAX_SBOM_BYTES,
    MAX_VERSIONS,
    REPOSITORY,
    SEARCH,
    TIMEOUT,
    _application_components,
    _client,
    _dicts,
    _document,
    application_of,
)

API = "/api/v2.0"
PAGE_SIZE = 100
MAX_PAGES = 10  # repositories read per project
MAX_ANSWER_BYTES = 20 * 1024 * 1024
MANIFEST = "manifest.json"
# The version in production: the last one, or the last one with a label of Harbor
PRODUCTION_RULE = re.compile(rf"{LATEST}|label=[A-Za-z0-9._-]{{1,64}}")
TAG = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
# Tag of a signature or of an attestation (cosign)
_ATTACHED = re.compile(r"sha256-[0-9a-f]{64}(?:\..*)?")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class HarborSource(Connector):
    """Connection to a Harbor registry, read only."""

    kind = "harbor"
    name = "Harbor"
    url_help = "Address of Harbor, HTTPS only."
    url_placeholder = "https://harbor.acme.example"
    url_translations = {
        "fr": {"help": "Adresse de Harbor, en HTTPS uniquement."},
        "es": {"help": "Dirección de Harbor, solo HTTPS."},
    }
    fields = (
        ConnectorField(
            name="username",
            label="Robot account",
            required=True,
            placeholder="robot$secreview",
            help="Full name of a robot account that reads the repositories, artifacts and "
            "artifact additions of these projects.",
            translations={
                "fr": {
                    "label": "Compte robot",
                    "help": "Nom complet d'un compte robot qui lit les dépôts, les artefacts et "
                    "leurs compléments (artifact addition) dans ces projets.",
                },
                "es": {
                    "label": "Cuenta robot",
                    "help": "Nombre completo de una cuenta robot que lee los repositorios, los "
                    "artefactos y sus complementos (artifact addition) en estos proyectos.",
                },
            },
        ),
        ConnectorField(
            name="password",
            label="Secret",
            secret=True,
            required=True,
            translations={"fr": {"label": "Secret"}, "es": {"label": "Secreto"}},
        ),
        ConnectorField(
            name="projects",
            label="Harbor projects",
            required=True,
            placeholder="prod, shared",
            pattern=rf"{REPOSITORY}(?:\s*,\s*{REPOSITORY}){{0,19}}",
            help="Projects of the images put into production, separated by commas: no other one "
            "is read.",
            translations={
                "fr": {
                    "label": "Projets Harbor",
                    "help": "Projets des images mises en production, séparés par des virgules : "
                    "aucun autre n'est lu.",
                },
                "es": {
                    "label": "Proyectos de Harbor",
                    "help": "Proyectos de las imágenes en producción, separados por comas: no se "
                    "lee ningún otro.",
                },
            },
        ),
    )
    destination = ConnectorField(name="destination", label="Application")

    def auth_headers(self, values: Mapping[str, str]) -> dict[str, str]:
        """Basic authentication of the robot account."""
        raw = f"{values.get('username', '')}:{values.get('password', '')}"
        return {"Authorization": f"Basic {base64.b64encode(raw.encode()).decode('ascii')}"}

    def export_finding(
        self, connection: Connection, destination: str, content: FindingContent
    ) -> ExportedFinding:
        """Never called: a source is not in the registry of the connectors."""
        raise ConnectorError("invalid", "Harbor only imports")

    def test_connection(self, connection: Connection) -> None:
        """Read one repository of each project."""
        for project in projects(connection):
            _list(connection, f"/projects/{quote(project)}/repositories", {"page_size": "1"})


def projects(connection: Connection) -> list[str]:
    """Projects of Harbor the connection may read."""
    names = connection.values.get("projects", "").split(",")
    return [name.strip() for name in names if name.strip()]


def check_allowed(connection: Connection, path: str) -> None:
    """Refuse an application or a version outside the projects of the connection."""
    if path.partition("/")[0] not in projects(connection):
        raise ConnectorError("not_listed", "Harbor project not listed in the connection")


def search(connection: Connection, text: str) -> list[dict[str, str]]:
    """Applications whose path contains ``text``, by name; their last version is not read.

    Raises:
        ConnectorError: If the text is invalid or Harbor cannot be read.
    """
    if not SEARCH.fullmatch(text):
        raise ConnectorError("invalid", "search: 2 to 100 letters, digits, '.', '_', '-' or '/'")
    found = _repositories(connection, {"q": f"name=~{text}"}, pages=1)
    return [item for item in found if text in item["application"]][:MAX_APPLICATIONS]


def applications(connection: Connection) -> list[dict[str, str]]:
    """Every application of the projects (the last MAX_PAGES pages of each), by name.

    Raises:
        ConnectorError: If Harbor cannot be read.
    """
    return _repositories(connection, {}, pages=MAX_PAGES)


def versions(connection: Connection, application: str) -> list[dict[str, str]]:
    """Versions of an application (its tags), the most recent first.

    Raises:
        ConnectorError: If the application is outside the connection or cannot be read.
    """
    return _tags(application, _artifacts(connection, application))


def production(connection: Connection, application: str, rule: str) -> dict[str, str] | None:
    """The version of an application its rule designates (see PRODUCTION_RULE), None without any.

    Raises:
        ConnectorError: If the application is outside the connection or cannot be read.
    """
    found = _artifacts(connection, application)
    if rule != LATEST:
        label = rule.partition("=")[2]
        found = [
            item
            for item in found
            if any(known.get("name") == label for known in _dicts(item.get("labels")))
        ]
    return next(iter(_tags(application, found)), None)


def sbom(connection: Connection, version: str) -> dict[str, Any]:
    """CycloneDX document of the application dependencies of a version, from its SPDX SBOM.

    Raises:
        ConnectorError: ``not_indexed`` when Harbor generated no SBOM, ``no_dependency`` (an empty
            inventory would look like a safe project), or a failure of the connection.
    """
    check_allowed(connection, version)
    application, (tag, name) = application_of(version), version.rsplit("/", 2)[1:]
    if name != MANIFEST or not TAG.fullmatch(tag):
        raise ConnectorError("refused", f"{version} is not an image of Harbor")
    path = f"{_repository_path(application)}/artifacts"
    artifact = connection.http.request("GET", f"{path}/{tag}")
    try:
        raw = _client(connection).fetch(
            "GET",
            f"{path}/{_digest(artifact)}/additions/sbom",
            max_bytes=MAX_SBOM_BYTES,
            timeout=TIMEOUT,
        )
    except ConnectorError as exc:
        if exc.code == "refused":
            raise ConnectorError(
                "not_indexed", f"Harbor has no SBOM of {application}:{tag}, generate it first"
            ) from None
        raise
    document = _json(raw)
    if not isinstance(document, dict) or "spdxVersion" not in document:
        raise ConnectorError("invalid", "Harbor: the SBOM is not an SPDX document")
    components = _application_components(
        [
            {
                "type": "library",
                "name": str(package.get("name", "")),
                "version": str(package.get("versionInfo", "")),
                "purl": reference.get("referenceLocator"),
            }
            for package in _dicts(document.get("packages"))
            for reference in _dicts(package.get("externalRefs"))
            if reference.get("referenceType") == "purl"
        ]
    )
    if not components:
        raise ConnectorError(
            "no_dependency",
            f"no application dependency in {application}:{tag}: scan the lockfile of its "
            "repository",
        )
    return _document(components)


def _digest(artifact: Mapping[str, Any]) -> str:
    """Digest of the image to read: of an index (several platforms), the linux/amd64 image, else
    the first one, since Harbor attaches the SBOMs to the images."""
    digest = artifact.get("digest")
    images = [
        (reference.get("child_digest"), platform)
        for reference in _dicts(artifact.get("references"))
        # An attestation of the build is an image of an unknown platform
        if isinstance(platform := reference.get("platform"), dict)
        and platform.get("architecture") not in (None, "", "unknown")
    ]
    if images:
        digest = next(
            (
                child
                for child, platform in images
                if (platform.get("os"), platform.get("architecture")) == ("linux", "amd64")
            ),
            images[0][0],
        )
    if not isinstance(digest, str) or not _DIGEST.fullmatch(digest):
        raise ConnectorError("invalid", "Harbor sent no digest")
    return digest


def _json(raw: bytes) -> Any:
    """Parse a JSON answer."""
    try:
        return json.loads(raw)
    except ValueError, RecursionError:
        raise ConnectorError("invalid", "Harbor sent an unexpected answer") from None


def _list(connection: Connection, path: str, query: Mapping[str, str]) -> list[dict[str, Any]]:
    """The objects of a list of the API."""
    document = _json(
        _client(connection).fetch(
            "GET", f"{API}{path}", query=query, max_bytes=MAX_ANSWER_BYTES, timeout=TIMEOUT
        )
    )
    if not isinstance(document, list):
        raise ConnectorError("invalid", "Harbor sent an unexpected answer")
    return _dicts(document)


def _repository_path(application: str) -> str:
    """Path of a repository in the API; Harbor wants the slashes of its name encoded twice."""
    project, _, name = application.partition("/")
    return f"{API}/projects/{quote(project)}/repositories/{quote(quote(name, safe=''), safe='')}"


def _repositories(
    connection: Connection, query: Mapping[str, str], pages: int
) -> list[dict[str, str]]:
    """Repositories of the allowed projects, by name."""
    found = {}
    for project in projects(connection):
        for page in range(1, pages + 1):
            rows = _list(
                connection,
                f"/projects/{quote(project)}/repositories",
                {**query, "sort": "-update_time", "page": str(page), "page_size": str(PAGE_SIZE)},
            )
            for row in rows:
                name = str(row.get("name", ""))
                if name.startswith(f"{project}/") and APPLICATION.fullmatch(name):
                    found[name] = {
                        "application": name,
                        "latest": "",
                        "delivered_at": str(row.get("update_time") or "")[:40],
                        "path": "",
                    }
            if len(rows) < PAGE_SIZE:
                break
    return [found[name] for name in sorted(found)]


def _artifacts(connection: Connection, application: str) -> list[dict[str, Any]]:
    """The last tagged images of an application, with their tags and labels."""
    check_allowed(connection, application)
    path = _repository_path(application).removeprefix(API)
    query = {
        "q": "tags=*",
        "sort": "-push_time",
        "page_size": str(PAGE_SIZE),
        "with_tag": "true",
        "with_label": "true",
    }
    rows = _list(connection, f"{path}/artifacts", query)
    return [row for row in rows if str(row.get("type", "")).upper() == "IMAGE"]


def _tags(application: str, artifacts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """A version per tag, the last pushed first."""
    found = []
    for artifact in artifacts:
        for tag in _dicts(artifact.get("tags")):
            name = str(tag.get("name", ""))
            if TAG.fullmatch(name) and not _ATTACHED.fullmatch(name):
                pushed = str(tag.get("push_time") or artifact.get("push_time") or "")[:40]
                path = f"{application}/{name}/{MANIFEST}"
                found.append({"path": path, "version": name, "delivered_at": pushed})
    found.sort(key=lambda item: item["delivered_at"], reverse=True)
    return found[:MAX_VERSIONS]
