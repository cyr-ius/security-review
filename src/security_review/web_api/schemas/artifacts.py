"""Schemas of the import from Artifactory and Harbor (see connectors.imports)."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

# Kind of the connectors the applications are imported from (registry.SOURCES)
ArtifactSourceKind = Literal["artifactory", "harbor"]


class ArtifactSource(BaseModel):
    """A source switched on."""

    kind: ArtifactSourceKind
    name: str


class ArtifactApplication(BaseModel):
    """An application found in a source: the folder of its versions, and the last one (``latest``
    and ``path`` are empty for Harbor, which would need a request per application)."""

    application: str
    latest: str
    delivered_at: str
    path: str


class UnlinkedApplication(ArtifactApplication):
    """An application linked to no project, and the name suggested for its project."""

    suggested_project: str


class UnlinkedApplications(BaseModel):
    """Applications linked to no project; ``truncated``: more exist than returned."""

    applications: list[UnlinkedApplication]
    truncated: bool


class ArtifactNamesRequest(BaseModel):
    """Body of POST /artifacts/repository-names: the last version of each application."""

    model_config = ConfigDict(extra="forbid")

    versions: list[Annotated[str, StringConstraints(max_length=1000)]] = Field(
        min_length=1, max_length=20
    )


class ArtifactRepositoryName(BaseModel):
    """Name of the Git repository that built a version (``null``: not in its build-info)."""

    path: str
    repository: str | None


class ArtifactRequestPublic(BaseModel):
    """An application a member asks to link to its project."""

    id: int
    project: str
    source: ArtifactSourceKind
    application: str
    created_at: datetime
    created_by: str | None


class ArtifactLinkCreate(BaseModel):
    """Body of POST /projects/{project}/artifacts."""

    model_config = ConfigDict(extra="forbid")

    application: str = Field(min_length=3, max_length=500)
    source: ArtifactSourceKind = "artifactory"


class ArtifactLinkPublic(BaseModel):
    """An application linked to a project, and the last version imported (``null``: none)."""

    id: int
    project: str
    source: ArtifactSourceKind
    application: str
    created_at: datetime
    created_by: str | None
    imported_path: str | None
    imported_at: datetime | None
    imported_by: str | None
    production_rule: str | None


class ArtifactLinkUpdate(BaseModel):
    """Body of PUT /projects/{project}/artifacts/{id}: how the version in production is
    recognized (``latest``, a property ``key=value``, of Harbor a
    label ``label=name``, or ``null``: a person chooses it)."""

    model_config = ConfigDict(extra="forbid")

    production_rule: str | None = Field(max_length=130)


class ProjectArtifacts(BaseModel):
    """Applications of a project and its pending requests; ``importable``: the caller may import
    a version, or request an application, now."""

    importable: bool
    # Those switched on: where an application may be requested
    sources: list[ArtifactSource]
    applications: list[ArtifactLinkPublic]
    requests: list[ArtifactRequestPublic]


class ArtifactVersion(BaseModel):
    """A version delivered: ``path`` is the file in its source, to send to the import."""

    path: str
    version: str
    delivered_at: str
    production: bool = False


class ArtifactStatus(BaseModel):
    """Last version of an application and the one its rule designates; ``outdated``: another
    version than the one imported is in production (or, without a rule, was delivered since)."""

    id: int
    latest: ArtifactVersion | None
    production: ArtifactVersion | None
    outdated: bool


class ArtifactImportRequest(BaseModel):
    """Body of POST /projects/{project}/artifacts/import: the path of the version in production
    of each application linked to the project."""

    model_config = ConfigDict(extra="forbid")

    versions: list[Annotated[str, StringConstraints(max_length=1000)]] = Field(
        min_length=1, max_length=10
    )


class ArtifactImported(BaseModel):
    """The report saved by an import."""

    report_id: int
    components: int
    vulnerabilities: int
