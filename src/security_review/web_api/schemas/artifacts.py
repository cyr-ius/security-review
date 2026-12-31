"""Schemas of the import from Artifactory (see connectors.imports)."""

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints


class ArtifactApplication(BaseModel):
    """An application found in Artifactory: the folder of its versions, and the last one."""

    application: str
    latest: str
    delivered_at: str


class ArtifactLinkCreate(BaseModel):
    """Body of POST /projects/{project}/artifacts."""

    model_config = ConfigDict(extra="forbid")

    application: str = Field(min_length=3, max_length=500)


class ArtifactLinkPublic(BaseModel):
    """An application linked to a project, and the last version imported (``null``: none)."""

    id: int
    project: str
    application: str
    created_at: datetime
    created_by: str | None
    imported_path: str | None
    imported_at: datetime | None
    imported_by: str | None


class ProjectArtifacts(BaseModel):
    """Applications of a project; ``importable``: the caller may import a version now."""

    importable: bool
    applications: list[ArtifactLinkPublic]


class ArtifactVersion(BaseModel):
    """A version delivered: ``path`` is the file in Artifactory, to send to the import."""

    path: str
    version: str
    delivered_at: str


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
