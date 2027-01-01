"""Schemas of the search of the advisory database and of the projects it affects."""

from pydantic import BaseModel

from ...storage.models import Severity


class AdvisoryPackage(BaseModel):
    """A package covered by an advisory."""

    ecosystem: str
    name: str
    # The latest ones, from the oldest to the newest; empty when no fix is known
    fixed_versions: list[str]


class ProjectImpact(BaseModel):
    """A vulnerable component version used by a project, in its last dependency scan."""

    project: str
    ecosystem: str
    package: str
    version: str
    file: str
    recommended_upgrade: str | None
    branch: str | None
    report_id: int
    scanned_at: str


class Vulnerability(BaseModel):
    """An advisory of the database and the projects it affects."""

    advisory_id: str
    aliases: list[str]
    summary: str
    severity: Severity
    # False when the advisory has no severity (medium is assumed)
    severity_known: bool
    # CVSS v3 base score, of an alias when the advisory has none; None when unknown
    cvss_score: float | None
    # Date it was listed as known to be exploited (CISA KEV); None: not listed, or no data
    exploited_since: str | None
    # EPSS: probability, 0 to 1, that it is exploited in the next 30 days; None when unknown
    epss: float | None
    # Unknown for an advisory imported by an older version
    published: str | None
    modified: str | None
    # ``packages`` and ``impacts`` are cut: the totals are not
    packages: list[AdvisoryPackage]
    packages_total: int
    projects_affected: int
    impacts: list[ProjectImpact]
    impacts_total: int


class VulnerabilityPage(BaseModel):
    """Advisories found, among the projects the caller reads."""

    total: int
    advisories: list[Vulnerability]
    # Projects whose components were compared with the database
    projects_checked: int
    # Projects whose components are unknown: they may be affected
    projects_unchecked: list[str]
    # None: no advisory was imported
    last_imported_at: str | None
    stale: bool
