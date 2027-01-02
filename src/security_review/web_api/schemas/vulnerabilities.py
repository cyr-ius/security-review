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


class VulnerabilityCoverage(BaseModel):
    """What the components were compared with."""

    # Projects whose components were compared with the database
    projects_checked: int
    # Projects whose components are unknown: they may be affected
    projects_unchecked: list[str]
    # None: no advisory was imported
    last_imported_at: str | None
    stale: bool


class VulnerabilityPage(VulnerabilityCoverage):
    """Advisories found, among the projects the caller reads."""

    total: int
    advisories: list[Vulnerability]


class PackageAdvisory(BaseModel):
    """An advisory that affects a package version (its aliases are merged)."""

    advisory_id: str
    aliases: list[str]
    summary: str
    severity: Severity
    # False when no advisory of the issue has a severity (medium is assumed)
    severity_known: bool
    exploited_since: str | None
    epss: float | None
    # Lowest version that fixes this advisory alone; None when no fix is known
    recommended_upgrade: str | None


class PackageUse(BaseModel):
    """A file of a project that uses a package version, in its last dependency scan."""

    project: str
    file: str
    branch: str | None
    report_id: int
    scanned_at: str


class VulnerablePackage(BaseModel):
    """A vulnerable package version used by the projects."""

    ecosystem: str
    name: str
    version: str
    # The worst of the advisories
    severity: Severity
    exploited_since: str | None
    epss: float | None
    # Lowest version found free of every advisory that has a fix; None when no fix is known
    upgrade: str | None
    # Advisories that still affect ``upgrade`` (the current version without one)
    unresolved: int
    # ``advisories`` and ``uses`` are cut: the totals are not
    advisories: list[PackageAdvisory]
    advisories_total: int
    projects_affected: int
    uses: list[PackageUse]
    uses_total: int


class VulnerablePackagePage(VulnerabilityCoverage):
    """Vulnerable package versions, among the projects the caller reads."""

    total: int
    packages: list[VulnerablePackage]
