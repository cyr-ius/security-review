"""Schemas of the routes of the editors (``/api/v1/ide``, see ide_routes)."""

from datetime import datetime

from pydantic import BaseModel, Field

from ...storage.models import FindingStatus, Severity, UnbranchedReports
from ...storage.project_names import ProjectName
from .scans import MAX_SCAN_PATH_CHARS


class IdeFinding(BaseModel):
    """An open finding as an editor shows it: where it is, what to do, and its page."""

    id: int
    rule_id: str | None
    title: str
    severity: Severity
    # code, configuration, dependency, secret, api... (dependency: a vulnerable dependency)
    category: str
    status: FindingStatus
    cwe: str | None
    owasp: str | None
    # What is wrong and why it matters, the code excerpt (secrets masked)
    description: str
    evidence: str | None
    file_path: str | None
    line_start: int | None
    line_end: int | None
    recommendation: str | None
    report_id: int
    branch: str | None
    commit_sha: str | None
    report_created_at: datetime
    # Page of the finding in the web interface, relative to the controller URL
    url: str
    # Finding of another branch (or of a report without a branch) that a later scan of
    # ``branch`` covered without finding it again: likely fixed there, still open until triaged
    fixed_on_branch_at: datetime | None = None


class IdeFindingsPage(BaseModel):
    """A page of the open findings of a project (``total`` counts every matching one)."""

    project: str
    branch: str | None
    # Branch ``branch`` was created from: the issues known on either branch are listed
    base: str | None = None
    # What the branch filter did with the reports without a branch
    unbranched: UnbranchedReports
    file: str | None
    total: int
    # Open findings of the project (and of ``file``) that the branch filter left out
    other_branches: int
    limit: int
    offset: int
    findings: list[IdeFinding]


class IdeScanRequest(BaseModel):
    """One file of the editor to scan, never saved: its path in the workspace (a label, its
    language is detected from it) and its content (at most SECREVIEW_MAX_SCAN_FILE_CHARS)."""

    project: ProjectName
    path: str = Field(min_length=1, max_length=MAX_SCAN_PATH_CHARS)
    content: str
    # Threshold on top of the security policy of the project, as for the gate (None: the
    # findings to fix of its policy, else of the projects without a policy, else high)
    fail_on: Severity | None = None


class IdeBranch(BaseModel):
    """A branch of the reports of a project: the date and commit of its latest report (the
    latest one with a commit) and the date of its first one, for an editor to find in its git
    history the branch it was created from."""

    branch: str
    commit_sha: str | None
    last_report_at: datetime
    first_report_at: datetime


class IdeBranches(BaseModel):
    """The branches of the reports of a project, the latest report first."""

    project: str
    branches: list[IdeBranch]
