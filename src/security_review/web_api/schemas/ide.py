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


class IdeFindingsPage(BaseModel):
    """A page of the open findings of a project (``total`` counts every matching one)."""

    project: str
    branch: str | None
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
