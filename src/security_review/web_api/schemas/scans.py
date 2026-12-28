"""Schemas of the scans (pipeline, content and scan tickets)."""

from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field

from ...rules.opengrep_rule_store import MAX_RULE_CHARS
from ...storage.models import (
    MAX_AUTHOR_CHARS,
    MAX_BRANCH_CHARS,
    MAX_CHECKLIST_RESULTS,
    MAX_COMMIT_SHA_CHARS,
    MAX_FILES_REVIEWED,
    MAX_ITEM_ID_CHARS,
    MAX_REPOSITORY_CHARS,
    MAX_REVIEWER_CHARS,
    MAX_SCAN_RULES,
    MAX_SCANNED_PATH_CHARS,
    ChecklistResult,
    FindingCreate,
    IncompleteRule,
    ReviewType,
    Severity,
)
from ...storage.project_names import ProjectName
from .policies import PolicyRef, PolicyViolation
from .settings import AdvisoryDatabase

# ── Pipeline scans (security-review-ci scan-codebase and scan-deps) ─────────────

# Bound of a file path: the file_path of a finding
MAX_SCAN_PATH_CHARS = 500
MAX_SKIP_REASON_CHARS = 200
# Most exclusion globs of a code scan recorded with its report
MAX_SCAN_EXCLUDES = 100
# Most context files of a scan of a change (the client sends far fewer: ci_client.related)
MAX_SCAN_CONTEXT = 1000


class ScanFile(BaseModel):
    """A file sent for a scan: its path relative to the scanned directory (a label, never read
    on the controller) and its content."""

    path: str = Field(min_length=1, max_length=MAX_SCAN_PATH_CHARS)
    # Bounded by SECREVIEW_MAX_SCAN_REQUEST_MB (whole body) and, once received, by
    # SECREVIEW_MAX_SCAN_FILE_CHARS (code) or SECREVIEW_MAX_DEPENDENCY_CHARS (dependencies)
    content: str


class SkippedFile(BaseModel):
    """A file that was not scanned, with the reason."""

    file: str = Field(min_length=1, max_length=MAX_SCAN_PATH_CHARS)
    reason: str = Field(min_length=1, max_length=MAX_SKIP_REASON_CHARS)


class ScanRequest(BaseModel):
    """Fields shared by the scan requests: project, threshold and report to store."""

    project: ProjectName
    # Threshold on top of the security policy of the project (None: the policy alone; without a
    # policy, the findings to fix of the projects without a policy, else high)
    fail_on: Severity | None = None
    # Store the result as a report of the project
    save: bool = False
    repository: str | None = Field(default=None, max_length=500)
    branch: str | None = Field(default=None, max_length=200)
    commit_sha: str | None = Field(default=None, max_length=64)
    # Username of the developer, declared by the client (not authenticated); the user of a
    # personal token is the author instead
    author: str | None = Field(default=None, max_length=MAX_AUTHOR_CHARS)
    # The scanned tree is exactly commit_sha: a clean git tree whose HEAD is that commit (None:
    # not checked, as an older client or a scan without git). The diff-aware gate ignores a
    # report marked false
    exact: bool | None = None


class CodeScanRequest(ScanRequest):
    """Files of a codebase listed and read by ``security-review-ci scan-codebase``."""

    # Scanned directory as given to the client, only shown in the scope of the report
    root: str = Field(default=".", min_length=1, max_length=MAX_SCAN_PATH_CHARS)
    listing: Literal["git", "walk"] = "git"
    files: list[ScanFile]
    # Files the client did not send (binary, too large, symbolic link...)
    skipped: list[SkippedFile] = []
    # Files skipped by an exclusion glob, and files of an unsupported type (counted only)
    excluded: int = Field(default=0, ge=0)
    unsupported: int = Field(default=0, ge=0)
    # Exclusion globs given to the client (None: not sent by an older client); the diff-aware
    # gate does not compare two snapshots scanned with different exclusions
    excludes: list[Annotated[str, Field(max_length=MAX_SCAN_PATH_CHARS)]] | None = Field(
        default=None, max_length=MAX_SCAN_EXCLUDES
    )
    # Paths of ``files`` sent only to follow the data flows (scan-codebase --changed): their
    # matches are answered only when a flow goes through another file; never saved
    context: list[Annotated[str, Field(max_length=MAX_SCAN_PATH_CHARS)]] = Field(
        default=[], max_length=MAX_SCAN_CONTEXT
    )
    # Also answer the matches as a SARIF 2.1.0 log
    sarif: bool = False


class ScanQueueRequest(BaseModel):
    """A place in the queue of the code scans, asked for before sending the files."""

    project: ProjectName
    # Place already taken, to keep it (None: a new one)
    place: str | None = Field(default=None, pattern=r"^[0-9a-f]{32}$")


class ScanQueuePlace(BaseModel):
    """A place in the queue of the code scans."""

    # To give back while waiting, then in the X-Scan-Place header of the scan
    place: str
    # A slot is kept for a short time: send the files now
    ready: bool
    position: int
    # Seconds before asking again
    retry_after: int


class DependencyScanRequest(ScanRequest):
    """Manifests and lockfiles read by ``security-review-ci scan-deps``."""

    files: list[ScanFile] = Field(min_length=1)
    # Refuse the scan (422) when the vulnerability check cannot run for a file
    require_database: bool = False


class SavedReport(BaseModel):
    """Report stored by a scan."""

    report_id: int
    project: str
    review_type: ReviewType | None
    author: str | None
    risk_level: Severity
    findings_count: int
    findings_by_severity: dict[str, int]
    # Findings that a previous report of the project already raised, and the decisions of a
    # person (acceptance, false positive) carried to them
    recurring_findings: int = 0
    carried_decisions: int = 0
    # Findings whose issue a person dismissed (false positive, acceptance) and whose decision
    # has not expired: stored, but left out of the risk level and of findings_by_severity
    dismissed_findings: int = 0


# ── Reviews (security-review-ci report) ─────────────────────────────────────


class ReviewReportRequest(BaseModel):
    """A whole review sent by ``security-review-ci report``, for an agent that cannot call the
    MCP tool save_security_report (an Agent Skill, see clients.skill_bundle): the same fields,
    bounded the same way (texts by SECREVIEW_MAX_CONTENT_CHARS, findings by
    SECREVIEW_MAX_FINDINGS_PER_REPORT, both checked by services.save_report)."""

    project: ProjectName
    summary: str = Field(min_length=3)
    findings: list[FindingCreate] = []
    repository: str | None = Field(default=None, max_length=MAX_REPOSITORY_CHARS)
    branch: str | None = Field(default=None, max_length=MAX_BRANCH_CHARS)
    commit_sha: str | None = Field(default=None, max_length=MAX_COMMIT_SHA_CHARS)
    reviewer: str | None = Field(default=None, max_length=MAX_REVIEWER_CHARS)
    scope: str | None = None
    risk_level: Severity | None = None
    # The kinds of a review by an agent: scan-codebase and dependency-scan belong to the scans
    review_type: Literal[
        "security-review",
        "api-security-review",
        "configuration-review",
        "dependency-review",
        "codebase-review",
        "other",
    ] = "security-review"
    # Declared by the client (not authenticated); the user of a personal token is the author
    author: str | None = Field(default=None, max_length=MAX_AUTHOR_CHARS)
    checklist_results: list[ChecklistResult] = Field(default=[], max_length=MAX_CHECKLIST_RESULTS)
    scan_rules: list[Annotated[str, Field(max_length=MAX_ITEM_ID_CHARS)]] = Field(
        default=[], max_length=MAX_SCAN_RULES
    )
    files_reviewed: list[Annotated[str, Field(max_length=MAX_SCANNED_PATH_CHARS)]] | None = Field(
        default=None, max_length=MAX_FILES_REVIEWED
    )


class ReviewCoverage(BaseModel):
    """Coverage of a review, checked against the active checklists and rules."""

    checklist_by_outcome: dict[str, int]
    # Checklist items of the domains used that got no result
    not_covered: list[str]
    scan_rules: int
    files_reviewed: int


class ReviewReportSaved(SavedReport):
    """Report stored by ``security-review-ci report``, with its coverage and the warnings
    (unknown checklist items or rules, which are not stored)."""

    kept_severities: int = 0
    coverage: ReviewCoverage | None = None
    warnings: list[str] = []


class CodeMatch(BaseModel):
    """A line matched by a scan rule (secrets masked in the excerpt)."""

    rule_id: str
    title: str
    severity: Severity
    cwe: str | None
    line: int
    excerpt: str
    advice: str
    # Data flow through several files (codebase scan with OpenGrep): its steps, "path:line"
    flow: list[str] = []


class ContentScanRequest(BaseModel):
    """Fragment sent by the scan_code tool of the MCP server (see
    app_settings.mcp_scan_controller_url)."""

    # Bounded by SECREVIEW_MAX_CONTENT_CHARS once received
    content: str
    language: str = Field(min_length=1, max_length=40)


class RuleTestRequest(BaseModel):
    """OpenGrep rule an agent is about to propose, with its test code (propose_opengrep_rule)."""

    rule_id: str = Field(min_length=3, max_length=80)
    content: str = Field(min_length=1, max_length=MAX_RULE_CHARS)
    # Bounded by SECREVIEW_MAX_CONTENT_CHARS once received
    test_code: str


class RuleTestResult(BaseModel):
    """Outcome of the test of a proposed rule; ``detail`` names lines, never the code."""

    status: Literal["passed", "failed", "untested"]
    detail: str


class ScanTicketRequest(BaseModel):
    """Project of a codebase scan started by the MCP tool scan_codebase."""

    project: str = Field(min_length=1, max_length=200)
    # Scans the ticket opens: both, or the code or dependency scan only
    scope: Literal["all", "code", "deps"] = "all"


class ScanTicketResult(BaseModel):
    """Single-use ticket of a codebase scan (shown once), and where security-review-ci sends it."""

    ticket: str
    project: str
    expires_at: str
    # Id of the ticket (not a credential), stored with the reports of its scans
    review_group: str
    # Public URL of the controller (None when unknown) and whether it serves the client
    controller_url: str | None
    client_download: bool


class ContentMatch(CodeMatch):
    """A match of a fragment; an OpenGrep match also gives its last line and its message."""

    line_end: int | None = None
    description: str | None = None


class ContentScanResult(BaseModel):
    """Matches of a fragment (leads to verify, secrets masked), and the engines that ran."""

    language: str
    lines_scanned: int
    matches: list[ContentMatch]
    # Matches hidden by a secreview:ignore marker, reported so that they can be audited
    suppressed: list[ContentMatch]
    engines: list[Literal["rules", "opengrep"]]


class CodeScanFile(BaseModel):
    """Matches of one scanned file."""

    file: str
    language: str
    lines: int
    matches: list[CodeMatch]
    # Matches hidden by a secreview:ignore marker, reported so that they can be audited
    suppressed: list[CodeMatch]
    # True when the file reached the number of matches kept per file
    truncated: bool


class ScanVerdict(BaseModel):
    """Verdict of a scan (security policy of the project and requested threshold), and the
    report stored with ``save``."""

    fail_on: Severity | None
    policy: PolicyRef | None
    blocked: bool
    blocking_findings: int
    violations: list[PolicyViolation]
    saved_report: SavedReport | None


class CodeScanResult(ScanVerdict):
    """Result of a code scan (leads to verify, not confirmed vulnerabilities)."""

    root: str
    listing: Literal["git", "walk"]
    files_scanned: int
    files_skipped: int
    files_unsupported: int
    # Files only used to follow the data flows, counted apart from the scanned ones
    context_files: int = 0
    lines_scanned: int
    matches_count: int
    suppressed_count: int
    by_severity: dict[str, int]
    files: list[CodeScanFile]
    skipped: list[SkippedFile]
    # Rules OpenGrep gave up for lack of memory or time: findings may be missing
    incomplete_rules: list[IncompleteRule] = []
    # SARIF 2.1.0 log of the matches, when asked for
    sarif: dict[str, Any] | None = None


class DependencyVulnerability(BaseModel):
    """A component version affected by an advisory."""

    advisory_id: str
    aliases: list[str]
    also_known_as: list[str]
    summary: str | None
    severity: Severity
    # False when the advisory has no severity (medium is assumed)
    severity_known: bool
    fixed_versions: list[str]
    recommended_upgrade: str | None
    ecosystem: str
    package: str
    version: str
    file: str
    line: int | None


class DependencyHygieneIssue(BaseModel):
    """A hygiene issue of a dependency file (unpinned version, insecure source...)."""

    rule_id: str
    title: str
    severity: Severity
    cwe: str | None
    message: str
    line: int | None
    file: str


class DependencyFileScan(BaseModel):
    """Scan of one dependency file (the list of components is not returned)."""

    file: str
    file_type: str
    ecosystem: str
    is_lockfile: bool
    components_total: int
    components_resolved: int
    components_unresolved: int
    # performed, skipped_no_advisory_database or skipped_no_advisories_for_ecosystem
    vulnerability_check: str
    vulnerabilities_count: int
    vulnerabilities: list[DependencyVulnerability]
    hygiene_count: int
    hygiene: list[DependencyHygieneIssue]
    advisory_database: AdvisoryDatabase
    notes: list[str]


class DependencyScanResult(ScanVerdict):
    """Result of a dependency scan."""

    files: list[DependencyFileScan]
