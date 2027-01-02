"""SQLModel models: table models (stored) and data models (MCP tool schemas)."""

import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import field_validator, model_validator
from sqlalchemy import BigInteger, Index, String, UniqueConstraint, text
from sqlalchemy.types import JSON
from sqlmodel import Field, Relationship, SQLModel


def utcnow() -> datetime:
    """Return the current UTC time (timezone aware)."""
    return datetime.now(UTC)


class Severity(StrEnum):
    """Finding severity, ordered from the most to the least critical."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


# Used to compute the overall risk level of a report
SEVERITY_RANK: dict[str, int] = {
    Severity.CRITICAL: 4,
    Severity.HIGH: 3,
    Severity.MEDIUM: 2,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


class FindingStatus(StrEnum):
    """Lifecycle status of a finding."""

    OPEN = "open"
    FIXED = "fixed"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"
    # An info finding (an observation, not a risk) a person has read: closed, with no expiry
    ACKNOWLEDGED = "acknowledged"


class FindingStatusFilter(StrEnum):
    """Status filter of the finding lists: a status, where ``open`` keeps the open risks and
    ``unread`` the open ``info`` findings (observations nobody has read yet)."""

    OPEN = "open"
    UNREAD = "unread"
    FIXED = "fixed"
    ACCEPTED = "accepted"
    FALSE_POSITIVE = "false_positive"
    ACKNOWLEDGED = "acknowledged"


class AcceptanceState(StrEnum):
    """State filter of the risk acceptances: ``active`` keeps those in force (the ones that
    expire soon included), ``expiring`` those that expire soon, ``expired`` those that count as
    open again."""

    ACTIVE = "active"
    EXPIRING = "expiring"
    EXPIRED = "expired"


# Statuses that close a finding without a fix: a person decides them, with a reason and an
# expiry date after which the finding counts as open again
DISMISSED_STATUSES = frozenset({FindingStatus.ACCEPTED, FindingStatus.FALSE_POSITIVE})
# Statuses an agent may propose (never apply) through the MCP tool propose_finding_status
PROPOSABLE_STATUSES = frozenset(
    {FindingStatus.FIXED, FindingStatus.ACCEPTED, FindingStatus.FALSE_POSITIVE}
)
MAX_STATUS_REASON_CHARS = 1000
# Longest comment of a person on a finding (see FindingComment)
MAX_COMMENT_CHARS = 2000
# Developer username declared with a report, and label of the token that saved it
MAX_AUTHOR_CHARS = 200
# Short fields of a report, the size of their column (the text fields are bounded by
# SECREVIEW_MAX_CONTENT_CHARS, see services.save_report)
MAX_REPOSITORY_CHARS = 500
MAX_BRANCH_CHARS = 200
MAX_COMMIT_SHA_CHARS = 64
MAX_REVIEWER_CHARS = 200
# Review coverage declared with a report: checklist results and rules that raised scan leads
MAX_CHECKLIST_RESULTS = 500
MAX_SCAN_RULES = 500
MAX_ITEM_ID_CHARS = 60
# Id of a review group: the id (uuid4 hex) of a scan ticket (see SecurityReportBase.review_group)
REVIEW_GROUP_CHARS = 32
# Path of a file listed in the scanned files of a code scan report (as for a finding)
MAX_SCANNED_PATH_CHARS = 500
# Files an agent declares it read for a review (see SecurityReport.files_reviewed)
MAX_FILES_REVIEWED = 5000


def as_utc(value: datetime) -> datetime:
    """Return a timezone-aware UTC datetime (SQLite returns naive values)."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)


def effective_status(
    status: FindingStatus, expires_at: datetime | None, now: datetime | None = None
) -> FindingStatus:
    """Return ``open`` for an accepted or false-positive finding whose decision has expired."""
    if status in DISMISSED_STATUSES and expires_at is not None:
        if as_utc(expires_at) <= (now or utcnow()):
            return FindingStatus.OPEN
    return status


class ReviewType(StrEnum):
    """Kind of review that produced a report (the MCP prompt or the CLI command)."""

    SECURITY_REVIEW = "security-review"
    API_SECURITY_REVIEW = "api-security-review"
    CONFIGURATION_REVIEW = "configuration-review"
    DEPENDENCY_REVIEW = "dependency-review"
    CODEBASE_REVIEW = "codebase-review"
    SCAN_CODEBASE = "scan-codebase"
    DEPENDENCY_SCAN = "dependency-scan"
    OTHER = "other"


# ── Findings ─────────────────────────────────────────────────────────────────


class ChecklistOutcome(StrEnum):
    """Result of one checklist item in a review."""

    OK = "ok"  # verified, nothing found
    ISSUE = "issue"  # verified, reported as a finding
    NOT_APPLICABLE = "not_applicable"
    NOT_VERIFIABLE = "not_verifiable"  # the reviewed code was not enough to judge it
    # Set by the server: an item of a domain used by the review that got no result
    NOT_COVERED = "not_covered"


class ChecklistResult(SQLModel):
    """Result of one checklist item, as declared by the reviewer."""

    item_id: str = Field(
        min_length=1, max_length=MAX_ITEM_ID_CHARS, description="Checklist item id (PY-01...)"
    )
    outcome: ChecklistOutcome = Field(description="ok, issue, not_applicable or not_verifiable")


class StoredChecklistResult(ChecklistResult):
    """A checklist result as stored: the server adds the item title and domain at save time."""

    title: str = ""
    domain: str = ""


class ScannedFile(SQLModel):
    """A file of a scan report: a source file of a code scan (language, lines, matches) or not
    scanned (reason), or a manifest of a dependency scan (ecosystem, components, matches and
    whether the vulnerability check ran)."""

    path: str
    language: str | None = None
    lines: int | None = None
    matches: int = 0
    reason: str | None = Field(default=None, description="Why the file was not scanned")
    ecosystem: str | None = None
    components: int | None = None
    vulnerability_check: str | None = Field(
        default=None, description="performed, or why the vulnerability check did not run"
    )


# Rules given up listed for one scan (bound of the answer of an engine and of a report)
MAX_INCOMPLETE_RULES = 1000


class IncompleteRule(SQLModel):
    """A rule OpenGrep gave up during a code scan: its findings may be missing."""

    reason: Literal["out_of_memory", "timeout"]
    # Empty when OpenGrep does not name the rule
    rule_id: str = Field(default="", max_length=80, schema_extra={"pattern": r"^[a-zA-Z0-9._-]*$"})
    count: int = Field(ge=1, description="Times the rule was given up (once per file or project)")


class ScanSummary(SQLModel):
    """Counts of the files of a code or dependency scan, stored with its report so that the
    reports linked to it show them without reading its list of files."""

    files: int = Field(description="Files scanned")
    with_matches: int = Field(description="Files with leads or findings")
    skipped: int = Field(default=0, description="Files not scanned (code scan)")
    unchecked: int = Field(
        default=0, description="Files whose vulnerability check did not run (dependency scan)"
    )
    # Code scan of security-review-ci: whether the scanned tree is exactly the commit of the
    # report (clean git tree whose HEAD is that commit; None: not checked, as an older client
    # or a scan without git), and the exclusion globs it was given (None: not recorded)
    exact: bool | None = Field(
        default=None, description="Scanned tree checked to be exactly the commit of the report"
    )
    excludes: list[str] | None = Field(default=None, description="Exclusion globs of the scan")
    incomplete_rules: list[IncompleteRule] | None = Field(
        default=None,
        description="Rules OpenGrep gave up for lack of memory or time (code scan; None: none, "
        "or not known)",
    )


class UnreviewedLead(SQLModel):
    """A file with leads of the code scan of a review that the agent did not declare it read."""

    path: str
    matches: int


# Category of the findings of a dependency scan (software composition analysis): they form the
# "dependencies" dimension of the findings, every other category the "code" dimension
DEPENDENCY_CATEGORY = "dependency"
# Categories a host may give a dependency finding, stored as DEPENDENCY_CATEGORY; the
# findings stored with one of them before that normalization are dependency findings too
DEPENDENCY_ALIASES = frozenset({DEPENDENCY_CATEGORY, "dependencies", "deps", "sca"})


class UnbranchedReports(StrEnum):
    """What a branch filter does with the reports stored without a branch (a dependency scan
    or an older report): left out, added to the reports of the branch, or kept alone."""

    EXCLUDE = "exclude"
    INCLUDE = "include"
    # Only the reports without a branch (the branch, if any, is ignored)
    ONLY = "only"


class FindingDimension(StrEnum):
    """Side of a finding: the code of the project, or its dependencies (SCA)."""

    CODE = "code"
    DEPENDENCIES = "dependencies"


class FindingBase(SQLModel):
    """Fields shared by every Finding variant."""

    title: str = Field(min_length=3, max_length=200, description="Short name of the issue")
    severity: Severity = Field(index=True, description="critical, high, medium, low or info")
    rule_id: str | None = Field(
        default=None,
        max_length=60,
        description="Scanner rule or advisory id (example: PY-004, ACME-001, GHSA-xxxx)",
    )
    category: str = Field(
        default="code",
        max_length=50,
        description="code, configuration, dependency, secret, api, infrastructure...",
    )
    cwe: str | None = Field(default=None, max_length=20, description="Example: CWE-89")
    owasp: str | None = Field(default=None, max_length=60, description="Example: A03:2021")
    file_path: str | None = Field(default=None, max_length=500)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)
    description: str = Field(min_length=3, description="What is wrong and why it matters")
    evidence: str | None = Field(default=None, description="Relevant code excerpt (secrets masked)")
    analysis_evidence: dict[str, Any] | None = Field(
        default=None,
        sa_type=JSON,
        description="Versioned engine evidence containing repository-relative taint locations only",
    )
    recommendation: str | None = Field(default=None, description="How to fix it")

    @field_validator("analysis_evidence")
    @classmethod
    def validate_analysis_evidence(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        """Accept bounded, location-only analysis evidence; never persist source snippets."""
        if value is None:
            return None
        if value.get("schema_version") != 1 or not isinstance(value.get("engine"), str):
            raise ValueError("analysis_evidence needs schema_version 1 and an engine")
        trace = value.get("trace")
        if not isinstance(trace, list) or len(trace) > 128:
            raise ValueError("analysis_evidence trace must contain at most 128 locations")
        locations = []
        for node in trace:
            if not isinstance(node, dict):
                raise ValueError("analysis_evidence locations must be objects")
            path, line, role = node.get("path"), node.get("line"), node.get("role")
            normalized_path = path.replace("\\", "/") if isinstance(path, str) else ""
            if (
                not normalized_path
                or len(normalized_path) > 500
                or normalized_path.startswith("/")
                or normalized_path.split("/", maxsplit=1)[0].endswith(":")
                or any(part in ("", ".", "..") for part in normalized_path.split("/"))
                or not isinstance(line, int)
                or isinstance(line, bool)
                or line < 1
                or role not in {"source", "intermediate", "sink"}
            ):
                raise ValueError("analysis_evidence contains an invalid taint location")
            locations.append({"path": normalized_path, "line": line, "role": role})
        return {
            "schema_version": 1,
            "engine": value["engine"][:40],
            "trace": locations,
        }

    @field_validator("category")
    @classmethod
    def normalize_category(cls, value: str) -> str:
        """Store the usual names of a dependency finding ('dependencies', 'SCA'...) as
        'dependency', the category that puts it in the dependencies dimension."""
        value = value.strip()
        return DEPENDENCY_CATEGORY if value.lower() in DEPENDENCY_ALIASES else value

    @field_validator("cwe")
    @classmethod
    def normalize_cwe(cls, value: str | None) -> str | None:
        """Accept '89', 'cwe-89' or 'CWE-89' and store 'CWE-89'."""
        if value is None or not value.strip():
            return None
        digits = value.strip().upper().removeprefix("CWE").lstrip("-: ")
        if not digits.isdigit():
            raise ValueError("cwe must look like 'CWE-89'")
        return f"CWE-{digits}"


class Finding(FindingBase, table=True):
    """Finding table: one security issue attached to a report."""

    id: int | None = Field(default=None, primary_key=True)
    report_id: int = Field(foreign_key="securityreport.id", index=True)
    status: FindingStatus = Field(default=FindingStatus.OPEN, index=True)
    status_changed_at: datetime | None = Field(default=None)
    # Triage decision, made by a person in the web interface (never by an agent)
    status_reason: str | None = Field(default=None, max_length=MAX_STATUS_REASON_CHARS)
    status_approver: str | None = Field(default=None, max_length=200)
    status_expires_at: datetime | None = Field(default=None, index=True)
    # Status proposed by an agent (MCP propose_finding_status) or by a ``secreview:ignore``
    # marker (triage.propose_marked): stored, never applied
    proposed_status: FindingStatus | None = Field(default=None, sa_type=String(20))
    proposed_reason: str | None = Field(default=None, max_length=MAX_STATUS_REASON_CHARS)
    proposed_by: str | None = Field(default=None, max_length=200)
    proposed_at: datetime | None = Field(default=None)
    # Reason of the last ``secreview:ignore`` marker that proposed a status: never proposed twice
    marker_reason: str | None = Field(default=None, max_length=MAX_STATUS_REASON_CHARS)
    # Severity raised by a security analyst in the web interface, with its justification:
    # ``severity`` holds the raised value, ``original_severity`` the one of the report
    original_severity: Severity | None = Field(default=None, sa_type=String(10))
    severity_reason: str | None = Field(default=None, max_length=MAX_STATUS_REASON_CHARS)
    severity_changed_by: str | None = Field(default=None, max_length=200)
    severity_changed_at: datetime | None = Field(default=None)
    # The same issue reported again by a later report of the project (see
    # services.save_report): ``fingerprint`` links its occurrences, ``superseded_by`` points
    # to the occurrence that replaces this one, ``first_seen_at`` dates the first occurrence
    fingerprint: str | None = Field(default=None, index=True, max_length=64)
    superseded_by: int | None = Field(default=None, index=True)
    first_seen_at: datetime | None = Field(default=None)
    report: SecurityReport = Relationship(back_populates="findings")
    comments: list[FindingComment] = Relationship(
        back_populates="finding",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )
    exports: list[FindingExport] = Relationship(
        back_populates="finding",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )


class FindingCreate(FindingBase):
    """Finding as submitted by the host (no id, no status)."""


class ExportState(StrEnum):
    """State of the export of a finding to a connector."""

    SENDING = "sending"  # claimed by a controller, request in progress
    SENT = "sent"  # the record exists (created, or shared with a finding of same fingerprint)
    FAILED = "failed"  # the last attempt failed, retried later (automatic sending)


class FindingExport(SQLModel, table=True):
    """Export of a finding to an external system (ticket, vulnerability register...): one per
    finding and kind (the ``kind`` of its connector, see connectors.api).

    The row is inserted before the request (``sending``): the unique constraint makes it the
    claim of the controller that sends it, so that two replicas never create two records.
    ``fingerprint`` (see sarif.fingerprint) links the occurrences of one issue across the
    reports of a project: a later occurrence reuses the record instead of creating another.
    """

    __table_args__ = (UniqueConstraint("finding_id", "kind"),)

    id: int | None = Field(default=None, primary_key=True)
    finding_id: int = Field(foreign_key="finding.id", index=True)
    kind: str = Field(max_length=20)
    project: str = Field(index=True, max_length=200)
    fingerprint: str = Field(index=True, max_length=64)
    state: ExportState = Field(default=ExportState.SENDING, sa_type=String(20), index=True)
    # Key and link of the external record (SEC-12, INC0010001), set once it exists
    external_key: str | None = Field(default=None, max_length=100)
    url: str | None = Field(default=None, max_length=1000)
    # Short reason of the last failure (no secret, see connectors.ConnectorError)
    error: str | None = Field(default=None, max_length=500)
    attempts: int = Field(default=0)
    # ``user:<name>``, ``token:<label>`` or ``auto`` (automatic sending)
    created_by: str | None = Field(default=None, max_length=200)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow, index=True)
    # Last reading of the external record, and since when it is closed (connectors.followup)
    checked_at: datetime | None = Field(default=None)
    closed_at: datetime | None = Field(default=None)
    finding: Finding = Relationship(back_populates="exports")


class FindingExportPublic(SQLModel):
    """Export of a finding as returned to the host and the web interface."""

    kind: str
    state: ExportState
    external_key: str | None = None
    url: str | None = None
    error: str | None = None
    created_at: datetime
    updated_at: datetime


class ConnectorTarget(SQLModel, table=True):
    """Where the findings of a project go through one connector.

    ``destination`` is what the connector asks for (Jira project key, ServiceNow assignment
    group...). With
    ``auto_min_severity``, the controller sends on its own every open finding at least that
    severe, of the reports saved from ``auto_since`` (the findings older than the setting are
    never sent automatically); None: only by hand.
    """

    __table_args__ = (UniqueConstraint("project", "kind"),)

    id: int | None = Field(default=None, primary_key=True)
    project: str = Field(index=True, max_length=200)
    kind: str = Field(max_length=20)
    destination: str = Field(default="", max_length=500)
    auto_min_severity: Severity | None = Field(default=None, sa_type=String(10))
    auto_since: datetime | None = Field(default=None)
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=200)


class NotificationDelivery(SQLModel, table=True):
    """A notification sent through a connector (see connectors.deliveries), deleted once what it
    announces is settled.

    The row is inserted before the request (``sending``): the unique constraint makes it the
    claim of the controller that sends it. ``project`` is empty for the destination of the
    connection, and ``ref`` tells apart two events of a kind (version, date of the OSV update).
    """

    __table_args__ = (UniqueConstraint("connector", "kind", "project", "ref"),)

    id: int | None = Field(default=None, primary_key=True)
    connector: str = Field(max_length=20)
    kind: str = Field(max_length=40)
    project: str = Field(default="", max_length=200)
    ref: str = Field(default="", max_length=64)
    state: ExportState = Field(default=ExportState.SENDING, sa_type=String(20))
    # Short reason of the last failure (no secret, see connectors.ConnectorError)
    error: str | None = Field(default=None, max_length=500)
    attempts: int = Field(default=0)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class ArtifactLink(SQLModel, table=True):
    """An application delivered by a project, linked by an administrator.

    ``source`` is the registry it is read from (``artifactory``, ``harbor``), ``application`` the
    folder of its versions (``docker-prod/acme/orders``), ``imported_path``
    the file of the last version imported (see connectors.imports).
    """

    __table_args__ = (UniqueConstraint("project", "application"),)

    id: int | None = Field(default=None, primary_key=True)
    project: str = Field(index=True, max_length=200)
    source: str = Field(default="artifactory", max_length=20)
    application: str = Field(max_length=500)
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=200)
    imported_path: str | None = Field(default=None, max_length=1000)
    imported_at: datetime | None = Field(default=None)
    imported_by: str | None = Field(default=None, max_length=200)
    # Which version runs: "latest", a property ("env=prod"), or None when only a person knows
    production_rule: str | None = Field(default=None, max_length=130)


class ArtifactRequest(SQLModel, table=True):
    """A member asks an administrator to link an application of a source to its project; the
    row is deleted by the decision, which the audit log keeps (see connectors.imports)."""

    __table_args__ = (UniqueConstraint("project", "application"),)

    id: int | None = Field(default=None, primary_key=True)
    project: str = Field(index=True, max_length=200)
    source: str = Field(default="artifactory", max_length=20)
    application: str = Field(max_length=500)
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=200)


class FindingPublic(FindingBase):
    """Finding as returned to the host."""

    id: int
    report_id: int
    status: FindingStatus
    status_changed_at: datetime | None = None
    status_reason: str | None = None
    status_approver: str | None = None
    status_expires_at: datetime | None = None
    proposed_status: FindingStatus | None = None
    proposed_reason: str | None = None
    proposed_by: str | None = None
    proposed_at: datetime | None = None
    original_severity: Severity | None = None
    severity_reason: str | None = None
    severity_changed_by: str | None = None
    severity_changed_at: datetime | None = None
    superseded_by: int | None = None
    first_seen_at: datetime | None = None
    exports: list[FindingExportPublic] = []

    @model_validator(mode="after")
    def _expire_dismissal(self) -> FindingPublic:
        """Show an expired acceptance or false positive as open (its reason stays visible)."""
        self.status = effective_status(self.status, self.status_expires_at)
        return self


class FindingComment(SQLModel, table=True):
    """Comment of a person on a finding, mostly on its risk acceptance.

    Append-only: no tool nor route edits or deletes a comment; it goes with its finding.
    """

    id: int | None = Field(default=None, primary_key=True)
    finding_id: int = Field(foreign_key="finding.id", index=True)
    author: str = Field(max_length=200)
    body: str = Field(max_length=MAX_COMMENT_CHARS)
    created_at: datetime = Field(default_factory=utcnow)
    finding: Finding = Relationship(back_populates="comments")


class FindingCommentPublic(SQLModel):
    """Comment of a finding as returned to the web interface."""

    id: int
    finding_id: int
    author: str
    body: str
    created_at: datetime


# ── Reports ──────────────────────────────────────────────────────────────────


class SecurityReportBase(SQLModel):
    """Fields shared by every SecurityReport variant."""

    project: str = Field(index=True, min_length=1, max_length=200)
    repository: str | None = Field(default=None, max_length=MAX_REPOSITORY_CHARS)
    branch: str | None = Field(default=None, max_length=MAX_BRANCH_CHARS)
    commit_sha: str | None = Field(default=None, max_length=MAX_COMMIT_SHA_CHARS, index=True)
    reviewer: str | None = Field(
        default=None, max_length=MAX_REVIEWER_CHARS, description="Agent or person"
    )
    # The user of a personal token, else declared by the client (not authenticated): a token
    # without a user may serve several people
    author: str | None = Field(
        default=None,
        index=True,
        max_length=MAX_AUTHOR_CHARS,
        description="Username of the developer whose work was reviewed (git user, login name)",
    )
    scope: str | None = Field(default=None, description="What was reviewed (files, MR, diff...)")
    # Stored as text, not as a database enum: a new review type needs no migration
    review_type: ReviewType | None = Field(
        default=None,
        index=True,
        sa_type=String(40),
        description="Kind of review: the prompt used (security-review...) or the CLI scan",
    )
    summary: str = Field(min_length=3, description="Executive summary of the review")
    # Reports of one codebase review: the id of the scan ticket of scan_codebase, stored
    # with the scans saved with that ticket and with the review the agent saves after them
    review_group: str | None = Field(default=None, index=True, max_length=REVIEW_GROUP_CHARS)


class SecurityReport(SecurityReportBase, table=True):
    """Report table: one security review."""

    __table_args__ = (
        Index(
            "ix_securityreport_snapshot_lookup",
            "project",
            "branch",
            "commit_sha",
            "review_type",
            "created_at",
        ),
    )

    id: int | None = Field(default=None, primary_key=True)
    risk_level: Severity = Field(index=True)
    created_at: datetime = Field(default_factory=utcnow, index=True)
    # Label of the bearer token that saved the report, set by the server
    submitted_by: str | None = Field(default=None, max_length=MAX_AUTHOR_CHARS)
    # Time from the start of the review or scan to this report (None: unknown)
    duration_ms: int | None = Field(default=None)
    # Review coverage, JSON lists: StoredChecklistResult objects and rule ids of scan leads
    checklist_results: str = Field(default="[]")
    scan_rules: str = Field(default="[]")
    # Code and dependency scans (security-review-ci): JSON list of ScannedFile objects, and a
    # JSON ScanSummary of them (None for a review)
    scanned_files: str = Field(default="[]")
    scan_summary: str | None = Field(default=None)
    # Dependency scans: JSON inventory of the resolved components of each file (see
    # depscan.dependency_inventory), compared by the diff-aware gate; None otherwise
    dependency_inventory: str | None = Field(default=None)
    # Review of an agent: JSON lists of the files it declares it read, and of the files with
    # leads of the code scan of its review group it did not read (computed at save time)
    files_reviewed: str = Field(default="[]")
    unreviewed_leads: str = Field(default="[]")
    findings: list[Finding] = Relationship(
        back_populates="report",
        sa_relationship_kwargs={"cascade": "all, delete-orphan"},
    )


class RelatedReport(SQLModel):
    """Another report of the same review group (see SecurityReportBase.review_group)."""

    id: int
    review_type: ReviewType | None
    risk_level: Severity
    created_at: datetime
    scan_summary: ScanSummary | None = None

    @field_validator("scan_summary", mode="before")
    @classmethod
    def _parse_json(cls, value: object) -> object:
        """Read the JSON summary stored in the report table."""
        return json.loads(value) if isinstance(value, str) else value


class SecurityReportPublic(SecurityReportBase):
    """Report as returned to the host (with its findings)."""

    id: int
    risk_level: Severity
    created_at: datetime
    submitted_by: str | None = None
    duration_ms: int | None = None
    checklist_results: list[StoredChecklistResult] = []
    scan_rules: list[str] = []
    scanned_files: list[ScannedFile] = []
    scan_summary: ScanSummary | None = None
    files_reviewed: list[str] = []
    unreviewed_leads: list[UnreviewedLead] = []
    # Filled by services.get_report, not stored
    related_reports: list[RelatedReport] = []
    findings: list[FindingPublic] = []

    @field_validator(
        "checklist_results",
        "scan_rules",
        "scanned_files",
        "scan_summary",
        "files_reviewed",
        "unreviewed_leads",
        mode="before",
    )
    @classmethod
    def _parse_json(cls, value: object) -> object:
        """Read the JSON lists stored in the report table."""
        return json.loads(value) if isinstance(value, str) else value


class NewCodeEvaluation(SQLModel, table=True):
    """Immutable New Code result for one exact project/branch/base/head comparison."""

    __tablename__ = "new_code_evaluation"
    __table_args__ = (
        Index(
            "ix_new_code_evaluation_lookup",
            "project",
            "branch",
            "head_commit",
            "created_at",
        ),
    )

    id: int | None = Field(default=None, primary_key=True)
    project: str = Field(index=True, max_length=200)
    branch: str = Field(max_length=MAX_BRANCH_CHARS)
    base_branch: str = Field(max_length=MAX_BRANCH_CHARS)
    base_commit: str = Field(max_length=MAX_COMMIT_SHA_CHARS)
    head_commit: str = Field(max_length=MAX_COMMIT_SHA_CHARS)
    base_report_id: int | None = Field(default=None)
    head_report_id: int | None = Field(default=None)
    result: dict[str, Any] = Field(sa_type=JSON)
    created_at: datetime = Field(default_factory=utcnow, index=True)


# ── Vulnerability advisories (OSV format, imported offline) ──────────────────


class Advisory(SQLModel, table=True):
    """One advisory (OSV record). The packages it affects are in AdvisoryAffected."""

    id: str = Field(primary_key=True, max_length=100)
    summary: str = Field(default="")
    severity: str | None = Field(default=None, max_length=10)  # critical/high/medium/low or None
    aliases: str = Field(default="[]")  # JSON list (CVE ids...)
    published: str | None = Field(default=None, max_length=40)
    cvss_score: float | None = Field(default=None)  # CVSS v3 base score, None without a v3 vector
    modified: str | None = Field(default=None, max_length=40)
    imported_at: datetime = Field(default_factory=utcnow, index=True)


class AdvisoryAffected(SQLModel, table=True):
    """A package (and its affected versions) covered by an advisory."""

    # The lookups give both: an ecosystem alone matches hundreds of thousands of rows
    __table_args__ = (Index("ix_advisoryaffected_component", "ecosystem", "package"),)

    id: int | None = Field(default=None, primary_key=True)
    advisory_id: str = Field(foreign_key="advisory.id", index=True, max_length=100)
    ecosystem: str = Field(index=True, max_length=30)
    package: str = Field(index=True, max_length=300)  # normalized name
    ranges: str = Field(default="[]")  # JSON: OSV ranges
    versions: str = Field(default="[]")  # JSON: explicit affected versions
    fixed: str = Field(default="[]")  # JSON: versions that fix the issue


class ExploitSignal(SQLModel, table=True):
    """What is known of the exploitation of a CVE (see deps.exploits)."""

    cve: str = Field(primary_key=True, max_length=30)
    # Date it was added to the KEV catalog; None: not known to be exploited
    kev_added: str | None = Field(default=None, max_length=10)
    epss: float | None = Field(default=None)  # probability, 0 to 1


# ── Bearer tokens ────────────────────────────────────────────────────────────


class ApiToken(SQLModel, table=True):
    """Bearer token of the HTTP transport (CLI, project and personal tokens of the web).

    Only the SHA-256 digest of the secret is stored. The projects a restricted token reaches
    are in ApiTokenProject.
    """

    id: str = Field(primary_key=True, max_length=64)
    label: str = Field(unique=True, index=True, max_length=64)
    role: str = Field(max_length=20)
    # First project of a restricted token (None: every project). The full list is in
    # ApiTokenProject; this column stays filled so that an older version reading the database
    # still sees the token as restricted.
    project: str | None = Field(default=None, index=True, max_length=200)
    token_hash: str = Field(unique=True, index=True, max_length=64)  # hex SHA-256
    created_at: datetime = Field(default_factory=utcnow)
    # After this date the token authenticates nothing (None: no expiry)
    expires_at: datetime | None = Field(default=None, index=True)
    # Rotation: the secret replaced by the latest rotation keeps working until
    # previous_expires_at (grace period), then nothing but the new one authenticates
    rotated_at: datetime | None = Field(default=None)
    previous_token_hash: str | None = Field(default=None, index=True, max_length=64)
    previous_expires_at: datetime | None = Field(default=None)
    # ``api`` token: the web user of a personal token (it holds the current rights of the user),
    # or the role of a role token (it holds the permissions of the role, and the per-project
    # permissions of ``project_permissions``, JSON list, on its projects)
    user_id: int | None = Field(default=None, foreign_key="webuser.id", index=True)
    access_role_id: int | None = Field(default=None, foreign_key="accessrole.id", index=True)
    project_permissions: str = Field(default="[]")


class ApiTokenProject(SQLModel, table=True):
    """A project reached by a restricted token."""

    __table_args__ = (UniqueConstraint("token_id", "project"),)

    id: str = Field(primary_key=True, max_length=64)
    token_id: str = Field(foreign_key="apitoken.id", index=True, max_length=64)
    project: str = Field(index=True, max_length=200)
    created_at: datetime = Field(default_factory=utcnow)


# ── OAuth login of the MCP clients (see oauth_server) ────────────────────────


class OAuthClient(SQLModel, table=True):
    """An MCP client registered by dynamic registration (RFC 7591): always a public client
    (PKCE, no secret). ``client_metadata`` is the registered metadata as JSON."""

    client_id: str = Field(primary_key=True, max_length=64)
    client_name: str | None = Field(default=None, max_length=200)
    client_metadata: str = Field(max_length=8000)
    created_at: datetime = Field(default_factory=utcnow, index=True)


class OAuthAuthorization(SQLModel, table=True):
    """A pending authorization request of an OAuth client, then its authorization code.

    ``id`` is the SHA-256 digest of the request handle given to the consent screen; an approval
    sets ``user_id`` and ``code_hash`` (digest of the code, single use) and a short expiry.
    """

    id: str = Field(primary_key=True, max_length=64)
    client_id: str = Field(foreign_key="oauthclient.client_id", index=True, max_length=64)
    user_id: int | None = Field(default=None, foreign_key="webuser.id", index=True)
    code_hash: str | None = Field(default=None, unique=True, index=True, max_length=64)
    redirect_uri: str = Field(max_length=2000)
    redirect_uri_explicit: bool = Field(default=True)
    code_challenge: str = Field(max_length=128)
    state: str | None = Field(default=None, max_length=500)
    resource: str | None = Field(default=None, max_length=500)
    # Scope requested (oauth_server.SCOPES): ``mcp`` (MCP server) or ``ide`` (/api/v1/ide)
    scope: str = Field(default="mcp", max_length=20)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime = Field(index=True)


class OAuthGrant(SQLModel, table=True):
    """Tokens of an OAuth client approved by a web user (SHA-256 digests only).

    They act as a personal ``mcp`` token of the user. Each refresh replaces both tokens;
    ``previous_refresh_hash`` keeps the replaced refresh token, whose reuse revokes the grant
    (``ide`` scope: only once ``rotated_at`` is older than oauth_server.IDE_REUSE_GRACE).
    """

    id: str = Field(primary_key=True, max_length=64)
    client_id: str = Field(foreign_key="oauthclient.client_id", index=True, max_length=64)
    user_id: int = Field(foreign_key="webuser.id", index=True)
    access_token_hash: str = Field(unique=True, index=True, max_length=64)
    access_expires_at: datetime
    refresh_token_hash: str = Field(unique=True, index=True, max_length=64)
    refresh_expires_at: datetime = Field(index=True)
    previous_refresh_hash: str | None = Field(default=None, index=True, max_length=64)
    # When the refresh token was last replaced (None: never)
    rotated_at: datetime | None = Field(default=None)
    resource: str | None = Field(default=None, max_length=500)
    # Scope of its tokens: ``mcp`` (personal mcp identity) or ``ide`` (ide role)
    scope: str = Field(default="mcp", max_length=20)
    created_at: datetime = Field(default_factory=utcnow)
    last_used_at: datetime | None = Field(default=None)


class ScanTicket(SQLModel, table=True):
    """Single-use credential of a codebase scan, issued to the MCP agent (scan_codebase).

    It lets ``security-review-ci`` send the files of the workstation to the code scan and the
    dependency scan of one project, once each, until ``expires_at`` (SHA-256 digest only, see
    auth.scan_tickets). It holds the rights of the token that asked for it: those of its web user
    (``user_id``) or of the token itself (``token_id``), read again at each use. Asked for with an
    OAuth access token, it also needs its grant (``grant_id``) to remain and be accepted.
    """

    id: str = Field(primary_key=True, max_length=64)
    ticket_hash: str = Field(unique=True, index=True, max_length=64)
    project: str = Field(max_length=200)
    user_id: int | None = Field(default=None, foreign_key="webuser.id", index=True)
    token_id: str | None = Field(default=None, max_length=64)
    grant_id: str | None = Field(default=None, max_length=64)
    # Label of the token that asked for it, for the logs and the reports (submitted_by)
    issued_to: str = Field(max_length=200)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime = Field(index=True)
    code_used_at: datetime | None = Field(default=None)
    deps_used_at: datetime | None = Field(default=None)


class ScanEngine(SQLModel, table=True):
    """A scan engine (security-review-scan-engine) enrolled with the shared secret of the
    engines (see auth.engine_clients).

    ``id`` is its OAuth client id; only the SHA-256 digests of its client secret and of its
    current access token (client_credentials) are kept. Each replica enrolls at its start with
    the URL where the controller sends it the scans, and sends a heartbeat with its free slots;
    one not seen for SECREVIEW_SCAN_ENGINE_RETENTION_DAYS is deleted.
    """

    id: str = Field(primary_key=True, max_length=64)
    name: str = Field(max_length=200)
    version: str = Field(max_length=40)
    # Address the engine enrolled from (as seen by the controller)
    address: str | None = Field(default=None, max_length=64)
    # Root URL where the controller sends the scans (an IP of SECREVIEW_SCAN_ENGINE_NETWORKS)
    url: str = Field(max_length=500)
    # Free OpenGrep slots of the engine (codebase scans, scan_code fragments), from its heartbeat
    free_codebase_slots: int = Field(default=0)
    free_fragment_slots: int = Field(default=0)
    # Capacity of the engine and what it did since it started, from its heartbeat (Scan engines
    # page; 0 for an engine that does not report them)
    codebase_slots: int = Field(default=0)
    fragment_slots: int = Field(default=0)
    codebase_scans: int = Field(default=0, sa_type=BigInteger)
    fragment_scans: int = Field(default=0, sa_type=BigInteger)
    scanned_files: int = Field(default=0, sa_type=BigInteger)
    processing_files: int = Field(default=0, sa_type=BigInteger)
    processing_codebase_scans: int = Field(default=0, sa_type=BigInteger)
    processing_fragment_scans: int = Field(default=0, sa_type=BigInteger)
    failed_scans: int = Field(default=0, sa_type=BigInteger)
    busy_refusals: int = Field(default=0, sa_type=BigInteger)
    # Last heartbeat: the engine receives scans while it is recent
    heartbeat_at: datetime | None = Field(default=None, index=True)
    secret_hash: str = Field(unique=True, index=True, max_length=64)
    access_token_hash: str | None = Field(default=None, unique=True, index=True, max_length=64)
    access_expires_at: datetime | None = Field(default=None)
    enrolled_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow, index=True)


class ScanPlaceState(StrEnum):
    """State of a place in the queue of the codebase scans."""

    WAITING = "waiting"
    # A slot is kept for the client, which must send its files
    TURN = "turn"
    SCANNING = "scanning"


class ScanPlace(SQLModel, table=True):
    """A place in the queue of the codebase scans (see engines.scan_queue): no file, only who
    waits. Deleted when the scan ends, or at ``expires_at`` without news of it."""

    id: str = Field(primary_key=True, max_length=32)
    # The token, scan ticket or client that took the place, the only one that may use it
    holder: str = Field(index=True, max_length=250)
    project: str = Field(max_length=200)
    state: ScanPlaceState = Field(
        default=ScanPlaceState.WAITING, sa_type=String(20), index=True, max_length=20
    )
    # Places are served by round, one per project in each
    round: int = Field(default=0)
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime = Field(index=True)


class ServerKind(StrEnum):
    """Kind of a running server process that keeps a heartbeat in the database."""

    CONTROLLER = "controller"
    MCP = "mcp"


class ServerInstance(SQLModel, table=True):
    """One running Controller or MCP server process (HTTP transport), visible while its database
    heartbeat is recent (see server_instances): the activity diagram of the Scan engines page."""

    id: str = Field(primary_key=True, max_length=32)
    kind: ServerKind = Field(sa_type=String(20), index=True, max_length=20)
    # Host name of the process (the pod name in Kubernetes) and its version
    name: str = Field(default="", max_length=200)
    version: str = Field(default="", max_length=40)
    started_at: datetime
    heartbeat_at: datetime = Field(index=True)
    # MCP server: scan_code is delegated to the Controller server, and the scan_code calls
    # running now (a gauge)
    delegated: bool = Field(default=False)
    processing_fragments: int = Field(default=0)
    # The most requests run at once since the previous heartbeat, by family, as JSON (see
    # server_instances.FAMILIES): the tool calls of the agents (MCP server), the scans received
    # (Controller server)
    processing: str = Field(default="{}", max_length=200)
    # Controller server: the code scans it runs itself, as JSON (see server_instances.SCAN_FIELDS):
    # the most run at once since the previous heartbeat by pool, their files, and its OpenGrep
    # slots of each pool
    scans: str = Field(default="{}", max_length=200)
    # MCP server: the agents seen lately, as JSON (see server_instances.AgentActivity): an opaque
    # key, the name and version of their MCP client, their last request and their scan_code
    # calls; never the name of a person nor a token
    agents: str = Field(default="[]", max_length=16000)


# ── Requested projects (see access_control.request_project) ──────────────────


class ProjectEnrollment(SQLModel, table=True):
    """A project requested by the MCP agent of a user (request_project), waiting for an
    administrator: a new project, or the access to a project that already exists.

    It gives no access: an approval creates the project when missing and gives the requesting
    user the ``reader`` role on it, a rejection or the expiry
    (SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS) deletes the row. A user has at most one request per
    project.
    """

    __table_args__ = (UniqueConstraint("project", "requested_by_user_id"),)

    id: int | None = Field(default=None, primary_key=True)
    project: str = Field(index=True, max_length=200)
    # Who asked (username of the owner of the token), from which address, with which token
    requested_by: str | None = Field(default=None, max_length=200)
    # The web user who asked, given the reader role by the approval (None: a token without
    # a user, or a user deleted since)
    requested_by_user_id: int | None = Field(default=None, foreign_key="webuser.id", index=True)
    requested_from: str | None = Field(default=None, max_length=64)
    requested_with: str | None = Field(default=None, max_length=200)
    created_at: datetime = Field(default_factory=utcnow, index=True)


class Project(SQLModel, table=True):
    """A known project: created by its first report, a token, a role or a creation in the web
    interface (see storage.projects.ensure_project), deleted with everything that refers to it
    (see access_control.delete_project).

    With ``autojoin_blocked``, the holders of ``projects.autojoin`` may not join it at once:
    their requests wait for an approval as the others do (see access_control.request_project).
    The ``codebase_review_*`` columns ask the MCP agent for a review of the whole repository
    (see reports.codebase_review).
    """

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True, max_length=200)
    autojoin_blocked: bool = Field(default=False)
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=200)
    # Review of the whole repository asked of the MCP agent (see reports.codebase_review): by
    # a person since this date (None: not asked), and every that many days (None: never)
    codebase_review_requested_at: datetime | None = Field(default=None)
    codebase_review_interval_days: int | None = Field(default=None)
    # Default branch of the repository, the only one whose codebase reviews meet a request:
    # reported by the MCP agent (request_project) unless a person pinned it in the web interface
    default_branch: str | None = Field(default=None, max_length=MAX_BRANCH_CHARS)
    default_branch_pinned: bool = Field(default=False)
    # Security policy that judges the gate of the project (see reports.policies); None: the
    # default policy, if any
    policy_id: int | None = Field(default=None, foreign_key="securitypolicy.id", index=True)
    # Rules of the policy overridden for this project only (JSON of policies.PolicyRules); None:
    # the rules of its policy. Ignored while no policy applies to the project
    policy_rules: str | None = Field(default=None)
    # Identity card (see reports.project_profile), JSON: what the MCP agent reports, and what a
    # person confirms in the web interface, which wins. Each side only writes its own column
    profile_reported: str | None = Field(default=None)
    profile_confirmed: str | None = Field(default=None)


class SecurityPolicy(SQLModel, table=True):
    """Security policy: the risk a project may carry, in its code and in its dependencies,
    before its gate fails (see reports.policies).

    ``rules`` is the JSON of policies.PolicyRules. The ``is_default`` policy (one at most)
    judges the projects that were given none; without one, the gate keeps its single severity
    threshold.
    """

    # One default policy at most, even under concurrent changes (partial unique index)
    __table_args__ = (
        Index(
            "ix_securitypolicy_default",
            "is_default",
            unique=True,
            sqlite_where=text("is_default"),
            postgresql_where=text("is_default"),
        ),
    )

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True, max_length=100)
    description: str = Field(default="", max_length=500)
    rules: str = Field(default="{}")
    is_default: bool = Field(default=False)
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=200)
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=200)


# ── Audit log (see audit) ────────────────────────────────────────────────────


class AuditEvent(SQLModel, table=True):
    """One security-relevant change: triage decision, token or enrollment event.

    ``actor`` is ``user:<name>`` (web session), ``token:<label>`` (bearer token), ``cli``
    (operator command) or ``anonymous`` (public enrollment). ``details`` is a JSON object, with
    the secrets masked; it never holds a token or a password.
    """

    id: int | None = Field(default=None, primary_key=True)
    created_at: datetime = Field(default_factory=utcnow, index=True)
    action: str = Field(index=True, max_length=50)
    actor: str = Field(index=True, max_length=200)
    target_type: str = Field(max_length=30)
    target_id: str | None = Field(default=None, max_length=200)
    project: str | None = Field(default=None, index=True, max_length=200)
    details: str = Field(default="{}")


# ── Rules (managed with `security-review-controller rules` and the web interface) ──
# The tables keep their historical "custom" names: they also hold the default content seeded
# from default_rules.toml on the first run.


class CustomRule(SQLModel, table=True):
    """Stored scan rule: a default rule (seeded, possibly edited) or a custom one."""

    id: str = Field(primary_key=True, max_length=50)
    title: str = Field(max_length=300)
    severity: str = Field(max_length=10)
    cwe: str = Field(default="", max_length=20)
    languages: str = Field(default='["*"]')  # JSON list
    pattern: str = Field(max_length=500)
    advice: str = Field(default="")
    ignore_case: bool = Field(default=True)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class RuleProposalStatus(StrEnum):
    """State of an OpenGrep rule proposed by an agent (see rules.opengrep_proposals)."""

    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"


class OpenGrepRuleProposal(SQLModel, table=True):
    """An OpenGrep YAML rule proposed by an agent during a review (propose_opengrep_rule).

    It is never installed by the agent: a person logged in to the web interface approves it
    (the controller validates it with OpenGrep and writes the rule file) or rejects it. A new
    proposal with the id of a pending one replaces it.
    """

    id: int | None = Field(default=None, primary_key=True)
    rule_id: str = Field(index=True, max_length=80)
    content: str
    reason: str = Field(max_length=MAX_STATUS_REASON_CHARS)
    # Code the rule should match (ruleid:) and not match (ok:), masked like the content
    test_code: str | None = Field(default=None)
    # The Controller server ran this YAML on the test code and every case passed (False: not
    # tested; a failed test refuses the proposal)
    test_passed: bool = Field(default=False)
    project: str = Field(index=True, max_length=200)
    status: RuleProposalStatus = Field(
        default=RuleProposalStatus.PENDING, sa_type=String(20), index=True
    )
    proposed_by: str = Field(max_length=200)
    proposed_at: datetime = Field(default_factory=utcnow)
    decided_by: str | None = Field(default=None, max_length=200)
    decided_at: datetime | None = Field(default=None)
    decision_reason: str | None = Field(default=None, max_length=MAX_STATUS_REASON_CHARS)


class OpenGrepRule(SQLModel, table=True):
    """Installed OpenGrep YAML rule: a default rule (seeded, possibly edited) or one created by
    an administrator, or approved from a proposal.

    The database is the source of the rules: every Controller process writes the rules it runs
    into its own cache directory, and the scan engines download them (see opengrep_rule_store).
    ``digest`` is the SHA-256 of ``content``, the version compared by the caches.
    """

    id: str = Field(primary_key=True, max_length=80)
    content: str
    digest: str = Field(max_length=64)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)


class CustomCheckItem(SQLModel, table=True):
    """Stored checklist item; the ``company`` domain is added to every review prompt."""

    domain: str = Field(primary_key=True, max_length=31)
    id: str = Field(primary_key=True, max_length=50)
    title: str = Field(max_length=300)
    what_to_look_for: str
    cwe: str = Field(default="", max_length=20)


class DevStandard(SQLModel, table=True):
    """Development standard of a technology, served to the developer's AI (see standards).

    ``technologies`` (JSON list of lowercase names and aliases) and ``file_patterns`` (JSON list
    of file name globs) select the standard; ``content`` holds the guidance, in Markdown.
    """

    id: int | None = Field(default=None, primary_key=True)
    slug: str = Field(unique=True, index=True, max_length=50)
    title: str = Field(max_length=200)
    description: str = Field(default="", max_length=500)
    technologies: str = Field(default="[]")
    file_patterns: str = Field(default="[]")
    content: str = Field(default="")
    enabled: bool = Field(default=True)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=64)


class DisabledRule(SQLModel, table=True):
    """A switched-off rule id (default or custom)."""

    rule_id: str = Field(primary_key=True, max_length=50)
    disabled_at: datetime = Field(default_factory=utcnow)


class RuleSetRevision(SQLModel, table=True):
    """Single-row counter bumped by every rule change, so that each server instance reloads."""

    id: int = Field(default=1, primary_key=True)
    revision: int = Field(default=0)


class DefaultSeed(SQLModel, table=True):
    """A default rule or checklist item already copied from default_rules.toml, or a default
    OpenGrep rule (kind "opengrep", see opengrep_rule_store).

    ``digest`` fingerprints the default content that was seeded: a newer default replaces the
    stored entry only while it still has this fingerprint (not modified by an administrator),
    and a deleted default entry is not seeded again.
    """

    kind: str = Field(primary_key=True, max_length=10)  # "rule", "checklist" or "opengrep"
    key: str = Field(primary_key=True, max_length=90)  # rule id, or "domain/item id"
    digest: str = Field(max_length=64)  # hex SHA-256
    seeded_at: datetime = Field(default_factory=utcnow)


# ── Settings changed in the web interface and history of the OSV updates ─────


class AppSetting(SQLModel, table=True):
    """A setting changed by an administrator in the web interface.

    It overrides the matching ``SECREVIEW_*`` variable for both processes (see app_settings);
    a missing row means the variable applies.
    """

    key: str = Field(primary_key=True, max_length=50)
    value: str = Field(default="", max_length=500)
    updated_at: datetime = Field(default_factory=utcnow)
    updated_by: str | None = Field(default=None, max_length=64)


class AdvisoryUpdate(SQLModel, table=True):
    """One download of the OSV exports by the controller (scheduled, CLI or web)."""

    id: int | None = Field(default=None, primary_key=True)
    trigger: str = Field(max_length=20)  # "schedule", "cli" or "web"
    triggered_by: str | None = Field(default=None, max_length=64)
    # "running", "success", "partial" (some ecosystems failed) or "failed"
    status: str = Field(default="running", index=True, max_length=20)
    source: str = Field(default="", max_length=500)
    started_at: datetime = Field(default_factory=utcnow, index=True)
    finished_at: datetime | None = Field(default=None)
    results: str = Field(default="{}")  # JSON: counters or error of each ecosystem


class VulnerabilityAlert(SQLModel, table=True):
    """A critical or exploited vulnerability that an update of the advisory database revealed in a
    project (see deps.exposure_alerts), deleted once it no longer affects the project."""

    __table_args__ = (UniqueConstraint("project", "advisory_id"),)

    id: int | None = Field(default=None, primary_key=True)
    project: str = Field(max_length=200)
    advisory_id: str = Field(max_length=100)
    # Known to be exploited (CISA KEV), whatever its severity
    exploited: bool = Field(default=False)
    created_at: datetime = Field(default_factory=utcnow, index=True)


# ── Web users (username and password login, see web_users) ───────────────────


class WebUser(SQLModel, table=True):
    """Account of the web interface: a local account (username and password) or an OIDC one.

    ``auth_source`` is ``local`` (password login, only a scrypt hash of the password is stored)
    or ``oidc`` (OpenID Connect login, no password). What a user may do comes only from its
    roles (``UserRole``) and its projects (``UserProject``, ``all_projects_permissions``) and, for
    an OIDC user, from the mappings of its roles claim (``UserOidcClaim``, see access_control).
    ``oidc_subject`` and ``oidc_issuer`` are the ``sub`` claim and the issuer bound at the first
    OIDC login: an account is identified by both, so that another identity provider cannot reuse
    a subject, and no two users share them (unique index).
    ``session_version`` is drawn at random at creation and at each password change: the sessions
    issued with another version are refused.
    """

    __table_args__ = (
        Index("ix_webuser_oidc_identity", "oidc_issuer", "oidc_subject", unique=True),
    )

    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True, max_length=64)
    auth_source: str = Field(default="local", max_length=20)
    password_hash: str | None = Field(default=None, max_length=255)
    oidc_subject: str | None = Field(default=None, max_length=255)
    oidc_issuer: str | None = Field(default=None, max_length=500)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    password_changed_at: datetime | None = Field(default=None)
    # Set by a password chosen or generated for the user (creation, reset, first administrator):
    # its sessions reach nothing but the change of its own password until it changes it
    must_change_password: bool = Field(default=False)
    session_version: int = Field(default=0, sa_type=BigInteger)
    last_login_at: datetime | None = Field(default=None)
    created_by: str | None = Field(default=None, max_length=64)
    # Theme of the web interface chosen by the user: light, dark or auto (system preference)
    theme: str = Field(default="auto", max_length=10)
    # The vulnerability alerts up to this date are read (None: none since the creation)
    notifications_read_at: datetime | None = Field(default=None)
    # Per-project permissions (JSON list) the user holds on every project (see access_control)
    all_projects_permissions: str = Field(default="[]")


# ── Rate limiting (see rate_limit) ───────────────────────────────────────────


class RateLimitCounter(SQLModel, table=True):
    """Events of a rate limit key in one fixed time window, shared by every process.

    ``key`` is a SHA-256 digest of the limit and of what it counts (address, username...),
    ``window_start`` the start of the window in seconds since the epoch.
    """

    key: str = Field(primary_key=True, max_length=64)
    window_start: int = Field(primary_key=True, sa_type=BigInteger, index=True)
    hits: int = Field(default=0)


# ── Access control: roles of the users and OIDC mappings (see access_control) ─


class AccessRole(SQLModel, table=True):
    """Role of the web interface: a named set of permissions, given to users.

    ``permissions`` is the JSON list of the permission names (access_control.Permission). A
    ``system`` (built-in) role, ``reader`` or ``admin``, can be neither changed nor deleted: its
    permissions are those of the code, not of this column.
    """

    id: int | None = Field(default=None, primary_key=True)
    name: str = Field(unique=True, index=True, max_length=64)
    description: str = Field(default="", max_length=500)
    permissions: str = Field(default="[]")
    system: bool = Field(default=False)
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=64)


class UserRole(SQLModel, table=True):
    """Role of a web user: its permissions apply to the whole controller (a role holds no
    permission limited to projects, see access_control).

    Its table is ``webuserrole``: ``userrole`` was the name of an older table (revision 0014).
    """

    __tablename__ = "webuserrole"
    __table_args__ = (UniqueConstraint("user_id", "role_id"),)

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="webuser.id", index=True)
    role_id: int = Field(foreign_key="accessrole.id", index=True)
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=200)


class UserProject(SQLModel, table=True):
    """A project of a web user, with the per-project permissions it holds there
    (``permissions``, JSON list of access_control.SCOPED_PERMISSIONS)."""

    __table_args__ = (UniqueConstraint("user_id", "project_id"),)

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="webuser.id", index=True)
    project_id: int = Field(foreign_key="project.id", index=True)
    permissions: str = Field(default="[]")
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=200)


class OidcRoleMapping(SQLModel, table=True):
    """A value of the OIDC roles claim that gives roles (``role_ids``, JSON list), per-project
    permissions on every project (``all_projects_permissions``, JSON list) and projects with their
    permissions (``projects``, JSON list of ``{"project", "permissions"}``; a project not known yet
    is ignored until it is created). They add up with those given to the user.

    Its table is ``oidcclaimmapping``: ``oidcrolemapping`` was the name of an older table
    (dropped by revision 0013).
    """

    __tablename__ = "oidcclaimmapping"

    id: int | None = Field(default=None, primary_key=True)
    claim: str = Field(unique=True, index=True, max_length=200)
    role_ids: str = Field(default="[]")
    all_projects_permissions: str = Field(default="[]")
    projects: str = Field(default="[]")
    created_at: datetime = Field(default_factory=utcnow)
    created_by: str | None = Field(default=None, max_length=200)


class UserOidcClaim(SQLModel, table=True):
    """A value of the roles claim of an OIDC user at its last login, named by a mapping:
    replaced at each login (see access_control.sync_oidc_claims)."""

    __table_args__ = (UniqueConstraint("user_id", "claim"),)

    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="webuser.id", index=True)
    claim: str = Field(index=True, max_length=200)
    created_at: datetime = Field(default_factory=utcnow)
    # Set when a login kept the claim although the identity provider no longer sent it, so as
    # not to remove the last holder of users.manage: the first such login (shown in the web
    # interface until the provider sends the claim again)
    kept_since: datetime | None = None


class RevokedSsoUser(SQLModel, table=True):
    """Username of an OIDC web user deleted by an administrator (see web_users.delete_user).

    With ``SECREVIEW_OIDC_AUTO_CREATE_USERS``, an OIDC login never creates a web user with this
    name again, nor with the identity (``oidc_issuer`` and ``oidc_subject``) the user was bound
    to, whatever its username claim; an administrator who creates the user again lifts the
    revocation.
    """

    __table_args__ = (Index("ix_revokedssouser_oidc_identity", "oidc_issuer", "oidc_subject"),)

    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True, max_length=64)
    oidc_issuer: str | None = Field(default=None, max_length=500)
    oidc_subject: str | None = Field(default=None, max_length=255)
    revoked_at: datetime = Field(default_factory=utcnow)
    revoked_by: str | None = Field(default=None, max_length=64)
