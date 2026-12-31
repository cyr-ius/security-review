"""Schemas of the projects, reports, findings, trends and gate."""

from datetime import date, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, Field

from ...reports import services
from ...reports.codebase_review import MAX_INTERVAL_DAYS
from ...reports.frameworks import RequirementStatus
from ...reports.project_profile import ProfileField
from ...reports.risk import Proof, ProofState, RiskLevel
from ...storage.models import (
    MAX_BRANCH_CHARS,
    MAX_COMMENT_CHARS,
    MAX_STATUS_REASON_CHARS,
    FindingPublic,
    FindingStatus,
    ReviewType,
    Severity,
    StoredChecklistResult,
)
from ...storage.project_names import ProjectName
from .common import Granularity
from .policies import PolicyRef, PolicyViolation

# ── Projects, reports and findings ───────────────────────────────────────────


class ProjectSummary(BaseModel):
    """One project with its open findings."""

    project: str
    reports_total: int
    # None for a project without any report yet
    last_report_at: str | None
    # Open findings above info: the info findings are observations, not risks
    open_findings_total: int
    # Every severity, info included
    open_findings_by_severity: dict[str, int]
    # Worst severity above info
    worst_open_severity: Severity | None
    # Open info findings
    open_observations: int = 0
    # The holders of projects.autojoin may not join this project at once
    autojoin_blocked: bool = False
    # A codebase review is due: asked by a person or periodic (see reports.codebase_review)
    codebase_review_due: bool = False
    # Exposed on the Internet, confirmed or reported by the agent (see reports.project_profile)
    internet_exposed: bool = False
    # Its identity card holds values reported by the agent that nobody confirmed
    profile_to_confirm: bool = False
    # Gate of the project without fail_on (see services.gate_states): its security policy and
    # the severity threshold it applies (gate_fail_on: the findings to fix of the policy, else
    # of the projects without a policy)
    gate_passed: bool = True
    gate_blocking_findings: int = 0
    gate_policy: str | None = None
    gate_fail_on: Severity | None = None


class ProjectAutojoin(BaseModel):
    """Whether the autojoin of a project is blocked (PUT /projects/{project}/autojoin)."""

    project: str
    autojoin_blocked: bool


class ProjectAutojoinUpdate(BaseModel):
    """Block (true) or allow again (false) the autojoin of a project."""

    blocked: bool


class CodebaseReviewState(BaseModel):
    """Review of the whole repository asked of the MCP agent on a project
    (GET and PUT /projects/{project}/codebase-review)."""

    project: str
    # Default branch of the repository, the only one whose codebase reviews count (None:
    # unknown, any branch counts), and whether a person pinned it
    default_branch: str | None = None
    default_branch_pinned: bool = False
    # Asked by a person and not met yet by a codebase review
    requested: bool
    requested_at: str | None
    # Days between two codebase reviews set on the project itself (None: none)
    interval_days: int | None
    # The one set by the security policy of the project, and the shorter of both, which applies
    policy_interval_days: int | None
    effective_interval_days: int | None
    # Latest codebase review: a codebase-review report linked to a code scan of its group
    last_review_at: str | None
    # Date the periodic review falls due (None without an interval or without any review)
    next_due_at: str | None
    due: bool
    # "requested" and/or "interval"
    reasons: list[Literal["requested", "interval"]]


class FrameworkRequirement(BaseModel):
    """What the reviews of a project say about one requirement of a framework."""

    # Id in the framework ("A01", "a"...): the web interface holds its title
    id: str
    status: RequirementStatus
    # Open risks (info findings left out) and accepted risks still in force
    open_findings: int
    worst_severity: Severity | None
    accepted_findings: int
    # Most frequent CWEs of the open findings
    top_cwes: list[str]
    # Checks linked to the requirement: items of the latest codebase review, dependency scan
    checks_done: int
    checks_total: int


class FrameworkSummary(BaseModel):
    """A project against one security framework."""

    id: str
    url: str
    # Open findings that lead to no requirement of the framework
    unclassified_findings: int
    requirements: list[FrameworkRequirement]


class RiskProof(BaseModel):
    """Something that may lower the inherent risk of an application."""

    id: Proof
    state: ProofState


class ProjectRisk(BaseModel):
    """Estimated risks of an application: neither a risk assessment nor a part of the gate."""

    # From the exposure and the impact alone; None while a field is missing
    inherent: RiskLevel | None
    # Once lowered by what is proved
    residual: RiskLevel | None
    # Fields of the identity card a person must confirm to know the risks
    missing: list[ProfileField]
    # Critical and high findings, open or accepted
    serious_findings: int
    proofs: list[RiskProof]


class ProjectFrameworks(BaseModel):
    """A project against the security frameworks (GET /projects/{project}/frameworks)."""

    project: str
    # Default branch the summary is about (None: unknown, every branch counts)
    branch: str | None
    last_codebase_review_at: str | None
    last_dependency_scan_at: str | None
    frameworks: list[FrameworkSummary]
    risk: ProjectRisk


class VulnerableComponent(BaseModel):
    """The component of a finding of a dependency scan, with what the vulnerability database
    says of its advisory."""

    # None when the finding was not written by a dependency scan
    package: str | None
    version: str | None
    ecosystem: str | None
    advisory_id: str
    cves: list[str]
    # CVSS v3 base score (None: the advisory has none)
    cvss_score: float | None
    fixed_version: str | None


class FrameworkReportFinding(BaseModel):
    """A finding listed in the report given to an auditor: neither code, location, reason of a
    decision nor person."""

    id: int
    title: str
    severity: Severity
    cwe: str | None
    dependency: bool
    # Vulnerable component (None: a finding of the code, or on the hygiene of the dependencies)
    component: VulnerableComponent | None
    status: FindingStatus
    first_seen_at: str
    # End of the acceptance (None: open, or accepted without an end)
    accepted_until: str | None
    # Ids of the requirements it breaks, by framework
    requirements: dict[str, list[str]]


class ProjectFrameworksReport(ProjectFrameworks):
    """The summary with what the report given to an auditor lists
    (GET /projects/{project}/frameworks/report)."""

    generated_at: str
    last_codebase_review_commit: str | None
    open_findings_by_severity: dict[str, int]
    accepted_findings_total: int
    # Open findings, then the accepted risks, the worst first (bounded: see the totals)
    findings: list[FrameworkReportFinding]
    # Checklist items of the latest codebase review
    checks: list[StoredChecklistResult]


class CodebaseReviewUpdate(BaseModel):
    """Ask (or no longer ask) the MCP agent for a codebase review, once and/or periodically."""

    requested: bool
    interval_days: int | None = Field(default=None, ge=1, le=MAX_INTERVAL_DAYS)


class DefaultBranchUpdate(BaseModel):
    """Pin the default branch of a project (None: unpin it, the MCP agent reports it again)."""

    branch: str | None = Field(default=None, min_length=1, max_length=MAX_BRANCH_CHARS)


class ProjectCreate(BaseModel):
    """Name of a new project (POST /projects), normalized."""

    project: ProjectName


class ProjectRename(BaseModel):
    """New name of a project (POST /projects/{project}/rename), normalized."""

    name: ProjectName


class ProjectRenamed(BaseModel):
    """What the renaming of a project changed (POST /projects/{project}/rename)."""

    project: str
    previous_name: str
    reports: int
    findings: int
    tokens_changed: int
    # Claims of the OIDC mappings that now give the new name
    mappings_changed: list[str]


class ProjectDeleted(BaseModel):
    """What the deletion of a project removed (DELETE /projects/{project})."""

    project: str
    reports: int
    findings: int
    # Users who lost their roles on the project, and the claims of the OIDC mappings changed
    members_removed: int
    mappings_changed: list[str]
    tokens_revoked: int
    tokens_changed: int


class PendingProject(BaseModel):
    """A project requested by an enrollment, waiting for an approval (GET /projects/pending)."""

    id: int
    project: str
    # The project already exists: the request asks for an access to it
    existing: bool
    # Free text given by the client (not verified), its address and its token (or anonymous)
    requested_by: str | None
    requested_from: str | None
    requested_with: str | None
    created_at: str
    # The request is deleted at this date unless it is approved
    expires_at: str


class PendingProjectApproved(PendingProject):
    """An approved project (created when new): the requesting user, if any, got the ``reader``
    role on it."""

    granted_to: str | None


class ProjectPosture(BaseModel):
    """Open findings of a project across all its reports."""

    project: str
    reports_total: int
    # Open findings above info: the info findings are observations, not risks
    open_findings_total: int
    # Every severity, info included
    open_findings_by_severity: dict[str, int]
    # Worst severity above info
    worst_open_severity: Severity | None
    # Open info findings
    open_observations: int = 0


class ReportSummary(BaseModel):
    """One line of the report list."""

    report_id: int
    project: str
    branch: str | None
    commit_sha: str | None
    review_type: ReviewType | None
    risk_level: Severity
    reviewer: str | None
    author: str | None
    submitted_by: str | None
    created_at: str
    findings_total: int
    findings_open: int
    summary: str


class ProjectFinding(FindingPublic):
    """A finding of a project, with the context of its report."""

    project: str
    branch: str | None
    commit_sha: str | None
    review_type: ReviewType | None
    report_created_at: datetime


class DimensionTotals(BaseModel):
    """Matching findings of the code and of the dependencies (SCA), the dimension filter aside."""

    code: int = 0
    dependencies: int = 0


class ProjectFindingPage(BaseModel):
    """One page of the findings of a project, or of every project in the scope of the caller
    (``project`` None; ``total`` counts every matching finding)."""

    project: str | None
    total: int
    dimension_totals: DimensionTotals = Field(default_factory=DimensionTotals)
    findings: list[ProjectFinding]


class GateFindings(BaseModel):
    """The findings that block the gate of a project, the worst first (``total`` counts every
    one of them)."""

    project: str
    total: int
    findings: list[ProjectFinding]


class FindingViewCounts(BaseModel):
    """What waits for a person in the scope of the caller: a count per view of the Findings
    page. ``code`` and ``dependencies`` (SCA) are open risks. ``acceptances`` are the
    accepted risks with an expiry date, of which ``acceptances_expired`` have expired and
    ``acceptances_due`` have expired or expire soon."""

    code: int
    dependencies: int
    proposed: int
    acceptances: int
    acceptances_expired: int
    acceptances_due: int


class RiskAcceptance(ProjectFinding):
    """An accepted risk: the finding, the context of its report, whether the acceptance has
    expired (the finding counts as open again) or expires soon, and its number of comments."""

    expired: bool
    expiring_soon: bool
    comments_total: int


class RiskAcceptancePage(BaseModel):
    """One page of the accepted risks of a project, or of every project in the scope of the
    caller (``project`` None; ``total`` counts every matching acceptance)."""

    project: str | None
    total: int
    acceptances: list[RiskAcceptance]


class FindingCommentCreate(BaseModel):
    """Body of POST /findings/{id}/comments: a comment, which can never be edited."""

    body: str = Field(min_length=1, max_length=MAX_COMMENT_CHARS)


# Hard cap of the ids of a bulk triage decision (the service counts distinct ids)
MAX_BULK_FINDINGS = services.MAX_BULK_FINDINGS


class FindingStatusUpdate(BaseModel):
    """Body of PATCH /findings/{id}: a triage decision.

    ``accepted`` needs a reason and an expiry date (the finding counts as open again from that
    day, 00:00 UTC), unless SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED is on for the date. A false
    positive needs no expiry date and its reason is optional. Reason
    and expiry are optional to accept a finding less severe than
    SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY.
    """

    status: FindingStatus
    reason: str | None = Field(default=None, max_length=MAX_STATUS_REASON_CHARS)
    expires_on: date | None = None


class FindingBulkStatusUpdate(FindingStatusUpdate):
    """Body of PATCH /findings: the same triage decision for several findings, all or nothing.

    At most MAX_BULK_FINDINGS ids in the body.
    """

    finding_ids: list[Annotated[int, Field(ge=1)]] = Field(
        min_length=1, max_length=MAX_BULK_FINDINGS
    )


class FindingSeverityUpdate(BaseModel):
    """Body of PATCH /findings/{id}/severity: a severity raised by a security analyst.

    The severity must be above the one given by the report, or equal to it to undo an
    escalation; the justification is required.
    """

    severity: Severity
    reason: str = Field(min_length=1, max_length=MAX_STATUS_REASON_CHARS)


class TrendPeriod(BaseModel):
    """One period of the trend of a project."""

    period: str
    reports: int
    worst_report_risk: Severity | None
    new: dict[str, int]
    new_total: int
    fixed_total: int
    dismissed_total: int
    open_at_end: dict[str, int]
    open_total: int
    risk_score: int


class CweCount(BaseModel):
    """A CWE among the open findings and its number of findings."""

    cwe: str
    count: int


class RemediationTime(BaseModel):
    """Time to remediate the findings of one severity, in days."""

    count: int
    mean_days: float
    median_days: float


class TrendSummary(BaseModel):
    """Totals of the trend window and the backlog open now."""

    reports_total: int
    reports_in_window: int
    new_findings: int
    fixed_findings: int
    dismissed_findings: int
    open_now: dict[str, int]
    open_now_total: int
    risk_score_now: int
    oldest_open_days: dict[str, float]
    top_open_cwes: list[CweCount]
    mttr_days: dict[str, RemediationTime]


class Trend(BaseModel):
    """Evolution of the security posture of a project (see trends.get_trend)."""

    project: str
    window_days: int
    granularity: Granularity
    generated_at: str
    direction: Literal["improving", "worsening", "stable", "insufficient_data"]
    summary: TrendSummary
    periods: list[TrendPeriod]
    notes: list[str]
    risk_score_weights: dict[str, int]


class GateResult(BaseModel):
    """Security gate of a project: ``passed`` is false while its open findings break its
    security policy or reach ``fail_on``."""

    project: str
    report_id: int | None
    # Branch whose reports were judged (None: the whole project)
    branch: str | None = None
    # Target branch of the pull request: only the findings new against it counted (new_only)
    new_since: str | None = None
    # Threshold applied on top of the policy (None: the policy alone)
    fail_on: Severity | None
    # Policy that judged the gate (None: none, the threshold alone)
    policy: PolicyRef | None
    passed: bool
    blocking_findings: int
    # The gate asked for a review written by an agent for the change (require_review)
    review_required: bool
    # That review (None: not asked, or not found, which fails the gate)
    review_report_id: int | None
    violations: list[PolicyViolation]
    open_findings_by_severity: dict[str, int]
    # Decisions at or above fail_on that expire within expiry_warning_days: they block again then
    expiring_soon: int
    expiry_warning_days: int
