"""Request and response models for the diff-aware New Code gate."""

from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationInfo, field_validator

from ...storage.models import MAX_BRANCH_CHARS, Severity


class ChangedRangeInput(BaseModel):
    """Changed line ranges on both sides of a diff, with optional rename metadata."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(min_length=1, max_length=500)
    start_line: int | None = Field(default=None, ge=1)
    end_line: int | None = Field(default=None, ge=1)
    previous_path: str | None = Field(default=None, min_length=1, max_length=500)
    old_start_line: int | None = Field(default=None, ge=1)
    old_end_line: int | None = Field(default=None, ge=1)

    @field_validator("path", "previous_path")
    @classmethod
    def validate_repository_path(cls, value: str | None) -> str | None:
        """Reject absolute paths and traversal outside the checked-out repository."""
        if value is None:
            return None
        normalized = value.replace(chr(92), "/")
        if (
            normalized.startswith("/")
            or normalized.split("/", maxsplit=1)[0].endswith(":")
            or any(part in ("", ".", "..") for part in normalized.split("/"))
        ):
            raise ValueError("Changed paths must be normalized repository-relative paths")
        return normalized

    @field_validator("end_line")
    @classmethod
    def validate_head_range(cls, value: int | None, info: ValidationInfo) -> int | None:
        """Require both ends of the head range, in order."""
        start = info.data.get("start_line")
        if (start is None) != (value is None) or (
            start is not None and value is not None and value < start
        ):
            raise ValueError("The head range needs both valid start_line and end_line")
        return value

    @field_validator("old_end_line")
    @classmethod
    def validate_old_range(cls, value: int | None, info: ValidationInfo) -> int | None:
        """Require both ends of the base range, in order."""
        start = info.data.get("old_start_line")
        if (start is None) != (value is None) or (
            start is not None and value is not None and value < start
        ):
            raise ValueError("The old range needs both valid old_start_line and old_end_line")
        return value


class DiffAwareGateRequest(BaseModel):
    """Exact base/head snapshots and changed ranges supplied by the CI checkout."""

    model_config = ConfigDict(extra="forbid")

    project: str = Field(min_length=1, max_length=200)
    branch: str = Field(min_length=1, max_length=MAX_BRANCH_CHARS)
    base_branch: str = Field(min_length=1, max_length=MAX_BRANCH_CHARS)
    base_commit: str = Field(pattern=r"^[0-9a-fA-F]{40,64}$")
    head_commit: str = Field(pattern=r"^[0-9a-fA-F]{40,64}$")
    # The merge base, when base_commit is an older scanned ancestor of it (fallback)
    merge_base_commit: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{40,64}$")
    changed_ranges: list[ChangedRangeInput] = Field(max_length=10000)
    fail_on: Severity | None = None
    overall: bool = False
    # Also compare the dependency-scan snapshots (scan-deps --save) of both commits
    dependencies: bool = False


class DiffAwareBaseRequest(BaseModel):
    """Ancestors of a merge base, nearest first, among which to find a saved base snapshot."""

    model_config = ConfigDict(extra="forbid")

    project: str = Field(min_length=1, max_length=200)
    base_branch: str = Field(min_length=1, max_length=MAX_BRANCH_CHARS)
    candidates: list[Annotated[str, Field(pattern=r"^[0-9a-fA-F]{40,64}$")]] = Field(
        min_length=1, max_length=200
    )
    # Saved scans a candidate needs: code (scan-codebase), deps (scan-deps), or both
    scans: list[Literal["code", "deps"]] = Field(default=["code"], min_length=1, max_length=2)


class DiffAwareBaseResult(BaseModel):
    """The nearest candidate with a saved scan on the base branch (None: none)."""

    commit: str | None
    report_id: int | None
    # Exclusion globs of that scan, normalized and sorted (None: not recorded by its client)
    excludes: list[str] | None = None


class NewCodeClassification(BaseModel):
    """How one open head finding relates to the base snapshot, and why."""

    # code (scan-codebase) or dependency (scan-deps); evaluations before it hold code only
    kind: Literal["code", "dependency"] = "code"
    finding_id: int | None
    fingerprint: str | None
    classification: str
    method: str
    reason: str
    file_path: str | None
    line_start: int | None
    analysis_evidence: dict[str, Any] | None
    # Advisory of a dependency finding: its component and the versions of the base snapshot
    package: str | None = None
    version: str | None = None
    ecosystem: str | None = None
    advisory_id: str | None = None
    base_versions: list[str] = Field(default_factory=list)


class DependencyChanges(BaseModel):
    """Components added, removed or whose versions changed (for information, never judged)."""

    added: int
    removed: int
    changed: int


class DiffAwareGateResult(BaseModel):
    """Classification counts and gate verdict for a pull request (undeclared fields dropped)."""

    project: str
    branch: str
    base_branch: str
    base_commit: str
    merge_base_commit: str | None = None
    base_fallback: bool = False
    head_commit: str
    base_report_id: int | None
    head_report_id: int | None
    base_complete: bool
    head_complete: bool
    # Times OpenGrep gave up a rule in each scan (0: none, or not recorded)
    base_given_up_rules: int = 0
    head_given_up_rules: int = 0
    skipped_changed_files: list[str] = Field(default_factory=list)
    # False when both snapshots recorded different exclusion globs: the findings are then
    # indeterminate and the gate blocks (None globs: not recorded by an older client)
    exclusions_match: bool = True
    base_excludes: list[str] | None = None
    head_excludes: list[str] | None = None
    fail_on: Severity | None
    policy: dict[str, Any] | None
    passed: bool
    new_code_passed: bool = True
    overall_evaluated: bool = False
    overall_passed: bool | None = None
    overall_blocking_findings: int | None = None
    overall_violations: list[dict[str, Any]] = Field(default_factory=list)
    blocking_findings: int
    new_findings: int
    existing_findings: int
    indeterminate_findings: int
    # Dependency snapshots (None while not compared: an older client or --no-dependencies)
    dependencies_evaluated: bool = False
    dependency_base_report_id: int | None = None
    dependency_head_report_id: int | None = None
    dependency_base_complete: bool | None = None
    dependency_head_complete: bool | None = None
    dependency_new_findings: int | None = None
    dependency_existing_findings: int | None = None
    dependency_indeterminate_findings: int | None = None
    dependency_changes: DependencyChanges | None = None
    resolved_advisories: int | None = None
    violations: list[dict[str, Any]]
    changed_ranges: list[ChangedRangeInput] = Field(default_factory=list)
    changed_ranges_total: int | None = None
    classifications: list[NewCodeClassification]


class NewCodeEvaluationPublic(DiffAwareGateResult):
    """Persisted New Code comparison returned to authorized web users."""

    id: int
    created_at: datetime
