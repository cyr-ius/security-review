"""Request and response models for the diff-aware New Code gate."""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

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

    @field_validator("end_line")
    @classmethod
    def validate_head_range(cls, value: int | None, info):
        start = info.data.get("start_line")
        if (start is None) != (value is None) or (
            start is not None and value is not None and value < start
        ):
            raise ValueError("The head range needs both valid start_line and end_line")
        return value

    @field_validator("old_end_line")
    @classmethod
    def validate_old_range(cls, value: int | None, info):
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
    changed_ranges: list[ChangedRangeInput] = Field(max_length=10000)
    fail_on: Severity | None = None


class DiffAwareGateResult(BaseModel):
    """Classification counts and gate verdict for a pull request."""

    model_config = ConfigDict(extra="allow")

    project: str
    branch: str
    base_branch: str
    base_commit: str
    head_commit: str
    base_report_id: int | None
    head_report_id: int | None
    base_complete: bool
    head_complete: bool
    fail_on: Severity | None
    policy: dict[str, Any] | None
    passed: bool
    blocking_findings: int
    new_findings: int
    existing_findings: int
    indeterminate_findings: int
    violations: list[dict[str, Any]]
    classifications: list[dict[str, Any]]
