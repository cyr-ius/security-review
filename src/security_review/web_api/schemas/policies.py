"""Schemas of the security policies (see reports.policies) and of the gate verdicts."""

from typing import Literal

from pydantic import BaseModel, Field

from ...reports.policies import (
    MAX_DESCRIPTION_CHARS,
    MAX_NAME_CHARS,
    Dimension,
    PolicyRules,
)
from ...storage.models import Severity


class PolicyRef(BaseModel):
    """The policy that judged a gate or a scan."""

    id: int
    name: str
    # Its rules were overridden for the project (see ProjectPolicy.override)
    overridden: bool = False


class PolicyViolation(BaseModel):
    """One rule of the policy (or the ``fail_on`` threshold) that the open findings, or the
    latest code scan, break."""

    rule: Literal[
        "fail_on",
        "max_open",
        "max_age",
        "blocked_category",
        "blocked_cwe",
        "blocked_rule",
        "incomplete_scan",
    ]
    dimension: Dimension | None
    severity: Severity | None
    # max_open: findings tolerated; max_age: days
    limit: int | None
    # blocked_*: the category, CWE or rule id
    value: str | None
    # Findings that break the rule; incomplete_scan: times OpenGrep gave up a rule
    count: int
    message: str


class UnblockedSeverity(BaseModel):
    """A severity of a dimension that never fails the gate of the policy (a warning)."""

    dimension: Dimension
    severity: Literal["critical", "high"]


class SecurityPolicy(BaseModel):
    """A security policy, with the projects it judges."""

    id: int
    name: str
    description: str
    is_default: bool
    rules: PolicyRules
    # Critical or high findings this policy lets stay open (see policies.unblocked_severities)
    unblocked: list[UnblockedSeverity]
    # Projects given the policy and, for the default one, those given none
    projects: list[str]
    created_at: str
    created_by: str | None
    updated_at: str
    updated_by: str | None


class PublicSecurityPolicy(BaseModel):
    """Fields of a policy exposed on the public project-policy route."""

    id: int
    name: str
    description: str
    is_default: bool
    rules: PolicyRules


class SecurityPolicyWrite(BaseModel):
    """Creation or replacement of a security policy."""

    name: str = Field(min_length=1, max_length=MAX_NAME_CHARS)
    description: str = Field(default="", max_length=MAX_DESCRIPTION_CHARS)
    is_default: bool = False
    rules: PolicyRules = Field(default_factory=PolicyRules)


class FallbackFixSeverity(BaseModel):
    """Lowest severity the agent must fix in the projects without a security policy: stored
    value, variable (which takes precedence when set), effective value ("": no instruction),
    and the default policy, whose own setting then applies to every project instead."""

    value: str | None
    env: str
    env_set: bool
    effective: str
    default_policy: str | None


class ProjectPolicy(BaseModel):
    """Policy of a project: its own (``assigned``), else the default one, else none, with its
    rules overridden for this project alone (None: the rules of the policy apply)."""

    project: str
    assigned: bool
    policy: SecurityPolicy | None
    override: PolicyRules | None = None


class PublicProjectPolicy(BaseModel):
    """Project-policy response exposed to callers that can read the project."""

    project: str
    assigned: bool
    policy: PublicSecurityPolicy | None
    override: PolicyRules | None = None


class ProjectPolicyUpdate(BaseModel):
    """Policy given to a project (None: the default one)."""

    policy_id: int | None = Field(default=None, ge=1)


class ProjectPolicyOverride(BaseModel):
    """Rules of the policy of a project overridden for that project alone."""

    rules: PolicyRules
