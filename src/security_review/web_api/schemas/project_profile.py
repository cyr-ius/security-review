"""Schemas of the identity card of a project and of its WAF recommendations."""

from typing import Literal

from pydantic import BaseModel

from ...reports.project_profile import ProfileField
from ...reports.waf import Measure


class ProfileValue(BaseModel):
    """One known field of the identity card of a project."""

    # One value for the reference, the description and the exposure, a list for the other fields
    value: str | list[str]
    # Confirmed by a person, else reported by the MCP agent
    source: Literal["person", "agent"]
    # File that shows it, given by the agent
    evidence: str | None
    # What the agent reports when it differs from the confirmed value
    reported_value: str | list[str] | None


class ProjectProfile(BaseModel):
    """Identity card of a project (GET and PUT /projects/{project}/profile)."""

    project: str
    fields: dict[ProfileField, ProfileValue]
    internet_exposed: bool
    # Some values come from the agent alone
    to_confirm: bool
    # Fields the agent is asked to report at its next review
    missing: list[ProfileField]
    reported_at: str | None
    confirmed_at: str | None


class CrsFamily(BaseModel):
    """A rule family of the OWASP Core Rule Set that filters attacks on open findings."""

    id: int
    open_findings: int


class WafRecommendations(BaseModel):
    """WAF recommendations of a project (GET /projects/{project}/waf); the lists are empty
    unless ``status`` is ``recommended``."""

    project: str
    status: Literal["recommended", "not_exposed", "no_http", "unknown"]
    # Paranoia level of the Core Rule Set to reach once tuned
    paranoia_level: int | None
    crs_families: list[CrsFamily]
    # Open findings of the code that no rule filters
    unfiltered_findings: int
    measures: list[Measure]
