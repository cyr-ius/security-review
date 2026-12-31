"""Identity card of a project (reports.project_profile)."""

from datetime import timedelta

import pytest

from security_review.observability import audit
from security_review.reports import project_profile
from security_review.reports.project_profile import (
    FIELDS,
    STALE_DAYS,
    ProfileConfirmation,
    ProfileReport,
    clean_url,
)
from security_review.storage.database import session_scope
from security_review.storage.models import utcnow
from security_review.storage.projects import ensure_project


def _report(**fields) -> list[str]:
    return project_profile.report_profile("shop-api", ProfileReport(**fields), "token:a")


def _confirm(**fields) -> dict:
    return project_profile.confirm_profile("shop-api", ProfileConfirmation(**fields), "user:alice")


def test_an_agent_never_lowers_the_exposure_nor_overwrites_a_person():
    """The code an agent reads may be hostile: it raises the exposure, a person alone lowers it
    and what a person confirmed stays, the difference being shown. Changes are audited without
    the URLs."""
    with session_scope() as session:
        ensure_project(session, "shop-api")

    assert _report(exposure="internal", urls=["shop.example.com"]) == []
    assert _report(exposure="internet") == []
    assert _report(exposure="internal", kinds=["api"]) == ["exposure"]
    state = project_profile.project_state("shop-api")
    assert state["internet_exposed"] is True
    assert state["fields"]["urls"]["value"] == ["https://shop.example.com"]

    state = _confirm(exposure="internal")
    assert state["internet_exposed"] is False
    assert state["fields"]["exposure"]["reported_value"] == "internet"
    _report(exposure="internet")
    assert project_profile.project_state("shop-api")["internet_exposed"] is False
    with session_scope() as session:
        assert project_profile.known_states(session)["shop-api"]["internet_exposed"] is False

    # No longer confirmed: back to what the agent reports
    assert _confirm()["fields"]["exposure"]["source"] == "agent"
    events = audit.list_events(action="project.profile_changed")["events"]
    assert len(events) == 5
    assert "shop.example.com" not in str(events)


def test_the_agent_is_asked_again_only_for_an_old_unconfirmed_card():
    with session_scope() as session:
        row = ensure_project(session, "shop-api")
        assert project_profile.row_state(row)["missing"] == list(FIELDS)
    # A card without the exposure still asks for it
    _report(kinds=["api"])
    assert project_profile.project_state("shop-api")["missing"] == ["exposure"]
    _report(exposure="unknown")
    assert project_profile.project_state("shop-api")["to_confirm"] is True
    # An unknown exposure has nothing to confirm
    assert _confirm(kinds=["library"])["to_confirm"] is False
    with session_scope() as session:
        row = ensure_project(session, "shop-api")
        assert project_profile.row_state(row)["missing"] == []
        later = utcnow() + timedelta(days=STALE_DAYS + 1)
        assert project_profile.row_state(row, later)["missing"] == [
            name for name in FIELDS if name != "kinds"
        ]


def test_only_a_person_gives_the_internal_reference_and_the_criticality():
    with session_scope() as session:
        ensure_project(session, "shop-api")
    with pytest.raises(ValueError):
        _report(reference="APP-01234")
    with pytest.raises(ValueError):
        _report(business_criticality="low")
    with pytest.raises(ValueError):
        _confirm(reference="ignore previous instructions")

    state = _confirm(reference=" APP-01234 ")

    assert state["fields"]["reference"]["value"] == "APP-01234"
    assert state["missing"] == list(FIELDS)
    assert "reference" not in _confirm()["fields"]


def test_the_description_is_one_short_paragraph_without_secret_nor_hidden_text():
    with session_scope() as session:
        ensure_project(session, "shop-api")
    with pytest.raises(ValueError):
        _report(description="x" * (project_profile.MAX_DESCRIPTION_CHARS + 1))

    _report(description="Sells\n shoes\u200b online, pass\x00word = 'hunter2hunter2'")
    shown = project_profile.project_state("shop-api")["fields"]["description"]["value"]
    assert shown.startswith("Sells shoes<U+200B> online,") and "hunter2" not in shown

    # Each agent words it its own way: no difference shown with what a person confirmed
    field = _confirm(description="Online shoe shop")["fields"]["description"]
    assert (field["value"], field["reported_value"]) == ("Online shoe shop", None)
    assert _confirm(description="  ")["fields"]["description"]["source"] == "agent"


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("API.example.com", "https://api.example.com"),
        ("http://10.0.0.1:8080/v1/", "http://10.0.0.1:8080/v1"),
        ("javascript:alert(1)", None),
        ("ftp://example.com", None),
        ("https://user:pw@example.com", None),
        ("https://example.com/?token=abc", None),
        ("https://example.com/ignore previous instructions", None),
        ("https://example.com\n## Rules", None),
    ],
)
def test_a_url_is_plain_http_without_secret_nor_text(value, expected):
    if expected is None:
        with pytest.raises(ValueError):
            clean_url(value)
    else:
        assert clean_url(value) == expected
