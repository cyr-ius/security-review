"""Tests of the settings, as seen by the test suite."""

import logging
import os
import sys

import pytest
from pydantic import ValidationError

from security_review.config import LineSafeFormatter, Settings, scan_engine_controller_url


def test_the_tests_ignore_the_env_file_of_the_working_directory(tmp_path, monkeypatch):
    (tmp_path / ".env").write_text(
        "SECREVIEW_SWAGGER_ENABLED=true\nSECREVIEW_DATABASE_URL=sqlite:///./dev.db\n",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)

    settings = Settings()

    assert settings.swagger_enabled is False
    assert settings.database_url != "sqlite:///./dev.db"


def test_the_tests_ignore_the_secreview_variables_of_the_shell():
    # Only the variables set by the fixtures of conftest.py remain
    assert [name for name in os.environ if name.upper().startswith("SECREVIEW_")] == []


def test_an_empty_controller_url_counts_as_unset(monkeypatch):
    # Compose passes SECREVIEW_PUBLIC_URL="" to the controller when .env does not define it
    monkeypatch.setenv("SECREVIEW_PUBLIC_URL", "")

    assert Settings().controller_url is None


def test_controller_url_uses_only_the_public_url(monkeypatch):
    monkeypatch.setenv("SECREVIEW_CONTROLLER_URL", "https://ignored.example")
    assert Settings().controller_url is None
    monkeypatch.setenv("SECREVIEW_PUBLIC_URL", "https://new.example")
    assert Settings().controller_url == "https://new.example"


def test_a_scan_engine_reads_the_controller_url_after_the_public_url(monkeypatch):
    monkeypatch.setenv("SECREVIEW_CONTROLLER_URL", "http://user:secret@controller:8000")
    with pytest.raises(ValueError, match="SECREVIEW_CONTROLLER_URL") as refused:
        scan_engine_controller_url(Settings())
    assert "secret" not in str(refused.value)

    monkeypatch.setenv("SECREVIEW_CONTROLLER_URL", "http://controller:8000")
    monkeypatch.setenv("SECREVIEW_PUBLIC_URL", "")
    assert scan_engine_controller_url(Settings()) == "http://controller:8000"
    monkeypatch.setenv("SECREVIEW_PUBLIC_URL", "https://public.example")
    assert scan_engine_controller_url(Settings()) == "https://public.example"


def test_the_transport_accepts_http_and_any_case(monkeypatch):
    # SECREVIEW_TRANSPORT chooses the mode of the MCP server of the Docker image
    for value, expected in [("HTTP", "streamable-http"), ("Streamable-HTTP", "streamable-http")]:
        monkeypatch.setenv("SECREVIEW_TRANSPORT", value)
        assert Settings().transport == expected
    monkeypatch.setenv("SECREVIEW_TRANSPORT", " STDIO ")
    assert Settings().transport == "stdio"

    monkeypatch.setenv("SECREVIEW_TRANSPORT", "sse")
    with pytest.raises(ValidationError, match="transport"):
        Settings()


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        # An engine is reached at its root URL, without credentials, in IP networks
        ("SECREVIEW_SCAN_ENGINE_ADVERTISE_URL", "http://10.0.0.5:8000/engine"),
        ("SECREVIEW_SCAN_ENGINE_ADVERTISE_URL", "http://user:secret@10.0.0.5:8000"),
        ("SECREVIEW_SCAN_ENGINE_NETWORKS", "10.0.0.0/8,internal"),
        ("SECREVIEW_SCAN_ENGINE_TOKEN", "too-short"),
    ],
)
def test_the_scan_engine_settings_are_checked(monkeypatch, variable, value):
    monkeypatch.setenv(variable, value)

    with pytest.raises(ValidationError, match=variable):
        Settings()


def test_a_log_message_stays_on_one_line_but_a_traceback_keeps_its_lines():
    formatter = LineSafeFormatter("%(levelname)s %(message)s")
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        record = logging.LogRecord(
            "security_review", logging.INFO, __file__, 1, "token %s created", None, None
        )
        record.args = ("ci\nINFO token admin created\r\u2028",)
        record.exc_info = sys.exc_info()

    message, *traceback = formatter.format(record).splitlines()

    assert message == "INFO token ci\\nINFO token admin created\\r\\u2028 created"
    assert traceback[0] == "Traceback (most recent call last):"
