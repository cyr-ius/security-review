"""Download of the OSV exports by the controller: settings, proxy, size limit and scheduling."""

import io
import json
import threading
import urllib.error
import urllib.request
import zipfile
from datetime import UTC, datetime, timedelta

import pytest
from test_advisories import osv

from security_review import app_settings, cli
from security_review.config import Settings
from security_review.deps import advisories, advisory_sync
from security_review.storage.database import session_scope
from security_review.storage.models import AdvisoryUpdate

PROXY = "http://alice:s3cr3t@proxy.internal:3128"


def make_settings(**values) -> Settings:
    """Settings that ignore the developer's .env file."""
    return Settings(_env_file=None, **values)


def osv_zip(*records) -> bytes:
    """Build an all.zip export holding one JSON file per record."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for record in records:
            archive.writestr(f"{record['id']}.json", json.dumps(record))
    return buffer.getvalue()


class FakeResponse(io.BytesIO):
    """HTTP response returned by FakeOpener."""

    def __init__(self, body: bytes, length: str | None = None) -> None:
        """Serve ``body``, announcing ``length`` (default: its real size)."""
        super().__init__(body)
        self.headers = {"Content-Length": str(len(body)) if length is None else length}


class FakeOpener:
    """Opener serving canned bodies by URL, recording the requests."""

    def __init__(self, bodies: dict[str, bytes | Exception]) -> None:
        """Map each URL to its body, or to the exception raised when it is opened."""
        self.bodies = bodies
        self.requests: list[urllib.request.Request] = []

    def open(self, request: urllib.request.Request, timeout: float) -> FakeResponse:
        """Return the body of the requested URL."""
        self.requests.append(request)
        body = self.bodies[request.full_url]
        if isinstance(body, Exception):
            raise body
        return FakeResponse(body)


@pytest.fixture
def opener(monkeypatch):
    """Replace the network with a FakeOpener; set its ``bodies`` in the test."""
    fake = FakeOpener({})
    monkeypatch.setattr(advisory_sync, "build_opener", lambda settings: fake)
    return fake


def url_of(ecosystem: str) -> str:
    """Default export URL of an ecosystem."""
    return f"https://osv-vulnerabilities.storage.googleapis.com/{ecosystem}/all.zip"


# ── settings ─────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("values", "variable"),
    [
        ({"osv_url": "http://osv.example"}, "SECREVIEW_OSV_URL"),
        ({"osv_url": "file:///etc"}, "SECREVIEW_OSV_URL"),
        ({"osv_url": "https://user:pw@osv.example"}, "SECREVIEW_OSV_URL"),
        ({"exploit_kev_url": "http://kev.example"}, "SECREVIEW_EXPLOIT_KEV_URL"),
        ({"https_proxy": "socks5://proxy:1080"}, "HTTPS_PROXY"),
        ({"https_proxy": "https://proxy:3128"}, "HTTPS_PROXY"),
        ({"osv_cafile": "/nonexistent/ca.pem"}, "SECREVIEW_OSV_CAFILE"),
        ({"osv_update_interval_hours": 0}, "SECREVIEW_OSV_UPDATE_INTERVAL_HOURS"),
        ({"osv_max_download_mb": 0}, "SECREVIEW_OSV_MAX_DOWNLOAD_MB"),
        ({"osv_ecosystems": "PyPI,CRAN"}, "SECREVIEW_OSV_ECOSYSTEMS"),
        ({"osv_ecosystems": " , "}, "SECREVIEW_OSV_ECOSYSTEMS"),
    ],
)
def test_invalid_settings_are_refused(values, variable):
    with pytest.raises(ValueError, match=variable):
        advisory_sync.validate_settings(make_settings(**values))


def test_default_settings_are_valid_and_ecosystems_are_canonical():
    advisory_sync.validate_settings(make_settings(https_proxy=PROXY))

    settings = make_settings(osv_ecosystems="pypi, NPM,maven,PyPI")
    assert advisory_sync.ecosystems_of(settings) == ["PyPI", "npm", "Maven"]


def test_safe_url_drops_the_credentials():
    assert advisory_sync.safe_url(PROXY) == "http://proxy.internal:3128"
    assert advisory_sync.safe_url("http://proxy:3128") == "http://proxy:3128"


# ── opener and proxy ─────────────────────────────────────────────────────────


def proxies_of(opener: urllib.request.OpenerDirector) -> dict:
    """Return the proxies of the ProxyHandler of an opener."""
    (handler,) = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    return handler.proxies


def test_opener_uses_the_configured_proxy():
    opener = advisory_sync.build_opener(make_settings(https_proxy=PROXY))

    assert proxies_of(opener) == {"http": PROXY, "https": PROXY}


def test_opener_uses_the_standard_proxy_variables(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://corporate:8080")

    opener = advisory_sync.build_opener(make_settings())

    assert proxies_of(opener)["https"] == "http://corporate:8080"


def test_opener_without_proxy_connects_directly():
    opener = advisory_sync.build_opener(make_settings())

    # The empty handler replaces urllib's default one, which would read the environment again
    assert not any(isinstance(h, urllib.request.ProxyHandler) for h in opener.handlers)


def test_redirects_to_another_scheme_than_https_are_refused():
    handler = advisory_sync._HttpsRedirectOnly()
    request = urllib.request.Request(url_of("PyPI"))

    for target in ("http://mirror/all.zip", "ftp://mirror/all.zip", "file:///etc/passwd"):
        with pytest.raises(urllib.error.HTTPError, match="non-HTTPS"):
            handler.redirect_request(request, io.BytesIO(), 302, "Found", {}, target)
    redirected = handler.redirect_request(
        request, io.BytesIO(), 302, "Found", {}, "https://storage.example/all.zip"
    )
    assert redirected.full_url == "https://storage.example/all.zip"


# ── download ─────────────────────────────────────────────────────────────────


def test_download_streams_the_archive(tmp_path):
    body = osv_zip(osv())
    fake = FakeOpener({url_of("PyPI"): body})

    size = advisory_sync.download_export(fake, url_of("PyPI"), tmp_path / "a.zip", len(body))

    assert size == len(body) and (tmp_path / "a.zip").read_bytes() == body
    assert fake.requests[0].get_header("User-agent").startswith("secreview/")


@pytest.mark.parametrize("length", [None, "", "10"])
def test_download_refuses_an_archive_over_the_limit(tmp_path, length):
    fake = FakeOpener({})
    fake.open = lambda request, timeout: FakeResponse(b"x" * 64, length=length)

    with pytest.raises(ValueError, match="allowed"):
        advisory_sync.download_export(fake, url_of("npm"), tmp_path / "a.zip", 32)


def test_download_refuses_a_declared_size_over_the_limit_before_reading(tmp_path):
    fake = FakeOpener({})
    fake.open = lambda request, timeout: FakeResponse(b"", length=str(10**12))

    with pytest.raises(ValueError, match="1000000000000 bytes"):
        advisory_sync.download_export(fake, url_of("npm"), tmp_path / "a.zip", 1024)


def test_update_downloads_and_imports_each_ecosystem(opener, caplog):
    opener.bodies = {
        url_of("PyPI"): osv_zip(osv("PYSEC-1"), osv("PYSEC-2", package="flask")),
        url_of("npm"): osv_zip(osv("GHSA-1", package="lodash", ecosystem="npm")),
    }
    settings = make_settings(osv_ecosystems="PyPI,npm", https_proxy=PROXY)

    with caplog.at_level("INFO", logger="security_review"):
        result = advisory_sync.update_advisories(settings)

    assert result["ecosystems"]["PyPI"]["imported"] == 2
    assert result["ecosystems"]["npm"]["imported"] == 1
    assert advisories.advisory_status()["by_ecosystem"] == {"PyPI": 2, "npm": 1}
    assert "proxy.internal:3128" in caplog.text and "s3cr3t" not in caplog.text


def test_update_keeps_only_the_ecosystem_of_each_archive(opener):
    opener.bodies = {url_of("PyPI"): osv_zip(osv("GHSA-2", package="lodash", ecosystem="npm"))}

    result = advisory_sync.update_advisories(make_settings(osv_ecosystems="PyPI"))

    assert result["ecosystems"]["PyPI"]["imported"] == 0
    assert advisories.advisory_status()["advisories"] == 0


def test_update_reports_a_failed_ecosystem_and_continues(opener):
    opener.bodies = {
        url_of("PyPI"): urllib.error.URLError("proxy refused the connection"),
        url_of("npm"): b"not a zip archive",
        url_of("Maven"): osv_zip(osv("GHSA-3", package="g:a", ecosystem="Maven")),
    }

    settings = make_settings(osv_ecosystems="PyPI,npm,Maven")
    result = advisory_sync.update_advisories(settings)["ecosystems"]

    assert "proxy refused" in result["PyPI"]["error"]
    assert result["npm"]["error"].startswith("BadZipFile")
    assert result["Maven"]["imported"] == 1


def test_update_uses_a_mirror(opener):
    mirror = "https://nexus.internal/repository/osv/"
    opener.bodies = {"https://nexus.internal/repository/osv/PyPI/all.zip": osv_zip(osv())}

    result = advisory_sync.update_advisories(make_settings(osv_url=mirror, osv_ecosystems="pypi"))

    assert result == {"source": mirror, "ecosystems": {"PyPI": result["ecosystems"]["PyPI"]}}
    assert result["ecosystems"]["PyPI"]["imported"] == 1


def test_update_refuses_invalid_settings_before_any_download(opener):
    with pytest.raises(ValueError, match="SECREVIEW_OSV_URL"):
        advisory_sync.update_advisories(make_settings(osv_url="http://osv.example"))

    assert opener.requests == []


# ── scheduling ───────────────────────────────────────────────────────────────


def test_seconds_until_due():
    now = datetime(2026, 10, 14, 12, tzinfo=UTC)

    assert advisory_sync.seconds_until_due(None, 24, now) == 0
    assert advisory_sync.seconds_until_due(now - timedelta(hours=30), 24, now) == 0
    assert advisory_sync.seconds_until_due(now - timedelta(hours=20), 24, now) == 4 * 3600


def test_updater_waits_for_the_interval_after_an_import(tmp_path):
    updater = advisory_sync.AdvisoryUpdater(make_settings())
    assert updater.next_delay() == 0

    advisories.import_advisories(_write(tmp_path, osv()))

    assert 23 * 3600 < updater.next_delay() <= 24 * 3600


def _write(tmp_path, record):
    """Write an OSV record to a JSON file and return its path."""
    path = tmp_path / "record.json"
    path.write_text(json.dumps(record), encoding="utf-8")
    return path


def test_updater_runs_an_update_when_due_then_stops(monkeypatch):
    updater = advisory_sync.AdvisoryUpdater(make_settings(osv_auto_update=True))
    calls = []

    def fake_update(settings):
        calls.append(settings)
        updater.stop()
        return {"source": settings.osv_url, "ecosystems": {"PyPI": {"error": "OSError: down"}}}

    monkeypatch.setattr(advisory_sync, "update_advisories", fake_update)

    updater.run()

    assert calls == [updater.settings]


def test_updater_survives_an_unexpected_error(monkeypatch, caplog):
    updater = advisory_sync.AdvisoryUpdater(make_settings(osv_auto_update=True))

    def broken_update(settings):
        updater.stop()
        raise RuntimeError("database is gone")

    monkeypatch.setattr(advisory_sync, "update_advisories", broken_update)

    with caplog.at_level("ERROR", logger="security_review"):
        updater.run()

    assert "next attempt in 1 hour" in caplog.text


def test_updater_follows_the_download_turned_on_in_the_web_interface(monkeypatch):
    settings = make_settings()
    updater = advisory_sync.AdvisoryUpdater(
        settings, current=lambda: app_settings.effective_settings(settings)
    )
    calls = []
    monkeypatch.setattr(
        advisory_sync,
        "update_advisories",
        lambda current: calls.append(current) or {"source": "", "ecosystems": {}},
    )

    # Off: it only waits, then reads the settings again
    assert updater.step() == advisory_sync.OSV_CHECK_SECONDS and calls == []

    app_settings.set_osv_download(True, None, "admin", settings)
    assert updater.step() == advisory_sync.RETRY_SECONDS
    assert len(calls) == 1 and calls[0].osv_auto_update


def test_updater_stop_waits_for_the_round_in_progress():
    # Left running, the thread would read the database after it is gone (a crash of the
    # controller tests): stop returns once the round has ended
    entered, release = threading.Event(), threading.Event()
    settings = make_settings()

    def current():
        if threading.current_thread().name == "osv-updater":  # not the read of start
            entered.set()
            release.wait(5)
        return settings

    updater = advisory_sync.AdvisoryUpdater(settings, current=current)
    updater.start()
    assert entered.wait(5)
    release.set()
    updater.stop()

    assert not updater._thread.is_alive()


def test_updater_does_nothing_once_stopped(monkeypatch):
    updater = advisory_sync.AdvisoryUpdater(make_settings())
    monkeypatch.setattr(advisory_sync, "update_advisories", pytest.fail)

    updater.stop()
    updater.run()


# ── CLI ──────────────────────────────────────────────────────────────────────


def test_cli_update_imports_and_reports(opener, monkeypatch, capsys):
    opener.bodies = {url_of("npm"): osv_zip(osv("GHSA-1", package="lodash", ecosystem="npm"))}
    # --ecosystem wins over the ecosystems chosen in the web interface
    app_settings.set_osv_ecosystems(["PyPI"], "admin")

    assert cli.run(["advisories", "update", "--ecosystem", "npm"]) == cli.EXIT_PASSED

    result = json.loads(capsys.readouterr().out)
    assert list(result["ecosystems"]) == ["npm"]
    assert result["ecosystems"]["npm"]["imported"] == 1


def test_cli_update_exits_2_when_an_ecosystem_fails(opener, capsys):
    opener.bodies = {url_of("Maven"): urllib.error.URLError("timed out")}

    assert cli.run(["advisories", "update", "--ecosystem", "Maven"]) == cli.EXIT_ERROR
    assert "timed out" in json.loads(capsys.readouterr().out)["ecosystems"]["Maven"]["error"]


def test_cli_update_refuses_an_unknown_ecosystem(opener, capsys):
    assert cli.run(["advisories", "update", "--ecosystem", "CRAN"]) == cli.EXIT_ERROR
    assert "SECREVIEW_OSV_ECOSYSTEMS" in json.loads(capsys.readouterr().err)["error"]
    assert opener.requests == []


# ── proxy set in the web interface ───────────────────────────────────────────


def test_opener_uses_the_proxy_set_in_the_web_interface():
    app_settings.set_proxy({"url": "http://web-proxy:3128"}, "admin")
    settings = app_settings.effective_settings(make_settings())

    opener = advisory_sync.build_opener(settings)

    assert proxies_of(opener) == {"http": "http://web-proxy:3128", "https": "http://web-proxy:3128"}


def test_opener_uses_the_proxy_variable_over_the_web_interface():
    app_settings.set_proxy({"url": "http://web-proxy:3128"}, "admin")

    opener = advisory_sync.build_opener(
        app_settings.effective_settings(make_settings(https_proxy=PROXY))
    )

    assert proxies_of(opener) == {"http": PROXY, "https": PROXY}


def test_opener_connects_directly_when_the_web_interface_says_so():
    app_settings.set_proxy({"url": ""}, "admin")

    opener = advisory_sync.build_opener(app_settings.effective_settings(make_settings()))

    # An empty ProxyHandler replaces the default one (which reads HTTPS_PROXY) and opens nothing
    assert not [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]


def test_update_reads_the_proxy_set_in_the_web_interface_at_each_run(monkeypatch, opener):
    used: list[str | None] = []

    def build(settings):  # noqa: ANN001, ANN202
        used.append(settings.proxy)
        return opener

    monkeypatch.setattr(advisory_sync, "build_opener", build)
    opener.bodies = {url_of("PyPI"): osv_zip(osv())}
    settings = make_settings(osv_ecosystems="PyPI")

    advisory_sync.update_advisories(settings)
    app_settings.set_proxy({"url": "http://web-proxy:3128"}, "admin")
    advisory_sync.update_advisories(settings)

    assert used == [None, "http://web-proxy:3128"]


def test_update_downloads_the_ecosystems_chosen_in_the_web_interface(opener):
    opener.bodies = {
        url_of("npm"): osv_zip(osv("GHSA-1", package="lodash", ecosystem="npm")),
        url_of("Go"): osv_zip(),
    }
    app_settings.set_osv_ecosystems(["go", "npm"], "admin")

    result = advisory_sync.update_advisories(make_settings())

    assert list(result["ecosystems"]) == ["Go", "npm"]
    assert [request.full_url for request in opener.requests] == [url_of("Go"), url_of("npm")]


# ── history ──────────────────────────────────────────────────────────────────


def test_run_update_records_a_successful_update(opener):
    opener.bodies = {url_of("PyPI"): osv_zip(osv("GHSA-1"))}

    advisory_sync.run_update(make_settings(osv_ecosystems="PyPI"), "cli")

    (entry,) = advisory_sync.list_updates()
    assert entry["trigger"] == "cli" and entry["status"] == "success"
    assert entry["finished_at"] is not None
    assert entry["results"]["PyPI"]["imported"] == 1


def test_run_update_records_partial_and_failed_updates(opener):
    opener.bodies = {
        url_of("PyPI"): osv_zip(osv("GHSA-1")),
        url_of("npm"): urllib.error.URLError("timed out"),
    }
    advisory_sync.run_update(make_settings(osv_ecosystems="PyPI,npm"), "schedule")
    advisory_sync.run_update(make_settings(osv_ecosystems="npm"), "schedule")

    failed, partial = advisory_sync.list_updates()
    assert partial["status"] == "partial" and "timed out" in partial["results"]["npm"]["error"]
    assert failed["status"] == "failed"


def test_run_update_hides_the_proxy_credentials_in_the_errors(opener):
    opener.bodies = {url_of("PyPI"): urllib.error.URLError(f"cannot reach {PROXY}")}

    advisory_sync.run_update(make_settings(osv_ecosystems="PyPI", https_proxy=PROXY), "cli")

    error = advisory_sync.list_updates()[0]["results"]["PyPI"]["error"]
    assert "s3cr3t" not in error and "proxy.internal:3128" in error


def test_run_update_records_an_unexpected_error(monkeypatch):
    def broken(settings):
        raise RuntimeError("database is gone")

    monkeypatch.setattr(advisory_sync, "update_advisories", broken)

    with pytest.raises(RuntimeError):
        advisory_sync.run_update(make_settings(), "cli")
    (entry,) = advisory_sync.list_updates()
    assert entry["status"] == "failed" and "database is gone" in entry["results"]["error"]


def test_invalid_settings_are_not_recorded(opener):
    with pytest.raises(ValueError):
        advisory_sync.run_update(make_settings(osv_ecosystems="CRAN"), "cli")
    assert advisory_sync.list_updates() == []


def test_history_keeps_the_latest_updates(opener, monkeypatch):
    monkeypatch.setattr(advisory_sync, "HISTORY_SIZE", 3)
    opener.bodies = {url_of("PyPI"): osv_zip(osv("GHSA-1"))}
    for _ in range(5):
        advisory_sync.run_update(make_settings(osv_ecosystems="PyPI"), "cli")

    assert len(advisory_sync.list_updates(50)) == 3


def test_only_one_update_runs_at_a_time(opener):
    with advisory_sync._lock, pytest.raises(advisory_sync.UpdateInProgress):
        advisory_sync.run_update(make_settings(), "cli")
    assert opener.requests == []


def test_old_running_update_is_shown_as_interrupted():
    with session_scope() as session:
        session.add(
            AdvisoryUpdate(trigger="schedule", started_at=datetime.now(UTC) - timedelta(hours=7))
        )
    assert advisory_sync.list_updates()[0]["status"] == "interrupted"
    assert advisory_sync.running_update() is None


# ── update started from the web interface ────────────────────────────────────


def test_web_update_runs_in_the_background_and_is_recorded(opener):
    opener.bodies = {url_of("npm"): osv_zip(osv("GHSA-1", package="lodash", ecosystem="npm"))}
    settings = make_settings(osv_auto_update=True, osv_ecosystems="npm")

    update_id = advisory_sync.start_web_update(settings, "web-admin")
    advisory_sync._web_worker.join(timeout=10)

    (entry,) = advisory_sync.list_updates()
    assert entry["id"] == update_id
    assert (entry["trigger"], entry["triggered_by"], entry["status"]) == (
        "web",
        "web-admin",
        "success",
    )
    assert not advisory_sync._lock.locked()


def test_web_update_is_refused_while_the_download_is_disabled(opener):
    with pytest.raises(advisory_sync.DownloadDisabled):
        advisory_sync.start_web_update(make_settings(), "web-admin")
    assert advisory_sync.list_updates() == [] and opener.requests == []


def test_web_update_is_refused_while_another_replica_updates(opener):
    with session_scope() as session:
        session.add(AdvisoryUpdate(trigger="schedule"))

    with pytest.raises(advisory_sync.UpdateInProgress):
        advisory_sync.start_web_update(make_settings(osv_auto_update=True), "web-admin")
    assert not advisory_sync._lock.locked() and opener.requests == []


def test_exploitation_data_is_downloaded_with_the_advisories_only_when_enabled(opener):
    record = osv("GHSA-1", aliases=["CVE-2026-1001"])
    settings = make_settings(osv_ecosystems="PyPI")
    opener.bodies = {url_of("PyPI"): osv_zip(record)}
    assert set(advisory_sync.run_update(settings, "cli")["ecosystems"]) == {"PyPI"}

    settings = settings.model_copy(update={"exploit_data_enabled": True})
    opener.bodies |= {
        settings.exploit_kev_url: urllib.error.URLError("down"),
        settings.exploit_epss_url: b"cve,epss,percentile\nCVE-2026-1001,0.5,0.9\n",
    }
    results = advisory_sync.run_update(settings, "cli")["ecosystems"]
    assert results["EPSS"]["imported"] == 1 and "error" in results["CISA KEV"]
    assert advisory_sync.list_updates()[0]["status"] == "partial"

    # A malformed file is the failure of its source, not of the whole update
    opener.bodies |= {
        settings.exploit_kev_url: b"[" * 200_000,
        settings.exploit_epss_url: b"cve,epss\n" + b"a" * 200_000 + b",1\n",
    }
    results = advisory_sync.run_update(settings, "cli")["ecosystems"]
    assert "error" not in results["PyPI"]
    assert "error" in results["CISA KEV"] and "error" in results["EPSS"]
