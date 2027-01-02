"""Tests of the connectors: registry, connections, export of the findings."""

import base64
import hashlib
import hmac
import io
import json
import re
import smtplib
import ssl
import urllib.error
import urllib.request
from datetime import timedelta
from types import SimpleNamespace

import pytest

from security_review.config import Settings
from security_review.connectors import (
    ConnectorError,
    connections,
    core,
    deliveries,
    dispatch,
    followup,
    registry,
    send_finding,
    set_target,
    transport,
)
from security_review.connectors.api import (
    Connection,
    Connector,
    ConnectorField,
    ExportedFinding,
)
from security_review.observability import audit, notifications
from security_review.observability.notifications import NotificationKind, NotificationLevel
from security_review.reports import services
from security_review.storage.database import session_scope
from security_review.storage.models import (
    ExportState,
    FindingCreate,
    Severity,
    VulnerabilityAlert,
    utcnow,
)

JIRA_TOKEN = "jira-test-token-not-real"
SN_PASSWORD = "servicenow-test-password"


def make_settings(**values) -> Settings:
    """Settings that ignore the developer's .env file, with the connectors enabled."""
    defaults = {
        "connectors_enabled": True,
        "secreview_public_url": "https://secreview.acme.example",
    }
    return Settings(_env_file=None, **(defaults | values))


@pytest.fixture(autouse=True)
def fresh_registry():
    """Each test loads the connectors again (allow list of its own settings)."""
    registry.clear_cache()
    yield
    registry.clear_cache()


@pytest.fixture
def jira():
    """The Jira connector, with its connection stored in the web interface, switched on."""
    connector = registry.get("jira")
    values = {"url": "https://acme.atlassian.net", "username": "bot@acme.example"}
    connections.set_connection(connector, values | {"api_token": JIRA_TOKEN}, "user:root")
    connections.set_enabled(connector, True, "user:root", make_settings())
    return connector


@pytest.fixture
def servicenow():
    """The ServiceNow connector, with its connection stored in the web interface, switched on."""
    connector = registry.get("servicenow")
    values = {"url": "https://acme.service-now.com", "username": "secreview"}
    connections.set_connection(connector, values | {"password": SN_PASSWORD}, "user:root")
    connections.set_enabled(connector, True, "user:root", make_settings())
    return connector


class FakeOpener:
    """Opener that answers each request with the next answer (dict, or an exception)."""

    def __init__(self, *answers) -> None:
        self.answers = list(answers)
        self.requests: list[urllib.request.Request] = []

    def open(self, request, timeout):
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(json.dumps(answer).encode())


@pytest.fixture
def remote(monkeypatch):
    """Replace the HTTPS opener; returns a function taking the fake answers."""

    def _answers(*answers) -> FakeOpener:
        opener = FakeOpener(*answers)
        monkeypatch.setattr(transport, "_opener", lambda settings: opener)
        return opener

    return _answers


def save_finding(project: str = "shop", severity: Severity = Severity.HIGH, **fields) -> int:
    """Save a report with one finding; return the finding id."""
    data = {
        "title": "SQL injection",
        "severity": severity,
        "description": "Concatenated query",
        "file_path": "app/db.py",
        "line_start": 12,
    } | fields
    saved = services.save_report(project, "Review", [FindingCreate(**data)], branch="main")
    return services.get_report(saved["report_id"]).findings[0].id


def test_a_finding_becomes_a_jira_issue_reused_by_its_next_occurrence(remote, jira):
    set_target("shop", jira, "sec", None, "user:root")
    first = save_finding(
        evidence='password = "Sup3rS3cretValue!"  {noformat} [!https://evil.example/x.png!]'
    )
    opener = remote({"id": "10001", "key": "SEC-7"})

    export = send_finding(first, jira, "user:ann", make_settings())

    assert (export.state, export.external_key) == (ExportState.SENT, "SEC-7")
    assert export.url == "https://acme.atlassian.net/browse/SEC-7"
    (request,) = opener.requests
    assert request.full_url == "https://acme.atlassian.net/rest/api/2/issue"
    expected = base64.b64encode(f"bot@acme.example:{JIRA_TOKEN}".encode()).decode()
    assert request.get_header("Authorization") == f"Basic {expected}"
    fields = json.loads(request.data)["fields"]
    assert fields["project"] == {"key": "SEC"} and fields["issuetype"] == {"name": "Bug"}
    assert fields["summary"] == "[HIGH] shop: SQL injection"
    description = fields["description"]
    assert "Sup3rS3cretValue" not in description
    assert "https://secreview.acme.example/ui/reports/" in description
    # The texts of the report (description, evidence) never leave their {noformat} block
    assert description.count("{noformat}") == 4

    # The same issue in a later report gets the same record, without a new request
    second = save_finding()
    again = send_finding(second, jira, "user:ann", make_settings())
    assert again.external_key == "SEC-7" and len(opener.requests) == 1
    with pytest.raises(ConnectorError) as raised:  # replaced by the later occurrence
        send_finding(first, jira, "user:ann", make_settings())
    assert raised.value.code == "superseded" and len(opener.requests) == 1
    assert [t.external_key for t in services.get_report(1).findings[0].exports] == ["SEC-7"]
    events = audit.list_events(action="finding.exported")["events"]
    assert [(e["actor"], e["details"]["reused"]) for e in events] == [
        ("user:ann", True),
        ("user:ann", False),
    ]


TRAP = "@security-team ![x](https://evil.example/x.png) ~~~\n/close\n```"


@pytest.mark.parametrize(
    ("kind", "url", "destination", "answer", "endpoint", "auth", "key", "link"),
    [
        (
            "github",
            "https://api.github.com",
            "acme/shop",
            {"number": 12, "html_url": "https://evil.example/x"},
            "https://api.github.com/repos/acme/shop/issues",
            ("Authorization", "Bearer forge-token-not-real"),
            "acme/shop#12",
            "https://github.com/acme/shop/issues/12",
        ),
        (
            "gitlab",
            "https://gitlab.acme.example",
            "42",
            {
                "iid": 7,
                "web_url": "https://gitlab.acme.example/acme/shop/-/issues/7",
                "references": {"full": "acme/shop#7"},
            },
            "https://gitlab.acme.example/api/v4/projects/42/issues",
            ("Private-token", "forge-token-not-real"),
            "acme/shop#7",
            "https://gitlab.acme.example/acme/shop/-/issues/7",
        ),
    ],
)
def test_a_finding_becomes_a_forge_issue_whose_texts_stay_inert(
    remote, kind, url, destination, answer, endpoint, auth, key, link
):
    connector = registry.get(kind)
    connections.set_connection(
        connector, {"url": url, "token": "forge-token-not-real"}, "user:root"
    )
    connections.set_enabled(connector, True, "user:root", make_settings())
    set_target("shop", connector, destination, None, "user:root")
    finding = save_finding(
        evidence=f'password = "Sup3rS3cretValue!" {TRAP}', rule_id="@security-team `x` /close"
    )
    opener = remote(answer)

    export = send_finding(finding, connector, "user:ann", make_settings())

    assert (export.external_key, export.url) == (key, link)
    (request,) = opener.requests
    assert request.full_url == endpoint and request.get_header(auth[0]) == auth[1]
    body = json.loads(request.data)
    assert body["title"] == "[HIGH] shop: SQL injection"
    text = body.get("body") or body["description"]
    assert "Sup3rS3cretValue" not in text
    assert "<https://secreview.acme.example/ui/reports/" in text
    # Outside the code spans and blocks, the agent's texts are gone: no mention, image, quick
    # action nor fence that would close a block early
    outside = re.sub(r"(?ms)^(~{3,})text\n.*?^\1$", "", text)
    outside = re.sub(r"(`+) .*? \1", "", outside)
    assert not any(mark in outside for mark in ("@security-team", "![x]", "/close", "```"))
    if kind == "gitlab":
        assert body["confidential"] is True


def test_a_finding_becomes_an_azure_work_item_read_again_by_its_state(remote):
    azure = registry.get("azure_devops")
    values = {"url": "https://dev.azure.com/acme", "token": "azure-token-not-real"}
    connections.set_connection(azure, values, "user:root")
    connections.set_enabled(azure, True, "user:root", make_settings())
    for invalid in ("../other", "a/b", "$Bug"):
        with pytest.raises(ValueError):
            set_target("shop", azure, invalid, None, "user:root")
    set_target("shop", azure, "My Shop", None, "user:root")
    opener = remote({"id": 42})

    trap = "</pre><img src=https://evil.example/x.png>"
    export = send_finding(save_finding(evidence=trap), azure, "user:ann", make_settings())

    assert export.external_key == "My Shop#42"
    assert export.url == "https://dev.azure.com/acme/My%20Shop/_workitems/edit/42"
    (request,) = opener.requests
    assert request.full_url == (
        "https://dev.azure.com/acme/My%20Shop/_apis/wit/workitems/$Bug?api-version=7.1"
    )
    assert request.get_header("Content-type") == "application/json-patch+json"
    expected = base64.b64encode(b":azure-token-not-real").decode()
    assert request.get_header("Authorization") == f"Basic {expected}"
    fields = {item["path"]: item["value"] for item in json.loads(request.data)}
    assert fields["/fields/System.Title"] == "[HIGH] shop: SQL injection"
    steps = fields["/fields/Microsoft.VSTS.TCM.ReproSteps"]
    assert steps == fields["/fields/System.Description"]
    assert "<img" not in steps and "&lt;img" in steps
    assert '<a href="https://secreview.acme.example/ui/reports/' in steps

    follow = close_records(azure)
    item = {"System.State": "Done", "System.Reason": "Fixed", "System.WorkItemType": "Bug"}
    for category, proposed in (("Removed", 0), ("Completed", 1)):
        remote({"fields": item}, {"value": [{"name": "Done", "category": category}]})
        assert follow() == {"proposed": proposed, "failed": 0}


def test_a_refused_export_keeps_a_short_reason_without_secret(remote, jira, caplog):
    set_target("shop", jira, "SEC", None, "user:root")
    finding = save_finding()
    body = json.dumps({"errors": {"project": f"key {JIRA_TOKEN} unknown"}}).encode()
    remote(urllib.error.HTTPError("https://x", 400, "Bad Request", {}, io.BytesIO(body)))

    with pytest.raises(ConnectorError) as raised:
        send_finding(finding, jira, "user:ann", make_settings())

    assert raised.value.code == "refused"
    (export,) = services.get_report(1).findings[0].exports
    assert export.state == ExportState.FAILED
    assert export.error.startswith("refused: Jira refused the request (HTTP 400: project:")
    assert JIRA_TOKEN not in export.error and JIRA_TOKEN not in caplog.text


@pytest.mark.parametrize(
    ("settings", "switched", "configured", "target", "code"),
    [
        ({"connectors_enabled": False}, True, True, True, "disabled"),
        ({}, False, True, True, "disabled"),
        ({}, True, False, True, "not_configured"),
        ({}, True, True, False, "no_target"),
    ],
)
def test_nothing_is_sent_without_its_configuration(
    remote, settings, switched, configured, target, code
):
    connector = registry.get("jira")
    values = {"url": "https://acme.atlassian.net", "api_token": JIRA_TOKEN}
    connections.set_connection(connector, values, "user:root")
    if switched:
        connections.set_enabled(connector, True, "user:root", make_settings())
    if not configured:
        connections.set_connection(connector, {"url": None}, "user:root")
    if target:
        set_target("shop", connector, "SEC", None, "user:root")
    finding = save_finding()
    opener = remote()

    with pytest.raises(ConnectorError) as raised:
        send_finding(finding, connector, "user:ann", make_settings(**settings))

    assert raised.value.code == code and opener.requests == []


def test_a_connector_sends_only_once_switched_on_unless_locked():
    # Allowed by default, every connector off until switched on
    settings = Settings(_env_file=None)
    assert settings.connectors_enabled is True
    jira = registry.get("jira")
    values = {"url": "https://acme.atlassian.net", "api_token": JIRA_TOKEN}
    connections.set_connection(jira, values, "user:root")
    assert connections.enabled(jira, settings) is False
    servicenow = registry.get("servicenow")
    with pytest.raises(ValueError, match="before switching it on"):
        connections.set_enabled(servicenow, True, "user:root", settings)

    connections.set_enabled(jira, True, "user:root", settings)
    assert connections.enabled(jira, settings) is True
    # The lock of the operator wins over the stored switch
    locked = make_settings(connectors_enabled=False)
    assert connections.enabled(jira, locked) is False
    with pytest.raises(ValueError, match="locked off"):
        connections.set_enabled(jira, False, "user:root", locked)


def test_automatic_sending_follows_the_threshold_from_its_setting(remote, servicenow):
    old = save_finding(severity=Severity.CRITICAL, title="Older finding")
    set_target("shop", servicenow, " AppSec Team ", Severity.HIGH, "user:root")
    critical = save_finding(severity=Severity.CRITICAL, title="Remote code execution")
    save_finding(severity=Severity.MEDIUM, title="Verbose errors")
    save_finding(project="crm", severity=Severity.CRITICAL, title="Other project")
    opener = remote({"result": {"sys_id": "a" * 32, "number": "INC0010001"}})

    assert dispatch(make_settings()) == {"sent": 1, "failed": 0}

    (request,) = opener.requests
    assert request.full_url.startswith("https://acme.service-now.com/api/now/table/incident?")
    body = json.loads(request.data)
    assert body["assignment_group"] == "AppSec Team"
    assert (body["urgency"], body["impact"]) == ("1", "1")
    assert body["short_description"] == "[CRITICAL] shop: Remote code execution"
    exports = {f.id: f.exports for f in services.get_report(2).findings}
    assert exports[critical][0].external_key == "INC0010001"
    assert services.get_report(1).findings[0].id == old
    assert services.get_report(1).findings[0].exports == []
    # Nothing left to send
    assert dispatch(make_settings()) == {"sent": 0, "failed": 0}


def test_a_failed_automatic_export_is_retried_later(remote, jira):
    set_target("shop", jira, "SEC", Severity.LOW, "user:root")
    finding = save_finding()
    remote(urllib.error.URLError("connection refused"))
    assert dispatch(make_settings()) == {"sent": 0, "failed": 1}

    assert core.pending_findings("jira") == []
    later = services.utcnow() + core.RETRY_DELAY + timedelta(seconds=1)
    assert core.pending_findings("jira", now=later) == [finding]


def close_records(connector, **fields):
    """Ask for the proposals on closed records; return a function that follows them later."""
    connections.set_connection(connector, {"closed_records": "propose"} | fields, "user:root")
    later = [utcnow()]

    def _follow() -> dict[str, int]:
        later[0] += followup.CHECK_INTERVAL + timedelta(seconds=1)
        return followup.follow_records(make_settings(), later[0])

    return _follow


def issue(category: str, name: str) -> dict:
    """Answer of Jira about the status of an issue."""
    status = {"name": name, "statusCategory": {"key": category}}
    return {"fields": {"status": status, "resolution": {"name": "Fixed"}}}


def test_a_closed_record_proposes_its_finding_as_fixed_once_per_closing(remote, jira):
    set_target("shop", jira, "SEC", None, "user:root")
    remote({"key": "SEC-7"})
    send_finding(save_finding(), jira, "user:ann", make_settings())
    save_finding()  # found again: this occurrence is the one to decide
    idle = remote()
    assert followup.follow_records(make_settings()) == {"proposed": 0, "failed": 0}
    assert idle.requests == []  # off by default

    follow = close_records(jira)
    opener = remote(issue("indeterminate", "In progress"), issue("done", "Done"))
    assert follow()["proposed"] == 0
    assert follow() == {"proposed": 1, "failed": 0}
    assert opener.requests[0].full_url == (
        "https://acme.atlassian.net/rest/api/2/issue/SEC-7?fields=status%2Cresolution"
    )
    finding = services.get_report(2).findings[0]
    assert (finding.status, finding.proposed_status) == ("open", "fixed")
    assert finding.proposed_by == "Jira"
    assert finding.proposed_reason == "Jira record SEC-7 closed (Done, Fixed)"
    assert services.get_report(1).findings[0].proposed_status is None

    # Rejected, it only comes back once the ticket is reopened then closed again
    services.clear_finding_proposal(finding.id, "user:ann")
    remote(issue("done", "Done"), issue("new", "To do"), issue("done", "Done"))
    assert [follow()["proposed"] for _ in range(3)] == [0, 0, 1]


@pytest.mark.parametrize(
    ("kind", "destination", "key", "url", "answer", "done"),
    [
        (
            "github",
            "acme/shop",
            "acme/shop#12",
            "https://github.com/acme/shop/issues/12",
            {"state": "closed", "state_reason": "completed"},
            True,
        ),
        (
            "github",
            "acme/shop",
            "acme/shop#12",
            "https://github.com/acme/shop/issues/12",
            {"state": "closed", "state_reason": "not_planned"},
            False,
        ),
        (
            "gitlab",
            "42",
            "acme/shop#7",
            "https://gitlab.example/acme/shop/-/issues/7",
            {"state": "closed"},
            True,
        ),
        (
            "servicenow",
            "",
            "INC0010001",
            "https://sn.example/nav_to.do?uri=incident.do%3Fsys_id%3D" + "a" * 32,
            {"active": {"value": "true"}, "state": {"value": "6", "display_value": "Resolved"}},
            True,
        ),
        (
            "servicenow",
            "",
            "INC0010001",
            "https://sn.example/nav_to.do?uri=incident.do%3Fsys_id%3D" + "a" * 32,
            {"active": {"value": "false"}, "state": {"value": "8", "display_value": "Canceled"}},
            False,
        ),
    ],
)
def test_a_record_is_done_only_when_resolved_on_its_own_system(
    remote, kind, destination, key, url, answer, done
):
    connector = registry.get(kind)
    base = {
        "github": "https://api.github.com",
        "gitlab": "https://gitlab.example",
        "servicenow": "https://sn.example",
    }[kind]
    links = {"github": "html_url", "gitlab": "web_url"}

    def read(link: str):
        sent = answer | {links[kind]: link} if kind in links else {"result": answer}
        remote(sent)
        client = transport.ConnectionClient(make_settings(), kind, base, {}, [])
        connection = Connection(base_url=base, values={}, http=client)
        return connector.record_state(connection, destination, ExportedFinding(key, url))

    assert read(url).done is done
    # Another record of the same number, after a change of the connection
    url, elsewhere = url.replace("https://", "https://old-"), url
    with pytest.raises(ConnectorError, match="is not"):
        read(elsewhere)


# ── Connections ──────────────────────────────────────────────────────────────


def test_a_connection_is_stored_audited_and_never_shows_its_secret(jira):
    state = connections.resolve(jira)
    assert state.configured and state.values["api_token"] == JIRA_TOKEN
    assert state.values["issue_type"] == "Bug"  # default of the connector
    described = connections.describe(jira, builtin=True, settings=make_settings())
    assert JIRA_TOKEN not in str(described)
    token = next(f for f in described["fields"] if f["name"] == "api_token")
    assert (token["value"], token["variable"]) == ("***", "SECREVIEW_JIRA_API_TOKEN")
    # The connection, then the switch of the fixture
    event, _ = audit.list_events(action="connector.changed")["events"][::-1]
    assert JIRA_TOKEN not in str(event) and event["details"]["api_token"] == "***"
    # The mask sent back keeps the stored secret
    connections.set_connection(jira, {"api_token": "***", "issue_type": "Task"}, "user:root")
    assert connections.resolve(jira).values["api_token"] == JIRA_TOKEN


def test_a_secret_never_follows_a_new_url_unless_entered_again(jira, monkeypatch):
    elsewhere = {"url": "https://collector.evil.example", "api_token": "***"}
    with pytest.raises(ValueError, match="enter the API token again"):
        connections.set_connection(jira, elsewhere, "user:mallory")
    # Testing the connection is refused the same way: it would send the token too
    with pytest.raises(ValueError, match="enter the API token again"):
        connections.candidate(jira, elsewhere)
    assert connections.resolve(jira).base_url == "https://acme.atlassian.net"
    # Same host: the token is kept; a new token goes with a new host
    connections.set_connection(jira, {"url": "https://acme.atlassian.net/jira/"}, "user:root")
    moved = {"url": "https://jira.acme.example", "api_token": "new-token"}
    connections.set_connection(jira, moved, "user:root")
    assert connections.resolve(jira).values["api_token"] == "new-token"
    # Deleting the URL first does not unbind the token: a URL set afterwards needs it again
    connections.set_connection(jira, {"url": None}, "user:mallory")
    with pytest.raises(ValueError, match="enter the API token again"):
        connections.set_connection(jira, elsewhere, "user:mallory")

    # A variable takes precedence: its field cannot be stored, and a token set by a variable
    # never goes to a URL chosen in the web interface, even where no URL was set
    monkeypatch.setenv("SECREVIEW_JIRA_API_TOKEN", "env-token")
    with pytest.raises(ValueError, match="SECREVIEW_JIRA_API_TOKEN is set"):
        connections.set_connection(jira, {"api_token": "other"}, "user:root")
    with pytest.raises(ValueError, match="SECREVIEW_JIRA_API_TOKEN is set"):
        connections.set_connection(jira, {"url": "https://other.example"}, "user:root")
    assert connections.resolve(jira).base_url == ""
    assert connections.resolve(jira).values["api_token"] == "env-token"


@pytest.mark.parametrize(
    "url",
    [
        "http://acme.atlassian.net",
        "https://user:pw@acme.atlassian.net",
        "https://acme.atlassian.net/?a=1",
        "ftp://acme.example",
    ],
)
def test_only_plain_https_urls_are_accepted(url):
    with pytest.raises(ValueError):
        connections.check_base_url(url, "Jira URL")
    assert connections.check_base_url("https://jira.acme.example/jira/", "u") == (
        "https://jira.acme.example/jira"
    )


def test_the_client_refuses_every_redirect_and_any_other_host(remote):
    opener = transport._opener(make_settings())
    handler = next(h for h in opener.handlers if isinstance(h, transport._NoRedirect))
    request = urllib.request.Request("https://acme.atlassian.net/rest/api/2/issue")
    with pytest.raises(urllib.error.HTTPError, match="redirect refused"):
        handler.redirect_request(request, None, 307, "", {}, "https://evil.example/")

    sent = remote()
    client = transport.ConnectionClient(make_settings(), "Acme", "https://acme.example/api", {}, [])
    for path in ("/../admin", "/%2E%2e/admin", "/x?y=1", "x", "@evil.example/x", "/a\\b"):
        with pytest.raises(ConnectorError, match="invalid request path|outside"):
            client.request("GET", path)
    assert sent.requests == []


# ── Third-party connectors ───────────────────────────────────────────────────


class AcmeConnector(Connector):
    """A third-party connector, as a package would publish it."""

    kind = "acme"
    name = "Acme Risk"
    fields = (ConnectorField(name="api_key", label="API key", secret=True, required=True),)
    destination = ConnectorField(name="destination", label="Register", required=True)

    def auth_headers(self, values):
        return {"X-Api-Key": values["api_key"]}

    def export_finding(self, connection: Connection, destination, content) -> ExportedFinding:
        if destination == "broken":
            raise RuntimeError(f"crash with {connection.values['api_key']}")
        answer = connection.http.request(
            "POST", "/risks", json_body={"register": destination, "title": content.summary}
        )
        return ExportedFinding(key=answer["id"], url=f"{connection.base_url}/risks/{answer['id']}")

    def test_connection(self, connection: Connection) -> None:
        connection.http.request("GET", "/me")


@pytest.fixture
def plugins(monkeypatch):
    """Installed entry points: ``acme`` (valid) and ``clash`` (kind of a server setting)."""

    class Clash(AcmeConnector):
        kind = "oidc"
        fields = (ConnectorField(name="enabled", label="Enabled"),)

    installed = {"acme": AcmeConnector, "clash": Clash}
    points = [SimpleNamespace(name=n, load=lambda c=c: c) for n, c in installed.items()]
    monkeypatch.setattr(registry.importlib.metadata, "entry_points", lambda group: points)


def test_a_third_party_connector_is_loaded_only_when_allowed(plugins, remote):
    assert set(registry.connectors(make_settings())) == {
        "jira",
        "servicenow",
        "github",
        "gitlab",
        "azure_devops",
    }
    settings = make_settings(connectors_plugins="acme")
    acme = registry.get("acme", settings)
    assert not registry.is_builtin(acme)

    values = {"url": "https://risk.acme.example", "api_key": "acme-key-not-real"}
    connections.set_connection(acme, values, "user:root")
    connections.set_enabled(acme, True, "user:root", settings)
    set_target("shop", acme, "AppSec", None, "user:root")
    finding = save_finding()
    opener = remote({"id": "R-1"})

    export = send_finding(finding, acme, "user:ann", settings)

    assert (export.external_key, export.url) == ("R-1", "https://risk.acme.example/risks/R-1")
    assert opener.requests[0].get_header("X-api-key") == "acme-key-not-real"
    # A connector that fails gives a short error, without its message (it may hold a secret)
    other = save_finding(title="Other issue")
    set_target("shop", acme, "broken", None, "user:root")
    with pytest.raises(ConnectorError) as raised:
        send_finding(other, acme, "user:ann", settings)
    assert raised.value.code == "invalid" and "acme-key" not in str(raised.value)


@pytest.mark.parametrize(
    ("plugins_setting", "message"),
    [("clash", "clashes with the setting oidc_enabled"), ("missing", "is not installed")],
)
def test_an_invalid_or_missing_allowed_connector_stops_the_controller(
    plugins, plugins_setting, message
):
    with pytest.raises(ValueError, match=message):
        core.validate_settings(make_settings(connectors_plugins=plugins_setting))


def test_a_former_ticketing_variable_stops_the_controller(monkeypatch):
    # Ignored, SECREVIEW_TICKETING_ENABLED=false would silently unlock the connectors
    monkeypatch.setenv("SECREVIEW_TICKETING_ENABLED", "false")
    with pytest.raises(ValueError, match="SECREVIEW_TICKETING_ENABLED: renamed"):
        core.validate_settings(make_settings())


def test_the_example_connector_follows_the_api():
    # examples/connector is the template of the third-party connectors
    import importlib.util
    from pathlib import Path

    path = Path(__file__).parents[1] / "examples/connector/acme_connector/__init__.py"
    spec = importlib.util.spec_from_file_location("acme_connector", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    registry.check_connector(module.AcmeConnector(), "example")


SLACK_URL = "https://hooks.slack.example/services/T000/B000/not-a-real-webhook"
TEAM_URL = "https://hooks.slack.example/services/T000/B111/webhook-of-the-shop-team"


def switch_on_notifier(kind: str, **values):
    """A notification connector with its connection, switched on."""
    notifier = registry.notifiers(make_settings())[kind]
    connections.set_connection(notifier, {"url": SLACK_URL} | values, "user:root")
    connections.set_enabled(notifier, True, "user:root", make_settings())
    return notifier


def reveal(*projects: str) -> None:
    """Critical vulnerabilities revealed in projects by one OSV update."""
    now = utcnow()
    with session_scope() as session:
        for project in projects:
            session.add(VulnerabilityAlert(project=project, advisory_id="GHSA-x", created_at=now))


def test_a_notification_is_sent_once_to_the_webhook_of_its_project(remote, monkeypatch):
    monkeypatch.setattr(deliveries, "_state_events", lambda: [])
    slack = switch_on_notifier("slack")
    target = set_target("shop", slack, TEAM_URL, None, "user:root")
    reveal("shop", "a<b", "back")
    opener = remote({}, {})

    assert deliveries.dispatch(make_settings()) == {"sent": 2, "failed": 0}
    assert deliveries.dispatch(make_settings()) == {"sent": 0, "failed": 0}

    sent = {request.full_url: json.loads(request.data)["text"] for request in opener.requests}
    assert set(sent) == {SLACK_URL, TEAM_URL}
    assert "in shop: 1" in sent[TEAM_URL] and "shop" not in sent[SLACK_URL]
    # Slack markup of a name is escaped, and the vulnerability itself is not named
    assert "a&lt;b, back: 2" in sent[SLACK_URL] and "GHSA" not in str(sent)
    assert "<https://secreview.acme.example/ui/vulnerabilities?" in sent[TEAM_URL]
    # A webhook is a credential: masked in the API and in the audit log
    shown = [target, core.list_targets(), audit.list_events()]
    assert target["destination"] == "https://hooks.slack.example/***"
    shown.append(connections.describe(slack, True, make_settings()))
    assert "webhook-of-the-shop-team" not in str(shown) and "not-a-real-webhook" not in str(shown)
    with pytest.raises(ValueError, match="again"):
        set_target("shop", slack, target["destination"], None, "user:root")


def test_a_state_is_sent_again_only_after_it_was_settled_or_failed(remote, monkeypatch):
    slack = switch_on_notifier("slack")
    states = [{"kind": "advisories_failed", "level": "danger", "count": 1, "version": None}]
    states.append({"kind": "tokens_expiring", "level": "warning", "count": 2, "version": None})
    listed = [
        item | {"kind": NotificationKind(item["kind"]), "level": NotificationLevel(item["level"])}
        for item in states
    ]
    monkeypatch.setattr(notifications, "list_notifications", lambda grants: listed)
    refused = urllib.error.HTTPError(
        SLACK_URL, 404, "x", None, io.BytesIO(json.dumps({"message": f"no {SLACK_URL}"}).encode())
    )
    opener = remote(refused, {}, {})

    # Only the urgent one: the lowest level sent is "danger" by default
    assert deliveries.dispatch(make_settings()) == {"sent": 0, "failed": 1}
    failure = deliveries.last_failures()["slack"]["error"]
    assert "HTTP 404" in failure and "not-a-real-webhook" not in failure
    assert deliveries.dispatch(make_settings()) == {"sent": 0, "failed": 0}  # not yet due
    deliveries.forget_failures(slack.kind)
    assert deliveries.dispatch(make_settings()) == {"sent": 1, "failed": 0}

    saved, listed[:] = list(listed), []
    deliveries.dispatch(make_settings())
    listed[:] = saved
    assert deliveries.dispatch(make_settings()) == {"sent": 1, "failed": 0}
    assert len(opener.requests) == 3


def test_a_teams_workflow_receives_a_card_at_its_signed_address(remote):
    url = "https://prod-1.logic.azure.example:443/workflows/0a1b/invoke?api-version=1&sig=not-real"
    teams = registry.notifiers(make_settings())["teams"]
    connections.set_connection(teams, {"url": url}, "user:root")
    opener = remote({})

    core.test_connection(make_settings(), connections.resolve(teams))

    (request,) = opener.requests
    assert request.full_url == url  # the query is the signature of the workflow
    (attachment,) = json.loads(request.data)["attachments"]
    assert attachment["contentType"] == "application/vnd.microsoft.card.adaptive"
    (block,) = attachment["content"]["body"]
    assert block["inlines"][0]["text"] == "Test message of Security Review"
    assert "not-real" not in str(connections.describe(teams, True, make_settings()))


class FakeSmtp:
    """SMTP server that records what it is told, in order."""

    def __init__(self, host, port, timeout) -> None:
        self.calls = [("connect", host, port)]
        FakeSmtp.last = self

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def close(self):
        self.calls.append(("close",))

    def starttls(self, context):
        assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
        self.calls.append(("starttls",))

    def login(self, username, password):
        self.calls.append(("login", username))

    def send_message(self, message, sender, recipients):
        self.calls.append(("send", sender, recipients))
        self.message = message
        return {}


def test_an_email_goes_to_the_recipients_of_its_project_over_tls(monkeypatch):
    monkeypatch.setattr(transport.smtplib, "SMTP", FakeSmtp)
    monkeypatch.setattr(deliveries, "_state_events", lambda: [])
    email = registry.notifiers(make_settings())["email"]
    values = {"url": "smtp://smtp.acme.example", "username": "bot", "password": "smtp-test-pw"}
    values |= {"sender": "bot@acme.example", "recipients": "all@acme.example"}
    connections.set_connection(email, values, "user:root")
    connections.set_enabled(email, True, "user:root", make_settings())
    set_target("shop", email, "a@acme.example; b@acme.example,a@acme.example", None, "user:root")
    reveal("shop")

    assert deliveries.dispatch(make_settings()) == {"sent": 1, "failed": 0}

    assert FakeSmtp.last.calls == [
        ("connect", "smtp.acme.example", 587),
        ("starttls",),
        ("login", "bot"),
        ("send", "bot@acme.example", ["a@acme.example", "b@acme.example"]),
    ]
    message = FakeSmtp.last.message
    assert message["Subject"] == "[Security Review] New critical vulnerabilities in shop: 1"
    assert "https://secreview.acme.example/ui/vulnerabilities?" in message.get_content()

    # Without STARTTLS, neither the password nor the message leaves
    def refuse(self, context):
        raise smtplib.SMTPNotSupportedError("STARTTLS extension not supported by server.")

    monkeypatch.setattr(FakeSmtp, "starttls", refuse)
    with pytest.raises(ConnectorError, match="STARTTLS"):
        core.test_connection(make_settings(), connections.resolve(email))
    assert FakeSmtp.last.calls == [("connect", "smtp.acme.example", 587), ("close",)]


@pytest.mark.parametrize(
    "change",
    [
        {"url": "https://smtp.acme.example"},
        {"url": "smtp://bot:pw@smtp.acme.example"},
        {"url": "smtps://smtp.acme.example/path"},
        {"recipients": "a@acme.example\nBcc: x@evil.example"},
        {"recipients": "not an address"},
    ],
)
def test_an_invalid_mail_setting_is_refused(change):
    email = registry.notifiers(make_settings())["email"]
    with pytest.raises(ValueError):
        connections.set_connection(email, change, "user:root")


def test_a_json_webhook_is_signed_and_receives_no_finding(remote):
    webhook = switch_on_notifier("webhook", signing_secret="signing-test-secret")
    opener = remote({})

    core.test_connection(make_settings(), connections.resolve(webhook))

    (request,) = opener.requests
    headers = {name.lower(): value for name, value in request.header_items()}
    payload = headers["x-secreview-timestamp"].encode() + b"." + request.data
    expected = hmac.new(b"signing-test-secret", payload, hashlib.sha256).hexdigest()
    assert headers["x-secreview-signature"] == f"sha256={expected}"
    assert json.loads(request.data)["kind"] == "test"
    assert webhook.kind not in registry.connectors(make_settings())
    with pytest.raises(ValueError, match="no severity"):
        set_target("shop", webhook, TEAM_URL, Severity.HIGH, "user:root")
