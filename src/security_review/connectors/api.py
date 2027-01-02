"""Public API of the connectors: what a connector (built-in or third party) implements.

A connector sends the findings to an external system: a ticket in Jira or ServiceNow, an entry
in a vulnerability register, a risk in a GRC tool... Whatever it creates there is called the
*record* of the finding.

A connector is a subclass of :class:`Connector`. A third-party package publishes it under
the entry point group ``security_review.connectors``::

    # pyproject.toml of the package
    [project.entry-points."security_review.connectors"]
    acme = "acme_connector:AcmeConnector"

The controller loads it only when the operator lists its entry point name in
``SECREVIEW_CONNECTORS_PLUGINS`` (``acme``); the MCP server never loads a connector.

What the connector does:

- it declares its ``kind`` (identifier stored with the exports, in URLs and variables), its
  display ``name``, the ``fields`` of its connection and its ``destination`` field (what an
  administrator chooses per project);
- it gives the authentication headers of its connection (``auth_headers``);
- it creates the record of a finding from a :class:`FindingContent` (``export_finding``) and
  checks a connection with a read-only request (``test_connection``).

What the controller does for it, so that every connector keeps the same guarantees:

- the ``url`` field (HTTPS only, without credentials) is added to every connector; the values of
  the fields come from the variables ``SECREVIEW_<KIND>_<FIELD>`` or from the web interface,
  checked against their declaration, the secrets never shown again;
- requests only go through :attr:`Connection.http`: to the configured URL only, HTTPS, through the
  outgoing proxy, without following redirects, with a timeout and a bounded JSON answer; the
  errors never hold a secret;
- the content of the finding is masked (secrets) before the connector receives it, the export is
  claimed before the request (no duplicate across replicas) and an earlier record of the same
  issue is reused;
- the outcome is stored, audited and retried by the automatic sending.

A connector must never open a connection by itself, log the values of its fields, nor change
anything but the record it creates: an export never changes the status of a finding.

A :class:`Notifier` is the other kind of connector: instead of the findings, it sends the
notifications of the web interface (bell) to a channel. It implements ``send_notification``; the
controller decides what is sent, when and to which destination, once, and retries a failure.

The contract is versioned by API_VERSION: a connector built for another version is refused.
"""

import re
from abc import ABC, abstractmethod
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from email.message import EmailMessage
from typing import Any, ClassVar, Protocol

API_VERSION = 2
ENTRY_POINT_GROUP = "security_review.connectors"

KIND_PATTERN = re.compile(r"[a-z][a-z0-9_]{1,19}")
FIELD_PATTERN = re.compile(r"[a-z][a-z0-9_]{0,17}")
# Name of the field every connector gets from the controller
URL_FIELD = "url"
MAX_FIELD_CHARS = 500
MAX_NAME_CHARS = 40
MAX_KEY_CHARS = 100
MAX_EXPORT_URL_CHARS = 1000
# Longest description of a record built by FindingContent.text (Jira refuses 32 767 characters)
MAX_DESCRIPTION_CHARS = 30_000


class ConnectorError(Exception):
    """A finding could not be exported or a connection used.

    ``code`` is returned to the user, the message shown to whoever may send findings: it must
    not hold a secret. Codes raised by a connector: ``auth`` (credentials refused), ``refused``
    (request refused), ``unreachable``, ``invalid`` (unexpected answer). The controller also uses
    ``disabled``, ``not_configured``, ``no_target``, ``in_progress`` and ``superseded``.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


@dataclass(frozen=True)
class ConnectorField:
    """A setting of a connection (or the destination of a project), as shown in the web
    interface.

    ``label``, ``help`` and ``placeholder`` are in English; ``translations`` gives them in other
    languages of the interface: ``{"fr": {"label": "...", "help": "..."}}``. A ``secret`` is
    never shown again nor logged. ``pattern`` is a regular expression the value must match
    entirely (keep it simple: it is matched against administrator input).
    """

    name: str
    label: str
    secret: bool = False
    required: bool = False
    default: str = ""
    help: str = ""
    placeholder: str = ""
    pattern: str | None = None
    max_length: int = MAX_FIELD_CHARS
    translations: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    # The only values accepted, shown as a list (empty: any value)
    choices: tuple[str, ...] = ()

    def check(self, value: str) -> str:
        """Return the value to store, or raise ValueError (the message names the field)."""
        text = value if self.secret else value.strip()
        if len(text) > min(self.max_length, MAX_FIELD_CHARS):
            raise ValueError(f"{self.label} too long (max {self.max_length} chars)")
        if not text.isprintable():
            raise ValueError(f"{self.label} must not contain control characters")
        if text and self.pattern and not re.fullmatch(self.pattern, text):
            raise ValueError(f"invalid {self.label}")
        if text and self.choices and text not in self.choices:
            raise ValueError(f"{self.label} must be one of: {', '.join(self.choices)}")
        return text


@dataclass(frozen=True)
class FindingContent:
    """What the record of a finding says about it. Every text is already masked (secrets).

    ``facts`` are short (name, value) pairs (project, severity, location...); ``sections`` are
    the free texts of the report, (title, text), written by an agent: a connector that renders
    markup must escape them (see the Jira connector). ``fingerprint`` identifies the issue
    across the reports of the project (to correlate in the remote system).
    """

    finding_id: int
    project: str
    severity: str
    title: str
    summary: str
    facts: tuple[tuple[str, str], ...]
    sections: tuple[tuple[str, str], ...]
    fingerprint: str
    report_url: str | None = None

    def text(self, limit: int = MAX_DESCRIPTION_CHARS) -> str:
        """Plain text description: the facts, then the sections, bounded to ``limit``."""
        lines = [f"{name}: {value}" for name, value in self.facts]
        for title, text in self.sections:
            lines += ["", f"{title}:", text]
        lines += ["", f"Sent by Security Review (finding {self.finding_id})."]
        description = "\n".join(lines)
        if len(description) > limit:
            description = description[: limit - 20] + "\n[truncated]"
        return description


@dataclass(frozen=True)
class ExportedFinding:
    """The record a connector created for a finding: its key (SEC-12, INC0010001) and its https://
    link."""

    key: str
    url: str


@dataclass(frozen=True)
class RecordState:
    """State of a record, read again (see Connector.record_state)."""

    #: The work is done: closed as resolved, not cancelled nor refused when the system tells
    done: bool
    #: Status as the system names it (``Done``), shown to the person who decides
    status: str = ""


@dataclass(frozen=True)
class NotificationContent:
    """A notification: what happened, in one line (``title``), and the page that settles it.

    ``kind`` is its stable identifier (``advisories_failed``, ``new_vulnerabilities``...),
    ``level`` ``danger``, ``warning`` or ``info``, and ``project`` the one it is sent to the
    destination of (None: the destination of the connection). ``notification_id`` is the same
    when the message is sent again after a failure. ``url`` is None while the address of the
    controller is unknown.
    """

    notification_id: str
    kind: str
    level: str
    title: str
    project: str | None
    count: int
    url: str | None


class HttpClient(Protocol):
    """HTTP client of a connection, provided by the controller.

    ``path`` is relative to the configured URL (``/rest/api/2/issue``): no other host can be
    reached. The authentication headers of the connector are added. The answer is the decoded
    JSON object; any failure raises ConnectorError (``auth``, ``refused``, ``unreachable``,
    ``invalid``), without secret.
    """

    def request(
        self,
        method: str,
        path: str,
        *,
        json_body: Mapping[str, Any] | Sequence[Any] | None = None,
        query: Mapping[str, str] | None = None,
        content_type: str = "application/json",
    ) -> dict[str, Any]:
        """Send a request to the system and return its JSON answer (an object)."""
        ...

    def deliver(self, body: bytes, headers: Mapping[str, str] | None = None) -> None:
        """POST a JSON document to the configured URL itself (incoming webhook); the content of
        the answer is ignored."""
        ...


class MailClient(Protocol):
    """SMTP client of a connection (see Connector.smtp), provided by the controller: to the
    configured server only, always over TLS."""

    def send(
        self,
        message: EmailMessage,
        sender: str,
        recipients: list[str],
        login: tuple[str, str] | None = None,
    ) -> list[str]:
        """Send an e-mail and return the recipients the server refused; raises ConnectorError
        when it refuses them all."""
        ...


@dataclass(frozen=True)
class Connection:
    """A configured connection: its URL (without final slash), the values of the fields of the
    connector (secrets included, defaults applied) and its HTTP client, or its SMTP client
    (``mail``) for a connector that declares ``smtp``."""

    base_url: str
    values: Mapping[str, str]
    http: HttpClient
    mail: MailClient | None = None


class Connector(ABC):
    """An external system the findings are sent to. Subclass it, set the class attributes and
    implement the methods.

    The controller creates one instance per process: keep no state between calls.
    """

    #: Version of this API the connector is written for
    api_version: ClassVar[int] = API_VERSION
    #: Identifier: lowercase letters, digits and ``_`` (``jira``); variables SECREVIEW_<KIND>_*
    kind: ClassVar[str]
    #: Display name (``Jira``)
    name: ClassVar[str]
    #: Fields of the connection, the URL excepted (added by the controller)
    fields: ClassVar[tuple[ConnectorField, ...]] = ()
    #: What an administrator chooses per project (``name`` is ignored)
    destination: ClassVar[ConnectorField]
    #: Help and example of the URL field
    url_help: ClassVar[str] = ""
    url_placeholder: ClassVar[str] = ""
    url_translations: ClassVar[Mapping[str, Mapping[str, str]]] = {}
    #: The URL is a credential (incoming webhook): never shown again, a query is accepted
    url_secret: ClassVar[bool] = False
    #: The system is an SMTP server: its URL is smtp:// (STARTTLS) or smtps://, without path
    smtp: ClassVar[bool] = False

    def check_destination(self, value: str) -> str:
        """Return the destination to store, or raise ValueError. Override it to normalize."""
        text = self.destination.check(value)
        if self.destination.required and not text:
            raise ValueError(f"{self.destination.label} is required")
        return text

    @abstractmethod
    def auth_headers(self, values: Mapping[str, str]) -> dict[str, str]:
        """HTTP headers that authenticate a request (``Authorization``...)."""

    @abstractmethod
    def export_finding(
        self, connection: Connection, destination: str, content: FindingContent
    ) -> ExportedFinding:
        """Create the record of a finding at ``destination`` and return it.

        Raises:
            ConnectorError: If the system refuses it or answers unexpectedly.
        """

    @abstractmethod
    def test_connection(self, connection: Connection) -> None:
        """Check the URL and the credentials with a read-only request.

        Raises:
            ConnectorError: If the connection cannot be used.
        """

    def record_state(
        self, connection: Connection, destination: str, record: ExportedFinding
    ) -> RecordState | None:
        """Read the state of a record created earlier (optional; None: unknown).

        A connector that overrides it gets the ``closed_records`` field: when an administrator
        sets it to ``propose``, the findings of a closed record are proposed as fixed. Check
        that ``record`` is still on the configured URL: the connection may have changed since,
        like ``destination``, the current one of the project ("" when it has none).

        Raises:
            ConnectorError: If the record cannot be read.
        """
        return None


class Notifier(Connector):
    """A channel the notifications are sent to (chat, webhook...), instead of the findings.

    Its connection gives the default destination; the ``destination`` of a project, optional,
    receives what concerns this project instead. The controller adds the lowest level sent
    (``min_level``) to its fields.
    """

    #: The destination of a project is an https:// URL that replaces the one of the connection
    destination_is_url: ClassVar[bool] = False

    @abstractmethod
    def send_notification(
        self, connection: Connection, destination: str, content: NotificationContent
    ) -> None:
        """Send a notification to ``destination`` ("": the one of the connection, always so with
        ``destination_is_url``).

        Raises:
            ConnectorError: If the system refuses it or answers unexpectedly.
        """

    def export_finding(
        self, connection: Connection, destination: str, content: FindingContent
    ) -> ExportedFinding:
        """Never called: no finding is sent through a notifier."""
        raise ConnectorError("refused", f"{self.name} receives no finding")

    def test_connection(self, connection: Connection) -> None:
        """Send a test message: a channel has nothing to read."""
        self.send_notification(connection, "", self.test_content())

    @staticmethod
    def test_content() -> NotificationContent:
        """The test message."""
        return NotificationContent(
            notification_id="test",
            kind="test",
            level="info",
            title="Test message of Security Review",
            project=None,
            count=1,
            url=None,
        )


__all__ = [
    "API_VERSION",
    "ENTRY_POINT_GROUP",
    "Connection",
    "ConnectorField",
    "ExportedFinding",
    "HttpClient",
    "Connector",
    "FindingContent",
    "MailClient",
    "NotificationContent",
    "Notifier",
    "RecordState",
    "ConnectorError",
]
