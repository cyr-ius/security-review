"""Built-in notification connector by e-mail, through the SMTP server of the organization.

The URL of the connection is the server: ``smtp://`` (STARTTLS, required) or ``smtps://`` (TLS
from the start). The recipients are typed by an administrator, for the connection and for a
project.
"""

from collections.abc import Mapping
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from .api import (
    Connection,
    ConnectorError,
    ConnectorField,
    NotificationContent,
    Notifier,
)

_ADDRESS = r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+"
# No separator belongs to an address: the expression cannot backtrack
_ADDRESSES = rf"{_ADDRESS}(?: *[,;] *{_ADDRESS})*"


def _recipients(value: str) -> list[str]:
    """Addresses of a list, each one once."""
    return list(dict.fromkeys(part.strip() for part in value.replace(";", ",").split(",")))


class EmailNotifier(Notifier):
    """Plain text e-mail, sent to the recipients of the project or of the connection."""

    kind = "email"
    name = "E-mail"
    smtp = True
    url_help = "SMTP server: smtp:// (STARTTLS, port 587) or smtps:// (TLS, port 465)."
    url_placeholder = "smtp://smtp.acme.example:587"
    url_translations = {
        "fr": {"help": "Serveur SMTP : smtp:// (STARTTLS, port 587) ou smtps:// (TLS, port 465)."},
        "es": {"help": "Servidor SMTP: smtp:// (STARTTLS, puerto 587) o smtps:// (TLS, 465)."},
    }
    fields = (
        ConnectorField(
            name="username",
            label="Username",
            help="Empty for a server that asks for no account.",
            translations={
                "fr": {
                    "label": "Nom d'utilisateur",
                    "help": "Vide pour un serveur qui ne demande pas de compte.",
                },
                "es": {
                    "label": "Nombre de usuario",
                    "help": "Vacío para un servidor que no pide cuenta.",
                },
            },
        ),
        ConnectorField(
            name="password",
            label="Password",
            secret=True,
            translations={"fr": {"label": "Mot de passe"}, "es": {"label": "Contraseña"}},
        ),
        ConnectorField(
            name="sender",
            label="Sender",
            required=True,
            placeholder="secreview@acme.example",
            pattern=_ADDRESS,
            translations={"fr": {"label": "Expéditeur"}, "es": {"label": "Remitente"}},
        ),
        ConnectorField(
            name="recipients",
            label="Recipients",
            required=True,
            help="Addresses separated by commas.",
            placeholder="security@acme.example",
            pattern=_ADDRESSES,
            translations={
                "fr": {"label": "Destinataires", "help": "Adresses séparées par des virgules."},
                "es": {"label": "Destinatarios", "help": "Direcciones separadas por comas."},
            },
        ),
    )
    destination = ConnectorField(
        name="destination",
        label="Recipients",
        required=True,
        placeholder="shop-team@acme.example",
        pattern=_ADDRESSES,
        translations={"fr": {"label": "Destinataires"}, "es": {"label": "Destinatarios"}},
    )

    def auth_headers(self, values: Mapping[str, str]) -> dict[str, str]:
        """None: the account is given to the SMTP server."""
        return {}

    def send_notification(
        self, connection: Connection, destination: str, content: NotificationContent
    ) -> None:
        """Send the e-mail; a recipient refused among others is only logged."""
        self._send(connection, destination, content)

    def test_connection(self, connection: Connection) -> None:
        """Send a test message, which every recipient must receive."""
        refused = self._send(connection, "", self.test_content())
        if refused:
            raise ConnectorError("refused", f"recipients refused: {', '.join(refused)}")

    def _send(
        self, connection: Connection, destination: str, content: NotificationContent
    ) -> list[str]:
        """Send the e-mail; return the recipients the server refused."""
        values = connection.values
        username, password = values.get("username", ""), values.get("password", "")
        if bool(username) != bool(password):
            raise ConnectorError("not_configured", "the username and the password go together")
        if connection.mail is None:
            raise ConnectorError("invalid", "no SMTP client")
        sender = values["sender"]
        message = EmailMessage()
        message["Subject"] = f"[Security Review] {content.title}"
        message["From"] = sender
        recipients = _recipients(destination or values["recipients"])
        message["To"] = ", ".join(recipients)
        message["Date"] = formatdate()
        # Neither the name of this host, nor the same id for a problem that comes back
        message["Message-ID"] = make_msgid(domain=sender.rpartition("@")[2])
        # No automatic answer (out of office)
        message["Auto-Submitted"] = "auto-generated"
        message.set_content("\n\n".join(text for text in (content.title, content.url) if text))
        login = (username, password) if username else None
        return connection.mail.send(message, sender, recipients, login)
