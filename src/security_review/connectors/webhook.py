"""Built-in notification connectors over an incoming webhook: Slack (or Mattermost),
Microsoft Teams and JSON.

The address of an incoming webhook is its credential: it is declared secret, never shown again.
The destination of a project is another webhook (``destination_is_url``), for its own channel.
"""

import hashlib
import hmac
import json
import time
from abc import abstractmethod
from collections.abc import Mapping
from typing import Any

from .api import Connection, ConnectorField, NotificationContent, Notifier

_LEVEL_EMOJI = {"danger": ":rotating_light:", "warning": ":warning:"}
_CARD_COLOR = {"danger": "Attention", "warning": "Warning"}


class WebhookNotifier(Notifier):
    """Posts a JSON message to an incoming webhook."""

    url_secret = True
    destination_is_url = True
    destination = ConnectorField(
        name="destination",
        label="Webhook of the project",
        secret=True,
        required=True,
        placeholder="https://...",
        translations={
            "fr": {"label": "Webhook du projet"},
            "es": {"label": "Webhook del proyecto"},
        },
    )

    def auth_headers(self, values: Mapping[str, str]) -> dict[str, str]:
        """None: the address of the webhook is the credential."""
        return {}

    @abstractmethod
    def message(self, content: NotificationContent) -> dict[str, Any]:
        """JSON document the tool expects."""

    def signature(self, values: Mapping[str, str], body: bytes) -> dict[str, str]:
        """Headers that authenticate the message (none by default)."""
        return {}

    def send_notification(
        self, connection: Connection, destination: str, content: NotificationContent
    ) -> None:
        """Post the message to the webhook of the connection."""
        body = json.dumps(self.message(content)).encode("utf-8")
        connection.http.deliver(body, self.signature(connection.values, body))


def _slack_escape(text: str) -> str:
    """Text without any control sequence of Slack (link, mention of a channel or of a user)."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class SlackNotifier(WebhookNotifier):
    """Slack incoming webhook; Mattermost accepts the same messages."""

    kind = "slack"
    name = "Slack / Mattermost"
    url_help = "Incoming webhook of the channel, HTTPS only. It is a secret."
    url_placeholder = "https://hooks.slack.com/services/..."
    url_translations = {
        "fr": {"help": "Webhook entrant du canal, en HTTPS uniquement. C'est un secret."},
        "es": {"help": "Webhook entrante del canal, solo HTTPS. Es un secreto."},
    }

    def message(self, content: NotificationContent) -> dict[str, Any]:
        """One line, with the link to the page that settles it."""
        emoji = _LEVEL_EMOJI.get(content.level, ":information_source:")
        text = f"{emoji} {_slack_escape(content.title)}"
        if content.url:
            text += f"\n<{_slack_escape(content.url)}|Open Security Review>"
        return {"text": text}


class TeamsNotifier(WebhookNotifier):
    """Webhook of a Microsoft Teams workflow, which posts the Adaptive Card it receives."""

    kind = "teams"
    name = "Microsoft Teams"
    url_help = "Webhook of a Teams workflow, HTTPS only. It is a secret."
    url_placeholder = "https://..."
    url_translations = {
        "fr": {"help": "Webhook d'un workflow Teams, en HTTPS uniquement. C'est un secret."},
        "es": {"help": "Webhook de un flujo de trabajo de Teams, solo HTTPS. Es un secreto."},
    }

    def message(self, content: NotificationContent) -> dict[str, Any]:
        """A card; a TextRun, unlike a TextBlock, never reads its text as Markdown."""
        run = {
            "type": "TextRun",
            "text": content.title,
            "weight": "Bolder",
            "color": _CARD_COLOR.get(content.level, "Default"),
        }
        card: dict[str, Any] = {
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard",
            "version": "1.2",
            "body": [{"type": "RichTextBlock", "inlines": [run]}],
        }
        if content.url:
            card["actions"] = [
                {"type": "Action.OpenUrl", "title": "Open Security Review", "url": content.url}
            ]
        attachment = {
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": None,
            "content": card,
        }
        return {"type": "message", "attachments": [attachment]}


class JsonWebhookNotifier(WebhookNotifier):
    """Generic webhook: a JSON document, signed when a signing secret is set."""

    kind = "webhook"
    name = "Webhook"
    url_help = "Address that receives a JSON document (POST), HTTPS only. It is a secret."
    url_placeholder = "https://hooks.acme.example/secreview"
    url_translations = {
        "fr": {
            "help": "Adresse qui reçoit un document JSON (POST), en HTTPS uniquement. "
            "C'est un secret."
        },
        "es": {"help": "Dirección que recibe un documento JSON (POST), solo HTTPS. Es un secreto."},
    }
    fields = (
        ConnectorField(
            name="signing_secret",
            label="Signing secret",
            secret=True,
            help="Signs each message (HMAC-SHA256), so that the receiver can authenticate it.",
            translations={
                "fr": {
                    "label": "Secret de signature",
                    "help": "Signe chaque message (HMAC-SHA256), pour que le destinataire puisse "
                    "l'authentifier.",
                },
                "es": {
                    "label": "Secreto de firma",
                    "help": "Firma cada mensaje (HMAC-SHA256), para que el destinatario pueda "
                    "autenticarlo.",
                },
            },
        ),
    )

    def message(self, content: NotificationContent) -> dict[str, Any]:
        """Every field of the notification."""
        return {
            "id": content.notification_id,
            "kind": content.kind,
            "level": content.level,
            "title": content.title,
            "project": content.project,
            "count": content.count,
            "url": content.url,
        }

    def signature(self, values: Mapping[str, str], body: bytes) -> dict[str, str]:
        """HMAC of the timestamp and the body: the receiver refuses an old or altered message."""
        secret = values.get("signing_secret")
        if not secret:
            return {}
        timestamp = str(int(time.time()))
        digest = hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256)
        return {
            "X-Secreview-Timestamp": timestamp,
            "X-Secreview-Signature": f"sha256={digest.hexdigest()}",
        }
