"""Built-in connector: Azure Boards work items (Azure DevOps Services or Server, REST API 7.1).

The URL holds the organization (``https://dev.azure.com/acme``) or the collection. The personal
access token (*Work Items: read and write*) is sent with basic authentication and an empty
account. The description is HTML in which every text of the report is escaped: a text written by
an agent is never read as markup.
"""

import base64
import html
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote

from .api import (
    MAX_DESCRIPTION_CHARS,
    MAX_KEY_CHARS,
    Connection,
    Connector,
    ConnectorError,
    ConnectorField,
    ExportedFinding,
    FindingContent,
    RecordState,
)

API_VERSION = {"api-version": "7.1"}
JSON_PATCH = "application/json-patch+json"
# Names of a project and of a work item type: letters of any language, digits, spaces, . _ -
NAME = r"\w(?:[\w .-]{0,62}[\w-])?"
DONE_CATEGORY = "Completed"


def html_description(content: FindingContent, limit: int = MAX_DESCRIPTION_CHARS) -> str:
    """Description of a work item: the facts, then each section in a <pre> block, all escaped.

    The link to the report is the only one: the controller builds it from its own URL.
    """
    facts = []
    for name, value in content.facts:
        shown = f"<code>{html.escape(value)}</code>"
        if name == "Report" and value == content.report_url:
            shown = f'<a href="{html.escape(value)}">{html.escape(value)}</a>'
        facts.append(f"<li><b>{html.escape(name)}</b>: {shown}</li>")
    body = f"<ul>{''.join(facts)}</ul>"
    room = limit
    for title, text in content.sections:
        cut = text[:room]
        room -= len(cut)
        if len(cut) < len(text):
            cut += "\n[truncated]"
        body += f"<h3>{html.escape(title)}</h3><pre>{html.escape(cut)}</pre>"
        if room <= 0:
            break
    return f"{body}<p>Sent by Security Review (finding {content.finding_id}).</p>"


class AzureDevOpsConnector(Connector):
    """Azure Boards work items, one per finding, in the project chosen per project."""

    kind = "azure_devops"
    name = "Azure DevOps"
    url_help = "Address of the organization (or of the collection of a server), HTTPS only."
    url_placeholder = "https://dev.azure.com/acme"
    url_translations = {
        "fr": {
            "help": "Adresse de l'organisation (ou de la collection d'un serveur), en HTTPS "
            "uniquement."
        },
        "es": {
            "help": "Dirección de la organización (o de la colección de un servidor), solo HTTPS."
        },
    }
    fields = (
        ConnectorField(
            name="token",
            label="Personal access token",
            secret=True,
            required=True,
            help="Token with the Work Items (read and write) scope.",
            translations={
                "fr": {
                    "label": "Jeton d'accès personnel",
                    "help": "Jeton avec le scope Work Items (read and write).",
                },
                "es": {
                    "label": "Token de acceso personal",
                    "help": "Token con el scope Work Items (read and write).",
                },
            },
        ),
        ConnectorField(
            name="work_item_type",
            label="Work item type",
            default="Bug",
            placeholder="Bug",
            pattern=NAME,
            max_length=64,
            help="Bug, or Issue with the Basic process, which has no Bug.",
            translations={
                "fr": {
                    "label": "Type d'élément de travail",
                    "help": "Bug, ou Issue avec le processus Basic, qui n'a pas de Bug.",
                },
                "es": {
                    "label": "Tipo de elemento de trabajo",
                    "help": "Bug, o Issue con el proceso Basic, que no tiene Bug.",
                },
            },
        ),
    )
    destination = ConnectorField(
        name="destination",
        label="Azure DevOps project",
        required=True,
        placeholder="Shop",
        pattern=NAME,
        max_length=64,
        translations={
            "fr": {"label": "Projet Azure DevOps"},
            "es": {"label": "Proyecto de Azure DevOps"},
        },
    )

    def auth_headers(self, values: Mapping[str, str]) -> dict[str, str]:
        """Basic authentication: the token, without account."""
        raw = base64.b64encode(f":{values.get('token', '')}".encode()).decode("ascii")
        return {"Authorization": f"Basic {raw}"}

    def export_finding(
        self, connection: Connection, destination: str, content: FindingContent
    ) -> ExportedFinding:
        """Create the work item; its number is checked before it is kept."""
        kind = connection.values.get("work_item_type") or "Bug"
        description = html_description(content)
        fields = {
            "System.Title": content.summary,
            "System.Description": description,
            "System.Tags": f"security-review; severity-{content.severity}",
        }
        if kind.lower() == "bug":  # the form of a bug shows this field, not the description
            fields["Microsoft.VSTS.TCM.ReproSteps"] = description
        answer = connection.http.request(
            "POST",
            f"/{quote(destination)}/_apis/wit/workitems/${quote(kind)}",
            json_body=[
                {"op": "add", "path": f"/fields/{name}", "value": value}
                for name, value in fields.items()
            ],
            query=API_VERSION,
            content_type=JSON_PATCH,
        )
        number = answer.get("id")
        if not isinstance(number, int) or isinstance(number, bool) or number <= 0:
            raise ConnectorError("invalid", "azure devops sent no work item number")
        return ExportedFinding(
            key=f"{destination}#{number}"[:MAX_KEY_CHARS],
            url=f"{_edit_url(connection, destination)}{number}",
        )

    def record_state(
        self, connection: Connection, destination: str, record: ExportedFinding
    ) -> RecordState | None:
        """Done when the state of the work item is in the category of the completed ones (not
        in the one of the removed ones)."""
        prefix = _edit_url(connection, destination)
        number = record.url.removeprefix(prefix)
        if not destination or not record.url.startswith(prefix) or not number.isdecimal():
            raise ConnectorError("refused", f"{record.key} is not in the configured project")
        project = f"/{quote(destination)}/_apis/wit"
        answer = connection.http.request(
            "GET",
            f"{project}/workitems/{number}",
            query={"fields": "System.State,System.Reason,System.WorkItemType"} | API_VERSION,
        )
        fields: Any = answer.get("fields")
        fields = fields if isinstance(fields, dict) else {}
        state, kind = fields.get("System.State"), fields.get("System.WorkItemType")
        if not isinstance(state, str) or not re.fullmatch(NAME, str(kind)):
            raise ConnectorError("invalid", "azure devops sent no state")
        states = connection.http.request(
            "GET", f"{project}/workitemtypes/{quote(str(kind))}/states", query=API_VERSION
        ).get("value")
        done = any(
            isinstance(item, dict)
            and item.get("name") == state
            and item.get("category") == DONE_CATEGORY
            for item in (states if isinstance(states, list) else [])
        )
        # "As designed" completes a bug too: the person who decides reads the reason
        names = [state, str(fields.get("System.Reason") or "")]
        return RecordState(done=done, status=", ".join(name for name in names if name))

    def test_connection(self, connection: Connection) -> None:
        """Read the types of links between work items: a short list, within the scope."""
        connection.http.request("GET", "/_apis/wit/workitemrelationtypes", query=API_VERSION)


def _edit_url(connection: Connection, project: str) -> str:
    """Address of the work items of a project, without their number."""
    return f"{connection.base_url}/{quote(project)}/_workitems/edit/"
