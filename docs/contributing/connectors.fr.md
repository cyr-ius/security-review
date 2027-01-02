# Écrire un connecteur

Un connecteur tiers est un paquet Python que le serveur Controller charge pour envoyer les findings
vers un autre système. Cette page s'adresse à ses développeurs ; pour installer et autoriser un
connecteur, voir [Connecteurs tiers](../usage/connectors/third-party.md).

Un connecteur est une sous-classe de `Connector` (module `security_review.connectors.api`,
version `API_VERSION = 2`). L'exemple complet
[`examples/connector`](https://github.com/sec-review/security-review/tree/master/examples/connector)
est un paquet à copier : il transforme chaque finding en risque d'un registre Acme.

## Exemple

```python
from security_review.connectors.api import (
    Connection,
    Connector,
    ConnectorError,
    ConnectorField,
    ExportedFinding,
    FindingContent,
)


class AcmeConnector(Connector):
    kind = "acme"  # identifier: exports, URLs, SECREVIEW_ACME_* variables
    name = "Acme Risk"  # display name
    url_placeholder = "https://risk.acme.example/api"
    fields = (  # the URL field is added by the Controller server
        ConnectorField(
            name="api_key",
            label="API key",
            secret=True,
            required=True,
            translations={"fr": {"label": "Clé d'API"}},
        ),
    )
    destination = ConnectorField(
        name="destination", label="Risk register", required=True, pattern=r"[A-Z0-9_-]{1,40}"
    )

    def auth_headers(self, values):
        return {"X-Api-Key": values["api_key"]}

    def export_finding(
        self, connection: Connection, destination: str, content: FindingContent
    ) -> ExportedFinding:
        answer = connection.http.request(
            "POST",
            f"/registers/{destination}/risks",
            json_body={"title": content.summary, "description": content.text()},
        )
        if not isinstance(answer.get("id"), str):
            raise ConnectorError("invalid", "acme sent no risk id")
        return ExportedFinding(key=answer["id"], url=f"{connection.base_url}/risks/{answer['id']}")

    def test_connection(self, connection: Connection) -> None:
        connection.http.request("GET", "/me")
```

```toml
# pyproject.toml of the package
[project.entry-points."security_review.connectors"]
acme = "acme_connector:AcmeConnector"
```

## Éléments d'un connecteur

| Élément | Rôle |
|---|---|
| `kind` | Lettres minuscules, chiffres et `_` (2 à 20 caractères, pas `connectors`) ; enregistré avec les exports |
| `fields` | `ConnectorField` : `name`, `label`, `secret`, `required`, `default`, `help`, `placeholder`, `pattern` (correspondance complète), `max_length`, `choices` (seules valeurs acceptées), `translations` (`{"fr": {"label": ..., "help": ...}}`) |
| `destination` | Ce qu'un administrateur choisit par projet ; surchargez `check_destination` pour la normaliser |
| `auth_headers(values)` | En-têtes d'authentification, ajoutés par le serveur Controller à chaque requête |
| `export_finding(connection, destination, content)` | Crée l'enregistrement du finding et renvoie `ExportedFinding(key, url)` (lien `https://`) |
| `test_connection(connection)` | Requête en lecture seule qui exige des identifiants valides |
| `record_state(connection, destination, record)` | Facultatif : lit l'état d'un enregistrement (`RecordState(done, status)`). La redéfinir ajoute le champ [`closed_records`](../advanced/connectors.md#enregistrements-fermes). Vérifiez que `record.url` est sur `connection.base_url` |

## Connecteur de notification

Pour envoyer les [notifications](../usage/connectors/notifications.md) au lieu des findings, dérivez
`Notifier` et écrivez `send_notification` à la place de `export_finding` :

```python
class AcmeChat(Notifier):
    kind = "acme_chat"
    name = "Acme Chat"
    url_secret = True  # the URL is a webhook: masked, may have a query
    destination_is_url = True  # the destination of a project is another webhook
    destination = ConnectorField(name="destination", label="Webhook", secret=True, required=True)

    def auth_headers(self, values):
        return {}

    def send_notification(self, connection, destination, content):
        connection.http.deliver(json.dumps({"text": content.title}).encode())
```

- `content` est un `NotificationContent` : `notification_id`, `kind`, `level`, `title`, `project`,
  `count`, `url`. Échappez `title` si le système interprète un balisage.
- `connection.http.deliver(body, headers)` envoie un document JSON à l'URL configurée elle-même et
  ignore le contenu de la réponse.
- Avec `smtp = True`, l'URL est un serveur SMTP (`smtp://` ou `smtps://`) et
  `connection.mail.send(message, sender, recipients, login)` envoie un `EmailMessage` en TLS, à la place
  de `connection.http`.
- `test_connection` envoie un message de test. Le champ `min_level` est ajouté par le serveur
  Controller.

## Garanties du serveur Controller

Ce que le serveur Controller garantit, quel que soit le connecteur :

- `connection.http.request(method, path, json_body=..., query=..., content_type=...)` est la seule sortie : `path`
  est relatif à l'URL configurée (aucun autre hôte), en HTTPS, par le proxy sortant, **sans suivre
  les redirections**, délai de 15 secondes, réponse JSON bornée à 1 Mio ; un échec lève
  `ConnectorError` (`auth`, `refused`, `unreachable`, `invalid`) sans les secrets ;
- `content` est déjà masqué : `summary`, `facts`, `sections` (textes écrits par un agent :
  échappez-les si le système interprète un balisage), `text()` (description en texte brut),
  `fingerprint`, `report_url` ;
- la réservation (pas d'enregistrement en double), la réutilisation de l'enregistrement d'un
  problème retrouvé, le résultat enregistré, l'audit et les nouvelles tentatives de l'envoi
  automatique ;
- toute autre exception du connecteur devient l'erreur `invalid`, sans son message (il pourrait
  contenir une valeur de la connexion).

Un connecteur ne doit jamais ouvrir de connexion lui-même, journaliser les valeurs de ses champs,
ni modifier autre chose que l'enregistrement qu'il crée.
