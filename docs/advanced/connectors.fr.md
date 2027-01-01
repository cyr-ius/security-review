# Connecteurs en détail

La page [connecteurs](../usage/connectors/index.md) décrit les connecteurs dans l'interface web.
Cette page donne les variables, l'envoi automatique, le contenu envoyé, les garanties et l'API
REST.

## Activation

La page **Connecteurs** (Administration, permission `settings.manage`) présente chaque connecteur
disponible sous forme de carte : son état, le nombre de projets qui l'utilisent, un
**interrupteur** et une **roue crantée** qui ouvre ses paramètres (onglets **Connexion** et
**Projets**).

Chaque connecteur est **désactivé par défaut** : rien ne passe par lui tant qu'un administrateur
ne l'a pas activé. Un connecteur ne peut être activé qu'une fois sa connexion configurée ; le
désactiver arrête aussitôt l'envoi à la main et l'envoi automatique. Chaque changement est
enregistré dans le journal d'audit (`connector.changed`, `{"enabled": true}`).

`SECREVIEW_CONNECTORS_ENABLED` est le verrou de l'opérateur :

| Valeur | Effet |
|---|---|
| `true` (défaut) | Les interrupteurs de la page décident ; chaque connecteur est désactivé tant qu'il n'a pas été activé |
| `false` | Tous les connecteurs sont verrouillés : rien n'est envoyé, les interrupteurs ne peuvent pas être activés, **Tester la connexion** est refusé |

```bash
SECREVIEW_CONNECTORS_INTERVAL_SECONDS=300   # période de l'envoi automatique
SECREVIEW_CONNECTORS_CAFILE=/etc/ssl/corp-ca.pem   # facultatif : autorité de certification interne
```

## Envoi d'un finding

Un utilisateur qui peut trier le projet (permission `findings.triage`) voit un bouton
**Envoyer vers** (un par connecteur) sur chaque carte de finding dont le projet a une
destination. Une fois l'enregistrement créé, la carte affiche sa clé, avec un lien
vers l'enregistrement. Un échec est affiché sur la carte avec sa raison (identifiants refusés,
clé de projet inconnue...).

L'envoi automatique a lieu toutes les `SECREVIEW_CONNECTORS_INTERVAL_SECONDS` (300 par défaut),
20 findings au plus par connecteur et par passage, les plus sévères d'abord. Un finding en échec
est réessayé 5 fois au plus, 15 minutes après le premier échec, puis avec un délai doublé.

### Un enregistrement par problème

Un finding retrouvé par un rapport ultérieur (même projet, règle, fichier et titre :
l'[empreinte SARIF](reports/sarif.md)) réutilise l'enregistrement de la première occurrence :
aucun nouvel enregistrement n'est créé. Envoyer un finding qui a déjà son enregistrement le
renvoie.

### Contenu envoyé

Chaque connecteur reçoit le même contenu :

- un titre (`[HIGH] shop-api: SQL injection`) ;
- projet, sévérité, emplacement, règle, CWE, OWASP, branche et commit ;
- un lien vers le rapport (avec `SECREVIEW_PUBLIC_URL`) ;
- description, preuve et recommandation, et l'empreinte du problème.

Les textes du rapport sont de nouveau masqués (secrets) avant de partir. La page de chaque connecteur
décrit où arrive chaque champ.

### Enregistrements fermés

Avec `SECREVIEW_<CONNECTEUR>_CLOSED_RECORDS=propose` (`SECREVIEW_JIRA_CLOSED_RECORDS`..., ou **Quand un
ticket est fermé** dans la page ; `ignore` par défaut), le serveur Controller relit chaque enregistrement
dont le finding est encore ouvert, au plus une fois par heure et 50 enregistrements par connecteur et par
passage. Un enregistrement terminé laisse une proposition `fixed` sur la dernière occurrence du finding,
signée du nom du connecteur :

| Connecteur | Terminé quand |
|---|---|
| Jira | Le statut est dans la catégorie *Done* ; le motif de la proposition cite la résolution (*Won't do* est aussi terminé) |
| ServiceNow | L'enregistrement n'est plus actif, ou l'incident est *Resolved* ; un incident *Canceled* n'est pas terminé |
| GitHub | Le ticket est fermé comme terminé, pas comme *not planned* ni comme doublon |
| GitLab | Le ticket est fermé |
| Azure DevOps | L'état est dans la catégorie *Completed*, pas *Removed* ; le motif de la proposition cite celui de l'état |

- Le statut, la gate et la posture ne changent pas : une personne décide.
- Une proposition par fermeture ; une proposition en attente n'est jamais remplacée.
- Le compte doit aussi pouvoir **lire** les enregistrements.
- Un enregistrement qui n'est plus sur le système configuré n'est pas lu : changer l'URL ne fait jamais
  correspondre le ticket de même numéro ailleurs.

## Sécurité

- Connexions sortantes du **serveur Controller** uniquement, chaque connecteur désactivé par défaut
  (activé par un administrateur, ou verrouillé par `SECREVIEW_CONNECTORS_ENABLED=false`), en
  **HTTPS** avec vérification du certificat (`SECREVIEW_CONNECTORS_CAFILE` pour une autorité
  interne), par le [proxy sortant](../reference/configuration.md#proxy-sortant).
- **Les redirections sont refusées** : elles emporteraient les identifiants ailleurs. Délai de
  15 secondes, réponse bornée à 1 Mio.
- Les secrets saisis dans la page sont stockés en base **en clair**, comme le secret client
  OIDC : l'API ne les renvoie jamais (`***`), les journaux ne nomment que les réglages modifiés,
  l'événement d'audit les masque. Préférez les variables (secret Kubernetes) si la base n'est pas
  protégée comme un secret.
- Un échec conserve un code court et un extrait borné du message d'erreur du système, masqué et
  sans les identifiants.
- Un secret est lié à l'hôte de son URL : une nouvelle URL exige de ressaisir ses secrets, même
  après la suppression de l'URL, et un secret défini par une variable exige une URL définie par
  une variable, pour qu'un jeton enregistré ne parte jamais vers un autre hôte.
- Un connecteur tiers n'est chargé que si `SECREVIEW_CONNECTORS_PLUGINS` le nomme, et s'exécute
  avec les droits du serveur Controller : n'installez que du code de confiance.
- Événements d'audit : `connector.changed` (connexion ou interrupteur), `connector.target_changed`
  (destination d'un projet), `finding.exported` (enregistrement créé ou réutilisé, avec sa clé ;
  acteur `auto` pour l'envoi automatique).

## API REST

| Route | Permission | Rôle |
|---|---|---|
| `GET /api/v1/settings/connectors` | `settings.manage` | Chaque connecteur avec ses champs et sa connexion (secrets `***`) et son interrupteur (`enabled`), plugins autorisés, `SECREVIEW_CONNECTORS_ENABLED` (`enabled`) |
| `GET /api/v1/connectors` | toutes | Connecteurs disponibles (`kind`, `name`) |
| `PUT /api/v1/settings/connectors/{kind}` | `settings.manage` | Modifie des champs d'une connexion (`{"url": ..., "api_token": ...}`) ; `null` ou `""` supprime la valeur enregistrée ; `404` pour un connecteur inconnu |
| `PUT /api/v1/settings/connectors/{kind}/enabled` | `settings.manage` | Active ou désactive un connecteur (`{"enabled": true}`) ; `422` tant que sa connexion n'est pas configurée ou si `SECREVIEW_CONNECTORS_ENABLED=false` |
| `POST /api/v1/settings/connectors/{kind}/test` | `settings.manage` | Teste les valeurs enregistrées et celles du corps, non enregistrées, que le connecteur soit activé ou non ; envoie un message de test par un connecteur de notification |
| `GET /api/v1/connectors/targets` | `settings.manage` | Destinations des projets |
| `PUT /api/v1/projects/{project}/connector-targets/{kind}` | `settings.manage` | `{"destination": "SEC", "auto_min_severity": "high"}` (`null` : à la main uniquement, toujours le cas d'un connecteur de notification, dont la destination est un webhook) |
| `DELETE /api/v1/projects/{project}/connector-targets/{kind}` | `settings.manage` | Supprime une destination (les enregistrements sont conservés) |
| `GET /api/v1/connectors/destinations` | toutes | Projets et connecteurs par lesquels l'appelant peut envoyer des findings |
| `POST /api/v1/findings/{id}/exports/{kind}` | `findings.triage` | Envoie un finding : `201` avec son export ; `409` si le connecteur est désactivé, ou si la connexion ou la destination manque ; `502` si le système le refuse |

```bash
curl -X POST -H "Authorization: Bearer $TOKEN" \
  https://secreview.example.com/api/v1/findings/42/exports/jira
# {"kind": "jira", "state": "sent", "external_key": "SEC-12", "url": "https://acme.atlassian.net/browse/SEC-12", …}
```

Les exports d'un finding figurent aussi dans sa liste `exports`, dans les rapports et les listes
de findings (API REST et outils MCP).

Import depuis [Artifactory](../usage/connectors/artifactory.md) et [Harbor](../usage/connectors/harbor.md) :

| Route | Permission | Rôle |
|---|---|---|
| `GET /api/v1/artifacts/applications?search=` | `settings.manage` | Applications des dépôts listés dont le chemin contient le texte (50 au plus) |
| `GET /api/v1/artifacts/links` | `settings.manage` | Applications associées à tous les projets |
| `POST /api/v1/projects/{project}/artifacts` | `settings.manage` | Associe une application : `{"application": "docker-prod-local/acme/orders"}` ; `404` si le projet n'existe pas (`POST /api/v1/projects` le crée) |
| `PUT /api/v1/projects/{project}/artifacts/{id}` | `settings.manage` | Comment reconnaître la version en production : `{"production_rule": "env=prod"}`, `"latest"`, ou `null` (à la main) |
| `GET /api/v1/artifacts/unlinked` | `settings.manage` | Applications associées à aucun projet, avec un nom de projet suggéré (500 au plus, `truncated` s'il y en a d'autres) |
| `POST /api/v1/artifacts/repository-names` | `settings.manage` | `{"versions": [...]}` (20 au plus) : nom du dépôt Git de chacune, d'après son build-info |
| `GET /api/v1/artifacts/requests` | `settings.manage` | Applications demandées par les membres |
| `POST /api/v1/artifacts/requests/{id}/approve`, `DELETE /api/v1/artifacts/requests/{id}` | `settings.manage` | Approuve (`422` si l'application n'a aucune version) ou rejette une demande |
| `POST /api/v1/projects/{project}/artifacts/requests` | `reports.write` sur le projet | Demande une application : `{"application": "docker-prod-local/acme/orders"}`, 10 demandes en attente au plus |
| `DELETE /api/v1/projects/{project}/artifacts/{id}` | `settings.manage` | Dissocie une application (les rapports sont conservés) |
| `GET /api/v1/projects/{project}/artifacts` | `reports.read` sur le projet | Ses applications, leur dernier import, et si l'appelant peut importer maintenant (`importable`) |
| `GET /api/v1/projects/{project}/artifacts/status` | `reports.read` sur le projet | Dernière version et version en production de chaque application, et si une autre a été importée (`outdated`) |
| `GET /api/v1/projects/{project}/artifacts/{id}/versions` | `reports.write` sur le projet | Versions livrées, la plus récente d'abord (100 au plus) |
| `POST /api/v1/projects/{project}/artifacts/import` | `reports.write` sur le projet | Importe une version de chaque application (voir ci-dessous) |

L'import attend `{"versions": ["docker-prod-local/acme/orders/1.4.2/manifest.json"]}` et répond :

| Code | Sens |
|---|---|
| `201` | Importé : `report_id`, `components` et `vulnerabilities` |
| `409` | Le connecteur est désactivé, ou un autre import est en cours |
| `422` | Une version n'a aucune dépendance à importer |
| `502` | Artifactory, Xray ou Harbor échoue |

## Jira

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_JIRA_URL` | — | Adresse de Jira, `https://` uniquement (`https://acme.atlassian.net`, ou l'URL de base d'un Data Center) |
| `SECREVIEW_JIRA_USERNAME` | — | Jira Cloud : adresse e-mail du compte, utilisée avec un jeton d'API. Vide : le jeton est un jeton d'accès personnel Data Center, envoyé comme jeton Bearer |
| `SECREVIEW_JIRA_API_TOKEN` | — | Jeton d'API (Cloud) ou jeton d'accès personnel (Data Center) |
| `SECREVIEW_JIRA_ISSUE_TYPE` | `Bug` | Type des tickets créés |

Le compte n'a besoin que de créer des tickets : les permissions *Parcourir les projets* et
*Créer des tickets* sur les projets utilisés.

Les textes du rapport sont placés dans des blocs `{noformat}` : écrits par un agent, ils ne sont
jamais interprétés comme du balisage wiki (liens, images chargées depuis un autre site).

## ServiceNow

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_SERVICENOW_URL` | — | Adresse de l'instance, `https://` uniquement |
| `SECREVIEW_SERVICENOW_USERNAME` | — | Compte (authentification basique) |
| `SECREVIEW_SERVICENOW_PASSWORD` | — | Son mot de passe |
| `SECREVIEW_SERVICENOW_TABLE` | `incident` | Table des enregistrements |

Le compte n'a besoin que du droit de créer des enregistrements dans la table (le rôle `itil`
pour `incident`).

## GitHub

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_GITHUB_URL` | — | Adresse de l'API GitHub, `https://` uniquement : `https://api.github.com`, ou `https://<hôte>/api/v3` pour GitHub Enterprise Server |
| `SECREVIEW_GITHUB_TOKEN` | — | Jeton d'accès personnel à granularité fine (*Issues : lecture et écriture* sur les dépôts utilisés) ou jeton classique (scope `repo`), envoyé comme jeton Bearer |

La destination d'un projet est un dépôt, `propriétaire/dépôt`. **Tester** lit la limite de débit
du jeton (`GET /rate_limit`), que GitHub refuse pour un jeton invalide. Le lien d'une issue est
construit à partir de l'adresse de l'API (`https://github.com/...` pour `api.github.com`).

Les issues GitHub n'ont pas d'indicateur de confidentialité : envoyez les findings vers un dépôt
privé.

## GitLab

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_GITLAB_URL` | — | Adresse de GitLab, `https://` uniquement (`https://gitlab.com`) |
| `SECREVIEW_GITLAB_TOKEN` | — | Jeton d'accès personnel, de groupe ou de projet avec le scope `api`, envoyé dans l'en-tête `PRIVATE-TOKEN` |
| `SECREVIEW_GITLAB_CONFIDENTIAL` | `true` | `false` crée des tickets visibles par quiconque lit le projet |

La destination d'un projet est son ID numérique : son chemin serait envoyé encodé (`%2F`), ce que
le client HTTP des connecteurs refuse. **Tester** lit l'utilisateur du jeton
(`GET /api/v4/user`). Le lien d'un ticket doit être sur l'adresse configurée.

Pour GitHub et GitLab, les textes du rapport sont placés dans des portions et des blocs de code
dont le délimiteur est plus long que tout délimiteur du texte : écrits par un agent, ils ne
mentionnent jamais personne, ne chargent aucune image, n'ajoutent aucun lien et, dans GitLab,
n'exécutent aucune commande rapide. Le lien vers le rapport est le seul lien actif.

## Azure DevOps

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_AZURE_DEVOPS_URL` | — | Adresse de l'organisation (`https://dev.azure.com/acme`) ou de la collection d'un serveur, `https://` uniquement |
| `SECREVIEW_AZURE_DEVOPS_TOKEN` | — | Jeton d'accès personnel avec le scope *Work Items (read and write)*, envoyé en authentification Basic |
| `SECREVIEW_AZURE_DEVOPS_WORK_ITEM_TYPE` | `Bug` | Type des éléments de travail créés |

API REST 7.1 : un serveur doit être Azure DevOps Server 2022.1 ou plus récent. **Tester** lit les types de liens entre éléments de travail
(`GET /_apis/wit/workitemrelationtypes`). À un jeton invalide ou expiré, Azure DevOps répond par une
redirection vers la page de connexion, qui est refusée : l'erreur affiche `HTTP 302`. Chaque texte du
rapport est échappé dans la description HTML.

## Notifications

Les connecteurs **Slack / Mattermost**, **Microsoft Teams**, **E-mail** et **Webhook** envoient les
[notifications](../usage/connectors/notifications.md) de la cloche, jamais un finding.

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_SLACK_URL` | — | Webhook entrant de Slack ou Mattermost, `https://` uniquement, secret |
| `SECREVIEW_SLACK_MIN_LEVEL` | `danger` | Niveau minimal envoyé : `danger`, `warning` ou `info` |
| `SECREVIEW_TEAMS_URL` | — | Webhook d'un workflow Teams, `https://` uniquement, secret |
| `SECREVIEW_TEAMS_MIN_LEVEL` | `danger` | Niveau minimal envoyé : `danger`, `warning` ou `info` |
| `SECREVIEW_EMAIL_URL` | — | Serveur SMTP : `smtp://hôte[:587]` (STARTTLS) ou `smtps://hôte[:465]` (TLS) |
| `SECREVIEW_EMAIL_USERNAME` | — | Compte ; vide, avec le mot de passe, pour un serveur sans authentification |
| `SECREVIEW_EMAIL_PASSWORD` | — | Son mot de passe, secret |
| `SECREVIEW_EMAIL_SENDER` | — | Adresse de l'expéditeur |
| `SECREVIEW_EMAIL_RECIPIENTS` | — | Adresses séparées par des virgules (500 caractères au plus) |
| `SECREVIEW_EMAIL_MIN_LEVEL` | `danger` | Niveau minimal envoyé : `danger`, `warning` ou `info` |
| `SECREVIEW_WEBHOOK_URL` | — | Adresse qui reçoit le document JSON (`POST`), `https://` uniquement, secrète |
| `SECREVIEW_WEBHOOK_SIGNING_SECRET` | — | Signe chaque document |
| `SECREVIEW_WEBHOOK_MIN_LEVEL` | `danger` | Niveau minimal envoyé : `danger`, `warning` ou `info` |

- **Rythme** : toutes les `SECREVIEW_CONNECTORS_INTERVAL_SECONDS`. Un échec est réessayé 5 fois au
  plus, 15 minutes après le premier, puis avec un délai doublé.
- **Une seule fois** : chaque envoi est une ligne en base, partagée par les réplicas du serveur
  Controller, supprimée une fois le problème réglé.
- **Nouvelles vulnérabilités critiques** : un message par mise à jour OSV et par webhook, avec 10 noms
  de projet au plus. Celles révélées il y a plus de 24 heures ne sont plus envoyées.
- **Webhook d'un projet** : toute adresse `https://`, définie par un administrateur. L'API et le
  journal d'audit n'en montrent que l'hôte (`https://hooks.slack.com/***`), et la modification
  suivante la redemande.
- **E-mail** : TLS est obligatoire (un serveur sans STARTTLS est refusé) et son certificat vérifié
  (`SECREVIEW_CONNECTORS_CAFILE`). La connexion est directe : le proxy HTTP sortant ne transporte pas
  d'e-mail. Chaque destinataire voit les autres. Si le serveur n'en refuse que certains, le message
  compte comme envoyé et le journal donne le nombre de refus ; le message de test les nomme.
- **Réponse** d'un webhook : tout `2xx` est un succès, son contenu est ignoré.

Le connecteur **Webhook** envoie :

```json
{
  "id": "0f6c1f4f2c0b4c0e8a3f5d1b7e9a2c44",
  "kind": "new_vulnerabilities",
  "level": "danger",
  "title": "New critical vulnerabilities in shop-api: 2",
  "project": "shop-api",
  "count": 2,
  "url": "https://secreview.example.com/ui/vulnerabilities?severity=critical&project=shop-api"
}
```

`id` est le même quand un document est renvoyé après un échec. `project` n'est rempli que pour le
webhook d'un projet, et `url` exige l'adresse publique du serveur.

Avec un secret de signature, deux en-têtes authentifient le document : `X-Secreview-Timestamp` (heure
Unix) et `X-Secreview-Signature`, le HMAC-SHA256 de l'horodatage, d'un point et du corps brut.
Refusez une signature fausse ou un horodatage ancien :

```python
expected = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
valid = (
    hmac.compare_digest(f"sha256={expected}", signature) and abs(time.time() - int(timestamp)) < 300
)
```

## Artifactory

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_ARTIFACTORY_URL` | — | Adresse de la plateforme JFrog, `https://` uniquement, sans `/artifactory` ni `/xray` |
| `SECREVIEW_ARTIFACTORY_TOKEN` | — | Jeton d'accès avec la permission *Read* sur les dépôts et les builds, envoyé comme jeton Bearer |
| `SECREVIEW_ARTIFACTORY_REPOSITORIES` | — | Dépôts qu'il peut lire, séparés par des virgules |

Ce connecteur ne fait que lire : aucun finding ne lui est jamais envoyé, et il n'a pas de
destination. Sa connexion, son interrupteur et ses garanties sont ceux des autres connecteurs, sauf
ses limites :

- réponses de 20 Mio au plus, SBOM décompressé de 50 Mio au plus ;
- délai de 60 secondes ;
- un import à la fois par processus du serveur Controller ;
- l'archive est lue en mémoire, rien n'est écrit sur le disque.

- **Tester** recherche un fichier dans les dépôts, puis lit la version de Xray.
- Un import appelle Xray (`summary/artifact`, puis `component/exportDetails`) et, pour une image
  sans dépendance applicative, le build-info d'Artifactory.
- Les demandes, leurs décisions, le changement des associations et l'import sont enregistrés dans le journal d'audit
  (`project.artifacts_changed`).

## Harbor

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_HARBOR_URL` | — | Adresse de Harbor, `https://` uniquement |
| `SECREVIEW_HARBOR_USERNAME` | — | Nom complet du compte robot (`robot$secreview`), envoyé avec son secret en authentification Basic |
| `SECREVIEW_HARBOR_PASSWORD` | — | Secret du compte robot |
| `SECREVIEW_HARBOR_PROJECTS` | — | Projets de Harbor qu'il peut lire, séparés par des virgules |

Même rôle, mêmes garanties et mêmes bornes qu'[Artifactory](#artifactory), avec un SBOM de 50 Mio au plus. Il
lit au plus 1 000 dépôts par projet et les 100 dernières images taguées d'une application.

- **Tester** lit un dépôt de chaque projet.
- Un import lit l'image, puis son SBOM SPDX (`additions/sbom`). Il ne demande jamais à Harbor d'en générer.
- Le paramètre `source` (`artifactory` par défaut, ou `harbor`) indique le registre où cherchent les routes
  (`/artifacts/applications`, `/artifacts/unlinked`), et le même champ du corps là où une application est
  associée ou demandée. `/artifacts/repository-names` ne concerne qu'Artifactory.
- La règle de la version en production est `latest` ou `label=<nom>`.

## Connecteurs tiers

Un connecteur publié par un paquet Python (point d'entrée du groupe
`security_review.connectors`) s'installe à côté du serveur Controller, puis s'**autorise** par le nom
de son point d'entrée : installer un paquet ne suffit pas.

```bash
uv pip install secreview-acme-connector         # in the image or the environment of the Controller server
SECREVIEW_CONNECTORS_PLUGINS=acme               # comma separated
SECREVIEW_ACME_URL=https://risk.acme.example/api
SECREVIEW_ACME_API_KEY=...
```

Le serveur Controller charge les connecteurs autorisés au démarrage. Il refuse de démarrer si l'un :

- manque ;
- est écrit pour une autre version de l'API ;
- déclare une variable du serveur lui-même (`SECREVIEW_<TYPE>_<CHAMP>` ne doit pas être un réglage
  existant).

La page **Connecteurs** l'affiche sous forme de carte marquée **Tiers**, désactivé tant qu'il n'a pas
été activé. Un connecteur s'exécute dans le serveur Controller avec ses droits : n'installez et
n'autorisez que du code de confiance, comme toute dépendance.
