# Triage par l'API REST

La page [triage](../../usage/triage.md) décrit les décisions dans l'interface web. Cette page donne
les limites, les réglages et les appels de l'API REST.

## Qui peut décider

Seule une **session** (compte local ou OIDC, voir [comptes utilisateurs](../../usage/user-accounts.md))
avec la permission `findings.triage` peut changer un statut, relever une criticité ou commenter :
un jeton Bearer, même `admin`, reçoit `403`. Un agent ne fait que proposer un statut avec l'outil
MCP `propose_finding_status` (voir [statut d'un finding](../../reference/prompts-tools.md#statut-dun-finding)).

## Limites et réglages

| Élément | Limite | Réglage |
|---|---|---|
| **Motif** d'une acceptation | 10 à 1000 caractères ; facultatif pour un faux positif (10 à 1000 s'il est saisi) | — |
| **Date d'expiration** | 90 jours par défaut, au plus `SECREVIEW_MAX_DISMISSAL_DAYS` (`365`) | [configuration](../../reference/configuration.md) |
| **Sans expiration** | Permis pour une acceptation sauf avec `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false` ; un faux positif n'expire jamais | [configuration](../../reference/configuration.md) |
| Simple validation | Sous `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` (`medium` par défaut), une acceptation ne demande ni motif ni date ; variable vide : toute acceptation les demande | [configuration](../../reference/configuration.md) |
| **Justification** d'une criticité | 10 à 1000 caractères | — |
| Commentaire | 2000 caractères au plus, secrets masqués | — |

## Statut d'un finding

```bash
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42 \
  -d '{"status": "accepted", "reason": "Internal tool, not exposed to the Internet", "expires_on": "2027-01-31"}'
# {"id": 42, "status": "accepted", "status_approver": "alice", "status_expires_at": "2027-01-31T00:00:00Z", …}
curl -X DELETE -H "Authorization: Bearer $SESSION" \
  https://secreview.example.com/api/v1/findings/42/proposal    # rejette la proposition de l'agent
```

Les règles de `PATCH` :

- `open`, `fixed` et `acknowledged` (**Lu**) prennent un motif facultatif et aucune date
  d'expiration.
- `acknowledged` est réservé à un finding `info` (`422` pour un risque, `403` avec un jeton
  Bearer). Un finding `info` ne peut pas être `accepted` (`422`).
- `422` couvre aussi un motif manquant ou trop court, une date d'expiration passée ou trop
  lointaine, ou une date donnée pour `open` / `fixed`.
- Sans `expires_on`, un faux positif n'expire jamais, une acceptation non plus, sauf si
  `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false` (`422`).
- Sous `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY`, `{"status": "accepted"}` suffit.

`GET /api/v1/me` renvoie `permanent_acceptance` (l'appelant peut-il accepter sans expiration) et
`risk_acceptance_min_severity` (`null` : toute acceptation exige motif et date).

## Plusieurs findings à la fois

```bash
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings \
  -d '{"finding_ids": [42, 43, 57], "status": "false_positive", "reason": "Test fixtures, never deployed"}'
# [{"id": 42, "status": "false_positive", "status_approver": "alice", …}, {"id": 43, …}, {"id": 57, …}]
```

`PATCH /api/v1/findings` applique une même décision (`status`, `reason`, `expires_on`, mêmes
règles) à tous les findings de `finding_ids` :

- 1000 findings au plus, quelle que soit la taille de page `SECREVIEW_MAX_LIST_LIMIT` ;
- tout ou rien : rien n'est enregistré si l'un est refusé (`422`, le message le nomme) ou hors de
  la portée de l'appelant (`404`) ;
- un motif et une date d'expiration sont exigés dès qu'un finding atteint
  `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` ;
- chaque finding a son propre événement d'audit `finding.status_changed`.

## Findings du code et vulnérabilités des dépendances

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/findings?project=shop-api&dimension=dependencies"
# {"project": "shop-api", "total": 4, "dimension_totals": {"code": 12, "dependencies": 4}, "findings": […]}
```

Paramètres de `GET /api/v1/findings` :

| Paramètre | Effet |
|---|---|
| `dimension` | `code` ou `dependencies` ; sans lui, les deux |
| `project` | Peut être répété ; `project` de la réponse vaut alors `null` |
| `sort_by` | `severity` (défaut), `title`, `project`, `location` ou `reported` |
| `sort_direction` | `desc` (défaut) ou `asc` |
| `proposed` | `true` : findings avec un statut proposé par un agent |
| `proposed_status` | `fixed`, `accepted`, `false_positive`, peut être répété |

`dependencies` désigne les findings de catégorie `dependency` (casse et espaces ignorés).
D'anciens rapports ont enregistré `dependencies`, `deps` ou `sca`, qui comptent aussi, comme
pour la gate. `dimension_totals` compte les résultats de chaque dimension avec les autres
filtres, quelle que soit `dimension` : ce sont les nombres du filtre de type de la page
**Findings**.

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/finding-counts?project=shop-api"
# {"code": 12, "dependencies": 4, "proposed": 3, "acceptances": 5, "acceptances_expired": 0, "acceptances_due": 1}
```

`GET /api/v1/finding-counts` compte ce qui attend une personne :

- les risques ouverts du code et des dépendances ;
- les findings avec une proposition ;
- les risques acceptés avec une date d'expiration, ceux expirés, et ceux expirés ou expirant dans
  les 14 jours.

`project` peut être répété ; sans lui, tous les projets lisibles sont comptés.

## Finding signalé de nouveau

Le serveur reconnaît un problème à son empreinte : projet, règle ou CWE, fichier et titre, sans
le numéro de ligne, comme dans [SARIF](sarif.md).

Pour un finding de catégorie `dependency` avec un `rule_id`, le titre est ignoré :

- un avis (`GHSA-`, `CVE-`, `PYSEC-`...) est reconnu à son seul identifiant, quel que soit le
  fichier (un scan le signale sur le lockfile, une revue sur le manifeste) ;
- une règle d'hygiène (`DEP-*`) est reconnue à son identifiant et au nom du fichier.

Quand une règle vise plusieurs lignes d'un fichier, les occurrences sont appariées dans l'ordre
des lignes si leur nombre est inchangé (le code a bougé), sinon seulement sur la même ligne. Une
nouvelle occurrence n'hérite jamais de la décision d'une autre : elle est ouverte.

Une nouvelle occurrence reprend de la précédente :

- une acceptation ou un faux positif encore valide, avec motif, approbateur et date
  d'expiration : la gate, `scan-codebase` et `scan-deps` ne bloquent pas de nouveau ;
- les commentaires et une criticité relevée ;
- une proposition d'agent en attente (acceptation ou faux positif).

Un finding **corrigé** qui revient est de nouveau **ouvert**.

Un finding apparié d'une revue signalé avec une sévérité plus faible garde la précédente (avant
toute hausse par une personne). Seuls les scans du serveur Controller (scans de code et de
dépendances des pipelines) peuvent la baisser. Le `review_type` est déclaré par le client et ne
permet pas de les distinguer.

L'occurrence précédente reste dans son rapport, marquée **Signalé de nouveau : voir le finding
FN**. Elle ne peut plus être triée (`422`) ni envoyée par un connecteur (`409`). Listes,
compteurs, gate et tendance ne comptent que la dernière ; la tendance et le délai de correction
partent de la première (`first_seen_at`). Un finding qu'un rapport ultérieur ne signale plus
n'est pas fermé.

`save_security_report` et les scans de pipeline renvoient :

| Champ | Findings |
|---|---|
| `recurring_findings` | Déjà signalés par un rapport précédent |
| `carried_decisions` | Décisions reportées sur eux |
| `kept_severities` | Signalés plus bas, sévérité précédente gardée |
| `dismissed_findings` | Encore acceptés ou faux positifs : stockés, hors `risk_level` et `findings_by_severity` |

## Criticité d'un finding

```bash
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42/severity \
  -d '{"severity": "critical", "reason": "Endpoint reachable without authentication"}'
# {"id": 42, "severity": "critical", "original_severity": "medium", "severity_changed_by": "alice", …}
```

Une criticité plus basse ou inchangée, ou une justification absente, reçoit `422`. L'export
Markdown et `get_security_report` affichent la criticité du rapport, l'analyste, la date et la
justification ; le changement est inscrit au journal d'audit (`finding.severity_changed`).

## Acceptations de risque et commentaires

```bash
curl -H "Authorization: Bearer $SESSION" \
  "https://secreview.example.com/api/v1/risk-acceptances?project=shop-api"
# {"project": "shop-api", "total": 1, "acceptances": [{"id": 42, "status": "accepted", "expired": false, "comments_total": 1, …}]}
curl -H "Authorization: Bearer $SESSION" https://secreview.example.com/api/v1/findings/42/comments
# [{"id": 7, "finding_id": 42, "author": "alice", "body": "Renew it after the audit", "created_at": "…"}]
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42/comments -d '{"body": "Renew it after the audit"}'
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings/42 -d '{"status": "open"}'    # supprimer l'acceptation
```

Paramètres de `GET /api/v1/risk-acceptances` :

| Paramètre | Effet |
|---|---|
| `limit`, `offset` | Pagination, `limit` plafonné par `SECREVIEW_MAX_LIST_LIMIT` |
| `project` | Peut être répété (`project` de la réponse vaut `null`) ; sans lui, tous les projets lisibles |
| `state` | `active`, `expiring`, `expired`, peut être répété |
| `severity` | Peut être répété |
| `search` | Cherche dans titre, règle, fichier, projet, approbateur et motif |
| `dated` | `true` ou `false` : avec ou sans date d'expiration |

`total` compte les acceptations correspondantes. La vue s'ouvre à
`/ui/findings?view=acceptances` (l'ancienne `/ui/risk-acceptances` y mène).

Aucune route de l'API ne modifie ni ne supprime un commentaire. Toute personne qui lit le projet
voit les commentaires ; chacun est inscrit au journal d'audit (`finding.commented`). Accepter un
risque, ou l'accepter de nouveau avec un autre motif, ajoute le motif aux commentaires ; changer
la date d'expiration n'en ajoute aucun.

## API des vulnérabilités

`GET /api/v1/vulnerabilities` renvoie les mêmes données, par exemple pour un script qui surveille
les nouveaux avis, avec un [jeton API](../../usage/tokens.md) :

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/vulnerabilities?search=CVE-2021-44228"
```

| Paramètre | Valeur |
|---|---|
| `search` | Paquet, `paquet@version` ou identifiant d'avis ; absent : ce qui touche les projets |
| `project` | Uniquement ce qui touche ce projet, peut être répété |
| `severity` | `critical`, `high`, `medium` ou `low`, peut être répété |
| `exploited` | `true` : uniquement les vulnérabilités dont l'exploitation est connue |
| `sort_by`, `sort_direction` | `published` (par défaut), `severity` ou `epss` ; `desc` (par défaut) ou `asc` |
| `limit`, `offset` | Page (50 par défaut, au plus `SECREVIEW_MAX_LIST_LIMIT`) |

Chaque avis a son `cvss_score` (CVSS v3, `null` si inconnu), son `exploited_since` (CISA KEV), son `epss` (0 à 1) et ses `impacts` (projet, paquet,
version, fichier, `recommended_upgrade`, `report_id`). `projects_unchecked` nomme les projets non
vérifiés, à traiter comme « inconnus ».

`GET /api/v1/vulnerabilities/csv` prend les mêmes recherche, filtre et tri et renvoie l'export
CSV. Son en-tête `X-Export-Truncated` vaut `true` quand il a été coupé.

`GET /api/v1/vulnerabilities/packages` renvoie la vue **Paquets**, et
`GET /api/v1/vulnerabilities/packages/csv` son export, avec les mêmes paramètres sauf :

- `sort_by` vaut `severity` (par défaut, les exploités d'abord), `epss`, `package` ou `projects` ;
- `search` ne cherche que parmi les paquets utilisés par les projets.

Chaque paquet a sa `version`, sa pire `severity`, la version vers laquelle monter (`upgrade`, `null` sans
correctif connu), le nombre d'avis qui la touchent encore (`unresolved`), ses `advisories` et ses `uses`
(projet, fichier, `report_id`).

## API des notifications

`GET /api/v1/notifications` renvoie les lignes de la [cloche](../../usage/index.md#notifications),
la plus urgente d'abord, selon les permissions de l'appelant :

```bash
curl -H "Authorization: Bearer $TOKEN" https://secreview.example.com/api/v1/notifications
# [{"kind": "advisories_failed", "level": "danger", "count": 1, "at": "2027-01-01T03:00:12", "version": null, "project": null}]
```

`level` vaut `danger`, `warning` ou `info`, et `count` est le nombre d'éléments. `at` est la date
concernée (mise à jour échouée, dernier import, première expiration) et `version` la version
disponible.

`exploited_vulnerabilities` et `new_vulnerabilities` ont une ligne par `project`, ou une seule avec `project` à `null` au-delà de 5
projets. Une session web les marque comme lues avec le `at` de la plus récente (`403` pour un
jeton, qui reçoit toujours celles encore d'actualité) :

```bash
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/notifications/read -d '{"until": "2027-01-01T03:04:10.120000+00:00"}'
```
