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

**Ouvert**, **Corrigé** et **Lu** (`acknowledged`, finding `info` uniquement, `422` pour un
risque, `403` avec un jeton Bearer) acceptent un motif facultatif et aucune date d'expiration.
Un finding `info` ne peut pas être `accepted` (`422`). Un motif absent ou trop court, une date
d'expiration passée ou trop lointaine, ou une date d'expiration pour `open` / `fixed` reçoit
`422`. Sans `expires_on`, un faux positif n'expire jamais, une acceptation non plus, sauf si
`SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED=false` (`422`) ; `GET /api/v1/me` renvoie
`permanent_acceptance` pour indiquer si l'appelant peut le faire. Sous
`SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY`, `reason` et `expires_on` sont facultatifs pour
`accepted` (`{"status": "accepted"}` suffit) ; `GET /api/v1/me` renvoie ce seuil dans
`risk_acceptance_min_severity` (`null` : toute acceptation les exige).

## Plusieurs findings à la fois

```bash
curl -X PATCH -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/findings \
  -d '{"finding_ids": [42, 43, 57], "status": "false_positive", "reason": "Test fixtures, never deployed"}'
# [{"id": 42, "status": "false_positive", "status_approver": "alice", …}, {"id": 43, …}, {"id": 57, …}]
```

`PATCH /api/v1/findings` applique la même décision (`status`, `reason`, `expires_on`, mêmes
règles que ci-dessus) à chaque finding de `finding_ids`, au plus 1000 findings
(quelle que soit la taille de page `SECREVIEW_MAX_LIST_LIMIT`), tout ou rien : si un finding est refusé (`422`, le message le
désigne) ou hors du périmètre de l'appelant (`404`), rien n'est enregistré. Une acceptation
exige un motif et une date d'expiration dès que l'un des findings atteint
`SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY`. Chaque finding a son propre événement
`finding.status_changed` au journal d'audit.

## Findings du code et vulnérabilités des dépendances

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/findings?project=shop-api&dimension=dependencies"
# {"project": "shop-api", "total": 4, "dimension_totals": {"code": 12, "dependencies": 4}, "findings": […]}
```

`GET /api/v1/findings` accepte `dimension=code` ou `dimension=dependencies` (les findings de
catégorie `dependency`, sans tenir compte de la casse ni des espaces, ou `dependencies`, `deps`
ou `sca` enregistrés par un rapport antérieur à leur normalisation, que le gate compte aussi
comme dépendances) ; sans lui, les deux sont listés. `dimension_totals` compte les findings de chaque dimension qui répondent aux autres
filtres (statut, sévérité, recherche...), quelle que soit `dimension` : ce sont les nombres
affichés dans le filtre de type de la page **Findings**. `project` peut être répété (l'un des projets
suffit ; `project` vaut alors `null` dans la réponse).
`sort_by` (`severity` par défaut, `title`, `project`, `location` ou `reported`) et
`sort_direction` (`desc` par défaut, ou `asc`) trient la liste. `proposed=true` garde les findings dont un agent
propose un statut, et `proposed_status` (`fixed`, `accepted`, `false_positive`, peut être répété)
ceux qui portent cette proposition.

```bash
curl -H "Authorization: Bearer $TOKEN" \
  "https://secreview.example.com/api/v1/finding-counts?project=shop-api"
# {"code": 12, "dependencies": 4, "proposed": 3, "acceptances": 5, "acceptances_expired": 0, "acceptances_due": 1}
```

`GET /api/v1/finding-counts` compte ce qui attend une personne : risques ouverts du code et des
dépendances, findings avec une
proposition, risques acceptés avec une date d'expiration et, parmi eux, ceux qui ont expiré, puis ceux qui ont expiré ou expirent dans les 14 jours.
`project` peut être répété ; sans lui, tous les projets que l'appelant peut lire sont comptés.

## Finding signalé de nouveau

Le serveur reconnaît un problème à son empreinte : projet, règle ou CWE, fichier et titre, sans
le numéro de ligne, comme en [SARIF](sarif.md). Un finding de catégorie `dependency` avec un
`rule_id` ignore son titre : un avis (`GHSA-`, `CVE-`, `PYSEC-`...) est reconnu à son seul
identifiant, quel que soit le fichier (un scan le signale sur le lockfile, une revue sur le
manifeste), et une règle d'hygiène (`DEP-*`) à son identifiant et au nom du fichier. Quand une règle trouve plusieurs lignes d'un
fichier, les occurrences sont appariées dans l'ordre des lignes si leur nombre n'a pas changé
(le code a bougé), sinon seulement sur la même ligne : une nouvelle occurrence n'hérite jamais de
la décision prise sur une autre, elle est ouverte. Une proposition d'agent en attente
(acceptation ou faux positif) est reprise aussi. Un finding apparié d'une revue signalé avec
une sévérité plus faible garde la sévérité de son rapport précédent (avant toute hausse par une
personne) ; seuls les scans du serveur Controller (scans du code et des dépendances du pipeline)
peuvent la baisser. Le `review_type` est déclaré par le client et ne permet pas de les
distinguer.

L'occurrence précédente ne peut plus être triée (`422`) ni envoyée par un connecteur (`409`). La
tendance et le délai de correction partent de la première occurrence (`first_seen_at`).
`save_security_report` et les scans du pipeline renvoient `recurring_findings` (findings déjà
signalés par un rapport précédent), `carried_decisions` (décisions reprises sur eux),
`kept_severities` (findings signalés plus bas qui ont gardé leur sévérité précédente) et
`dismissed_findings` (findings encore acceptés ou marqués comme faux positifs : enregistrés,
mais exclus de `risk_level` et de `findings_by_severity`).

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

`GET /api/v1/risk-acceptances` accepte `limit` (plafonné par `SECREVIEW_MAX_LIST_LIMIT`) et
`offset` ; `project` peut être répété (l'un des projets suffit ; `project` vaut alors `null`
dans la réponse) ; sans `project`, il liste tous les projets que l'appelant peut lire. `state`
(`active`, `expiring`, `expired`) et `severity` peuvent aussi être répétés, et `search` cherche dans le
titre, la règle, le fichier, le projet, l'approbateur et le motif ; `dated=true` ou `dated=false` garde
celles avec ou sans date d'expiration ; `total` compte les acceptations qui
répondent aux filtres. La vue s'ouvre à l'adresse `/ui/findings?view=acceptances` (l'ancienne adresse
`/ui/risk-acceptances` y mène).

Aucune route de l'API ne modifie ni ne supprime un commentaire. Toute personne qui lit le projet
voit les commentaires ; chacun est inscrit au journal d'audit (`finding.commented`). Accepter un
risque, ou l'accepter de nouveau avec un autre motif, ajoute le motif aux commentaires ; changer
la date d'expiration n'en ajoute aucun.
