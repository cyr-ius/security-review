# Contrôle d'accès par l'API REST

Les pages [rôles et permissions](../usage/access-control.md) et
[projets](../usage/projects.md) décrivent le modèle dans l'interface web. Cette page donne les
limites, les règles détaillées et les appels de l'API REST (permission `users.manage` pour les
rôles, les rôles et projets des utilisateurs, les membres des projets et les correspondances
OIDC).

## Limites

| Élément | Limite |
|---|---|
| Rôles créés par les administrateurs | 100 au plus |
| Rôles d'un utilisateur | 100 au plus |
| Projets d'un utilisateur | 200 au plus ; au-delà (avec les correspondances OIDC), le compte n'a aucun accès |
| Membres définis d'un coup sur un projet | 500 au plus |
| Correspondances OIDC | 500 au plus, une par valeur du claim (200 caractères au plus), chacune de 100 rôles et 50 projets au plus |

Un rôle ne porte que des droits sur tout le serveur Controller : un rôle avec `reports.read`,
`reports.write` ou `findings.triage` est refusé (`422`). Ces droits par projet se donnent avec chaque projet d'un
utilisateur (`projects[].permissions`, au moins un) et avec tous les projets
(`all_projects_permissions`). Seul un projet connu peut être donné (`404` sinon).

`users.manage` couvre aussi les réglages OIDC, puisqu'ils décident qui reçoit quel rôle.

Une correspondance peut donner le rôle `admin` sans administrateur.

À la connexion d'un
utilisateur portant une valeur de `SECREVIEW_OIDC_ADMIN_GROUPS` ([OIDC](oidc.md)) qu'aucune
correspondance ne nomme, une correspondance vers `admin` est créée, avec la lecture, l'écriture
et le triage de tous les projets. Une correspondance qui nomme déjà la valeur est laissée telle
qu'elle a été modifiée ; une correspondance supprimée est recréée. Les valeurs du claim
qu'aucune correspondance ne nomme sont ignorées.

## Rôles et utilisateurs

```bash
# Un rôle, puis une utilisatrice qui l'a, lit « billing » et lit et trie « crm »
curl -X POST https://secreview.example.com/api/v1/roles \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "Auditor", "description": "", "permissions": ["audit.read"]}'
curl -X POST https://secreview.example.com/api/v1/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"username": "alice", "role_ids": [2], "projects": [{"project": "billing"}, {"project": "crm", "permissions": ["reports.read", "findings.triage"]}]}'
# La lecture de tous les projets pour le compte 7 (ses rôles et ses projets sont gardés)
curl -X PUT https://secreview.example.com/api/v1/users/7 \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"all_projects_permissions": ["reports.read"]}'
```

| Route | Effet |
|---|---|
| `GET /api/v1/permissions` | Permissions qu'un rôle peut porter, et si elles s'appliquent par projet |
| `GET`, `POST /api/v1/roles` ; `PUT`, `DELETE /api/v1/roles/{id}` | Rôles, avec le nombre d'utilisateurs et de correspondances OIDC qui donnent chacun |
| `POST /api/v1/users` | Crée un utilisateur avec ses rôles (`role_ids`), ses droits par projet sur tous les projets (`all_projects_permissions`) et ses projets (`projects`, chacun avec ses `permissions`, la lecture par défaut) |
| `PUT /api/v1/users/{id}` | Remplace les rôles, les droits par projet sur tous les projets ou les projets d'un utilisateur ; un champ absent reste inchangé, ceux de ses correspondances OIDC sont gardés |
| `GET /api/v1/access/projects?search=&limit=` | Projets connus dont le nom contient `search` (tous les projets, y compris ceux que l'appelant ne lit pas), 200 au plus |
| `GET`, `PUT /api/v1/access/projects/{project}/members` | Utilisateurs qui ont un projet, avec leurs permissions (voir plus bas) |
| `GET`, `PUT /api/v1/oidc/mappings` | Correspondances OIDC, remplacées toutes à la fois ([OIDC](oidc.md#correspondances-oidc)) |



Chaque membre d'un projet est accompagné de :

- `permissions` : celles données sur ce projet ;
- `all_projects_permissions` : celles détenues sur tous les projets, par l'utilisateur ou ses
  correspondances OIDC (lecture seule).

Un utilisateur qui n'a que tous les projets a des `permissions` vides. Il ne compte ni dans la
version de la liste ni dans le `PUT`.

Un champ inconnu (comme l'ancien `group_ids`) est refusé (`422`). Le rôle intégré `admin` ne peut
être ni modifié ni supprimé. Supprimer un autre rôle le retire des utilisateurs et des
correspondances OIDC qui le donnent. Un rôle utilisé par un jeton ne peut pas être supprimé.

```bash
curl -X PUT https://secreview.example.com/api/v1/access/projects/billing/members \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"members": [{"user_id": 7}, {"user_id": 9, "permissions": ["reports.read", "findings.triage"]}]}'
```

Le `GET` des membres d'un projet et des correspondances OIDC renvoie la version de la liste dans
l'en-tête `ETag`. Renvoyez-la dans `If-Match` avec le `PUT` :

- si un autre administrateur a modifié la liste entre-temps, le `PUT` est refusé (`412`) :
  rechargez et recommencez ;
- sans `If-Match` (ou avec `*`), la liste est remplacée quel que soit son contenu.

L'interface web l'envoie toujours.

```bash
etag=$(curl -s -o /dev/null -D - https://secreview.example.com/api/v1/oidc/mappings \
  -H "Authorization: Bearer $ADMIN_TOKEN" | awk 'tolower($1) == "etag:" {print $2}' | tr -d '\r')
curl -X PUT https://secreview.example.com/api/v1/oidc/mappings \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -H "If-Match: $etag" -d '{"mappings": [{"claim": "secops", "role_ids": [2]}]}'
```

Chaque changement est écrit dans le [journal d'audit](audit-log.md) (`role.*`,
`user.roles_changed`, `user.projects_changed`, `oidc.mappings_changed`). En CLI,
`security-review-controller user set-access` change les rôles et projets d'un compte, et
`security-review-controller role list` / `role mappings` liste les rôles et les correspondances
OIDC (voir [CLI](../reference/cli.md#security-review-controller)).

## Permissions de l'appelant

`GET /api/v1/me` renvoie les permissions de l'appelant, chacune avec ses projets (`null` : tous
les projets). `role` vaut toujours `user` pour une session web, sinon le rôle du jeton.

- Un utilisateur qui ne gère que les jetons et les normes ne lit aucun projet.
- Une permission donne aussi celles qu'elle comprend : `rules.manage` donne `rules.read`,
  `standards.manage` donne `standards.read`.
- Une session web ne passe jamais pour un jeton `admin`, même avec toutes les permissions : les
  routes réservées aux jetons (`/metrics`, les scans de pipeline) la refusent.

```json
{"client": "alice", "role": "user", "projects": null,
 "permissions": {"reports.read": null, "findings.triage": ["crm"]}, …}
```

Un compte sans aucune permission ne peut pas se connecter, et ses sessions ouvertes s'arrêtent.
Retirer le dernier détenteur de `users.manage` (supprimer son compte, ses rôles, la permission de
son rôle ou la correspondance OIDC qui la lui donne) est refusé avec `409` ou `422`.

Une connexion
OIDC ne la retire jamais : les valeurs du claim qui la donnaient sont gardées, avec un
avertissement dans les journaux et un événement `user.roles_changed`.

`users.manage` et `settings.manage` sont
[protégées](../usage/access-control.md#permissions-protegees). Un administrateur détient toutes
les permissions sur tout le serveur Controller : le rôle `admin`, un jeton `admin` ou un jeton
`api` de rôle `admin`. Tout autre appelant reçoit `403` et un événement d'audit `access.denied`
quand il :

| Action | Routes |
|---|---|
| Crée, modifie ou supprime un rôle qui en contient une | `/roles` |
| Donne ou retire un tel rôle | `POST /users`, `PUT /users/{id}`, `PUT /oidc/mappings` |
| Modifie ou teste les réglages OIDC | `PUT /oidc/settings`, `POST /oidc/settings/test` |
| Modifie, supprime ou réinitialise le mot de passe d'un tel compte | `PUT` et `DELETE /users/{id}`, `POST /users/{id}/password` |
| Permet de recréer un compte OIDC supprimé | `DELETE /users/revoked/{username}` |

La CLI, exécutée par l'opérateur du serveur, n'est pas limitée.

## Projets

### Projets connus

Un projet est connu dès qu'il a une ligne en base : créé par son premier rapport, un jeton qui
l'atteint, une validation ou une création dans l'interface web. Une demande en attente ne rend pas
un projet connu.

### Lecture d'un projet demandé

La validation d'un projet demandé par un agent
([enrôlement](architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)) l'ajoute
aux projets de l'utilisateur demandeur avec `reports.read` et `reports.write`, jamais plus (en créant le projet s'il est nouveau ;
pour un projet existant, la demande est une demande d'accès, que seul un utilisateur doté de
`users.manage` valide), et créer un projet l'ajoute de la même façon à son créateur. Voir aussi
[lecture du projet](../usage/sso.md#lecture-du-projet).

### Création d'un projet

`POST /api/v1/projects` crée un projet, depuis une session de l'interface web uniquement. Le seul
jeton qui crée un projet est le jeton MCP personnel d'un utilisateur doté de `projects.create`,
par l'outil `request_project` de son agent. Le serveur Controller ajoute le projet au compte avec
`reports.read` et `reports.write`.

```bash
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects -d '{"project": "mobile-app"}'
# {"project": "mobile-app", "reports_total": 0, "last_report_at": null, …}
```

Un projet connu est refusé (`409`). Un projet encore en attente n'est pas encore connu : le créer
règle la demande de son créateur (les demandes des autres utilisateurs deviennent des demandes
d'accès). Chaque création est écrite dans le journal d'audit (`project.created`).

### Adhésion automatique à un projet

Un utilisateur doté de `projects.autojoin` rejoint un projet existant par l'outil
`request_project` de son agent. Le serveur Controller :

- ajoute le projet au compte avec `reports.read` et `reports.write` ;
- règle sa demande en attente sur ce projet ;
- écrit `project.joined` dans le journal d'audit.

Un utilisateur qui lit déjà 200 projets est refusé.

`PUT /api/v1/projects/{project}/autojoin` bloque (`true`) ou autorise de nouveau (`false`)
l'adhésion automatique. Il faut `users.manage`, une session de l'interface web et un projet que
l'appelant lit (un autre répond `404`). Un projet bloqué affiche `"autojoin_blocked": true` dans
`GET /api/v1/projects` ; les utilisateurs déjà arrivés gardent leur accès. Chaque changement est
audité (`project.autojoin_changed`).

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/autojoin -d '{"blocked": true}'
# {"project": "mobile-app", "autojoin_blocked": true}
```

### Revue complète du code d'un projet

`GET /api/v1/projects/{project}/codebase-review` donne la
[revue complète du code](../usage/projects.md#revue-complete-du-code) demandée à l'agent MCP sur
un projet que l'appelant lit :

| Champ | Signification |
|---|---|
| `requested`, `requested_at` | Demande en attente et sa date |
| `interval_days` | Intervalle réglé sur le projet |
| `policy_interval_days` | Intervalle de sa [politique de sécurité](../review/policies.md#revue-complete-periodique) |
| `effective_interval_days` | Le plus court, qui s'applique |
| `last_review_at`, `next_due_at`, `due` | Dernière revue, prochaine, et retard éventuel |
| `reasons` | `requested`, `interval` |
| `default_branch`, `default_branch_pinned` | Branche qui compte, et si une personne l'a fixée |

`PUT` sur la même route exige `findings.triage` sur le projet et une session de l'interface web.
`requested` demande une revue (`false` retire une demande en attente). `interval_days` règle
l'intervalle du projet (1 à 3650, `null` pour aucun). `GET /api/v1/projects` affiche
`"codebase_review_due": true` quand une revue est due. Chaque changement est audité
(`project.codebase_review_changed`).

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/codebase-review \
  -d '{"requested": true, "interval_days": 90}'
```

`PUT /api/v1/projects/{project}/default-branch` fixe la
[branche par défaut](../usage/projects.md#branche-par-defaut) (`{"branch": "main"}`) : l'agent ne
la modifie alors plus. `{"branch": null}` la libère, et elle est gardée jusqu'à ce que l'agent
en signale une autre.

Il faut `findings.triage` sur le projet et une session de l'interface web (un jeton Bearer reçoit
`403`). Un projet hors de la portée de l'appelant répond `404`, un nom invalide `422`. Un
changement est audité (`project.default_branch_changed`).

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/default-branch \
  -d '{"branch": "main"}'
```

### Carte d'identité d'un projet

`GET /api/v1/projects/{project}/profile` donne la
[carte d'identité](../usage/projects.md#carte-didentite) d'un projet que l'appelant lit :

- `fields` : pour chaque champ connu, `value`, `source` (`person` ou `agent`), `evidence`, et
  `reported_value` quand l'agent signale une autre valeur ;
- `internet_exposed`, `to_confirm` (des valeurs viennent de l'agent seul), `missing` (ce qui est
  demandé à l'agent), `reported_at`, `confirmed_at`.

`PUT` sur la même route confirme toute la carte ; un champ omis ou `null` n'est plus confirmé. Il
faut `findings.triage` sur le projet et une session de l'interface web (un jeton Bearer reçoit
`403`). Un projet hors portée répond `404`, une valeur invalide `422`. Un changement est audité
(`project.profile_changed`).

| Champ | Valeurs |
|---|---|
| `reference` | Référence interne, par une personne seule : 64 caractères au plus, lettres, chiffres et `. _ / : # -`, sans espaces |
| `description` | 500 caractères au plus, en un seul paragraphe, secrets masqués |
| `kinds` | `api`, `web_app`, `library`, `cli`, `worker`, `mobile`, `infrastructure` |
| `exposure` | `internet`, `partner`, `internal`, `not_deployed` |
| `urls` | 20 au plus, sans identifiants, requête ni fragment |
| `authentication` | `none`, `session`, `oidc`, `api_key`, `mtls` |
| `sensitive_data` | `none`, `personal`, `payment`, `health` |
| `business_criticality` | Par une personne seule : `low`, `moderate`, `high`, `critical` |
| `protections` | `none`, `waf`, `cdn`, `api_gateway` |

```bash
curl -X PUT -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/profile \
  -d '{"kinds": ["api"], "exposure": "internet", "urls": ["https://api.example.com"]}'
```

`GET /api/v1/projects/{project}/waf` donne ses [recommandations WAF](../usage/projects.md#recommandations-waf), et
`GET /api/v1/projects` affiche `"internet_exposed": true` pour un projet exposé et
`"profile_to_confirm": true` tant que sa carte a des valeurs à confirmer.

### Référentiels de sécurité d'un projet

`GET /api/v1/projects/{project}/frameworks` donne la
[synthèse par référentiel](../usage/projects.md#referentiels-de-securite) d'un projet que
l'appelant lit. Un projet hors de sa portée répond `404`.

| Champ | Contenu |
|---|---|
| `branch` | Branche par défaut, `null` si inconnue |
| `last_codebase_review_at`, `last_dependency_scan_at` | Derniers contrôles |
| `frameworks` | `owasp-top10-2025`, `cra-annex-1` |
| `risk` | [Risque estimé](../usage/projects.md#risque-estime) |

Chaque référentiel a `unclassified_findings` et des `requirements` : `id`, `status` (`findings`,
`reviewed`, `partial`, `not_assessed`, `manual`), `open_findings`, `worst_severity`,
`accepted_findings`, `top_cwes`, `checks_done`, `checks_total`.

`risk` contient :

- `inherent` et `residual` (`low`, `moderate`, `high`, `critical`, `null` tant que les champs
  nommés par `missing` sont à confirmer) ;
- `serious_findings` (critiques et élevés, ouverts ou acceptés) ;
- `proofs` : `id` (`code_review`, `dependency_scan`, `no_serious_finding`, `authentication`,
  `waf`) et `state` (`met`, `missing`, `stale`, `incomplete`, `unconfirmed`).

```bash
curl -H "Authorization: Bearer $TOKEN" \
  https://secreview.example.com/api/v1/projects/mobile-app/frameworks
```

`GET /api/v1/projects/{project}/frameworks/report` ajoute le contenu du
[rapport PDF](../usage/projects.md#rapport-pdf-pour-un-auditeur-externe) :

- `generated_at`, `last_codebase_review_commit`, `open_findings_by_severity`,
  `accepted_findings_total` ;
- `findings` : ouverts puis acceptés, 500 au plus, sans code, emplacement, motif ni personne ;
- `checks` : les points de checklist de la dernière revue complète.

Le `component` d'un finding de dépendance donne `package`, `version`, `ecosystem`,
`advisory_id`, `cves`, `cvss_score` (CVSS v3, `null` si l'avis n'en a pas) et `fixed_version`.
Il vaut `null` pour les autres findings.

### Renommage d'un projet

`POST /api/v1/projects/{project}/rename` renomme un projet (`projects.delete`), depuis une
session de l'interface web uniquement : un jeton ne renomme jamais un projet. Le nouveau `name`
est normalisé ; un nom déjà connu donne `409`, un projet inconnu `404`. Le renommage se fait en
une transaction :

- ses rapports, et les empreintes de leurs findings et de leurs envois par les connecteurs,
  recalculées pour qu'un rapport suivant sous le nouveau nom retrouve les mêmes problèmes et
  garde leur triage ;
- ses destinations de connecteurs, propositions de règles OpenGrep, tickets de scan et demandes
  en attente ;
- le projet dans les correspondances OIDC et dans les jetons ; ses membres gardent leurs
  permissions.

Un nom qu'une correspondance OIDC donne déjà (projet pas encore créé) est refusé avec `409` : le
renommage ouvrirait le projet aux utilisateurs de cette correspondance, ce qui demande
`users.manage`.

```bash
curl -X POST -H "Authorization: Bearer $SESSION" -H "Content-Type: application/json" \
  https://secreview.example.com/api/v1/projects/mobile-app/rename -d '{"name": "mobile"}'
# {"project": "mobile", "previous_name": "mobile-app", "reports": 3, "findings": 12, "tokens_changed": 1, "mappings_changed": []}
```

Le journal d'audit garde les événements de l'ancien nom et enregistre `project.renamed` ; les
jetons et les correspondances OIDC modifiés ont leurs propres événements
(`token.projects_changed`, `oidc.mappings_changed`). Les empreintes SARIF des findings changent
avec le nom.

### Suppression d'un projet

`DELETE /api/v1/projects/{project}` supprime un projet, depuis une session de l'interface web
uniquement : un jeton ne supprime jamais un projet. La suppression se fait en une transaction :

- ses rapports, avec leurs findings et les commentaires de ces findings ;
- le projet dans les projets des utilisateurs ;
- le projet dans les correspondances OIDC : une correspondance qui n'a plus de projet est
  supprimée (jamais laissée atteindre tous les projets) ;
- le projet dans les jetons : un jeton qui n'atteint plus aucun autre projet est révoqué (jamais
  laissé atteindre tous les projets), les autres gardent leurs autres projets.

```bash
curl -X DELETE -H "Authorization: Bearer $SESSION" \
  https://secreview.example.com/api/v1/projects/mobile-app
# {"project": "mobile-app", "reports": 3, "findings": 12, "members_removed": 2, "mappings_changed": [], …}
```

Le journal d'audit garde les événements du projet et enregistre `project.deleted`, avec les
nombres dans ses détails ; les correspondances OIDC et les jetons changés ou supprimés ont leurs
propres événements (`oidc.mappings_changed`, `token.revoked`, `token.projects_changed`). Un projet
inconnu donne `404`.
