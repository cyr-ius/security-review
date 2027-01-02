# Serveur Controller

Le **serveur Controller** (`security-review-controller`) est le processus des personnes et des
pipelines : il sert l'interface web, l'API REST et les routes de pipeline, gère le schéma de la
base et exécute les tâches de fond. Il n'appelle jamais le serveur MCP : les deux partagent la
base (voir [Architecture](index.md)).

## Ce qu'il sert

| Route | Utilisée par | Identifiant |
|---|---|---|
| `/ui/` | les personnes (navigateur) : [interface web](../../usage/index.md) | aucun pour les fichiers statiques ; les données viennent de l'API |
| `/api/v1/auth/` | la page de connexion : mot de passe et connexion [OIDC](../oidc.md) | aucun |
| `/api/v1/` | l'interface web, les scripts, Swagger | session web, jeton `admin` ou `api` |
| `/api/v1/ci/` | [`security-review-ci`](ci.md) : gate, SARIF, tendance, scans du code et des dépendances, revues des agents sans MCP | jeton `ci` (personnel ou non) |
| `/api/v1/ide/` | les éditeurs (serveur LSP de `security-review-ci`) : [routes des éditeurs](#routes-des-editeurs) | jeton `ide` ou rôle web ; jamais `mcp` ni `ci` |

| `/api/v1/scan/content` | le serveur MCP : `scan_code` [délégué au serveur Controller](../../review/analysis/opengrep.md#scans-de-fragments-scan_code) (ne lit ni n'enregistre rien ; `404` tant que la délégation est désactivée) | jeton `mcp` ou `admin` de l'agent, relayé |
| `/api/v1/scan/tickets` | le serveur MCP : ticket à usage unique de `scan_codebase` ([scan lancé par l'agent](../../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase)), utilisé ensuite par `security-review-ci` sur `/api/v1/ci/scan/code` et `/scan/deps` | jeton `mcp` ou `admin` de l'agent, relayé |
| `/engine/v1/enroll`, `/engine/v1/token` | les [moteurs de scan](scan-engine.md#enrolement-et-jetons-dacces) : enrôlement, puis jeton d'accès OAuth (`client_credentials`) ; servies seulement avec `SECREVIEW_SCAN_ENGINE_TOKEN` | secret partagé des moteurs, puis client de chaque moteur |
| `/api/v1/scan/rule-tests` | le serveur MCP : [test d'une règle](../../review/analysis/opengrep.md#test-dune-regle-proposee) proposée avec `propose_opengrep_rule` (ne lit ni n'enregistre rien ; `404` tant que la délégation est désactivée) | jeton `mcp` ou `admin` de l'agent, relayé |
| `/api/v1/engine/` | les moteurs de scan : leurs règles et règles OpenGrep ([règles](scan-engine.md#regles)) | jeton d'accès d'un moteur enrôlé uniquement |
| `/metrics` | Prometheus ([métriques](../../reference/metrics.md)) | jeton `metrics` ou `admin` |
| `/api/docs` | Swagger : documentation OpenAPI de l'API REST, sans données, seulement avec `SECREVIEW_SWAGGER_ENABLED=true` | aucun (les appels demandent un [jeton API](../../usage/tokens.md#jetons-api)) |
| `/api/ci-client/` | uv : [téléchargement de `security-review-ci`](ci.md#depuis-le-serveur-controller), sauf avec `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false` | aucun |
| `/api/health` | l'interface web, qui vérifie la disponibilité de l'API au chargement (ne révèle ni la version ni les réglages) | aucun |
| `/api/favicon.svg` | icône de l'interface web et de Swagger | aucun |
| `/.well-known/oauth-authorization-server`, `/authorize`, `/token`, `/register`, `/revoke` | les hôtes MCP : [connexion OAuth](../mcp-oauth.md), seulement avec `SECREVIEW_MCP_OAUTH_ENABLED=true` ; elles servent aussi les éditeurs (portée `ide`) | aucun (PKCE ; l'autorisation passe par une session web) |
| `/healthz` | sondes (`HEALTHCHECK` Docker, Kubernetes) | aucun |

Les rôles des jetons sont décrits dans [Rôles](../../usage/tokens.md), leur gestion
dans [Jetons Bearer](../bearer-tokens.md).

### Routes des éditeurs

Les routes sous `/api/v1/ide/` acceptent un jeton `ide`
([connexion OAuth des éditeurs](../mcp-oauth.md#editeurs-portee-ide)) ou un rôle web (session,
jeton `api` ou `admin`).

| Route | Contenu |
|---|---|
| `GET findings` | Findings ouverts d'un projet, par branche et par fichier, paginés, avec l'adresse de chaque finding |
| `GET gate` | Gate par branche |
| `GET branches` | Branches des rapports et commit de leur dernier rapport, pour trouver la branche de base de l'éditeur |
| `GET events` | [Flux d'événements](../ide.md#mises-a-jour-en-direct) : le projet a changé, sans aucun finding |
| `POST scan` | Scan d'un fichier, jamais enregistré |

## Démarrage

`security-review-controller serve` (port `8000` dans l'image, `--host` et `--port` sinon) :

1. migre le schéma (voir [Migrations du schéma](#migrations-du-schema)) ;
2. vérifie les réglages (TLS, OIDC, OSV, syslog, connecteurs) : une valeur invalide l'arrête
   avec le code `2` ;
3. crée le [premier administrateur](#premier-administrateur) tant qu'aucun compte n'existe ;
4. installe ou met à jour en base les
   [règles OpenGrep par défaut](../../review/analysis/opengrep.md#regles-par-defaut), avec ou sans
   OpenGrep, après avoir importé une fois les fichiers de règles d'une version précédente (un échec est
   journalisé et ne l'arrête pas) ;
5. démarre les tâches de fond, puis sert les routes.

## Migrations du schéma

Le serveur Controller migre le schéma à son démarrage ; le serveur MCP HTTP ne le fait jamais. Commandes,
verrou entre réplicas et tâche de migration dédiée : voir
[Base de données](../database.md#migrations-du-schema).

## Tâches de fond

| Tâche | Activée par | Détails |
|---|---|---|
| Mise à jour quotidienne des avis OSV | `SECREVIEW_OSV_AUTO_UPDATE=true` ou la page **Base OSV** (désactivée par défaut) | [Mise à jour automatique par le serveur Controller](../../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller) |
| Purge des rapports sans finding et du journal d'audit | `SECREVIEW_EMPTY_REPORT_RETENTION_DAYS` (90), `SECREVIEW_AUDIT_RETENTION_DAYS` (365), `SECREVIEW_AUDIT_MAX_EVENTS` | [Conservation](../database.md#conservation-des-rapports-sans-findings), [conservation de l'audit](../audit-log.md#conservation) |
| Envoi du journal d'audit vers syslog | un serveur syslog défini dans l'environnement ou dans l'interface | [Envoi vers syslog](../audit-log.md#envoi-vers-syslog) |
| Envoi automatique des findings par les connecteurs | un connecteur activé, un seuil de sévérité sur le projet ; `SECREVIEW_CONNECTORS_ENABLED=false` verrouille tout | [Connecteurs](../../usage/connectors/index.md) |
| Lecture des tickets, pour proposer comme corrigés les findings des tickets fermés | **Quand un ticket est fermé** dans la connexion d'un connecteur activé | [Connecteurs](../../usage/connectors/index.md#quand-un-ticket-est-ferme) |
| Envoi des notifications vers Slack, Teams, un webhook ou par e-mail | un connecteur de notification activé ; `SECREVIEW_CONNECTORS_ENABLED=false` verrouille tout | [Notifications](../../usage/connectors/notifications.md) |

Le serveur MCP n'en exécute aucune.

## Connexions sortantes

Le serveur Controller est le seul processus qui peut se connecter à l'extérieur, et chaque
connexion est **désactivée par défaut** :

- le téléchargement OSV, et les données d'exploitation (KEV, EPSS) téléchargées avec lui ;
- le fournisseur [OIDC](../oidc.md) ;
- la recherche d'une nouvelle version et de ses avis de sécurité
  (`SECREVIEW_UPDATE_CHECK_ENABLED`) ;
- le serveur syslog ;
- les connecteurs (imports depuis Artifactory et Harbor compris).

Elles passent en HTTPS (syslog : UDP, TCP ou TLS), par le proxy sortant (`HTTPS_PROXY`,
`NO_PROXY`, ou la page **Général**). Voir
[Sécurité et limites](../../reference/security.md).

## Exposition

Exposez le serveur Controller avec TLS ([intégré ou reverse proxy](../tls.md)) aux personnes
(interface web, jetons personnels) et aux runners des pipelines. Derrière un reverse proxy ou un
Ingress :

- réglez `SECREVIEW_FORWARDED_ALLOW_IPS` sur l'adresse du proxy, sinon tous les clients
  partagent son adresse pour la limitation des connexions et la limite de débit ;
- réglez `SECREVIEW_PUBLIC_URL` sur l'URL publique racine du serveur Controller, sans `/ui`
  (ou renseignez-la sur la page **Général**).

Le serveur Controller recopie cette URL en base au démarrage. Le serveur MCP l'y lit, pour
qu'un agent sans jeton valide sache où en créer un. Tant qu'elle est inconnue, un bandeau en
haut de l'interface web le signale aux administrateurs (permission `settings.manage`) et
renvoie au champ.

## Plusieurs réplicas

Le serveur Controller peut tourner en plusieurs réplicas sur la même base PostgreSQL :

- les migrations s'attendent (verrou consultatif) ;
- les sessions sont partagées grâce à `SECREVIEW_SECRET_KEY` : donnez la même valeur à tous les
  réplicas ;
- les compteurs de connexion et de limite de débit sont tenus en base ;
- un seul réplica à la fois télécharge les avis OSV ;
- un lot syslog n'est envoyé qu'une fois.

Pour retirer les scans du serveur Controller plutôt que d'ajouter des réplicas, utilisez les
[moteurs de scan](scan-engine.md).

Derrière un répartiteur de charge :

- Aucune affinité de session n'est nécessaire : les sessions et la
  [file d'attente des scans de code](ci.md#file-dattente-des-scans-de-code) sont en base.
- Réglez la taille des corps, le délai de lecture (15 minutes) et `SECREVIEW_FORWARDED_ALLOW_IPS`
  comme derrière un [reverse proxy](../reverse-proxy.md).
- Synchronisez les horloges des réplicas (NTP) : une place dans la file expire après 20 secondes
  sans nouvelle de son client.
- Préférez les moteurs de scan : sans eux, un scan peut arriver sur un réplica dont tous les
  créneaux sont pris, et ses fichiers sont renvoyés jusqu'à ce qu'un créneau se libère.

## Commandes d'administration

Les autres commandes de `security-review-controller` s'exécutent là où tourne le serveur Controller
(même `SECREVIEW_DATABASE_URL`), par exemple `docker compose exec controller …` ou
`kubectl exec deploy/secreview-controller -c controller -- …` :

| Commande | Rôle |
|---|---|
| `db` | migrer le schéma, afficher sa révision, purger des rapports |
| `token` | créer, lister, renouveler et révoquer les jetons ([Jetons Bearer](../bearer-tokens.md)) |
| `user`, `role` | comptes de l'interface web et leurs rôles, rôles et correspondances OIDC ([Gérer les comptes](#gerer-les-comptes)) |
| `project` | valider ou refuser les projets demandés par les agents MCP des utilisateurs ([enrôlement](mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)) |
| `rules` | importer et exporter les [règles](../../review/rules.md) internes et les checklists |
| `advisories` | importer ou télécharger la [base OSV](../../review/analysis/dependencies.md#base-de-vulnerabilites-hors-ligne-format-osv) |
| `audit` | lire ou purger le [journal d'audit](../audit-log.md) |

Toutes leurs options : [Ligne de commande](../../reference/cli.md#security-review-controller). Les
variables du serveur Controller : [Configuration](../../reference/configuration.md#serveur-controller).

## Gérer les comptes

Les [comptes utilisateurs](../../usage/user-accounts.md) se gèrent :

- dans la page **Utilisateurs** ;
- par l'API REST `/api/v1/users` (permission `users.manage`) ;
- ou par la [CLI](../../reference/cli.md#security-review-controller).

Un identifiant contient des lettres, des chiffres et `. _ @ -`, 64 caractères au plus. Le type
d'un compte est son `auth_source` (`local` ou `oidc`).

```bash
security-review-controller user create alice --project shop=reports.read,findings.triage
# {"id": 2, "username": "alice", "auth_source": "local", "roles": [], "all_projects_permissions": [], "projects": [{"project": "shop", "permissions": ["findings.triage", "reports.read"]}], "oidc": [], "permissions": {…}, …, "password": "q3V…"}
printf '%s\n' "$PASSWORD" | security-review-controller user create bob --password-stdin
security-review-controller user create carol@example.com --sso   # correspondances OIDC uniquement
security-review-controller user list
security-review-controller user set-access alice --role Auditor --project shop --project crm=reports.read,findings.triage
security-review-controller user set-access alice --role admin --all-projects   # restaure un administrateur
security-review-controller user reset-password alice   # compte local : nouveau mot de passe, sessions fermées
security-review-controller user delete alice
security-review-controller role list       # rôles et leurs permissions
security-review-controller role mappings   # correspondances OIDC
```

### Comptes OIDC

Par l'API, un compte OIDC se crée avec `"auth_source": "oidc"`, sans `password`. Trois champs
donnent ses droits :

- `role_ids` : ses rôles ;
- `all_projects_permissions` : ses droits par projet sur tous les projets ;
- `projects` : ses projets, avec leurs droits.

```bash
curl -X POST https://secreview.example.com/api/v1/users \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"username": "carol@example.com", "auth_source": "oidc", "projects": [{"project": "shop"}]}'
```

Un compte OIDC est aussi créé à sa première connexion avec
`SECREVIEW_OIDC_AUTO_CREATE_USERS=true` ([comptes OIDC](../oidc.md#comptes-oidc)).

### Mots de passe

Pour un compte local, sans `--password-stdin` (ou sans mot de passe dans l'interface), un mot
de passe aléatoire de 24 caractères est généré et affiché **une seule fois**.

Un mot de passe choisi respecte la **politique de mot de passe** :

- 12 à 256 caractères ;
- au moins une minuscule, une majuscule, un chiffre et un caractère qui n'est ni une lettre ni
  un chiffre.

La politique s'applique aux nouveaux mots de passe : un mot de passe défini avant reste valable
jusqu'à son changement.

Un compte OIDC n'a jamais de mot de passe : la connexion par identifiant et mot de passe, la
réinitialisation et **Mon compte** le refusent.

!!! warning "Authentification requise pour la Web UI"
    Tant qu'aucun utilisateur ni jeton n'existe, l'API de l'interface refuse les requêtes
    (`503`) : la mire de connexion indique que l'authentification doit être configurée.

Cela n'arrive qu'avant le premier démarrage de `security-review-controller serve`, qui crée le
[premier administrateur](#premier-administrateur). Un compte peut aussi être créé avec
`security-review-controller user create`.

- Cette restriction concerne la Web UI. L'authentification MCP reste indépendante : un compte
  utilisateur n'ouvre jamais `/mcp`.
- Avec la [connexion OIDC](../oidc.md), l'API demande une connexion (`401`) même sans
  utilisateur ni jeton en base.

Les variables de l'interface sont dans la
[Configuration](../../reference/configuration.md#interface-web-et-sessions).

## Premier administrateur

À son premier démarrage, tant qu'aucun compte n'existe, le serveur Controller crée le compte
local **`admin`** (`SECREVIEW_ADMIN_USERNAME`) :

- avec le rôle `admin`, et la lecture et le triage de tous les projets ;
- avec un mot de passe aléatoire que personne ne connaît et qui n'est jamais écrit dans les
  journaux.

Le seul moyen d'obtenir un mot de passe est la CLI, qui en définit un nouveau et l'affiche une
fois :

```bash
security-review-controller user reset-password admin
# {"id": 1, "username": "admin", …, "must_change_password": true, "password": "q3V…"}
```

```
WARNING security_review.controller: Initial Web UI administrator 'admin' created: set its password with `security-review-controller user reset-password admin`
```

Traitez ce mot de passe comme un secret et connectez-vous avec `admin`. L'interface **exige alors
un nouveau mot de passe** avant toute autre chose : elle ouvre **Mon compte**, et l'API refuse
toutes les autres routes (`403`) tant que le mot de passe n'est pas changé. S'il est perdu,
voir [mot de passe perdu](#mot-de-passe-perdu).

Il en va de même de tout mot de passe défini par quelqu'un d'autre : un compte local créé ou
réinitialisé par un administrateur (page ou CLI) change son mot de passe à sa première connexion.
La page **Utilisateurs** affiche **mot de passe à changer** jusque-là.

### Mot de passe perdu

Le mot de passe est stocké sous forme d'empreinte scrypt : il est impossible de le relire.
Remplacez-le avec la CLI du serveur Controller, sur la même base :

```bash
security-review-controller user reset-password admin
```

La commande affiche le compte en JSON, avec un mot de passe généré dans le champ `password`
(`| jq -r .password` pour ne garder que lui). Ensuite :

- l'ancien mot de passe est aussitôt invalidé ;
- les sessions ouvertes du compte prennent fin ;
- le nouveau mot de passe doit être changé à la prochaine connexion.

Pour choisir le mot de passe, donnez-le sur la première ligne de l'entrée standard. Il
n'apparaît alors ni dans l'historique du shell ni dans la liste des processus, et le JSON n'a
pas de champ `password` :

```bash
printf '%s\n' "$NEW_PASSWORD" | security-review-controller user reset-password admin --password-stdin
```

Lancez-la là où tourne le serveur Controller :

```bash
# Docker Compose
docker compose exec controller security-review-controller user reset-password admin
# Kubernetes
kubectl -n secreview exec deploy/secreview-controller -c controller -- \
    security-review-controller user reset-password admin
```

Un compte OIDC n'a pas de mot de passe (code de sortie `2`). S'il ne reste aucun administrateur,
créez-en un avec `security-review-controller user create NAME --role admin --all-projects` (mot de
passe généré, affiché de la même façon) : le compte `admin` n'est créé au démarrage que tant
qu'aucun compte n'existe.

## Connexion et sessions

La page de connexion propose l'identifiant et le mot de passe d'un compte local et, avec la
[connexion OIDC](../oidc.md), le bouton du fournisseur d'identité. Elle n'accepte pas de jeton.

`POST /api/v1/auth/login` vérifie le mot de passe d'un compte local et renvoie un **jeton de
session** signé, valable `SECREVIEW_SESSION_HOURS` heures (8 par défaut), que l'onglet utilise
comme un jeton Bearer :

```bash
curl -s -X POST https://secreview.example.com/api/v1/auth/login \
  -H 'Content-Type: application/json' -d '{"username": "alice", "password": "…"}'
# {"session": "eyJ…", "expires_in": 28800, "username": "alice"}
```

### Fin d'une session

Chaque session désigne un compte (local ou OIDC). À chaque requête, le serveur Controller le
relit en base :

- un changement de ses **rôles** ou **projets**, d'un rôle ou des correspondances OIDC
  s'applique immédiatement aux sessions ouvertes ;
- une **suppression** ou un **nouveau mot de passe** (changé par l'utilisateur ou réinitialisé
  par un administrateur) ferme toutes les sessions du compte. `PUT /api/v1/me/password` remet
  une nouvelle session à l'onglet qui a changé le mot de passe ;
- une **déconnexion** (`POST /api/v1/me/logout`) ferme aussi toutes les sessions du compte,
  dans tous les onglets et navigateurs : un jeton de session volé cesse de fonctionner quand
  son utilisateur se déconnecte.

Quand la session n'est plus acceptée pendant la navigation (session expirée, mot de passe
changé dans un autre onglet, compte supprimé), une fenêtre **Session expirée** s'ouvre. **Se
reconnecter** ouvre la page de connexion puis revient à la même page.

### Secret des sessions

Les sessions sont signées avec `SECREVIEW_SECRET_KEY` (32 caractères au moins), partagé par
toutes les répliques du serveur Controller. Définissez-le en production (en Kubernetes, depuis
un `Secret` : voir [Kubernetes](../deployment/kubernetes.md#secrets)).

Sans lui, un secret aléatoire est tiré à chaque démarrage et un avertissement est journalisé :
les sessions se terminent au redémarrage du serveur Controller et ne sont pas partagées entre
répliques.

### Limitation des connexions

| Échecs en 15 minutes | Effet |
|---|---|
| **5 échecs** pour un identifiant depuis une même adresse | Connexion refusée (`429`, en-tête `Retry-After`) |
| **20 échecs** depuis une adresse, tous identifiants confondus | Connexion refusée (`429`, en-tête `Retry-After`) |

- Une connexion refusée le reste, même avec le bon mot de passe.
- Une tentative compte avant la vérification de son mot de passe : des tentatives simultanées
  ne peuvent pas dépasser la limite.
- Les compteurs sont tenus en base : tous les workers et réplicas les partagent.
- Chaque adresse est aussi limitée sur toute l'API REST : par défaut 600 requêtes par minute,
  30 sur les routes de connexion (voir
  [`SECREVIEW_RATE_LIMIT_*`](../../reference/configuration.md#limitation-des-requetes)).

Derrière un reverse proxy, l'adresse vue est celle du proxy, et la limite s'appliquerait alors
à tous les clients du proxy. Déclarez le proxy dans
[`SECREVIEW_FORWARDED_ALLOW_IPS`](../../reference/configuration.md#ecoute-tls-et-reverse-proxy)
pour que l'adresse du client soit lue dans `X-Forwarded-For`.

Chaque connexion et chaque échec sont journalisés, sans le mot de passe :

```
INFO security_review.web: Web login of alice (role triager) from 10.0.0.12
WARNING security_review.web: Failed web login of alice from 10.0.0.12
```

## Réglages enregistrés en base

Certains réglages sont enregistrés en base, partagés par le serveur MCP et le serveur
Controller (permission `settings.manage`). Ils se règlent dans
l'[interface web](../../usage/index.md) :

| Page | Réglages |
|---|---|
| **Général** | Adresse du serveur Controller, proxy sortant |
| **Activité** | Délégation des scans de code, réglages des agents |
| **Base OSV** | Écosystèmes téléchargés |
| **Utilisateurs**, onglet **Connexion OIDC** | Configuration OIDC |

Les anciennes adresses `/ui/settings` et `/ui/settings/proxy` ouvrent **Général**,
`/ui/settings/language` ouvre **Activité**.

**Une variable d'environnement définie (environnement ou fichier `.env`, non vide) est toujours
prioritaire.** Son champ est alors verrouillé et affiche la variable. Une valeur enregistrée
avant que la variable soit définie est signalée comme ignorée, avec un bouton **Supprimer**.

Un changement s'applique sans redémarrage :

- le serveur MCP lit l'adresse du serveur Controller en moins d'une minute (le changement est
  enregistré dans le journal d'audit, `controller_url.changed`) ;
- le proxy et les écosystèmes s'appliquent au prochain téléchargement OSV ;
- le proxy s'applique aussi à la prochaine connexion OIDC.

**Utiliser l'adresse actuelle** remplit l'adresse de ce serveur Controller.

### Routes des réglages

| Route | Effet |
|---|---|
| `GET /api/v1/settings` | Pour chaque réglage : la valeur enregistrée `value`, la variable `env`, `env_set` (la variable est définie et prioritaire) et la valeur effective |
| `PUT /api/v1/settings/controller-url` | `value` (`null` la supprime) |
| `PUT /api/v1/settings/mcp-scan-delegation` | `enabled` : délègue `scan_code` du serveur MCP à l'adresse du serveur Controller (`422` tant que l'adresse est inconnue ou que `SECREVIEW_SCANCODE_DELEGATED` est définie ; audité, `mcp_scan_delegation.changed`) |
| `PUT /api/v1/settings/agent-scans` | `ci_client_enabled` et `scan_code_max_lines` : [scans lancés par les agents](../../usage/activity.md#reglages-des-agents) (détails ci-dessous) |

| `PUT /api/v1/settings/proxy` | `url` et `no_proxy` du proxy sortant (détails ci-dessous) |

| `PUT /api/v1/settings/osv-download` | `enabled`, `update_interval_hours` et `exploit_data` du téléchargement OSV (détails ci-dessous) |

| `PUT /api/v1/settings/osv-ecosystems` | `ecosystems` à télécharger, parmi `supported` de `GET /api/v1/settings` ; `null` supprime la liste enregistrée |

**`agent-scans`**

- `ci_client_enabled` (booléen) et `scan_code_max_lines` (`0` à `100000`), chacun facultatif ;
  `null` supprime la valeur enregistrée.
- `422` quand la variable d'un champ donné est définie. Audité, `agent_scans.changed`.

**`proxy`**

- `null` supprime la valeur enregistrée, `"url": ""` force la connexion directe, un champ absent
  est inchangé.
- Les mots de passe ne sont jamais réaffichés (`***`) : renvoyer `***` conserve celui
  enregistré.

**`osv-ecosystems`**

- `422` pour une liste vide ou un écosystème inconnu.
- Une fois la liste supprimée, `SECREVIEW_OSV_ECOSYSTEMS` ou sa valeur par défaut s'applique de
  nouveau.

**`osv-download`**

- `enabled` (booléen), `update_interval_hours` (`1` à `8760`) et `exploit_data` (booléen), chacun
  facultatif. La route active ou désactive le téléchargement OSV, règle son intervalle et y ajoute
  les [données d'exploitation](../scans.md#donnees-dexploitation-kev-et-epss), appliqués sous
  15 minutes.
- `422` quand la variable d'un champ donné est définie ou que les paramètres du téléchargement
  sont invalides. Audité, `osv_download.changed`.

Une valeur dont la variable est définie est refusée avec `422`. Les réglages OIDC ont leurs
propres routes ([configuration OIDC](../oidc.md#configurer-le-oidc-dans-linterface)). Le thème
choisi par un utilisateur connecté est conservé dans son compte (`GET` et
`PUT /api/v1/me/preferences`), pour tous les navigateurs qu'il utilise.

## Sécurité de l'interface web

### Accès

- Les fichiers statiques de `/ui/` sont publics (ils ne contiennent aucune donnée).
- L'API `/api/v1/` exige une session ou un jeton `admin` ou `api`. Les routes de pipeline
  `/api/v1/ci/` prennent les jetons `ci` et les routes des éditeurs `/api/v1/ide/` les jetons
  `ide` (voir [Ce qu'il sert](#ce-quil-sert)).
- Seules les routes de connexion (`/api/v1/auth/…`) sont publiques, ainsi que le téléchargement
  du client de pipeline (`/api/ci-client/`) sauf s'il est désactivé.
- Le serveur Controller n'expose aucune route d'écriture sans jeton.
- Un projet est demandé par un agent muni d'un jeton, avec l'outil `request_project` du
  **serveur MCP**
  ([enrôlement](mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet)). Le serveur
  Controller liste et traite les demandes (`GET /api/v1/projects/pending`,
  `POST /api/v1/projects/pending/{id}/approve`, `DELETE /api/v1/projects/pending/{id}`,
  permission `projects.create`).

### Mots de passe

- Les mots de passe des comptes ne sont jamais stockés : seule une empreinte **scrypt** salée
  (N=2¹⁴, r=8, p=5) est enregistrée, et aucune réponse de l'API ne la renvoie.
- La vérification prend le même temps que l'identifiant existe ou non, et la réponse d'échec
  est identique.

### Jetons et cookies

- Le jeton est envoyé dans l'en-tête `Authorization` : pas de cookie, donc pas de CSRF.
- Seule la [connexion OIDC](../oidc.md) pose un cookie : `HttpOnly`, `SameSite=Lax`, `Secure`
  en HTTPS, limité à l'URL de retour et valable 10 minutes. Il lie le retour du fournisseur au
  navigateur qui a lancé la connexion (protection contre le *login CSRF*).
- Le jeton de session est remis dans le fragment d'URL (`#session=...`), jamais envoyé à un
  serveur, et l'interface l'efface aussitôt de la barre d'adresse et de l'historique.
- Il est conservé dans le `sessionStorage` de l'onglet et disparaît à sa fermeture.

### En-têtes et HTTPS

- Les pages sont servies avec une CSP stricte (`script-src 'self'`, aucune ressource externe),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` et `Referrer-Policy: no-referrer`.
- Servez l'interface en HTTPS ([TLS intégré ou reverse proxy](../tls.md)) dès qu'elle n'écoute
  plus sur localhost : le jeton circule à chaque requête.

### Swagger

- La documentation Swagger (`/api/docs`) et son schéma (`/api/openapi.json`) sont
  **désactivés par défaut** (`SECREVIEW_SWAGGER_ENABLED=true` les sert).
- Une fois activés, ils sont publics et ne donnent accès à aucune donnée.
- Leurs fichiers sont fournis avec la build de l'interface web : rien n'est chargé depuis
  Internet, et Swagger n'envoie jamais le schéma au validateur en ligne.
- Le cadenas d'une route indique qu'elle exige un jeton. Il reste **ouvert** tant que vous
  n'avez pas saisi de jeton avec **Authorize** : il ne veut pas dire que la route est
  accessible sans jeton. Saisissez-y un [jeton API](../../usage/tokens.md#jetons-api).

Le paquet publié et l'image Docker contiennent l'application déjà compilée. Si vous installez
depuis les sources sans la compiler, le serveur Controller ne sert que l'API REST et un avertissement est
journalisé. Voir [Contribuer](../../contributing/web-ui.md) pour la compiler.
