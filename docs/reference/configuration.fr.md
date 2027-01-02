# Configuration

Cette page liste les réglages de Security Review. Définissez-les en variables d'environnement
préfixées `SECREVIEW_`, ou dans un fichier `.env` du répertoire courant (voir `.env.example`).

**Ceux que vous réglez le plus souvent :**

| Pour... | Réglez |
|---|---|
| Choisir la base de données | [`SECREVIEW_DATABASE_URL`](#base-de-donnees-et-journaux) |
| Publier le serveur Controller | [`SECREVIEW_PUBLIC_URL`, `SECREVIEW_SECRET_KEY`](#interface-web-et-sessions) |
| Servir en HTTPS ou derrière un proxy | [Variables TLS](#ecoute-tls-et-reverse-proxy) |
| Lancer des scans dans un pipeline | [`SECREVIEW_CONTROLLER_URL`, `SECREVIEW_CI_TOKEN`](#clients) |

Les variables sont groupées selon le processus qui les lit : [les deux](#les-deux-processus), le
[serveur MCP](#serveur-mcp), le [serveur Controller](#serveur-controller), les
[moteurs de scan](#moteurs-de-scan-security-review-scan-engine) et les [clients](#clients).

Certains réglages existent aussi dans l'[interface web](../usage/index.md#pages) : langue des
rapports, findings à corriger, proxy sortant, connexion OIDC et serveur syslog. **Une variable
définie l'emporte toujours** ; la page verrouille alors le champ.

## Les deux processus

Lues par le serveur MCP et par le serveur Controller.

### Base de données et journaux

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_DATABASE_URL` | Fichier SQLite de l'utilisateur (voir [Base de données](../advanced/database.md)) | URL SQLAlchemy de la base, **partagée** par les deux processus |
| `SECREVIEW_DATABASE_ECHO` | `false` | Journalise les requêtes SQL |
| `SECREVIEW_DB_AUTO_UPGRADE` | `true` | Migre le schéma au démarrage |
| `SECREVIEW_LOG_LEVEL` | `INFO` | Niveau de journalisation (sur stderr) |

- `SECREVIEW_DATABASE_URL` est une URL SQLAlchemy, **partagée** par les deux processus.
- `SECREVIEW_DB_AUTO_UPGRADE` vaut pour le serveur Controller, le serveur MCP stdio et les
  commandes CLI. Mettez `false` seulement si une
  [tâche dédiée](../advanced/database.md#tache-de-migration-dediee) fait les migrations : ils
  vérifient alors seulement le schéma. Le serveur MCP HTTP ne migre jamais.
- Les journaux de `SECREVIEW_LOG_LEVEL` vont sur stderr.

### Écoute, TLS et reverse proxy

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_HOST` | `127.0.0.1` (`0.0.0.0` dans l'image Docker) | Adresse d'écoute (HTTP) du processus |
| `SECREVIEW_PORT` | `8000` | Port d'écoute (HTTP) |
| `SECREVIEW_TLS_CERTFILE` | — | Certificat : active le TLS |
| `SECREVIEW_TLS_KEYFILE` | — | Clé privée |
| `SECREVIEW_TLS_KEYFILE_PASSWORD` | — | Mot de passe de la clé privée |
| `SECREVIEW_TLS_CLIENT_CA` | — | CA cliente : active le TLS mutuel |
| `SECREVIEW_FORWARDED_ALLOW_IPS` | — | Reverse proxies de confiance pour l'adresse du client (`X-Forwarded-For`) |

- Avec Docker, gardez le `SECREVIEW_HOST` de l'image et choisissez l'adresse de l'hôte dans les
  [ports publiés](../advanced/deployment/docker.md#docker-compose-avec-postgresql).
- `SECREVIEW_FORWARDED_ALLOW_IPS` accepte des adresses IP ou plages CIDR séparées par des
  virgules (`*` pour tous). Il sert à la limitation des connexions, au journal d'audit et aux
  journaux.
- Non définie, la valeur par défaut d'uvicorn s'applique (`FORWARDED_ALLOW_IPS`, sinon
  `127.0.0.1`).
- **Définissez-la derrière un Ingress ou un reverse proxy**, sinon tous les clients partagent
  l'adresse du proxy.

### Limites communes

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_PROJECT_ENROLLMENT_TTL_DAYS` | `7` | Jours d'attente de validation d'un projet demandé (1 à 365) |
| `SECREVIEW_MAX_FINDINGS_PER_REPORT` | `500` | Nombre maximal de findings par rapport |
| `SECREVIEW_MAX_DEPENDENCY_CHARS` | `1000000` | Taille maximale d'un manifeste passé à `scan_dependencies` ou envoyé par `security-review-ci scan-deps` |
| `SECREVIEW_MAX_LIST_LIMIT` | `100` | Taille maximale d'une page de résultats |

- Un projet est demandé par l'agent MCP d'un utilisateur (`request_project`), puis supprimé si
  personne ne le valide à temps.
- `SECREVIEW_MAX_DEPENDENCY_CHARS` borne un manifeste passé à `scan_dependencies` ou envoyé par
  `security-review-ci scan-deps`.

## Serveur MCP

Lues par `security-review-mcp` uniquement.

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_TRANSPORT` | `streamable-http` | Mode partagé (`streamable-http`, `http`) ou local (`stdio`) |
| `SECREVIEW_REPORT_LANGUAGE` | — | [Langue des rapports](prompts-tools.md#langue-des-rapports) des revues |
| `SECREVIEW_FIX_MIN_SEVERITY` | — | Sévérité minimale des [findings à corriger](prompts-tools.md#findings-a-corriger) |
| `SECREVIEW_SCAN_CODE_MAX_LINES` | `300` | Taille maximale, en lignes, du seul fichier scanné avec `scan_code` |
| `SECREVIEW_AGENT_CI_CLIENT_ENABLED` | `true` | `false` : les postes ne peuvent pas exécuter `security-review-ci` |
| `SECREVIEW_ALLOW_UNAUTHENTICATED` | `false` | Ouvre `/mcp` tant qu'aucun jeton n'existe ; tests seulement |
| `SECREVIEW_MAX_CONTENT_CHARS` | `200000` | Taille maximale du contenu passé à `scan_code`, et de chaque texte d'un rapport (`summary`, `scope`, `description`, `evidence`, `recommendation`) |
| `SECREVIEW_MAX_MCP_REQUEST_MB` | `16` | Taille maximale d'une requête sur `/mcp` (`413` au-delà) |
| `SECREVIEW_MCP_SCAN_TIMEOUT_SECONDS` | `120` | Durée maximale d'un scan délégué (1 à 7200) |
| `SECREVIEW_MCP_SCAN_BUSY_RETRIES` | `2` | Nouveaux essais quand le serveur Controller est occupé (0 à 10) |
| `SECREVIEW_MCP_SCAN_BUSY_WAIT_SECONDS` | `3` | Attente avant chaque essai, en secondes (0 à 60) |

**Mode et accès**

- `SECREVIEW_TRANSPORT` ignore la casse ; c'est aussi le mode de la commande `mcp` de
  l'[image Docker](../advanced/deployment/docker.md#choisir-le-processus).
- `SECREVIEW_ALLOW_UNAUTHENTICATED` accepte toute requête sur `/mcp`, même sans écouter sur
  localhost. Par défaut le serveur [reste fermé](../advanced/bearer-tokens.md). À réserver aux
  tests sur un réseau isolé.
- Un client sans jeton, dirigé vers le serveur d'enrôlement, est borné à 64 Kio.

**Revues**

- `SECREVIEW_REPORT_LANGUAGE` (`French`, `fr`...) s'applique quand le prompt n'a pas de
  `report_language`. Définie, même vide (l'agent choisit), elle l'emporte sur la page
  [**Activité**](../usage/activity.md#reglages-des-agents).
- `SECREVIEW_FIX_MIN_SEVERITY` (`critical`, `high`, `medium`, `low`, `info`) : détails dans
  [findings à corriger](../advanced/mcp-tools.md#langue-des-rapports-et-findings-a-corriger).
    - Vide : seulement les findings critiques et hauts du changement, et ce qui
      [bloque la gate](prompts-tools.md#debloquer-la-gate).
    - Elle ne s'applique qu'aux projets sans
      [politique de sécurité](../review/policies.md#findings-a-corriger) (avec une politique par
      défaut : jamais). Pour eux, c'est aussi la plus petite sévérité qui fait échouer la
      [gate](../review/gate.md) (`high` si vide).
    - Définie, même vide, elle l'emporte sur la page
      [**Politiques de sécurité**](../usage/index.md#pages).
- `SECREVIEW_MAX_CONTENT_CHARS` borne le contenu de `scan_code` et chaque texte d'un rapport
  (`summary`, `scope`, `description`, `evidence`, `recommendation`).

**Scans d'un changement**

- `SECREVIEW_SCAN_CODE_MAX_LINES` : avec plusieurs fichiers ou un fichier plus long, l'agent
  utilise `scan_changes`, sinon `scan_diff`
  ([scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)).
    - C'est une consigne : un contenu plus long est quand même scanné, avec un rappel.
    - `0` : `scan_code` seulement quand les deux autres ne peuvent pas scanner le fichier.
- `SECREVIEW_AGENT_CI_CLIENT_ENABLED` à `false` retire `scan_changes` et `scan_codebase` ; les
  agents utilisent `scan_code` ou `scan_diff`. Les pipelines gardent le client
  ([détails](../review/analysis/scan-codebase.md#postes-sans-security-review-ci)).
- Pour ces deux variables, non définie signifie le choix de la page
  [**Activité**](../usage/activity.md#reglages-des-agents). **Définissez-les sur les deux
  serveurs** : le serveur MCP les applique, le serveur Controller verrouille la page.

**Scans délégués**

- Un scan délégué comprend OpenGrep. Passé le délai, `scan_code` utilise les règles du serveur
  MCP.
- Il est renvoyé tant que tous les créneaux OpenGrep des fragments sont pris (`503` avec
  `Retry-After`). `0` essai : les règles du serveur MCP s'appliquent aussitôt.
- L'attente est plus courte quand `Retry-After` demande moins.

## Serveur Controller

Lues par `security-review-controller` uniquement.

### Interface web et sessions

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_PUBLIC_URL` | — | URL publique racine du serveur Controller (`https://…`, sans `/ui`) |
| `SECREVIEW_SECRET_KEY` | — | Signe les sessions web ; 32 caractères au moins, identique sur toutes les répliques |
| `SECREVIEW_ADMIN_USERNAME` | `admin` | Nom du [premier administrateur](../advanced/architecture/controller.md#premier-administrateur) |
| `SECREVIEW_SESSION_HOURS` | `8` | Durée d'une session de l'interface web (1 à 24 heures) |
| `SECREVIEW_WEB_UI` | `true` | Sert l'[interface web](../usage/index.md) sur `/ui` ; à `false`, seulement l'API REST |
| `SECREVIEW_WEB_UI_DIR` | — | Dossier d'une autre build de l'interface web |
| `SECREVIEW_SWAGGER_ENABLED` | `false` | Servir la documentation Swagger (`/api/docs`) et le schéma OpenAPI (`/api/openapi.json`), depuis les fichiers de la build de l'interface web |
| `SECREVIEW_SCANCODE_DELEGATED` | — | [Délègue `scan_code`](../review/analysis/opengrep.md#scans-de-fragments-scan_code) au serveur Controller |
| `SECREVIEW_SCAN_TICKET_TTL_SECONDS` | `600` | Validité du ticket à usage unique de `scan_codebase` (60 à 3600) |
| `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED` | `true` | Sert le client de pipeline sur `/api/ci-client/` (public) |
| `SECREVIEW_UPDATE_CHECK_ENABLED` | `false` | Cherche une nouvelle version sur GitHub |

**Adresse publique et comptes**

- `SECREVIEW_PUBLIC_URL` est souvent la même adresse que `SECREVIEW_CONTROLLER_URL` de
  [`security-review-ci`](#clients).
    - Elle est recopiée en base à chaque démarrage. Le serveur MCP l'y lit et ignore sa propre
      variable.
    - Elle donne l'adresse de l'interface web (`/ui`) aux clients sans jeton valide
      (instructions et prompts d'enrôlement, `401` de `/mcp`), et les liens des connecteurs.
    - Non définie, réglez-la dans la page [**Général**](../usage/index.md#pages) ; sans aucune
      des deux, aucun lien.
    - Son ancien nom, `SECREVIEW_CONTROLLER_URL`, est encore lu par le serveur Controller quand
      elle n'est pas définie, avec un avertissement.
- Sans `SECREVIEW_SECRET_KEY`, un secret aléatoire est tiré à chaque démarrage : les sessions se
  terminent au redémarrage.
- `SECREVIEW_SESSION_HOURS` va de 1 à 24.
- Le premier administrateur est créé au premier démarrage tant qu'aucun compte n'existe (rôle
  `admin`, lecture, écriture et triage de tous les projets). Son mot de passe aléatoire n'est
  jamais journalisé : définissez-le avec `security-review-controller user reset-password`.
- `SECREVIEW_WEB_UI=false` ne garde que l'API REST.

**Délégation de `scan_code`**

`SECREVIEW_SCANCODE_DELEGATED` permet au serveur MCP d'envoyer les scans au serveur Controller,
avec le jeton de l'agent, pour appliquer ses règles et ses règles OpenGrep.

| Valeur | Effet |
|---|---|
| `true` | Utilise l'URL publique (`SECREVIEW_PUBLIC_URL`, obligatoire) |
| Une URL racine | Cette adresse, vue du serveur MCP (`http://controller:8080` dans Compose) |
| `false` | Désactivée |
| Non définie | L'interrupteur de la page **Activité** décide (désactivée par défaut : aucune connexion sortante) |

Elle est recopiée en base à chaque démarrage, où le serveur MCP la lit (aucune variable
nécessaire là). Définie, la page **Activité** ne peut pas la changer. Retirer une variable qui
donnait une adresse désactive la délégation.

**Autres**

- Le ticket de scan est prolongé tant que son scan attend dans la
  [file](../advanced/architecture/ci.md#file-dattente-des-scans-de-code)
  ([`scan_codebase`](../review/analysis/scan-codebase.md#scan-lance-par-lagent-scan_codebase)).
- Le téléchargement du client permet aux développeurs de l'installer avec `uv --find-links`, sans
  PyPI ([détails](../advanced/architecture/ci.md#depuis-le-serveur-controller)).
- `SECREVIEW_SWAGGER_ENABLED` sert `/api/docs` et `/api/openapi.json`, depuis la build web.
- La recherche de version ajoute un bandeau pour les administrateurs quand une version corrige une
  vulnérabilité critique ou haute. Elle passe en HTTPS par le proxy, mise en cache 6 heures
  ([sécurité](security.md#securite-du-serveur-lui-meme)).

### Findings, rapports et jetons

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_PERSONAL_TOKENS_ENABLED` | `true` | Les utilisateurs web peuvent créer des jetons MCP et CI personnels |
| `SECREVIEW_PERSONAL_MCP_TOKENS` | `true` | Un utilisateur web peut créer un jeton MCP personnel |
| `SECREVIEW_PERSONAL_TOKENS_PER_USER` | `1` | Jetons personnels par utilisateur et par rôle (`1` à `10`) |
| `SECREVIEW_TOKEN_MAX_DAYS` | `0` | Validité maximale et par défaut d'un jeton, en jours ; `0` : sans expiration |
| `SECREVIEW_MAX_DISMISSAL_DAYS` | `365` | Validité maximale en jours d'une [décision](../usage/triage.md) `accepted` ou `false_positive` |
| `SECREVIEW_PERMANENT_ACCEPTANCE_ENABLED` | `true` | Autorise une acceptation de risque **Sans expiration** |
| `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY` | `medium` | Gravité à partir de laquelle une acceptation exige motif et date |
| `SECREVIEW_NEW_CODE_RETENTION_DAYS` | `90` | Âge en jours au-delà duquel `serve` supprime les [évaluations New Code](../advanced/database.md#conservation-des-evaluations-new-code) de la gate diff-aware ; `0` conserve toutes les évaluations |
| `SECREVIEW_EMPTY_REPORT_RETENTION_DAYS` | `90` | Âge en jours au-delà duquel `serve` supprime les [rapports sans findings](../advanced/database.md#conservation-des-rapports-sans-findings) ; `0` conserve tous les rapports |

**Jetons**

- `SECREVIEW_PERSONAL_TOKENS_ENABLED=false` : aucun
  [jeton personnel](../usage/tokens.md#jetons-mcp-et-ci-personnels) n'est créé, aucune
  [connexion OAuth](../advanced/mcp-oauth.md) autorisée.
    - Les jetons MCP et CI personnels et les autorisations OAuth existants sont refusés par les
      deux serveurs. Ils sont conservés : `true` les accepte de nouveau. Les jetons API REST
      restent.
    - Le serveur Controller l'enregistre en base, où le serveur MCP la lit : l'un des deux à
      `false` suffit à les refuser.
- `SECREVIEW_PERSONAL_MCP_TOKENS=false` avec la connexion OAuth : aucun jeton MCP personnel n'est
  proposé dans **Mon compte**, et ceux qui restent sont révoqués au démarrage (audité). Les
  jetons CI et API REST restent. Un client sans jeton valide est invité à s'adresser à un
  administrateur ou à utiliser OAuth.
- `SECREVIEW_PERSONAL_TOKENS_PER_USER` couvre les jetons
  [API REST](../usage/tokens.md#jetons-api), MCP et CI : révoquez-en un pour en créer un autre.
- `SECREVIEW_TOKEN_MAX_DAYS` s'applique aux jetons créés ou
  [renouvelés](../advanced/bearer-tokens.md#expiration-et-renouvellement-des-jetons) (CLI, web).

**Décisions de risque** ([triage](../usage/triage.md))

- Avec l'acceptation permanente, le risque est accepté jusqu'à ce que quelqu'un rouvre le
  finding. `false` : toute acceptation exige une date d'expiration. Un faux positif n'en exige
  jamais.
- Sous `SECREVIEW_RISK_ACCEPTANCE_MIN_SEVERITY`, une simple validation accepte le finding, sans
  motif ni date. Vide : toute acceptation les exige.

**Conservation** (`0` conserve tout) :
[évaluations New Code](../advanced/database.md#conservation-des-evaluations-new-code) de la gate
diff-aware, et
[rapports sans findings](../advanced/database.md#conservation-des-rapports-sans-findings).

### Connexion OIDC

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_OIDC_ENABLED` | `false` | Active la [connexion OpenID Connect](../advanced/oidc.md) |
| `SECREVIEW_OIDC_ISSUER` | — | URL de l'émetteur (HTTPS ; HTTP seulement sur localhost), dont `/.well-known/openid-configuration` est lu |
| `SECREVIEW_OIDC_CLIENT_ID` | — | Identifiant du client déclaré chez le fournisseur |
| `SECREVIEW_OIDC_CLIENT_SECRET` | — | Secret du client ; vide pour un client public (PKCE seul) |
| `SECREVIEW_OIDC_REDIRECT_URI` | — | URL publique de `/api/v1/auth/oidc/callback`, déclarée chez le fournisseur |
| `SECREVIEW_OIDC_SCOPE` | `openid profile email` | Scopes demandés (doit contenir `openid`) |
| `SECREVIEW_OIDC_ROLES_CLAIM` | `groups` | Claim des groupes ou rôles, pour les [correspondances OIDC](../advanced/oidc.md#correspondances-oidc) |
| `SECREVIEW_OIDC_ADMIN_GROUPS` | — | Valeurs du claim associées à `admin` (premier administrateur) |
| `SECREVIEW_OIDC_USERNAME_CLAIM` | `preferred_username` | Claim qui nomme le [compte OIDC](../advanced/oidc.md#comptes-oidc) |
| `SECREVIEW_OIDC_AUTO_CREATE_USERS` | `false` | Crée le compte à sa première connexion |
| `SECREVIEW_OIDC_DISPLAY_NAME` | `OIDC` | Nom affiché sur le bouton de connexion (40 caractères au plus) |
| `SECREVIEW_OIDC_CAFILE` | — | Bundle de CA pour joindre le fournisseur (CA interne) ; le proxy est celui de `HTTPS_PROXY` |
| `SECREVIEW_OIDC_ONLY` | `false` | Refuse la connexion par mot de passe des comptes locaux ([OIDC seul](../advanced/oidc.md#oidc-seul)) |

- Toutes les variables `SECREVIEW_OIDC_*`, sauf `SECREVIEW_OIDC_CAFILE` et
  `SECREVIEW_OIDC_ONLY`, se définissent aussi dans la page **Connexions**
  ([détails](../advanced/oidc.md#configurer-le-oidc-dans-linterface)).
- L'émetteur doit être en HTTPS (HTTP seulement sur localhost) ; son
  `/.well-known/openid-configuration` est lu. Un secret vide désigne un client public (PKCE seul).
- L'URI de redirection est l'URL publique de `/api/v1/auth/oidc/callback`. Le scope doit contenir
  `openid`.
- Le claim des rôles accepte un chemin pointé (`realm_access.roles`).
- `SECREVIEW_OIDC_ADMIN_GROUPS` (séparées par des virgules) donne `admin` avec la lecture,
  l'écriture et le triage de tous les projets, quand aucune correspondance ne nomme ces valeurs.
  Une correspondance supprimée revient à la connexion suivante d'un tel utilisateur.
- Le claim du nom est comparé exactement, sans repli ; le label de session est `oidc:<valeur>`.
- La création automatique demande des correspondances OIDC qui donnent une permission ; sinon un
  administrateur crée chaque compte dans **Utilisateurs**.
- Le nom du bouton fait 40 caractères au plus. Le proxy est celui de `HTTPS_PROXY`.
- `SECREVIEW_OIDC_ONLY` est une variable uniquement, jamais modifiée dans l'interface.

### Connexion OAuth des clients MCP

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_MCP_OAUTH_ENABLED` | `false` | Active la [connexion OAuth des clients MCP](../advanced/mcp-oauth.md) |
| `SECREVIEW_MCP_URL` | — | URL publique du point d'accès MCP (`https://…/mcp`), obligatoire avec OAuth |
| `SECREVIEW_MCP_OAUTH_ACCESS_MINUTES` | `60` | Durée d'un jeton d'accès (5 à 1440 minutes) |
| `SECREVIEW_MCP_OAUTH_REFRESH_DAYS` | `30` | Durée d'un jeton de rafraîchissement (1 à 365 jours) |
| `SECREVIEW_MCP_OAUTH_MAX_CLIENTS` | `1000` | Clients enregistrés à la fois ; un client que personne n'a autorisé dans la journée est supprimé |
| `SECREVIEW_MCP_OAUTH_REDIRECT_HOSTS` | — | Hôtes https acceptés comme URI de redirection ; vide : loopback seulement |
| `SECREVIEW_MCP_OAUTH_REDIRECT_SCHEMES` | — | Schémas d'URI personnalisés acceptés comme URI de redirection, séparés par des virgules (`cursor`) ; vide : aucun |

- Le serveur Controller devient leur serveur d'autorisation (`/authorize`, `/token`,
  `/register`, `/revoke` à la racine de `SECREVIEW_PUBLIC_URL`, obligatoire, en https hors
  localhost). Le serveur MCP y envoie un client sans jeton.
- Non définie, un administrateur peut l'activer (page **Clients MCP**).
- `SECREVIEW_MCP_URL` est la ressource des jetons. ASCII seulement (punycode pour un hôte non
  ASCII) ; sans elle la connexion reste suspendue. Non définie, saisissez-la dans la page
  **Clients MCP**.
- Un jeton de rafraîchissement est prolongé à chaque rafraîchissement ;
  `SECREVIEW_TOKEN_MAX_DAYS`, s'il est défini, borne toute l'autorisation depuis son approbation.
- Un client enregistré que personne n'autorise dans la journée est supprimé.
- Hôtes de redirection : séparés par des virgules, **hôtes de confiance seulement** (tous les
  chemins sont acceptés). Schémas de redirection comme `cursor` ; vide : aucun.

### Proxy sortant

| Variable | Défaut | Rôle |
|---|---|---|
| `HTTPS_PROXY` (sinon `HTTP_PROXY`) | — | Proxy HTTP des connexions sortantes du serveur Controller |
| `NO_PROXY` | — | [Hôtes joints sans le proxy](../review/analysis/dependencies.md#hotes-sans-proxy) |

- Ce sont des variables standard, **sans** le préfixe `SECREVIEW_` (minuscules acceptées). Le
  proxy sert au téléchargement OSV et au fournisseur OIDC.
- Format : `http://[utilisateur:mot de passe@]hôte:port` ; `hôte:port` vaut `http://hôte:port`.
- Sans elle : connexion directe, ou le proxy de la page [**Général**](../usage/index.md#pages).
- `NO_PROXY` : domaines (sous-domaines compris), adresses IP, `*`, séparés par des virgules ; pas
  de plages CIDR. La boucle locale est toujours directe.
- Une variable non vide l'emporte sur la page.

### Base OSV

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_OSV_AUTO_UPDATE` | `false` | [Mise à jour quotidienne](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller) de la base OSV par `serve` ; non définie, elle peut être activée sur la page **Base OSV** |
| `SECREVIEW_OSV_UPDATE_INTERVAL_HOURS` | `24` | Âge de la base au-delà duquel `serve` la met à jour (minimum `1`) ; non définie, il peut être réglé sur la page **Base OSV** |
| `SECREVIEW_OSV_URL` | `https://osv-vulnerabilities.storage.googleapis.com` | Source des exports `<URL>/<écosystème>/all.zip` (HTTPS uniquement, miroir possible) |
| `SECREVIEW_OSV_ECOSYSTEMS` | `PyPI,npm,Maven,Go,crates.io,NuGet` | Écosystèmes téléchargés, séparés par des virgules |
| `SECREVIEW_OSV_CAFILE` | — | Bundle de CA utilisé à la place de celui du système (miroir interne, proxy qui inspecte le TLS) |
| `SECREVIEW_OSV_MAX_DOWNLOAD_MB` | `1024` | Taille maximale d'une archive téléchargée |
| `SECREVIEW_EXPLOIT_DATA_ENABLED` | `false` | Télécharge les [données d'exploitation](../advanced/scans.md#donnees-dexploitation-kev-et-epss) (CISA KEV, EPSS) avec chaque mise à jour OSV ; non définie, elle s'active sur la page **Base OSV** |
| `SECREVIEW_EXPLOIT_KEV_URL` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Catalogue KEV (HTTPS uniquement, miroir possible) |
| `SECREVIEW_EXPLOIT_EPSS_URL` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | Scores EPSS (HTTPS uniquement, miroir possible) |

- La mise à jour automatique est
  [quotidienne](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller),
  faite par `serve` ; l'intervalle est d'au moins `1` heure.
- Non définis, la mise à jour, l'intervalle et les écosystèmes se choisissent dans la page
  **Base OSV**.
- Écosystèmes acceptés : ceux par défaut et `Packagist`, `RubyGems`, `Pub`, `Hex`.
- La source est en HTTPS uniquement, exports `<URL>/<écosystème>/all.zip` ; un miroir est
  possible.
- Le bundle de CA remplace celui du système (miroir interne, proxy qui inspecte le TLS).

### Audit et métriques

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_AUDIT_RETENTION_DAYS` | `365` | Âge en jours au-delà duquel `serve` supprime les événements du [journal d'audit](../advanced/audit-log.md) ; `0` conserve tous les événements |
| `SECREVIEW_AUDIT_MAX_EVENTS` | `0` | Nombre d'[événements d'audit](../advanced/audit-log.md#conservation) conservés au plus par la même purge quotidienne (les plus anciens sont supprimés) ; `0` : sans limite |
| `SECREVIEW_AUDIT_SYSLOG_ADDRESS` | — | [Envoie les événements d'audit à syslog](../advanced/audit-log.md#envoi-vers-syslog) ; absent : désactivé |
| `SECREVIEW_AUDIT_SYSLOG_FACILITY` | `local0` | *Facility* syslog de ces messages |
| `SECREVIEW_AUDIT_SYSLOG_CAFILE` | — | Autorités de certification d'un serveur syslog `tls://` |
| `SECREVIEW_METRICS_ENABLED` | `true` | Sert les [métriques Prometheus](metrics.md) sur `/metrics` (jeton `metrics` ou `admin`) ; à `false`, `/metrics` répond 404 |

- La purge quotidienne de `serve` applique les deux limites de
  [conservation](../advanced/audit-log.md#conservation) (les plus anciens partent d'abord). `0` :
  tout conserver, ou sans limite.
- Adresses syslog : `udp://hôte:port`, `tcp://hôte:port`, `tls://hôte:port` (RFC 5425, port 6514
  par défaut), `unix:///dev/log`. Pas de proxy.
- Non définie, la page **Journal d'audit** s'applique ; une variable non vide l'emporte. De même
  pour la *facility* (`local0` à `local7`, `auth`, `authpriv`, `daemon`...).
- Les autorités de `tls://` sont par défaut celles du système ; variable uniquement.
- Les [métriques](metrics.md) demandent un jeton `metrics` ou `admin` ; `false` répond 404.

### Connecteurs

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_CONNECTORS_ENABLED` | `true` | `false` verrouille tous les [connecteurs](../advanced/connectors.md#activation) |
| `SECREVIEW_CONNECTORS_INTERVAL_SECONDS` | `300` | Période de l'[envoi automatique](../usage/connectors/index.md#envoi-dun-finding) (30 à 86400) |
| `SECREVIEW_CONNECTORS_CAFILE` | — | Bundle de CA utilisé à la place de celui du système (autorité interne) |
| `SECREVIEW_CONNECTORS_PLUGINS` | — | [Connecteurs tiers](../usage/connectors/third-party.md) autorisés, séparés par des virgules |
| `SECREVIEW_JIRA_URL`, `SECREVIEW_JIRA_USERNAME`, `SECREVIEW_JIRA_API_TOKEN`, `SECREVIEW_JIRA_ISSUE_TYPE` (`Bug`) | — | [Connexion Jira](../advanced/connectors.md#jira) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_SERVICENOW_URL`, `SECREVIEW_SERVICENOW_USERNAME`, `SECREVIEW_SERVICENOW_PASSWORD`, `SECREVIEW_SERVICENOW_TABLE` (`incident`) | — | [Connexion ServiceNow](../advanced/connectors.md#servicenow) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_GITHUB_URL`, `SECREVIEW_GITHUB_TOKEN` | — | [Connexion GitHub](../advanced/connectors.md#github) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_GITLAB_URL`, `SECREVIEW_GITLAB_TOKEN`, `SECREVIEW_GITLAB_CONFIDENTIAL` (`true`) | — | [Connexion GitLab](../advanced/connectors.md#gitlab) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_AZURE_DEVOPS_URL`, `SECREVIEW_AZURE_DEVOPS_TOKEN`, `SECREVIEW_AZURE_DEVOPS_WORK_ITEM_TYPE` (`Bug`) | — | [Connexion Azure DevOps](../advanced/connectors.md#azure-devops) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_JIRA_CLOSED_RECORDS`, `SECREVIEW_SERVICENOW_CLOSED_RECORDS`, `SECREVIEW_GITHUB_CLOSED_RECORDS`, `SECREVIEW_GITLAB_CLOSED_RECORDS`, `SECREVIEW_AZURE_DEVOPS_CLOSED_RECORDS` | `ignore` | `propose` : un [ticket fermé](../advanced/connectors.md#enregistrements-fermes) propose son finding comme corrigé |
| `SECREVIEW_SLACK_URL`, `SECREVIEW_SLACK_MIN_LEVEL` (`danger`), `SECREVIEW_TEAMS_URL`, `SECREVIEW_TEAMS_MIN_LEVEL` (`danger`), `SECREVIEW_EMAIL_URL`, `SECREVIEW_EMAIL_USERNAME`, `SECREVIEW_EMAIL_PASSWORD`, `SECREVIEW_EMAIL_SENDER`, `SECREVIEW_EMAIL_RECIPIENTS`, `SECREVIEW_EMAIL_MIN_LEVEL` (`danger`), `SECREVIEW_WEBHOOK_URL`, `SECREVIEW_WEBHOOK_SIGNING_SECRET`, `SECREVIEW_WEBHOOK_MIN_LEVEL` (`danger`) | — | [Webhooks de notification](../advanced/connectors.md#notifications) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_ARTIFACTORY_URL`, `SECREVIEW_ARTIFACTORY_TOKEN`, `SECREVIEW_ARTIFACTORY_REPOSITORIES` | — | [Connexion Artifactory](../advanced/connectors.md#artifactory) (import) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_HARBOR_URL`, `SECREVIEW_HARBOR_USERNAME`, `SECREVIEW_HARBOR_PASSWORD`, `SECREVIEW_HARBOR_PROJECTS` | — | [Connexion Harbor](../advanced/connectors.md#harbor) (import) ; définies, elles sont prioritaires sur la page **Connecteurs** |
| `SECREVIEW_<TYPE>_<CHAMP>` | — | Champ de la connexion d'un [connecteur tiers](../usage/connectors/third-party.md) (`SECREVIEW_ACME_API_KEY`) |

- Avec `true`, chaque connecteur s'active dans la page **Connecteurs** (tous désactivés par
  défaut).
- La période de l'[envoi automatique](../usage/connectors/index.md#envoi-dun-finding) va de 30 à
  86400. Le bundle de CA remplace celui du système.
- Un connecteur tiers est désigné par son point d'entrée ; installé mais non listé, il n'est
  jamais chargé. Ses champs utilisent `SECREVIEW_<TYPE>_<CHAMP>` (`SECREVIEW_ACME_API_KEY`).

**Connexions.** Définies, ces variables l'emportent sur la page **Connecteurs** :

| Connecteur | Variables (défaut) |
|---|---|
| [Jira](../advanced/connectors.md#jira) | `SECREVIEW_JIRA_URL`, `SECREVIEW_JIRA_USERNAME`, `SECREVIEW_JIRA_API_TOKEN`, `SECREVIEW_JIRA_ISSUE_TYPE` (`Bug`) |
| [ServiceNow](../advanced/connectors.md#servicenow) | `SECREVIEW_SERVICENOW_URL`, `SECREVIEW_SERVICENOW_USERNAME`, `SECREVIEW_SERVICENOW_PASSWORD`, `SECREVIEW_SERVICENOW_TABLE` (`incident`) |
| [GitHub](../advanced/connectors.md#github) | `SECREVIEW_GITHUB_URL`, `SECREVIEW_GITHUB_TOKEN` |
| [GitLab](../advanced/connectors.md#gitlab) | `SECREVIEW_GITLAB_URL`, `SECREVIEW_GITLAB_TOKEN`, `SECREVIEW_GITLAB_CONFIDENTIAL` (`true`) |
| [Azure DevOps](../advanced/connectors.md#azure-devops) | `SECREVIEW_AZURE_DEVOPS_URL`, `SECREVIEW_AZURE_DEVOPS_TOKEN`, `SECREVIEW_AZURE_DEVOPS_WORK_ITEM_TYPE` (`Bug`) |
| [Slack / Mattermost](../advanced/connectors.md#notifications) | `SECREVIEW_SLACK_URL`, `SECREVIEW_SLACK_MIN_LEVEL` (`danger`) |
| [Microsoft Teams](../advanced/connectors.md#notifications) | `SECREVIEW_TEAMS_URL`, `SECREVIEW_TEAMS_MIN_LEVEL` (`danger`) |
| [E-mail](../advanced/connectors.md#notifications) | `SECREVIEW_EMAIL_URL`, `SECREVIEW_EMAIL_USERNAME`, `SECREVIEW_EMAIL_PASSWORD`, `SECREVIEW_EMAIL_SENDER`, `SECREVIEW_EMAIL_RECIPIENTS`, `SECREVIEW_EMAIL_MIN_LEVEL` (`danger`) |
| [Webhook](../advanced/connectors.md#notifications) | `SECREVIEW_WEBHOOK_URL`, `SECREVIEW_WEBHOOK_SIGNING_SECRET`, `SECREVIEW_WEBHOOK_MIN_LEVEL` (`danger`) |
| [Artifactory](../advanced/connectors.md#artifactory) (import) | `SECREVIEW_ARTIFACTORY_URL`, `SECREVIEW_ARTIFACTORY_TOKEN`, `SECREVIEW_ARTIFACTORY_REPOSITORIES` |
| [Harbor](../advanced/connectors.md#harbor) (import) | `SECREVIEW_HARBOR_URL`, `SECREVIEW_HARBOR_USERNAME`, `SECREVIEW_HARBOR_PASSWORD`, `SECREVIEW_HARBOR_PROJECTS` |

### Limitation des requêtes

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_RATE_LIMIT_ENABLED` | `true` | Limite les requêtes vers l'API REST par adresse cliente (`429` au-delà) |
| `SECREVIEW_RATE_LIMIT_WINDOW_SECONDS` | `60` | Fenêtre des limites, en secondes (1 à 3600) |
| `SECREVIEW_RATE_LIMIT_MAX_REQUESTS` | `600` | Requêtes vers `/api/` par fenêtre |
| `SECREVIEW_RATE_LIMIT_AUTH_MAX_REQUESTS` | `30` | Requêtes vers les routes de connexion par fenêtre |
| `SECREVIEW_IDE_EVENTS_MAX_STREAMS` | `500` | [Flux d'événements](../advanced/ide.md#mises-a-jour-en-direct) des éditeurs ouverts par processus (0 à 10000) |

- Les compteurs sont en base, partagés par toutes les réplicas.
- Les routes des moteurs de scan (`/api/v1/engine/`) ne comptent pas dans la limite générale.
- La limite de connexion compte aussi les requêtes refusées (`401`, `403`) d'une adresse vers
  `/api/v1/engine/` ; au-delà, toutes ses requêtes y reçoivent `429`. Un moteur de scan
  authentifié n'est jamais limité. Les routes de connexion sont `/api/v1/auth/`.
- Il y a un flux d'événements par fenêtre d'éditeur et par dossier. Au-delà, ou avec `0`
  (désactivés), les éditeurs ne se rafraîchissent que périodiquement.

### Limites des scans de pipeline

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_MAX_SCAN_REQUEST_MB` | `64` | Taille maximale d'une requête de [`security-review-ci scan-codebase` ou `scan-deps`](../review/analysis/scan-codebase.md#limites-du-serveur-controller) (`413` au-delà) |
| `SECREVIEW_MAX_SCAN_FILES` | `10000` | Nombre maximal de fichiers d'une requête de scan (`422` au-delà) |
| `SECREVIEW_MAX_SCAN_FILE_CHARS` | `1048576` | Taille au-delà de laquelle un fichier envoyé par `scan-codebase` n'est pas scanné (signalé comme ignoré) |
| `SECREVIEW_SCAN_CACHE_TTL_SECONDS` | `86400` | Reprise des [fichiers déjà scannés](../review/analysis/scan-codebase.md#fichiers-deja-scannes), en secondes ; `0` : désactivée |
| `SECREVIEW_MAX_DEPENDENCY_INVENTORY` | `50000` | Composants conservés par scan de dépendances, pour la [gate diff-aware](../review/gate.md) |

- Elles bornent
  [`security-review-ci scan-codebase` et `scan-deps`](../review/analysis/scan-codebase.md#limites-du-serveur-controller) :
  taille de la requête (`413` au-delà), nombre de fichiers (`422` au-delà) et taille d'un fichier
  (plus gros, il est signalé comme ignoré).
- Le cache des scans reprend les correspondances de fichiers, règles et réglages identiques. Il
  est gardé en mémoire, sans contenu de fichier (0 à 604800).
- Les composants de dépendances viennent de `scan-deps --save`. Au-delà de la limite, aucun n'est
  conservé et la gate considère le snapshot comme incomplet.

### Moteur OpenGrep

[OpenGrep](../review/analysis/opengrep.md) tourne dans le serveur Controller pour
`scan-codebase`. Il est désactivé par défaut et ignoré tant qu'aucune règle n'est installée
(binaire fourni dans l'image Docker).

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_OPENGREP_ENABLED` | `false` | Lance aussi OpenGrep sur les fichiers de `scan-codebase` |
| `SECREVIEW_OPENGREP_BINARY` | `/usr/local/bin/opengrep` | Exécutable OpenGrep |
| `SECREVIEW_OPENGREP_RULES_DIR` | `/var/lib/secreview/rules/opengrep` | Copie locale des règles OpenGrep (un cache) |
| `SECREVIEW_OPENGREP_TIMEOUT_SECONDS` | `600` | Durée maximale d'un scan (1 à 7200) |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_SCANS` | `1` | Scans simultanés dans un processus du serveur Controller (`503` au-delà) |
| `SECREVIEW_OPENGREP_MAX_CONCURRENT_FRAGMENT_SCANS` | `4` | Fragments de `scan_code` scannés en même temps (`503` au-delà) ; `0` : règles seules |
| `SECREVIEW_OPENGREP_JOBS` | `2` | Cœurs utilisés par un scan |
| `SECREVIEW_OPENGREP_MAX_MEMORY_MB` | `2048` | Mémoire en Mio d'un scan (`0` : sans limite) |
| `SECREVIEW_OPENGREP_FRAGMENT_MAX_MEMORY_MB` | `512` | Mémoire en Mio d'un fragment de `scan_code`, scanné sur un seul cœur (`0` : sans limite) |
| `SECREVIEW_OPENGREP_TAINT_INTRAFILE` | `true` | Suit les données à travers les fonctions d'un fichier |
| `SECREVIEW_OPENGREP_INTERFILE` | `true` | [Analyse entre fichiers](../review/analysis/opengrep.md#analyse-entre-fichiers) des scans du dépôt |
| `SECREVIEW_OPENGREP_INTERFILE_DEPTH` | `3` | Plus longue chaîne d'appels suivie entre fichiers (1 à 10) |
| `SECREVIEW_OPENGREP_INTERFILE_TIMEOUT_SECONDS` | `300` | Durée maximale de l'analyse entre fichiers d'une règle (1 à 7200) |
| `SECREVIEW_OPENGREP_MAX_PENDING_PROPOSALS` | `100` | Serveur MCP : règles proposées par les agents en attente |

- Les délais vont de 1 à 7200 secondes. Les limites de concurrence valent par processus (`503`
  au-delà).
- La mémoire est en Mio (`0` : sans limite). Un fragment de `scan_code` tourne sur un seul cœur,
  dans ses propres créneaux
  ([scans délégués](../review/analysis/opengrep.md#scans-de-fragments-scan_code)).
- Le répertoire des règles n'est partagé avec rien : un `emptyDir` suffit. Les fichiers de règles
  laissés là par une version précédente sont importés une fois en base.
- Mettez `SECREVIEW_OPENGREP_TAINT_INTRAFILE` à `false` (`--taint-intrafile`) seulement pour un
  OpenGrep plus ancien qui ne la connaît pas.
- L'analyse entre fichiers demande OpenGrep 2.0 ou plus récent, ne tourne jamais sur un fragment
  de `scan_code`, et le scan est refait sans elle si elle échoue. La profondeur borne aussi ce
  qu'une règle demande ; son délai vaut par règle.
- Une nouvelle proposition `propose_opengrep_rule` est refusée au-delà de la limite d'attente.

### Moteurs de scan

Des [moteurs de scan](../advanced/architecture/scan-engine.md) facultatifs exécutent les règles
et OpenGrep des scans de code à la place du serveur Controller. Les réglages
`SECREVIEW_OPENGREP_*` s'appliquent alors aux moteurs. Leurs propres variables sont
[plus bas](#moteurs-de-scan-security-review-scan-engine).

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_SCAN_ENGINE_TOKEN` | — | Secret partagé (32 caractères au moins) ; active les moteurs |
| `SECREVIEW_SCAN_ENGINE_NETWORKS` | réseaux privés et de bouclage | Réseaux (CIDR) où les moteurs peuvent [annoncer leur adresse](../advanced/architecture/scan-engine.md#comment-les-scans-parviennent-aux-moteurs) |
| `SECREVIEW_SCAN_ENGINE_TIMEOUT_SECONDS` | `660` | Serveur Controller : durée maximale d'un scan par un moteur (1 à 7200) |
| `SECREVIEW_SCAN_ENGINE_FALLBACK` | `refuse` | Aucun moteur ne répond : `refuse` le scan ou scan `local` |
| `SECREVIEW_SCAN_ENGINE_ACCESS_TOKEN_MINUTES` | `15` | Validité du jeton d'accès d'un moteur (1 à 1440) |
| `SECREVIEW_SCAN_ENGINE_RETENTION_DAYS` | `7` | Un moteur absent depuis ce nombre de jours est supprimé (1 à 365) |

- Le secret est obligatoire des deux côtés. Défini sur le serveur Controller, les moteurs
  s'enrôlent avec leur propre adresse et les scans de code partent vers les moteurs actifs.
  Absent : le serveur Controller scanne lui-même.
- Les réseaux sont des CIDR séparés par des virgules (défaut : privés et bouclage) ; un moteur
  annonce une adresse IP uniquement.
- Avec `refuse`, le scan reçoit `503` avec `Retry-After`. Non définie, choisissez dans la page
  [**Activité**](../usage/activity.md#moteurs-de-scan).
- Le jeton est un jeton d'accès OAuth d'un
  [moteur enrôlé](../advanced/architecture/scan-engine.md#enrolement-et-jetons-dacces). Le délai
  va de 1 à 7200.

## Moteurs de scan (`security-review-scan-engine`)

Lues par les [moteurs de scan](../advanced/architecture/scan-engine.md) facultatifs. Un moteur
n'ouvre aucune base de données : il reçoit ses règles du serveur Controller.

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_SCAN_ENGINE_TOKEN` | — | Obligatoire : le même secret que sur le serveur Controller |
| `SECREVIEW_CONTROLLER_URL` | — | Obligatoire : adresse interne du serveur Controller |
| `SECREVIEW_SCAN_ENGINE_ADVERTISE_URL` | IP du nom d'hôte, port d'écoute | URL racine où le serveur Controller envoie les scans |

- `SECREVIEW_CONTROLLER_URL` (par ex. `http://controller:8000`) est l'adresse où les moteurs
  [s'enrôlent](../advanced/architecture/scan-engine.md#enrolement-et-jetons-dacces) et
  [lisent les règles](../advanced/architecture/scan-engine.md#regles) avant chaque scan.
    - Les règles OpenGrep sont copiées dans leur propre `SECREVIEW_OPENGREP_RULES_DIR`.
    - Lue dans l'environnement uniquement, jamais dans `.env`.
    - `SECREVIEW_PUBLIC_URL`, si elle est définie sur un moteur, l'emporte.
- L'URL annoncée est donnée à l'enrôlement (par ex. `http://10.42.0.17:8000`, l'IP du pod).

Un moteur lit aussi :

- les variables d'[écoute et TLS](#ecoute-tls-et-reverse-proxy) et `SECREVIEW_LOG_LEVEL` ;
- les variables du [moteur OpenGrep](#moteur-opengrep) ;
- les [limites des scans de pipeline](#limites-des-scans-de-pipeline) (`SECREVIEW_MAX_SCAN_*`).

## Clients

Lues par le client de pipeline [`security-review-ci`](../advanced/architecture/ci.md).

| Variable | Défaut | Rôle |
|---|---|---|
| `SECREVIEW_CI_TOKEN` | — | Jeton Bearer de `security-review-ci` (rôle `ci`) |
| `SECREVIEW_CONTROLLER_URL` | — | URL du serveur Controller (défaut de `--url`) |

- Le jeton est un jeton `ci`, personnel ou non. Les serveurs ne l'utilisent jamais.
- `SECREVIEW_CONTROLLER_URL` est lue dans l'environnement uniquement, jamais dans `.env`. Le
  serveur Controller a sa propre variable pour [son URL publique](#interface-web-et-sessions),
  `SECREVIEW_PUBLIC_URL`.

Certaines choses ne se règlent pas par variable :

- les jetons Bearer : stockés en base, gérés avec `security-review-controller token`
  ([Authentification et TLS](../advanced/bearer-tokens.md)) ;
- les règles internes : stockées en base, gérées avec `security-review-controller rules`
  ([Règles](../review/rules.md#commande-rules)).

## Base de données

SQLite ou PostgreSQL, migrations du schéma, conservation des rapports sans findings, sauvegarde
et mise à niveau : voir [Base de données](../advanced/database.md).
