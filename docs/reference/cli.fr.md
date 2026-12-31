# Ligne de commande

Le paquet `security-review` installe deux commandes, une par processus (voir
[Architecture](../advanced/architecture/index.md)), un moteur de scan facultatif et un client de pipeline :

- `security-review-mcp` : le **serveur MCP** (stdio ou HTTP) ;
- `security-review-controller` : le **serveur Controller** (API REST et interface web), la base de
  données et l'administration ;
- `security-review-scan-engine` : un **moteur de scan** facultatif, qui exécute les scans de code à
  la place du serveur Controller (sans accès à la base) ;
- `security-review-ci` : le **client de pipeline** de l'API REST du serveur Controller (jeton `ci`,
  bibliothèque standard de Python uniquement, sans accès à la base) : gate, SARIF, tendance,
  scans du code et des dépendances. Il est publié seul, sans le serveur, sur le dépôt PyPI
  dans le paquet `security-review-ci` (Python 3.14, voir [Installation](../advanced/architecture/ci.md#installation)),
  ou installable [depuis le serveur Controller](../advanced/architecture/ci.md#depuis-le-serveur-controller).

```bash
# Depuis PyPI
uv pip install security-review-ci
```

```bash
# Depuis le serveur Controller, sans PyPI
uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest --help
```

## `security-review-mcp`

| Commande | Rôle | Page |
|---|---|---|
| `serve [--transport …] [--host …] [--port …] [--tls-certfile …] [--tls-keyfile …] [--database-url …]` | Lance le serveur MCP (`streamable-http` par défaut, pour le mode partagé ; `--transport stdio` n'accepte qu'une base SQLite) ; `--database-url` remplace `SECREVIEW_DATABASE_URL` | [Installation manuelle](../advanced/deployment/manual-install.md#5-lancer-le-serveur-mcp) |
| `local [--database-url …]` | Lance le serveur MCP du mode local (stdio), sur la base SQLite locale : ignore `SECREVIEW_DATABASE_URL` ; `--database-url` choisit un autre fichier SQLite | [Mode local](../getting-started/stdio.md) |

Sans commande, `security-review-mcp` affiche son aide.

La valeur de `--database-url` apparaît dans la liste des processus : mettez une URL avec mot de
passe dans `SECREVIEW_DATABASE_URL` plutôt que sur la ligne de commande.

En stdio, le serveur migre lui-même sa base au démarrage.
En HTTP, il **vérifie seulement** le schéma : il refuse de démarrer (code `2`) tant que
`security-review-controller db upgrade` n'a pas été lancé.

## `security-review-controller`

| Commande | Rôle | Page |
|---|---|---|
| `serve [--host …] [--port …] [--tls-certfile …] [--tls-keyfile …]` | Sert l'API REST (`/api/v1`) et l'interface web (`/ui`) | [Serveur Controller](../advanced/architecture/controller.md), [TLS](../advanced/tls.md) |
| `db upgrade` / `db status` | Migre le schéma (Alembic) et amorce les règles par défaut, ou affiche la révision | [Migrations du schéma](../advanced/database.md#migrations-du-schema) |
| `db prune [--days N]` | Supprime les rapports sans findings de plus de `N` jours (par défaut `SECREVIEW_EMPTY_REPORT_RETENTION_DAYS`), sauf le dernier de chaque projet et son scan de dépendances actuel | [Conservation](../advanced/database.md#conservation-des-rapports-sans-findings) |
| `token create --label NOM [--role ROLE] [--project P …] [--expires-in-days N]` | Crée un jeton Bearer, éventuellement limité à plusieurs projets et avec une validité, et affiche son secret une fois | [Jetons Bearer](../advanced/bearer-tokens.md), [rôles](../usage/tokens.md) |
| `token list [--project P]` / `token revoke ID\|LABEL` | Liste ou révoque les jetons | [Jetons Bearer](../advanced/bearer-tokens.md) |
| `token rotate ID\|LABEL [--grace-hours H] [--expires-in-days N]` | Remplace le secret d'un jeton (même label, rôle et projets) et affiche le nouveau une fois ; l'ancien reste valable `H` heures (`0` à `168`) | [Expiration et renouvellement](../advanced/bearer-tokens.md#expiration-et-renouvellement-des-jetons) |
| `engine list` / `engine revoke ID` | Liste les moteurs de scan enrôlés (nom, version, adresse, dernière activité, jamais un secret) ou en révoque un : son jeton d'accès cesse aussitôt de fonctionner | [Moteurs de scan](../advanced/architecture/scan-engine.md#administration) |
| `audit list [--action A] [--project P] [--actor QUI] [--since DATE] [--limit N] [--offset N]` / `audit prune [--days N] [--max-events N]` | Lit le journal d'audit (JSON, du plus récent au plus ancien) ou supprime les événements de plus de `N` jours (par défaut `SECREVIEW_AUDIT_RETENTION_DAYS`), puis les plus anciens au-delà de `--max-events` (par défaut `SECREVIEW_AUDIT_MAX_EVENTS`) | [Journal d'audit](../advanced/audit-log.md) |
| `user create NOM [--sso] [--role R …] [--project P[=DROITS] …] [--all-projects [DROITS]] [--password-stdin]` | Crée un [compte de l'interface web](../usage/user-accounts.md) avec les rôles `R` (droits sur tout le serveur) et les projets connus `P` avec leurs droits par projet séparés par des virgules (la lecture par défaut ; `--all-projects` : sur tous les projets, lecture et triage par défaut), seule source de ses permissions : local (sans `--password-stdin`, le mot de passe est généré et affiché une fois) ou OIDC avec `--sso` (sans mot de passe ; il reçoit aussi les rôles et projets de ses correspondances OIDC à chaque connexion) | [Comptes utilisateurs](../usage/user-accounts.md) |
| `user list` / `user set-access NOM [--role R …] [--project P[=DROITS] …] [--all-projects [DROITS]]` / `user delete NOM` | Liste les comptes (jamais leur empreinte) avec leurs rôles, projets et permissions, remplace les rôles et projets d'un compte (ceux de ses correspondances OIDC sont gardés ; `--role admin --all-projects` restaure un administrateur) ou le supprime (un compte OIDC supprimé n'est plus recréé par une connexion) ; le dernier détenteur de `users.manage` est conservé | [Comptes utilisateurs](../usage/user-accounts.md) |
| `role list` / `role mappings` | Liste les rôles (permissions) ou les correspondances OIDC (valeur du claim, rôle, projets) ; ils se gèrent dans l'interface web | [Rôles et permissions](../usage/access-control.md#roles) |
| `project rename PROJET NOUVEAU_NOM` | Renomme un projet avec tout ce qui s'y rapporte (rapports, findings et leur triage, membres, correspondances OIDC, jetons, destinations des connecteurs) | [Projets](../usage/projects.md#renommage-dun-projet) |
| `project list` / `project approve ID` / `project reject ID` | Liste les projets demandés par les agents MCP des utilisateurs (demandeur, adresse, expiration ; `existing` : demande d'accès à un projet existant), ajoute le projet au demandeur avec sa lecture et son écriture (créé pour un nouveau projet) ou supprime la demande | [Enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet) |
| `user reset-password NOM [--password-stdin]` | Remplace le mot de passe d'un compte local (généré par défaut) et ferme ses sessions | [Mot de passe perdu](../advanced/architecture/controller.md#mot-de-passe-perdu) |
| `rules list` / `rules import PATH…` / `rules export` / `rules skill` | Liste, importe (packs TOML) ou exporte les règles stockées en base ; exporte la revue en [Agent Skill](../advanced/agent-skill.md) | [Règles](../review/rules.md#commande-rules) |
| `rules enable ID…` / `rules disable ID…` / `rules delete ID…` | Active, désactive (règles par défaut ou personnalisées) ou supprime des règles personnalisées | [Règles](../review/rules.md#commande-rules) |
| `opengrep list [--language L …]` / `opengrep install [--language L …] [--overwrite]` | Liste les règles OpenGrep par défaut fournies avec le paquet, ou les copie en base (règles existantes conservées sauf avec `--overwrite`) | [Règles OpenGrep par défaut](../review/analysis/opengrep.md#regles-par-defaut) |
| `advisories import PATH` / `advisories status` | Gestion de la base OSV hors ligne | [Dépendances](../review/analysis/dependencies.md#base-de-vulnerabilites-hors-ligne-format-osv) |
| `advisories update [--ecosystem E …]` | Télécharge les exports OSV (`SECREVIEW_OSV_*`, proxy facultatif) et les importe ; code `2` si un écosystème échoue | [Mise à jour automatique](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller) |

`serve` et les autres commandes migrent le schéma au démarrage si nécessaire : `db upgrade` ne
sert qu'à une [tâche de migration dédiée](../advanced/database.md#tache-de-migration-dediee).

## `security-review-scan-engine`

| Commande | Rôle | Page |
|---|---|---|
| `security-review-scan-engine [--host …] [--port …] [--tls-certfile …] [--tls-keyfile …]` | Lance un moteur de scan : il s'enrôle auprès du serveur Controller, lit ses règles, puis exécute les règles et OpenGrep des scans de code qu'il reçoit. Exige `SECREVIEW_SCAN_ENGINE_TOKEN` et `SECREVIEW_CONTROLLER_URL` (code `2` sans elles) ; n'ouvre jamais de base de données | [Moteurs de scan](../advanced/architecture/scan-engine.md#activation) |
| `security-review-scan-engine --version` | Affiche la version | |

## `security-review-ci`

Options acceptées par toutes les sous-commandes, sauf `guard` :

`--project P` (par défaut : le nom du dépôt, voir [projet du rapport](../advanced/architecture/ci.md#projet-du-rapport)), `--url URL` (par défaut `SECREVIEW_CONTROLLER_URL`), `--token-stdin`
(par défaut : `SECREVIEW_CI_TOKEN`), `--cafile CA`, `--allow-http`, `--timeout S`, `--busy-retries N`
(nouvelles tentatives d'un scan refusé parce que le serveur Controller est occupé, `503` avec
`Retry-After` ; de 0 à 10, 3 par défaut).

Sans argument, `security-review-ci` affiche son aide et sort avec le code `2`.

| Commande | Rôle | Page |
|---|---|---|
| `gate [--project P] [--fail-on SEV] [--report-id N] [--branch B] [--new-only [--base-branch T]] [--diff-aware [--overall] [--no-dependencies]] [--branch-mode] [--base-commit SHA \| --new-code-period previous-version\|days:N] [--require-review --review-branch B --review-commits "SHA …"]` | Gate de déploiement par l'API REST, selon la [politique de sécurité](../review/policies.md) du projet ; `--fail-on` : plus petite sévérité bloquante, en plus de la politique de sécurité du projet (défaut : la politique seule ; sans politique, les findings à corriger des projets sans politique, sinon `high`) ; `--require-review` : échoue aussi sans [revue de l'agent](../review/gate.md#exiger-une-revue-de-lagent) sur la branche `B` pour l'un des commits ; `--branch` : seulement les rapports d'une branche (et ceux sans branche) ; `--new-only` : seulement les findings qu'apporte la branche par rapport à la cible de la [pull request](../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement) ; `--diff-aware` : classification par snapshots complets aux commits exacts (merge-base et tête) et chemins de taint modifiés, avec blocage si les preuves sont indéterminées (nécessite `--new-only`, l'historique Git et `origin` ; incompatible avec `--require-review` ; branches lues dans les variables de la CI/CD si elles ne sont pas données) ; sans cible de pull request, juge la branche seule (mode branche) par rapport au commit d'avant le push (GitLab, événement de push GitHub), sinon au premier parent ; `--branch-mode` : impose le mode branche, aussi avec une branche de base explicite ; `--base-commit` : un commit de la même branche ; `--new-code-period` : le dernier tag de version ou la branche d'il y a N jours (tous deux refusés avec une cible de pull request) ; `--overall` : avec `--diff-aware`, échoue aussi sur tous les findings ouverts du snapshot de tête (Overall Code) ; avec `--diff-aware`, les scans de dépendances (`scan-deps --save`) des deux commits sont aussi comparés quand le checkout contient un manifeste, un lockfile ou un SBOM ([dépendances dans la gate New Code](../advanced/architecture/ci.md#dependances-dans-la-gate-new-code)) ; `--no-dependencies` les laisse de côté | [Client de pipeline](../advanced/architecture/ci.md) |

| `sarif [--project P] [--include-resolved] [--branch B] [-o FICHIER]` | Export SARIF 2.1.0 par l’API REST ; `--branch` ne garde que les findings des rapports de cette branche | [SARIF](../advanced/reports/sarif.md) |
| `gate [--project P] [--new-only --diff-aware [--overall]]` | Pour une branche autonome (sans cible de pull request), compare au commit d'avant le push, sinon au premier parent (New Code) et, avec `--overall`, juge aussi tous les findings ouverts (Overall Code) ; exige les snapshots complets des deux commits | [Quality Gate](../review/gate.md) |
| `trend [--project P] [--days N] [--granularity G] [--format markdown\|json]` | Rapport de tendance par l'API REST | [Tendances](../advanced/architecture/ci.md#rapport-de-tendance) |
| `lsp` | Serveur de langage des éditeurs (stdio, `--stdio` accepté et ignoré ; adresse dans `SECREVIEW_CONTROLLER_URL`, jeton dans `SECREVIEW_CI_TOKEN`) ; lancé par l'extension VS Code et le plugin IntelliJ | [Éditeurs](../getting-started/ide.md) |
| `scan-codebase [PATH] [--project P] [--branch B] [--exclude GLOB …] [--max-file-bytes N] [--queue-wait S] [--no-git] [--fail-on SEV] [--format text\|json\|sarif\|summary\|github\|gitlab] [-o FICHIER] [--with-deps] [--changed [--since REF]] [--save [--skip-if-saved] [--with-base [--base-branch B]]]` | Lit les fichiers du dépôt (`--changed` : seulement ceux modifiés depuis `REF` et les plus proches autour d'eux, jamais enregistré, voir [scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff) ; `--fail-on` : comme `gate`) et les fait scanner par le serveur Controller avec ses règles ; `--skip-if-saved` (avec `--save` et un SHA complet dans `--commit`) : sort en `0` sans scanner si le serveur Controller a déjà un scan exact enregistré de ce commit sur la branche avec les mêmes exclusions, pour les références de la [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff) ; `--with-base [--base-branch B]` (avec `--save` et `--commit`) : enregistre d'abord le scan du commit avec lequel la gate compare, s'il manque ([première exécution](../advanced/architecture/ci.md#premiere-execution-et-base-manquante)) ; avec `--save` et `--commit`, un arbre git modifié est enregistré comme non exact ([snapshots exacts](../advanced/architecture/ci.md#snapshots-exacts)) ; une branche est obligatoire (`--branch`, une [variable CI/CD ou git](../advanced/architecture/ci.md#branche-du-rapport)) ; `--with-deps` : lance aussi d'abord `scan-deps` sur le dossier, avec son propre rapport ([code et dépendances en une commande](../review/analysis/scan-codebase.md#code-et-dependances-en-une-commande)) ; `--save` enregistre un rapport ; `summary` n'affiche que les compteurs et les fichiers et règles qui ont le plus de correspondances (pour un agent IA) ; `github` affiche des annotations GitHub Actions, `gitlab` un rapport Code Quality GitLab | [Analyse du code complet](../review/analysis/scan-codebase.md) |
| `scan-deps FICHIER\|DOSSIER… [--project P] [--exclude GLOB …] [--no-git] [--fail-on SEV] [--format text\|json] [--require-database] [--skip-unconfigured] [--save [--skip-if-saved] [--with-base [--base-branch B]]]` | Envoie des manifestes, lockfiles ou SBOM CycloneDX (`--fail-on` : comme `gate`) au serveur Controller, qui les compare à sa base d'avis ; un dossier (`.`) est parcouru pour les trouver, comme `scan-codebase` liste ses fichiers ; `--save` enregistre un rapport ; `--skip-if-saved` (avec `--save` et un `--commit` complet) : sort en `0` sans scanner quand le serveur Controller a déjà un scan de dépendances exact enregistré de ce commit sur la branche ; avec `--save` et `--commit`, un arbre git modifié est enregistré comme non exact ([snapshots exacts](../advanced/architecture/ci.md#snapshots-exacts)) ; `--with-base [--base-branch B]` (avec `--save` et `--commit`) : enregistre d'abord le scan du commit avec lequel la gate compare, s'il manque ([première exécution](../advanced/architecture/ci.md#premiere-execution-et-base-manquante)) ; `--skip-unconfigured` sort avec succès même si le serveur Controller est injoignable | [Dépendances](../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps) |
| `report FICHIER\|- [--project P] [--fail-on SEV] [--repository URL] [--branch B] [--commit SHA] [--author USER]` | Enregistre une revue complète écrite en JSON par un agent sans MCP (résumé, findings, résultats des checklists, pistes du scan) : l'équivalent de `save_security_report` ; `--fail-on` sort avec `1` quand la revue contient un finding de cette sévérité ou au-dessus | [Agent Skill](../advanced/agent-skill.md#enregistrer-la-revue) |
| `guard [--agent claude\|copilot\|codex]` | Hook de l'agent de code avant un appel d'outil : lit l'événement sur l'entrée standard, analyse les fichiers lus par l'appel avec les règles `AI-*`, hors ligne, et écrit la décision (refuser un texte caché, consulter la personne pour un texte adressé à un assistant) ; ne contacte jamais le serveur Controller ; sort toujours avec `0` | [Garde de lecture](../review/analysis/read-guard.md) |

Ils demandent un jeton `ci` ou `admin` (sur un poste de travail, un [jeton `ci` personnel](../usage/tokens.md#jetons-mcp-et-ci-personnels)).

`--skip-unconfigured` sort avec `0` et un avertissement quand aucune URL de serveur Controller n'est définie (hook de commit).

## Codes de sortie

Les commandes de contrôle (`security-review-ci gate`, `scan-codebase` et `scan-deps`, `db status`) partagent la même
convention :

| Code | Signification |
|---|---|
| `0` | Passe |
| `1` | Bloqué : au moins un finding atteint le seuil `--fail-on` ou enfreint la politique de sécurité (ou, pour `db status`, schéma pas à jour) |
| `2` | Erreur (projet ou rapport introuvable, fichier illisible, schéma à migrer…) |

Les commandes d'administration (`token`, `rules`, `advisories`, `db upgrade`,
`db prune`)
renvoient `0` en cas de succès et `2` en cas d'erreur (identifiant inconnu, pack invalide…),
avec l'erreur en JSON sur stderr.

Chaque commande accepte `--help` pour la liste complète de ses options.
`security-review-mcp --version`, `security-review-controller --version` et
`security-review-ci --version` affichent la version installée.
