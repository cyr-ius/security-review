# Ligne de commande

Security Review fournit quatre commandes. Le plus souvent, vous n'en utilisez qu'une :

| Vous voulez… | Commande |
|---|---|
| Scanner du code ou bloquer un pipeline | [`security-review-ci`](#security-review-ci) |
| Administrer le serveur : comptes, jetons, projets, règles | [`security-review-controller`](#security-review-controller) |
| Lancer le serveur auquel se connectent les agents | [`security-review-mcp`](#security-review-mcp) |
| Déporter les scans de code sur une autre machine (facultatif) | [`security-review-scan-engine`](#security-review-scan-engine) |

Ajoutez `--help` à une commande pour voir toutes ses options, et `--version` pour connaître la
version installée. Pour comprendre qui fait quoi, voir
l'[architecture](../advanced/architecture/index.md).

## `security-review-ci`

Le client à installer dans vos pipelines ou sur votre poste. Il envoie les fichiers au serveur
Controller, qui les scanne, et n'a besoin que de Python 3.14.

=== "Depuis PyPI"

    ```bash
    uv pip install security-review-ci
    ```

=== "Depuis le serveur Controller, sans PyPI"

    ```bash
    uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest --help
    ```

Voir aussi l'[installation détaillée](../advanced/architecture/ci.md#installation).

| Commande | Rôle |
|---|---|
| [`scan-codebase`](#scan-codebase) | Scanne le code du dépôt |
| [`scan-deps`](#scan-deps) | Cherche les dépendances vulnérables |
| [`gate`](#gate) | Bloque le pipeline si le projet ne respecte pas les règles |
| [`sarif`](#sarif) | Exporte les findings au format SARIF |
| [`trend`](#trend) | Affiche l'évolution des findings |
| [`report`](#report) | Enregistre une revue écrite par un agent sans MCP |
| [`guard`](#guard) | Protège un agent de code des textes piégés |
| [`lsp`](#lsp) | Alimente les extensions d'éditeur |

### Connexion et options communes

Donnez l'adresse du serveur et un jeton `ci` par des variables d'environnement :

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=...
```

Un jeton `admin` convient aussi. Sur votre poste, utilisez un
[jeton `ci` personnel](../usage/tokens.md#jetons-mcp-et-ci-personnels).

Toutes les commandes acceptent ces options, sauf `guard` et `lsp` :

| Option | Effet | Par défaut |
|---|---|---|
| `--project P` | Projet concerné | [Nom du dépôt](../advanced/architecture/ci.md#projet-du-rapport) |
| `--url URL` | Adresse du serveur Controller | `SECREVIEW_CONTROLLER_URL` |
| `--token-stdin` | Lit le jeton sur l'entrée standard | `SECREVIEW_CI_TOKEN` |
| `--cafile CA` | Autorité de certification à utiliser | Celles du système |
| `--allow-http` | Autorise HTTP sans TLS : le jeton circule en clair | Refusé, sauf en local |
| `--timeout S` | Attente maximale d'une réponse, en secondes | `900` pour les scans, `60` sinon |
| `--busy-retries N` | Nouvelles tentatives si le serveur est occupé (`503`), de 0 à 10 | `3` |

Sans argument, `security-review-ci` affiche son aide et sort avec le code `2`.

### `scan-codebase`

Scanne le code d'un dossier avec les règles du serveur Controller.

```bash
security-review-ci scan-codebase .          # affiche les résultats
security-review-ci scan-codebase . --save   # les enregistre aussi dans un rapport
security-review-ci scan-codebase . --save --with-deps   # code et dépendances
```

**Choisir les fichiers**

| Option | Effet |
|---|---|
| `--exclude GLOB` | Ignore des fichiers ou des dossiers (répétable) |
| `--max-file-bytes N` | Ignore les fichiers plus gros (1 Mio par défaut) |
| `--no-git` | Parcourt le dossier au lieu d'utiliser `git ls-files` |
| `--changed` | Ne scanne que les fichiers modifiés et leurs voisins, sans rien enregistrer ([scan d'un changement](../review/analysis/scan-codebase.md#scan-dun-changement-scan_changes-scan_diff)) |
| `--since REF` | Avec `--changed`, point de comparaison |
| `--with-deps` | Lance d'abord `scan-deps` sur le même dossier ([une seule commande](../review/analysis/scan-codebase.md#code-et-dependances-en-une-commande)) |

**Choisir la sortie**

| Option | Effet |
|---|---|
| `--format text` | Chaque résultat (par défaut) |
| `--format summary` | Les compteurs et les principaux fichiers et règles, pour un agent IA |
| `--format json` ou `sarif` | Pour un autre outil |
| `--format github` | Annotations GitHub Actions |
| `--format gitlab` | Rapport GitLab Code Quality |
| `-o FICHIER` | Écrit dans un fichier |
| `--fail-on SEV` | Ajoute un seuil de blocage, comme pour [`gate`](#gate) |

**Gérer l'attente** : `--queue-wait S` fixe l'attente maximale d'un tour de scan (`900` secondes
par défaut, `0` pour ne pas attendre), voir la
[file d'attente](../advanced/architecture/ci.md#file-dattente-des-scans-de-code).

`scan-codebase` accepte aussi les [options d'enregistrement](#enregistrer-un-scan).

Page complète : [Analyse du code complet](../review/analysis/scan-codebase.md).

### `scan-deps`

Compare vos dépendances à la base d'avis de vulnérabilité du serveur Controller. Donnez des
manifestes, des lockfiles ou des SBOM CycloneDX, ou un dossier où les chercher.

```bash
security-review-ci scan-deps .
security-review-ci scan-deps package-lock.json uv.lock --save
```

| Option | Effet |
|---|---|
| `--exclude GLOB` | Ignore des fichiers ou des dossiers (répétable) |
| `--no-git` | Parcourt le dossier au lieu d'utiliser `git ls-files` |
| `--format text` ou `json` | Format de la sortie |
| `--fail-on SEV` | Ajoute un seuil de blocage, comme pour [`gate`](#gate) |
| `--require-database` | Échoue (code `2`) si la base d'avis est absente |

`scan-deps` accepte aussi les [options d'enregistrement](#enregistrer-un-scan).

Page complète : [Analyse des dépendances](../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps).

### Enregistrer un scan

Ces options sont communes à `scan-codebase` et à `scan-deps` :

| Option | Effet |
|---|---|
| `--save` | Enregistre un rapport |
| `--branch B` | Branche du rapport ; sinon lue dans la CI/CD, puis dans git |
| `--commit SHA` | Commit du rapport |
| `--repository URL` | Adresse du dépôt |
| `--author USER` | Développeur ; inutile avec un jeton personnel |
| `--skip-if-saved` | Ne rescanne pas un commit déjà enregistré |
| `--with-base` | Scanne d'abord le commit de comparaison de la gate, s'il manque |
| `--base-branch B` | Avec `--with-base`, branche cible de la pull request |
| `--skip-unconfigured` | Sort avec `0` et un avertissement si aucune adresse de serveur n'est définie, pour un [hook de commit](../advanced/commit-hooks.md) |

À savoir :

- `scan-codebase` échoue si aucune branche n'est trouvée
  ([branche du rapport](../advanced/architecture/ci.md#branche-du-rapport)).
- `--skip-if-saved` demande `--save` et un SHA complet dans `--commit`. Pour `scan-codebase`, les
  exclusions doivent aussi être les mêmes.
- `--with-base` demande `--save` et `--commit`
  ([première exécution](../advanced/architecture/ci.md#premiere-execution-et-base-manquante)).
- Un scan lancé avec des fichiers modifiés non commités est enregistré comme « non exact » : la
  gate New Code ne s'en sert pas ([snapshots exacts](../advanced/architecture/ci.md#snapshots-exacts)).

### `gate`

Vérifie les findings enregistrés d'un projet et sort avec le code `1` s'il faut bloquer.

```bash
# Juger tout le projet
security-review-ci gate

# Ne juger que ce qu'apporte la pull request ou le push
security-review-ci gate --new-only --diff-aware
```

La décision suit la [politique de sécurité](../review/policies.md) du projet. Sans politique, la
gate bloque à partir de la sévérité réglée pour les findings à corriger, sinon `high`.

**Choisir ce qui est jugé**

| Option | Effet |
|---|---|
| `--fail-on SEV` | Ajoute un seuil : `info`, `low`, `medium`, `high` ou `critical` |
| `--branch B` | Juge les rapports de cette branche et ceux sans branche |
| `--report-id N` | Juge un seul rapport |
| `--new-only` | Juge seulement les [findings nouveaux](../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement) |
| `--base-branch T` | Avec `--new-only`, branche cible ; sinon lue dans la CI/CD |

**Comparer deux commits avec `--diff-aware`**

Cette option s'ajoute à `--new-only`. Elle compare les scans enregistrés des deux commits, et
bloque si l'un d'eux manque. Elle a besoin de l'historique git et du remote `origin`.

| Option | Effet |
|---|---|
| `--overall` | Juge aussi tous les findings ouverts, même anciens |
| `--no-dependencies` | Ne compare pas les [dépendances](../advanced/architecture/ci.md#dependances-dans-la-gate-new-code) |
| `--branch-mode` | Juge la branche seule, même si une pull request est détectée |
| `--base-commit SHA` | Compare avec ce commit de la même branche |
| `--new-code-period previous-version` | Compare avec le dernier tag de version |
| `--new-code-period days:N` | Compare avec la branche d'il y a `N` jours |

Sans pull request, la comparaison se fait avec le commit d'avant le push, sinon avec le commit
précédent. `--base-commit` et `--new-code-period` sont refusés avec une cible de pull request.

**Exiger une revue de l'agent**

| Option | Effet |
|---|---|
| `--require-review` | Échoue aussi si aucune [revue de l'agent](../review/gate.md#exiger-une-revue-de-lagent) n'est enregistrée |
| `--review-branch B` | Branche de la modification |
| `--review-commits "SHA …"` | Commits acceptés pour cette revue |

`--require-review` ne se combine pas avec `--diff-aware`.

Page complète : [Gate CI/CD](../review/gate.md).

### `sarif`

Exporte les findings au format SARIF 2.1.0.

```bash
security-review-ci sarif -o findings.sarif
```

| Option | Effet |
|---|---|
| `--branch B` | Seulement les findings des rapports de cette branche |
| `--include-resolved` | Ajoute les findings résolus |
| `-o FICHIER` | Écrit dans un fichier |

Page complète : [Export SARIF](../advanced/reports/sarif.md).

### `trend`

Affiche l'évolution des findings d'un projet.

```bash
security-review-ci trend --days 90 --granularity week
```

| Option | Effet |
|---|---|
| `--days N` | Période couverte |
| `--granularity G` | `day`, `week` ou `month` |
| `--format F` | `markdown` ou `json` |

Page complète : [Rapport de tendance](../advanced/architecture/ci.md#rapport-de-tendance).

### `report`

Enregistre une revue complète qu'un agent sans MCP a écrite en JSON. C'est l'équivalent de l'outil
`save_security_report`.

```bash
security-review-ci report review.json   # « - » lit l'entrée standard
```

| Option | Effet |
|---|---|
| `--fail-on SEV` | Sort avec `1` si la revue contient un finding de cette sévérité ou au-dessus |
| `--repository`, `--branch`, `--commit`, `--author` | Origine de la revue, comme pour [un scan](#enregistrer-un-scan) |

Page complète : [Agent Skill](../advanced/agent-skill.md#enregistrer-la-revue).

### `guard`

Se branche sur un agent de code et vérifie les fichiers avant qu'il les lise. Un texte caché est
refusé ; pour un texte adressé à un agent IA, la personne est consultée.

L'option `--agent` choisit l'agent : `claude` (par défaut), `copilot` ou `codex`. La commande
fonctionne hors ligne et sort toujours avec `0`.

Page complète : [Garde de lecture](../review/analysis/read-guard.md).

### `lsp`

Serveur de langage lancé par les extensions VS Code et IntelliJ. Vous n'avez pas à le lancer
vous-même.

Page complète : [Éditeurs](../getting-started/ide.md).

## `security-review-controller`

Lance le serveur Controller et administre l'installation.

### Serveur et base de données

| Commande | Rôle |
|---|---|
| `serve` | Lance l'interface web (`/ui`) et l'API REST (`/api/v1`) |
| `db status` | Affiche la version du schéma |
| `db upgrade` | Met le schéma à jour et installe les règles par défaut |
| `db prune` | Supprime les vieux rapports sans findings |

- `serve` accepte `--host`, `--port`, `--tls-certfile` et `--tls-keyfile` (voir
  [TLS](../advanced/tls.md)).
- Le schéma est mis à jour au démarrage : `db upgrade` ne sert qu'à une
  [tâche de migration dédiée](../advanced/database.md#tache-de-migration-dediee).
- `db prune --days N` choisit l'âge des rapports supprimés. Le dernier rapport de chaque projet et
  son scan de dépendances actuel sont
  [toujours gardés](../advanced/database.md#conservation-des-rapports-sans-findings).

### Comptes et rôles

| Commande | Rôle |
|---|---|
| `user list` | Liste les comptes, leurs rôles et leurs projets |
| `user create NOM` | Crée un compte |
| `user set-access NOM` | Remplace les rôles et les projets d'un compte |
| `user reset-password NOM` | Change le mot de passe et ferme les sessions |
| `user delete NOM` | Supprime un compte |
| `role list` | Liste les rôles et leurs permissions |
| `role mappings` | Liste les correspondances OIDC |

```bash
# Un compte qui lit et trie les findings du projet shop
security-review-controller user create alice --project shop=reports.read,findings.triage

# Rendre ses droits à un administrateur
security-review-controller user set-access alice --role admin --all-projects
```

| Option | Effet |
|---|---|
| `--role R` | Rôle sur tout le serveur (répétable) |
| `--project P[=DROITS]` | Projet du compte ; lecture seule si aucun droit n'est donné (répétable) |
| `--all-projects [DROITS]` | Tous les projets ; lecture et triage si aucun droit n'est donné |
| `--sso` | Compte OIDC, sans mot de passe (`user create`) |
| `--password-stdin` | Lit le mot de passe sur l'entrée standard (`user create`, `user reset-password`) |

À savoir :

- Sans `--password-stdin`, le mot de passe est généré et affiché une seule fois.
- Les rôles et projets reçus des correspondances OIDC sont gardés par `user set-access`.
- Un compte OIDC supprimé n'est pas recréé à la connexion suivante.
- Le dernier compte qui peut gérer les utilisateurs ne peut pas être supprimé.

Pages complètes : [Comptes utilisateurs](../usage/user-accounts.md),
[Rôles et permissions](../usage/access-control.md#roles),
[Mot de passe perdu](../advanced/architecture/controller.md#mot-de-passe-perdu).

### Jetons

| Commande | Rôle |
|---|---|
| `token list` | Liste les jetons (`--project P` pour un seul projet) |
| `token create --label NOM` | Crée un jeton et affiche son secret une seule fois |
| `token rotate ID` | Remplace le secret d'un jeton |
| `token revoke ID` | Révoque un jeton |

```bash
security-review-controller token create --label ci-shop --role ci --project shop
```

| Option | Effet |
|---|---|
| `--role ROLE` | `mcp` (par défaut), `ci`, `admin` ou `metrics` (`token create`) |
| `--project P` | Limite le jeton à ce projet (`token create`, répétable) |
| `--expires-in-days N` | Durée de validité (`token create`, `token rotate`) |
| `--grace-hours H` | Garde l'ancien secret valable `H` heures, de `0` à `168` (`token rotate`) |

`token rotate` et `token revoke` acceptent l'identifiant ou le label.

Pages complètes : [Jetons Bearer](../advanced/bearer-tokens.md), [rôles des jetons](../usage/tokens.md).

### Projets

| Commande | Rôle |
|---|---|
| `project list` | Liste les projets demandés par les agents |
| `project approve ID` | Accepte une demande : le demandeur peut lire et écrire dans le projet |
| `project reject ID` | Refuse une demande |
| `project rename PROJET NOUVEAU_NOM` | Renomme un projet avec toutes ses données |

Dans la liste, `existing` signale une demande d'accès à un projet qui existe déjà.

Pages complètes : [Projets](../usage/projects.md#renommage-dun-projet),
[Enrôlement](../advanced/architecture/mcp-server.md#enrolement-jeton-personnel-et-demande-de-projet).

### Règles de scan

| Commande | Rôle |
|---|---|
| `rules list` | Liste les règles |
| `rules import PATH…` | Importe des packs TOML |
| `rules export` | Exporte les règles |
| `rules enable ID…` / `rules disable ID…` | Active ou désactive des règles |
| `rules delete ID…` | Supprime des règles personnalisées |
| `rules skill` | Exporte la revue en [Agent Skill](../advanced/agent-skill.md) |
| `opengrep list` | Liste les règles OpenGrep fournies |
| `opengrep install` | Copie les règles OpenGrep fournies en base |

Les commandes `opengrep` acceptent `--language L`. `opengrep install` garde les règles déjà
présentes, sauf avec `--overwrite`.

Pages complètes : [Règles](../review/rules.md#commande-rules),
[Règles OpenGrep](../review/analysis/opengrep.md#regles-par-defaut).

### Base de vulnérabilités

| Commande | Rôle |
|---|---|
| `advisories status` | Affiche l'état de la base |
| `advisories update` | Télécharge et importe les avis OSV |
| `advisories import PATH` | Importe des avis depuis un fichier, hors ligne |
| `advisories import-exploits --kev FICHIER --epss FICHIER` | Importe les [données d'exploitation](../advanced/scans.md#donnees-dexploitation-kev-et-epss) depuis des fichiers, hors ligne |

`advisories update --ecosystem E` se limite à un écosystème (répétable). La commande sort avec `2`
si l'un d'eux échoue.

Page complète : [Analyse des dépendances](../review/analysis/dependencies.md#mise-a-jour-automatique-par-le-serveur-controller).

### Journal d'audit

| Commande | Rôle |
|---|---|
| `audit list` | Affiche les événements en JSON, du plus récent au plus ancien |
| `audit prune` | Supprime les anciens événements |

- `audit list` se filtre avec `--action`, `--project`, `--actor` et `--since`, et se pagine avec
  `--limit` et `--offset`.
- `audit prune` accepte `--days N` (âge maximal) et `--max-events N` (nombre maximal).

Page complète : [Journal d'audit](../advanced/audit-log.md).

### Moteurs de scan enrôlés

| Commande | Rôle |
|---|---|
| `engine list` | Liste les moteurs, leur version et leur dernière activité |
| `engine revoke ID` | Révoque un moteur, avec effet immédiat |

Page complète : [Moteurs de scan](../advanced/architecture/scan-engine.md#administration).

## `security-review-mcp`

Lance le serveur MCP, auquel se connectent les agents.

| Commande | Rôle | Page |
|---|---|---|
| `serve` | Mode partagé, en HTTP | [Installation manuelle](../advanced/deployment/manual-install.md#5-lancer-le-serveur-mcp) |
| `local` | Mode local (stdio), sur une base SQLite de votre poste | [Mode local](../getting-started/stdio.md) |

| Option | Effet |
|---|---|
| `--database-url URL` | Choisit la base ; un fichier SQLite pour `local` |
| `--host`, `--port` | Adresse d'écoute (`serve`) |
| `--tls-certfile`, `--tls-keyfile` | Certificat et clé [TLS](../advanced/tls.md) (`serve`) |
| `--transport T` | `streamable-http` (par défaut) ou `stdio`, avec SQLite seulement (`serve`) |

!!! warning "Mot de passe de la base"
    La valeur de `--database-url` est visible dans la liste des processus. Si l'URL contient un mot
    de passe, mettez-la dans `SECREVIEW_DATABASE_URL`. La commande `local` ignore cette variable.

En HTTP, le serveur MCP ne met pas à jour le schéma de la base : il refuse de démarrer (code `2`)
tant que le serveur Controller ne l'a pas fait. En stdio, il s'en charge lui-même.

## `security-review-scan-engine`

Lance un moteur de scan, qui exécute les scans de code à la place du serveur Controller. Il
n'accède jamais à la base de données.

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_SCAN_ENGINE_TOKEN=...
security-review-scan-engine
```

Les deux variables sont obligatoires : sans elles, la commande sort avec `2`. Les options sont
`--host`, `--port`, `--tls-certfile` et `--tls-keyfile`.

Page complète : [Moteurs de scan](../advanced/architecture/scan-engine.md#activation).

## Codes de sortie

| Code | Signification |
|---|---|
| `0` | Succès |
| `1` | Bloqué : un finding atteint le seuil ou enfreint la politique de sécurité |
| `2` | Erreur : projet introuvable, fichier illisible, option invalide… |

- `db status` sort avec `1` quand le schéma n'est pas à jour.
- Les commandes d'administration n'utilisent que `0` et `2`, et écrivent l'erreur en JSON sur
  stderr.
