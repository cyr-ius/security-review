# Analyse du code complet

La revue d'une merge request ne voit que son diff, et `scan_code` ne prend qu'un morceau de code à la
fois. Cette page explique comment analyser **tout** le dépôt, et comment scanner un changement.

## Choisir un mode

Deux modes existent, indépendants et complémentaires :

| | [Scan automatique](#mode-1-scan-automatique-security-review-ci-scan-codebase) | [Revue par l'agent](#mode-2-revue-par-lagent-prompt-codebase-review) |
|---|---|---|
| Lancé par | `security-review-ci scan-codebase`, dans un pipeline ou sur un poste | le prompt `codebase-review` dans votre hôte (Claude, Copilot, Codex…) |
| Qui analyse | le serveur Controller, sans IA | l'agent IA, qui lit le code |
| Applique | les [règles](../rules.md) seulement | règles, [checklists](../checklists.md) et raisonnement |
| Fichiers | tous les fichiers éligibles | ceux que l'agent choisit de lire |
| Résultat | des **pistes** (correspondances de motifs) | des **findings confirmés** |
| Coût | rapide, aucun token | lent, beaucoup de tokens |
| Usage type | à chaque commit, avec une [gate](../gate.md) | première revue, audit périodique |

Ils se combinent : la sortie JSON du scan sert de point de départ à la revue par l'agent (argument
`scan_results`). Fonctionnement interne des deux : [les scans en détail](../../advanced/scans.md).

## Mode 1 : scan automatique (`security-review-ci scan-codebase`)

Le [client de pipeline](../../advanced/architecture/ci.md) lit les fichiers du dépôt et les envoie au
serveur Controller, qui les scanne avec ses [règles](../rules.md). Aucune IA n'intervient.

1. Définissez l'adresse du serveur Controller et un
   [jeton `ci`](../../advanced/architecture/ci.md#jeton-ci-et-projets-visibles) du projet (ou un
   jeton `admin`). Sur un poste de travail, utilisez un
   [jeton `ci` personnel](../../usage/tokens.md#jetons-mcp-et-ci-personnels).
2. Lancez la commande avec le format voulu.

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=...   # ci token restricted to the project (or admin token)

security-review-ci scan-codebase . --project portal --branch "$BRANCH"                               # text summary, exit code 0/1/2
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format json -o scan.json    # for the codebase-review prompt
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format sarif -o code.sarif  # GitHub code scanning, Jenkins...
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format github             # annotations of a GitHub pull request
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format gitlab -o gl-code-quality-report.json  # GitLab Code Quality (merge request)
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --save --commit "$CI_COMMIT_SHA"
```

Le pipeline n'a besoin que de Python et du jeton : ni base de données, ni paquet.

### Sélection des fichiers

Le client choisit les fichiers ; le serveur Controller ne lit jamais son propre disque.

- Les fichiers viennent de `git ls-files` : `.gitignore` est donc respecté.
- Seuls les fichiers de code, de configuration, de CI/CD et d'instructions pour les agents IA
  sont envoyés. Les lockfiles, `*.min.js` et `*.d.ts` sont ignorés.
- `--exclude GLOB` (répétable, ex. `--exclude tests/`) écarte des fichiers.
- Les binaires, les liens symboliques et les fichiers au-delà de `--max-file-bytes` (1 Mio) sont
  ignorés et signalés.

La liste complète des extensions est dans
[les scans en détail](../../advanced/scans.md#selection-des-fichiers).

!!! note "Le contenu quitte l'agent de build"
    Le code source est envoyé au serveur Controller en HTTPS. HTTP n'est accepté que
    vers `127.0.0.1` ou `localhost`, ou avec `--allow-http`. Excluez avec `--exclude` ce qui ne doit
    pas quitter l'agent.

### Code et dépendances en une commande

Le scan du code n'envoie ni les lockfiles ni la plupart des manifestes (`package.json`, `pom.xml`,
`requirements.txt`…). Ajoutez `--with-deps` pour lancer d'abord
[`scan-deps`](dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps) :

```bash
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --with-deps --save
```

- Avec `--save`, chaque scan enregistre son propre rapport (`dependency-scan` et `scan-codebase`).
- Le code de sortie est le pire des deux : `1` si l'un bloque, `2` si l'un échoue. Le scan du code
  s'exécute même si celui des dépendances échoue.
- Sans manifeste, lockfile ni SBOM, seul le code est scanné, avec une note sur stderr.
- `--exclude`, `--no-git`, `--fail-on`, `--skip-if-saved` et `--with-base` s'appliquent aux deux
  scans.
- Uniquement avec `--format text` ou `summary`, et sans `--changed`. Pour les autres formats ou
  `--require-database`, lancez `scan-deps` à part.

### Limites du serveur Controller

| Variable | Défaut | Effet |
|---|---|---|
| `SECREVIEW_MAX_SCAN_REQUEST_MB` | `64` | Requête plus grosse : `413` (code de sortie `2`) |
| `SECREVIEW_MAX_SCAN_FILES` | `10000` | Plus de fichiers dans une requête : `422` |
| `SECREVIEW_MAX_SCAN_FILE_CHARS` | `1048576` | Un fichier plus grand n'est pas scanné, et figure parmi les ignorés |

### Fichiers déjà scannés

Quand les fichiers, les règles et les réglages sont identiques à un scan récent, le serveur
Controller reprend ses correspondances. La réponse, le verdict et les droits sont ceux de n'importe
quel scan, et `--save` enregistre toujours un rapport.

Rien à configurer. Pour désactiver la reprise, définissez `SECREVIEW_SCAN_CACHE_TTL_SECONDS=0`. Voir
[la reprise des résultats](../../advanced/scans.md#reprise-des-resultats-recents).

### Seuil et enregistrement

- `--fail-on` ajoute un seuil de blocage en plus de la [politique de sécurité](../policies.md) du
  projet. Par défaut, la politique seule. Sans politique : les findings à corriger de ces projets,
  sinon `high`.
- Les [règles](../rules.md) et les marqueurs `secreview:ignore` s'appliquent comme pour `scan_code`.
- `--save` enregistre les correspondances dans un rapport `scan-codebase`, visible sur la page
  **Rapport**.
- `--repository`, `--branch` et `--commit` notent le contexte. Avec un jeton `ci` non personnel,
  `--author` ajoute le développeur
  ([auteur d'un rapport](../../reference/prompts-tools.md#auteur-dun-rapport)).

Contenu d'un rapport : [ce qu'enregistre un scan](../../advanced/scans.md#contenu-dun-scan-enregistre).

!!! warning "Triez avant de bloquer"
    Les correspondances sont des **pistes**. Triez-les (prompt `triage-report`) avant de faire
    dépendre une [gate](../gate.md) de ce rapport, sinon les faux positifs la bloqueront.

## Mode 2 : revue par l'agent (prompt `codebase-review`)

L'agent relit tout le dépôt comme un auditeur : il suit les données d'un fichier à l'autre et parcourt
les checklists. Il fonctionne sans le mode 1, mais s'appuie sur lui quand il est disponible.

### Lancer la revue

Pour une [revue demandée](../../usage/projects.md#revue-complete-du-code), lancez-la sur la
[branche par défaut](../../usage/projects.md#branche-par-defaut) du projet, à jour avec son remote.

Dans votre hôte, lancez le prompt `codebase-review`, au choix :

- **avec les résultats du scan** dans `scan_results` : le JSON de
  `security-review-ci scan-codebase . --project portal --format json`, éventuellement filtré ;
- **sans eux** : l'agent appelle [`scan_codebase`](#scan-lance-par-lagent-scan_codebase). Sinon il
  lance `security-review-ci scan-codebase` avec un jeton `ci` personnel, ou vous demande de le lancer
  et de coller la sortie.

`languages` choisit les checklists, `focus` et `context` orientent la revue (voir
[prompts et outils](../../reference/prompts-tools.md#prompts)). Pour les dépendances, le prompt
`dependency-review` fonctionne de même
([analyse des dépendances](dependencies.md#scan-lance-par-lagent)).

### Scan lancé par l'agent (`scan_codebase`)

Cet outil est réservé à une revue de tout le dépôt ou de toutes ses dépendances. Pour un changement,
voir [Scan d'un changement](#scan-dun-changement-scan_changes-scan_diff).

Le serveur Controller scanne le dépôt **sans que l'agent lise les fichiers**. Le développeur
n'installe rien et ne crée aucun jeton `ci`. Il faut le serveur MCP HTTP et la
[délégation de `scan_code`](opengrep.md#scans-de-fragments-scan_code).

1. L'agent appelle `scan_codebase` avec le projet et la branche. Il reçoit un
   **ticket à usage unique**, valable quelques minutes.
2. Il exécute la commande renvoyée à la racine du dépôt (seul `uv` est nécessaire) :

    ```bash
    echo 'secreview_scan_…' | uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
        security-review-ci@X.Y.Z scan-codebase . --format summary --with-deps \
        --url https://secreview.example.com --project portal --save --token-stdin --branch main
    ```

3. Le serveur Controller scanne et enregistre les rapports. Le résumé dit à l'agent quels fichiers
   lire en premier.

Le ticket ne sert que pour ce projet, une fois. Ses droits et les rapports liés sont décrits dans
[le ticket de scan](../../advanced/scans.md#le-ticket-de-scan).

### Scan d'un changement (`scan_changes`, `scan_diff`)

Pour relire un changement, l'agent ne scanne jamais tout le dépôt. Il prend l'outil le plus léger qui
convient :

| Outil | Quand | Suit les données entre fichiers |
|---|---|---|
| `scan_code` | un seul fichier modifié, de 300 lignes au plus | non |
| `scan_changes` | plusieurs fichiers ou un fichier plus long, avant un push | oui |
| `scan_diff` | `security-review-ci` ne peut pas s'exécuter (pas de shell, pas de `uvx`) | non |

Ce qui quitte le poste :

- `scan_code` : le fichier, recopié par le modèle dans l'appel ;
- `scan_changes` : les fichiers modifiés et ceux qui les entourent, envoyés par
  `security-review-ci` ;
- `scan_diff` : la sortie de `git diff`.

Les 300 lignes comptent le fichier entier. Changez ce seuil dans la page
[**Activité**](../../usage/activity.md#reglages-des-agents) ou avec
[`SECREVIEW_SCAN_CODE_MAX_LINES`](../../reference/configuration.md). Voir
[le seuil de taille](../../advanced/scans.md#seuil-de-taille-de-scan_code).

**`scan_changes`** a les mêmes prérequis que `scan_codebase`. Vous pouvez aussi lancer sa commande
vous-même avec un jeton `ci` :

```bash
security-review-ci scan-codebase . --changed                  # since the upstream of the branch
security-review-ci scan-codebase . --changed --since main     # since the merge base with main
```

Son résultat n'est jamais enregistré (`--save` est refusé) : seul le rapport de l'agent l'est. Les
fichiers qu'elle prend : [fichiers d'un scan de changement](../../advanced/scans.md#fichiers-dun-scan-de-changement).

**`scan_diff`** scanne la sortie de `git diff -W <base>`, dans tous les modes, y compris local
(stdio). Les nouveaux fichiers pas encore ajoutés à git ne sont pas dans le diff : l'agent appelle
`scan_code` sur eux. Ses limites sont dans [le scan d'un diff](../../advanced/scans.md#scan-dun-diff).

### Postes sans `security-review-ci`

`scan_changes` et `scan_codebase` ont besoin de `uvx` sur le poste. Sans lui, l'agent se rabat de
lui-même sur `scan_diff`.

Si aucun poste ne peut l'exécuter (pas d'`uv`, paquets téléchargés interdits, serveur Controller
injoignable), désactivez **Les agents peuvent exécuter security-review-ci sur les postes** dans la
page [**Activité**](../../usage/activity.md#reglages-des-agents), ou définissez
`SECREVIEW_AGENT_CI_CLIENT_ENABLED=false`. Alors :

- les deux outils sont retirés, et les instructions et les prompts n'y envoient plus l'agent ;
- un changement est scanné avec `scan_code` ou `scan_diff` (qui n'a besoin que de `git`) : les données
  ne sont plus suivies d'un fichier à l'autre ;
- `codebase-review` utilise `scan_code` et `dependency-review` utilise `scan_dependencies` : aucun
  scan du dépôt n'est enregistré ;
- `request_project` ne rappelle plus la
  [revue complète du code](../../usage/projects.md#revue-complete-du-code), que seul `scan_codebase`
  peut satisfaire. Elle reste affichée comme due : n'en demandez pas dans ce mode.

Les pipelines ne sont pas concernés : gardez-y `security-review-ci scan-codebase`. Ce réglage guide
les agents, ce n'est pas un contrôle d'accès.

### Ce que fait `codebase-review`

Le prompt ne lit aucun fichier : il donne une **méthode** à l'agent, et c'est l'agent qui lit le code
dans son espace de travail.

1. **Inventaire** : fichiers (selon `.gitignore`, sans code généré ni embarqué), langages, points
   d'entrée, configuration et CI/CD.
2. **Pistes** : à partir des résultats du scan, sinon, en dernier recours, `scan_code` sur chaque
   fichier lu.
3. **Priorités** : d'abord ce qu'un attaquant peut atteindre (points d'entrée, authentification,
   validation des entrées, base de données, fichiers et processus, désérialisation, requêtes
   sortantes, secrets), puis la configuration.
4. **Traçage** : les données non fiables sont suivies jusqu'aux appels sensibles, d'un fichier à
   l'autre.
5. **Checklists**, puis un **rapport** `codebase-review`, enregistré une fois, qui liste les fichiers
   lus et **ceux qui ne l'ont pas été**.

**Lit-il tous les fichiers ?** Non. Le *scan* couvre tous les fichiers éligibles
([sélection des fichiers](#selection-des-fichiers)). L'agent lit ceux qui comptent et dit ce qui
reste.

**Utilise-t-il les règles et les checklists ?** Oui. Les règles s'appliquent par le scan, et les
checklists sont incluses dans le prompt. Voir
[règles et checklists de la revue](../../advanced/scans.md#regles-et-checklists-de-codebase-review).

**Consomme-t-il beaucoup de tokens ?** Oui, c'est le prompt le plus coûteux. Pour le limiter :

- fournissez `scan_results`, ou laissez l'agent lancer `scan_codebase` : recopier les fichiers dans
  `scan_code` coûte le plus ;
- filtrez le scan (`--exclude tests/`, `--exclude docs/`, `--fail-on`) : `scan_results` est limité à
  `SECREVIEW_MAX_CONTENT_CHARS` (200 000 caractères) ;
- resserrez avec `focus` (par exemple `authentification, upload de fichiers`) ou `context`, ou relisez
  une partie à la fois ;
- pour une merge request, utilisez plutôt `security-review` sur le diff.
