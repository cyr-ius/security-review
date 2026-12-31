# Vérifications, revues et publication

Ce qui tourne avant qu'un changement soit fusionné, et comment une version est publiée. La CI
relance toutes les vérifications (`lint.yml`, `tests.yml`, `docs.yml`, `docker.yml`, `codeql.yml`).

## Linters et formateurs

```bash
uv run ruff check --fix . && uv run ruff format .           # Python
npm --prefix web exec --no -- prettier --check <files>      # web/src/, YAML et JSON
scripts/install-hooks.sh     # mêmes contrôles avant chaque commit (prek), et la gate avant chaque push
```

Le hook `prettier` formate les fichiers YAML et JSON et les sources de `web/src/` avec la
version de Prettier verrouillée par `web/package-lock.json` (celle de la CI) : lancez `npm ci`
dans `web/` avant le premier commit. La CI vérifie les mêmes fichiers (`lint.yml`, job **web**).
`.prettierrc` fixe la largeur à 100 colonnes, comme ruff ; les fichiers de verrouillage sont
listés dans `.prettierignore`.

### Hook pre-push

`scripts/install-hooks.sh` installe aussi un hook **pre-push**, `scripts/secreview-gate.sh`. Pour
chaque branche poussée, il :

1. Enregistre un `scan-codebase` et un `scan-deps` du commit que le remote a déjà, et du commit
   poussé.
2. Lance la [gate diff-aware](../review/gate.md#gate-new-code-tenant-compte-du-diff) en mode
   branche avec `--base-commit` : tous les commits poussés sont du New Code, pas seulement le
   dernier.

Comment les scans sont faits :

- Chaque commit est extrait dans un worktree détaché temporaire (supprimé à la sortie), pour que
  chaque scan soit un [snapshot exact](../advanced/architecture/ci.md#snapshots-exacts).
- Ils utilisent les exclusions
  d'[AGENTS.md](https://github.com/sec-review/security-review/blob/dev/AGENTS.md).
- `--skip-if-saved` : un commit déjà scanné exactement, avec les mêmes exclusions, ne l'est pas de
  nouveau.
- `SECREVIEW_CONTROLLER_URL` et un jeton `ci` dans `SECREVIEW_CI_TOKEN` sont lus dans `.env` (celui
  de l'arbre de travail principal pour un push depuis un worktree lié).

La gate juge aussi les
[dépendances](../advanced/architecture/ci.md#dependances-dans-la-gate-new-code), ce qui demande le
`scan-deps` des deux commits. Pour la sauter une fois : `SKIP=secreview-gate git push`.

Git lance ce hook lui-même, sans prek : prek met de côté les modifications non commitées pendant un
hook, et échoue (en annulant les modifications faites entre-temps) quand un fichier change.

La gate
dure plusieurs minutes, mais ne lit que les worktrees figés. Vous, ou un autre agent, pouvez
continuer à modifier et à committer dans le même dossier pendant un push ; un commit fait
entre-temps ne fait pas partie du push.

Dans un clone antérieur à ce changement, lancez `scripts/install-hooks.sh` une fois : il retire le
hook pre-push de prek. Il s'arrête sans changer le hook quand `core.hooksPath` est défini ou qu'un
autre hook pre-push existe.

### Vérifications selon les fichiers modifiés

Lancez uniquement les vérifications des zones touchées par le changement (`git diff --stat`) ;
la CI les relance toutes de toute façon.

| Fichiers modifiés | Vérifications |
|---|---|
| Python (`src/**/*.py`, `tests/`, migrations), `default_rules.toml`, `pyproject.toml`, `uv.lock` | `uv run ruff check . && uv run ruff format --check .`, puis `uv run pytest` |
| Angular (`web/`) | `npm --prefix web run build` et Prettier sur les fichiers modifiés ; plus `uv run pytest tests/test_audit.py` si le catalogue `web/src/app/core/i18n/messages/audit.ts` change |
| Documentation (`docs/`, `mkdocs.yml`) | `uv run mkdocs build --strict` |
| Workflows, `docker-compose.yml`, YAML / JSON | Prettier sur les fichiers modifiés |

### En CI

| Workflow | Ce qu'il fait |
|---|---|
| `lint.yml` | ruff (job **ruff**) ; Prettier et la build Angular (job **web**) |
| `tests.yml` | pytest, file des scans sur PostgreSQL, client `security-review-ci` |
| `docs.yml` | Construit la documentation (job **build**) |
| `codeql.yml` | Analyse CodeQL |

**`tests.yml`** lance pytest sur Python 3.14 et 3.15 avec `uv sync --locked` (lancez `uv lock` après
un changement de dépendances), avec la version épinglée d'OpenGrep de
`.devcontainer/install-opengrep.sh` pour le test des
[règles OpenGrep par défaut](tests.md#regles-opengrep-par-defaut). Il teste aussi la file des scans
sur [PostgreSQL](tests.md#tests-sur-postgresql) (job **postgres**) et construit le client
`security-review-ci` seul (job **ci-client**).

**`docs.yml`** : le job **build** tourne sur chaque pull request, car la protection de `master`
l'exige. Il ne construit la documentation (`mkdocs build --strict`) que si la pull request modifie
`docs/`, `mkdocs.yml`, `examples/`, `pyproject.toml`, `scripts/mkdocs_hooks.py` ou le workflow ;
sinon, il passe aussitôt. Ne le filtrez pas avec `paths` dans le déclencheur : un check obligatoire
qui ne tourne jamais bloque la pull request.

**`lint.yml` et `tests.yml`** tournent sur les pull requests uniquement, pas sur un push sur `dev` :
la pull request a déjà vérifié le résultat de la fusion. La pull request `dev` → `master` le
vérifie à nouveau (la protection de `master` exige une branche à jour), et `publish.yml` lance les
deux avant une release.

**`codeql.yml`** analyse GitHub Actions, JavaScript / TypeScript et Python :

- sur les push sur `dev` et `master` (les références auxquelles les pull requests sont comparées),
  sur les pull requests vers `dev`, et chaque semaine ;
- ce n'est pas un check obligatoire, donc un changement limité à `docs/`, `mkdocs.yml` ou aux
  fichiers Markdown ne la lance pas ;
- sa configuration, `.github/codeql/codeql-config.yml`, exclut `tests/opengrep_rules/` : les cas de
  test des règles OpenGrep par défaut sont volontairement vulnérables.

Ce workflow remplace le *default setup* de CodeQL, qui doit rester désactivé dans les réglages du
dépôt (**Settings → Code security**).

## Tests

La méthode, les conventions et les fixtures sont dans [Tests](tests.md).

## Revue de sécurité

Le projet se relit avec son propre serveur MCP. Quand le serveur `security-review` est connecté,
chaque changement est relu avant d'être déclaré terminé ou d'ouvrir une pull request :

1. Lancez le prompt `security-review` (ou `dependency-review` pour les dépendances), aidé de
   `scan_code` et `get_review_checklist`.
2. Enregistrez un rapport avec `save_security_report` (projet `security-review-mcp`).
3. Corrigez les findings `critical` et `high`, avec un test. Corrigez les autres, ou justifiez-les
   par `propose_finding_status`, qu'une personne valide dans l'interface web.

La procédure complète est dans `AGENTS.md`.

Un avis public sur une dépendance est corrigé et publié sous 7 jours s'il est `critical` et
sous 30 jours s'il est `high`, sinon dans la prochaine version courante. Si ce n'est pas
possible, une personne accepte le risque dans l'interface web, avec un motif et une date
d'expiration courte ; une fois celle-ci passée, le finding bloque le gate et aucune version
n'est publiée. La politique est dans `SECURITY.md`.

Un avis sur Security Review lui-même est publié sur GitHub une fois la version corrigée
disponible. Le bandeau de l'interface web s'appuie dessus : renseignez la sévérité et les
**Affected versions** sous forme de bornes séparées par des virgules (`>= 1.0.0, <= 15.5.0`), sans
la version corrigée.

Le hook `scan-deps` lance le `security-review-ci` du serveur Controller désigné par
`SECREVIEW_CONTROLLER_URL` ([client du serveur Controller](../advanced/commit-hooks.md)), et est
sauté tant qu'elle n'est pas définie. Avec un jeton `ci` personnel dans
`SECREVIEW_CI_TOKEN`, `scan-deps` analyse les dépendances quand `uv.lock`, `pyproject.toml` ou
`web/package*.json` changent.

## Branches

- **`dev`** : branche de développement, on y code par défaut.
- **`feat/<sujet>`** : seulement pour une grosse rupture (refonte, changement d'API ou de
  schéma), créée depuis `dev` et fusionnée dans `dev` par pull request.
- **`master`** : branche de production, alimentée uniquement par des fusions de `dev`.

## Publication d'une version

Une version correspond à un tag `vX.Y.Z` sur `master`, créé par Release Please
(`release-please.yml`) à partir des Conventional Commits :

1. Fusionnez `dev` dans `master`.
2. Release Please ouvre (ou met à jour) la pull request de release : il calcule la version,
   écrit `CHANGELOG.md` et met la version dans `pyproject.toml` (celle que le paquet lit dans
   ses métadonnées installées), `uv.lock`, `web/package.json` et `web/package-lock.json`
   (`release-please-config.json`).
3. La fusion de cette pull request crée le tag et une release GitHub en brouillon qui porte le
   changelog, puis lance `publish.yml` sur le tag :
    - lint et tests, et vérification que le tag correspond à la version ;
    - publication sur PyPI et des images Docker (`docker.yml`) ;
    - ajout des distributions à la release, qui n'est publiée qu'à ce moment.

    Un tag créé avec le jeton du workflow ne déclenche aucun workflow : `release-please.yml` lance
    lui-même `publish.yml`, par `workflow_dispatch` sur le tag.
4. `publish.yml` lance ensuite le workflow `announce.yml` du site
   (`sec-review/security-review.net`), qui y écrit la version et ouvre la pull request qui le
   publie. Une préversion n'est pas annoncée.

L'annonce demande le secret `WEBSITE_TOKEN` : un jeton *fine-grained* limité à ce dépôt, avec la
seule permission **Actions** (écriture). Sans lui, le job donne seulement un avertissement.

### Dépréciations

Une fonction dépréciée (prompt, argument d'outil, variable `SECREVIEW_*`, tag Docker...) reste
disponible jusqu'à la prochaine version majeure, avec un avertissement ou une description
« deprecated ». Placez le marqueur `DEPRECATED(remove-in=<prochaine majeure>.0.0)` dans un
commentaire à côté de chaque morceau de code à retirer, avec ce qu'il désigne.

`scripts/check_deprecations.py` liste les marqueurs dont `pyproject.toml` a atteint la version,
puis échoue. Il tourne :

- dans les tests (`tests/test_check_deprecations.py`, donc dans `publish.yml`) ;
- dans le job `deprecations` de `release-please.yml`, sur la pull request de release.

La pull request de release de cette version majeure échoue donc tant que ces fonctions ne sont pas
retirées (avec leur documentation).

Après une release, `release-please.yml` fusionne `master` dans `dev`, qui reçoit le commit de
release (`CHANGELOG.md` et les versions) : récupérez `dev` (`git pull`) avant d'y retravailler.

Un tag poussé à la main (`git tag v1.3.0 && git push origin v1.3.0`) déclenche toujours
`publish.yml`. Si la publication n'a pas démarré, lancez **Build & publish to PyPI and Docker
registries** depuis l'onglet **Actions**, sur le tag, avec la cible `pypi`.

Le tag publie deux distributions PyPI à la même version : `security-review` et
`security-review-ci`, le client de pipeline seul (sans dépendance), dont le projet est écrit par
`scripts/build_ci_client.py` à partir du paquet `ci_client/` (copié sous le nom `security_review_ci/`), avec le `requires-python` du serveur.
Le job **ci-client** de `tests.yml` le construit et lance le wheel seul, sans le serveur.

### Image Docker

Le workflow `.github/workflows/docker.yml` construit l'image (`linux/amd64`, `linux/arm64`, avec le
pilote PostgreSQL et le moteur OpenGrep, désactivé), et vérifie que les deux points d'entrée
démarrent et qu'OpenGrep scanne.

| Déclencheur | Ce qui se passe |
|---|---|
| Pull request | Construit seulement (la protection de `dev` et `master` exige le check **image**) |
| Tag de version | Pousse les images (voir [images publiées](../advanced/deployment/docker.md#images-publiees)) |
| Exécution manuelle avec `push` coché | Publie une image de branche (`dev`) |

Sur une pull request, il ne construit que si une entrée de l'image change : `src/`, `web/`,
`pyproject.toml`, `uv.lock`, `README.md`, `scripts/docker-entrypoint.sh`, `Dockerfile`,
`.dockerignore` ou le workflow. Sinon, et pour la pull request de Release Please, le check passe
aussitôt. Un nouveau push sur une pull request annule sa construction précédente.

Les images vont sur `ghcr.io/sec-review/security-review` et
`docker.io/cyrius44/security-review`. L'exécution manuelle est
**Actions → Docker image → Run workflow**.

Une version stable met aussi à jour la page Docker Hub : son texte est `.github/dockerhub.md` (en
anglais seulement), sa description courte est dans `docker.yml`. Modifiez-les avec le README. Si
cette étape échoue, le job signale une erreur, mais la publication continue.

Mise en place unique : un jeton d'accès Docker Hub (lecture, écriture et suppression : Docker Hub
exige cette portée pour modifier la page) dans le secret du dépôt `DOCKERHUB_TOKEN` ; GHCR
utilise le jeton du workflow. Après la première publication, rendez le paquet GHCR public (**Packages → security-review → Package settings**).

### Actions épinglées

Chaque action des workflows est épinglée sur le SHA complet d'un commit, avec sa version en
commentaire (`uses: actions/checkout@<SHA de 40 caractères> # v7.0.1`) : un tag peut être déplacé,
pas un commit. Dependabot (`.github/dependabot.yml`) met à jour le SHA et le commentaire ensemble.
Épinglez de la même façon toute nouvelle action.

Seule exception : les workflows partagés de `cyr-ius/.github` sont appelés par leur tag `v1`,
déplacé à chaque correctif par le même mainteneur.

Dependabot ne propose pas de version majeure de TypeScript (`@angular/build` n'accepte qu'une version
mineure de TypeScript) ni de l'image PostgreSQL (son volume de données demande une migration) :
faites-les à la main.

## Extensions pour IDE

L'extension VS Code et le plugin IntelliJ sont dans leur propre dépôt,
[sec-review/security-review-ide](https://github.com/sec-review/security-review-ide), avec leur CI,
leurs versions et leur publication (son `AGENTS.md` décrit le déroulé). Ce dépôt ne garde que
ce qu'elles appellent : le serveur LSP `security-review-ci lsp` et les routes `/api/v1/ide/*`,
ainsi que la [documentation utilisateur](../getting-started/ide.md).

- Une évolution du protocole LSP est d'abord publiée ici, sur PyPI ; les extensions relèvent
  ensuite leur version minimale du serveur (`MIN_SERVER_VERSION`). Leur workflow de publication
  refuse une version minimale absente de PyPI.
- Un changement visible d'une extension (réglage, commande) se documente ici, dans
  `docs/getting-started/ide.md` et sa version française.
