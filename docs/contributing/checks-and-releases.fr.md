# Vérifications, revues et publication

Ce qui tourne avant qu'un changement soit fusionné, et comment une version est publiée. La CI
relance toutes les vérifications (`lint.yml`, `tests.yml`, `docs.yml`, `docker.yml`, `codeql.yml`).

## Linters et formateurs

```bash
uv run ruff check --fix . && uv run ruff format .           # Python
npm --prefix web exec --no -- prettier --check <files>      # web/src/, YAML et JSON
prek install          # mêmes contrôles avant chaque commit, scan des dépendances si
                      # SECREVIEW_CONTROLLER_URL est défini
```

Le hook `prettier` formate les fichiers YAML et JSON et les sources de `web/src/` avec la
version de Prettier verrouillée par `web/package-lock.json` (celle de la CI) : lancez `npm ci`
dans `web/` avant le premier commit. La CI vérifie les mêmes fichiers (`lint.yml`, job **web**).
`.prettierrc` fixe la largeur à 100 colonnes, comme ruff ; les fichiers de verrouillage sont
listés dans `.prettierignore`.

### Vérifications selon les fichiers modifiés

Lancez uniquement les vérifications des zones touchées par le changement (`git diff --stat`) ;
la CI les relance toutes de toute façon.

| Fichiers modifiés | Vérifications |
|---|---|
| Python (`src/**/*.py`, `tests/`, migrations), `default_rules.toml`, `pyproject.toml`, `uv.lock` | `uv run ruff check . && uv run ruff format --check .`, puis `uv run pytest` |
| Angular (`web/`) | `npm --prefix web run build` et Prettier sur les fichiers modifiés ; plus `uv run pytest tests/test_audit.py` si le catalogue `web/src/app/core/i18n/messages/audit.ts` change |
| Documentation (`docs/`, `mkdocs.yml`) | `uv run mkdocs build --strict` |
| Workflows, `docker-compose.yml`, YAML / JSON | Prettier sur les fichiers modifiés |

En CI, `lint.yml` lance ruff (job **ruff**) et, dans le job **web**, Prettier et la build
Angular ; `tests.yml` lance pytest sur Python 3.14 et 3.15 avec `uv sync --locked` (lancez
`uv lock` après un changement de dépendances) avec la version épinglée d'OpenGrep de
`.devcontainer/install-opengrep.sh` (pour le test des
[règles OpenGrep par défaut](tests.md#regles-opengrep-par-defaut)), et construit le client
`security-review-ci` seul (job **ci-client**). Le job **build** de `docs.yml` tourne sur
chaque pull request, car la protection de `master` l'exige, mais ne construit la
documentation (`mkdocs build --strict`) que si la pull request modifie `docs/`, `mkdocs.yml`,
`examples/`, `pyproject.toml`, `scripts/mkdocs_hooks.py` ou le workflow ; sinon, il passe
aussitôt. Ne le filtrez pas avec `paths` dans le déclencheur : un check obligatoire qui ne
tourne jamais bloque la pull request.

`codeql.yml` lance l'analyse CodeQL (GitHub Actions, JavaScript / TypeScript, Python) à chaque
push et pull request, et chaque semaine. Sa configuration, `.github/codeql/codeql-config.yml`,
exclut `tests/opengrep_rules/` : les cas de test des règles OpenGrep par défaut sont
volontairement vulnérables. Ce workflow remplace le *default setup* de CodeQL, qui doit rester
désactivé dans les réglages du dépôt (**Settings → Code security**).

## Tests

La méthode, les conventions et les fixtures sont dans [Tests](tests.md).

## Revue de sécurité

Le projet se relit avec son propre serveur MCP. Quand le serveur `security-review` est
connecté, chaque changement est relu avant d'être déclaré terminé ou d'ouvrir une pull request :
prompt `security-review` (ou `api-security-review`, `configuration-review`,
`dependency-review` selon les fichiers), aidé de `scan_code` et `get_review_checklist`, puis un
rapport enregistré avec `save_security_report` (projet `security-review-mcp`). Les findings
`critical` et `high` sont corrigés, avec un test ; les autres sont corrigés ou justifiés par
`propose_finding_status`, qu'une personne valide dans l'interface web. La procédure complète
est dans `AGENTS.md`.

Un avis public sur une dépendance est corrigé et publié sous 7 jours s'il est `critical` et
sous 30 jours s'il est `high`, sinon dans la prochaine version courante. Si ce n'est pas
possible, une personne accepte le risque dans l'interface web, avec un motif et une date
d'expiration courte ; une fois celle-ci passée, le finding bloque le gate et aucune version
n'est publiée. La politique est dans `SECURITY.md`.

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
   changelog, puis lance `publish.yml` sur le tag : lint et tests, vérification que le tag
   correspond à la version, publication sur PyPI et des images Docker (`docker.yml`), puis
   ajout des distributions à la release, qui n'est publiée qu'à ce moment. Un tag créé avec le jeton du workflow ne déclenche aucun workflow :
   `release-please.yml` lance lui-même `publish.yml`, par `workflow_dispatch` sur le tag.

Après une release, `release-please.yml` fusionne `master` dans `dev`, qui reçoit le commit de
release (`CHANGELOG.md` et les versions) : récupérez `dev` (`git pull`) avant d'y retravailler.

Un tag poussé à la main (`git tag v1.3.0 && git push origin v1.3.0`) déclenche toujours
`publish.yml`. Si la publication n'a pas démarré, lancez **Build & publish to PyPI and Docker
registries** depuis l'onglet **Actions**, sur le tag, avec la cible `pypi`.

Le tag publie deux distributions PyPI à la même version : `security-review` et
`security-review-ci`, le client de pipeline seul (sans dépendance), dont le projet est écrit par
`scripts/build_ci_client.py` à partir du paquet `ci_client/` (copié sous le nom `security_review_ci/`), avec le `requires-python` du serveur.
Le job **ci-client** de `tests.yml` le construit et lance le wheel seul, sans le serveur.

Le workflow `.github/workflows/docker.yml` construit l'image (`linux/amd64`, `linux/arm64`,
avec le pilote PostgreSQL) et sa variante `-opengrep` avec le moteur OpenGrep (cible `opengrep`), et
vérifie que les deux points d'entrée démarrent. Sur chaque pull
request (la protection de `master` exige ces vérifications), il construit seulement ; sur un tag de
version, il pousse les images sur `ghcr.io/cyr-ius/security-review` et
`docker.io/cyrius44/security-review` (voir [images publiées](../advanced/deployment/docker.md#images-publiees)).
Une exécution manuelle (**Actions → Docker image → Run workflow**, `push` coché) publie une
image de branche (`dev`). Chaque tag est aussi publié avec le suffixe `-pg` (`X.Y.Z-pg`,
`latest-pg`, `dev-pg`) : alias déprécié de la même image, conservé pour l'ancienne variante
PostgreSQL jusqu'à la prochaine version majeure.

Mise en place unique : un jeton d'accès Docker Hub (lecture et écriture) dans le secret du dépôt
`DOCKERHUB_TOKEN` ; GHCR utilise le jeton du workflow. Après la première publication, rendez le
paquet GHCR public (**Packages → security-review → Package settings**).

Chaque action des workflows est épinglée sur le SHA complet d'un commit, avec sa version en
commentaire (`uses: actions/checkout@<SHA de 40 caractères> # v7.0.1`) : un tag peut être
déplacé, pas un commit. Dependabot (`.github/dependabot.yml`) met à jour le SHA et le
commentaire ensemble. Épinglez de la même façon toute nouvelle action. Dependabot ne propose pas
de version majeure de TypeScript (`@angular/build` n'accepte qu'une version mineure de TypeScript) ni
de l'image PostgreSQL (son volume de données demande une migration) : faites-les à la main.

## Extensions pour IDE

L'extension VS Code (`ide/vscode`) et le plugin IntelliJ (`ide/intellij`) sont construits et
publiés à part du paquet Python :

- `.github/workflows/ide.yml` s'exécute sur les pull requests et sur `dev` / `master` quand
  `ide/` change : lint, tests et paquet de l'extension (artefact `.vsix`) ; `build`,
  `buildPlugin` et `verifyPlugin` du plugin (artefact `.zip`).
- Release Please a un composant par extension, avec sa version et son changelog :
  `security-review-vscode` (tag `security-review-vscode-vX.Y.Z`) et `security-review-intellij`
  (tag `security-review-intellij-vX.Y.Z` ; la version est dans `ide/intellij/gradle.properties`).
  Le composant racine garde les tags `vX.Y.Z` et ignore `ide/` : un tag d'IDE ne lance jamais
  `publish.yml`. Utilisez le type `feat(ide):` ou `fix(ide):` pour un changement sous `ide/`.
- La fusion de la PR de release d'un composant lance `.github/workflows/publish-ide.yml` sur son
  tag (il peut aussi être lancé à la main avec les entrées `component` et `tag`). Il vérifie que
  le tag correspond à la version, publie sur la place de marché, puis joint le paquet à la
  release et la publie.
- Mise en place : un environnement GitHub `ide-marketplace` (avec des relecteurs obligatoires,
  déploiements limités aux tags `security-review-vscode-v*` et `security-review-intellij-v*`)
  contenant le secret `JETBRAINS_MARKETPLACE_TOKEN` (jeton du JetBrains Marketplace ; le plugin
  doit avoir été envoyé une fois à la main). L'extension VS Code n'a besoin d'aucun secret : elle
  est publiée par Trusted Publishing (OIDC, `vsce publish --oidc`), autorisé par une politique de
  l'éditeur `cyr-ius` qui nomme ce dépôt, le workflow `publish-ide.yml` et l'environnement
  `ide-marketplace`.
