# Client de pipeline (CI/CD)

Le client de pipeline tourne dans les jobs CI/CD et sur les postes des développeurs : il
envoie les fichiers du dépôt au [serveur Controller](controller.md), qui les scanne, et lit la gate,
le journal SARIF et la tendance d'un projet.

`security-review-ci` est un client léger du serveur Controller : il appelle les routes de pipeline de
l'API REST (`/api/v1/ci/gate`, `/api/v1/ci/sarif`, `/api/v1/ci/trend` ; `/api/v1/ci/scan/code` et
`/api/v1/ci/scan/deps` pour les scans ; `/api/v1/ci/gate/new-code` et
`/api/v1/ci/gate/new-code/base` pour la [gate New Code](#gate-new-code-tenant-compte-du-diff) ;
`/api/v1/ci/reports` pour `report`) et n'ouvre aucune base. Il
n'utilise que la bibliothèque standard de Python (Python 3.14) et est publié seul
sur PyPI sous le nom `security-review-ci`, à la version du serveur, sans ses dépendances.

## Installation

| Machine | Commande |
|---|---|
| Poste sans Python (Linux, macOS, Windows) | [uv](https://docs.astral.sh/uv/getting-started/installation/), puis `uv tool install security-review-ci` : uv télécharge un Python quand aucun n'est installé |
| Agent de build ou poste avec Python ≥ 3.14 | `uv pip install security-review-ci` dans l'environnement virtuel du job (`--system` sans environnement) |
| Poste ou agent sans PyPI, depuis le serveur Controller | `uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest …` : le [client du serveur Controller](#depuis-le-serveur-controller), à sa version |
| Agent sans accès à PyPI | Copiez le répertoire `security_review/ci_client/` (ou le wheel `security_review_ci` joint à la release GitHub) et lancez-le avec `python3 -m ci_client` |
| Docker | `docker run --rm -v "$PWD:/src:ro" -w /src -e SECREVIEW_CONTROLLER_URL -e SECREVIEW_CI_TOKEN --entrypoint security-review-ci ghcr.io/cyr-ius/security-review …` |

Le paquet `security-review` installe aussi `security-review-ci` : n'installez pas les deux
paquets dans le même environnement. Installez la version de votre serveur Controller
(`uv tool install security-review-ci==X.Y.Z`) ; `uv tool upgrade security-review-ci` le met à
jour.

### Depuis le serveur Controller

Sauf avec `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false`, le serveur Controller sert son propre client sur
`/api/ci-client/` : une page de liens pour `uv --find-links` et le wheel
`security_review_ci-<version>-py3-none-any.whl`, construit depuis son code, à sa version. Les
développeurs et les agents de build n'ont alors besoin ni de PyPI ni d'une version à tenir à
jour :

```bash
uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
  security-review-ci@latest scan-deps uv.lock --project shop-api
```

- `--no-index` tient uv à l'écart de PyPI : aucun autre paquet du même nom ne peut être
  installé ; `@latest` fait relire la page à chaque exécution et suivre la version du
  serveur Controller.
- uv vérifie le SHA-256 donné par la page. Servez le serveur Controller en HTTPS : uv accepte aussi une
  URL en HTTP, mais la page et le wheel peuvent alors être remplacés en chemin, SHA-256 compris,
  et les développeurs exécuteraient ce code (voir
  [serveur Controller en HTTP](../commit-hooks.md#serveur-controller-en-http-sans-tls)).
- Les deux routes sont publiques (uv n'envoie aucun jeton) et en lecture seule ; comme la
  documentation de l'API, elles indiquent la version du serveur Controller :
  `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false` les masque.

## Commandes

| Sous-commande | Rôle |
|---|---|
| `gate` | [Gate](../../review/gate.md) du projet |
| `sarif` | Journal SARIF 2.1.0 du projet, éventuellement d'une seule branche avec `--branch` (paramètre `branch` de `GET /api/v1/ci/sarif`, [Export SARIF](../reports/sarif.md)) |
| `trend` | Rapport de tendance du projet ([Rapport de tendance](#rapport-de-tendance)) |
| `scan-codebase` | Envoie les fichiers du dépôt au serveur Controller, qui les scanne avec ses règles ([Analyse du code complet](../../review/analysis/scan-codebase.md)) |
| `scan-deps` | Envoie manifestes et lockfiles au serveur Controller, qui les compare à ses avis ([Dépendances](../../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps)) |
| `report` | Enregistre une revue complète écrite en JSON par un agent sans MCP, comme l'[Agent Skill](../agent-skill.md#enregistrer-la-revue) |
| `lsp` | Serveur de langage des [éditeurs](../ide.md) (stdio ; connexion OAuth depuis l'éditeur, ou jeton `ci` personnel dans `SECREVIEW_CI_TOKEN`) |
| `guard` | Vérifie, hors ligne, que les fichiers que l'agent de code va lire ne cachent pas de texte et ne s'adressent pas à un assistant (hook de l'agent, [Garde de lecture](../../review/analysis/read-guard.md)) |

Toutes leurs options : [Ligne de commande](../../reference/cli.md#security-review-ci).

Options communes (sauf `guard` et `lsp`) : `--url` (par défaut `SECREVIEW_CONTROLLER_URL`), `--token-stdin` (lit le
jeton sur l'entrée standard au lieu de `SECREVIEW_CI_TOKEN`), `--cafile` (CA du certificat du
serveur Controller), `--allow-http`, `--timeout` (secondes, 60 par défaut), `--busy-retries`
(3 par défaut).

Quand tous les créneaux OpenGrep ou tous les moteurs de scan sont pris, le serveur Controller
refuse un scan avec `503` et `Retry-After` : le client le renvoie jusqu'à `--busy-retries` fois,
après le délai demandé (60 secondes au plus), et un ticket de scan de `scan_codebase` reste
valable pour ces tentatives. Un `503` sans `Retry-After` n'est pas renvoyé : le serveur Controller
est arrêté, injoignable derrière le reverse proxy, ou sans authentification configurée.

- Le jeton n'est jamais accepté sur la ligne de commande (liste des processus, journal du job)
  et n'apparaît jamais dans un message d'erreur.
- Le HTTP en clair est refusé sauf vers `localhost` (ou avec `--allow-http`), de même que les
  identifiants dans l'URL ; les redirections ne sont pas suivies : le jeton n'est envoyé qu'au
  serveur Controller indiqué.
- Les deux variables ne sont lues que dans l'environnement (le fichier `.env` est ignoré).
- Les réponses sont bornées (64 Mio) et les caractères de contrôle de la sortie texte sont
  retirés.

## Jeton `ci` et projets visibles

Un jeton `ci` n'atteint que les routes de pipeline : ni `/mcp`, ni le reste de l'API REST, ni
l'interface web. Il est **toujours restreint à des projets** : il ne voit le gate, le journal
SARIF et la tendance que des projets sélectionnés, et n'enregistre des rapports de scan que pour
eux ; un autre projet répond `404`, comme un projet inexistant. `--project` est
[normalisé](../../reference/prompts-tools.md#nom-du-projet) comme le projet d'une revue : donnez le nom du dépôt.

- Dans l'interface web, page **Jetons** : **Usage** **Pipeline CI/CD**, puis cochez les
  **Projets autorisés**. Le secret n'est affiché qu'une fois.
- En CLI :

```bash
security-review-controller token create --label jenkins-portal --role ci \
  --project portal --project portal-api
```

Sur un poste de travail, un développeur utilise plutôt un
[jeton `ci` personnel](../../usage/tokens.md#jetons-mcp-et-ci-personnels), créé dans
**Mon compte** : il atteint les projets que le développeur peut lire, et n'enregistre de scan
que sur ceux de `reports.write`.

Les sessions web et les jetons `api` (dans les projets qu'ils lisent) et les jetons `admin`
peuvent aussi appeler les routes du gate, du SARIF et de la tendance ; les jetons `mcp`, non, personnels compris. Les scans, qui enregistrent
des rapports, demandent un jeton `ci` ou `admin` (`403` sinon, sessions web comprises).

## Pipeline type

Un job du pipeline enchaîne quatre commandes, avec le jeton `ci` du projet dans
`SECREVIEW_CI_TOKEN` et l'URL du serveur Controller dans `SECREVIEW_CONTROLLER_URL` :

```bash
security-review-ci scan-codebase . --project portal --save --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --project portal --save --require-database \
    --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif --project portal -o security.sarif
security-review-ci gate --project portal --fail-on high
```

1. `scan-codebase` et `scan-deps` envoient les fichiers au serveur Controller, qui les scanne et, avec
   `--save`, enregistre un rapport `scan-codebase` et un rapport `dependency-scan` du projet
   ([Scan de tout le dépôt](../../review/analysis/scan-codebase.md), [Analyse des dépendances](../../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps)).
2. `sarif` télécharge les findings ouverts du projet, pour le code scanning de la plateforme
   ([Export SARIF](../reports/sarif.md)).
3. `gate` décide : elle échoue (code `1`) tant que des findings ouverts enfreignent la [politique de sécurité](../../review/policies.md) du projet ou atteignent `--fail-on`, facultatif et ajouté à la politique (sans politique : les findings à corriger des projets sans politique, sinon `high`). Sur une pull request, `--new-only` ne la fait échouer que sur les findings qu'apporte la pull request ([nouveaux findings seulement](../../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement)), et `--require-review` la fait aussi échouer sans [revue de l'agent](../../review/gate.md#exiger-une-revue-de-lagent) sur la modification.

Le code de sortie d'un scan compte les correspondances au-dessus de son propre `--fail-on`, sauf
celles d'un problème qu'une personne a accepté ou marqué comme faux positif dans le projet,
jusqu'à l'expiration de cette décision (avec ou sans `--save`) ; la gate décide sur tous les
findings ouverts du projet (de la branche, ou seulement les nouveaux, avec `--branch` ou
`--new-only`). `|| [ $? -eq 1 ]` laisse un scan qui
a trouvé quelque chose (code `1`) continuer jusqu'à la gate, mais arrête toujours le job sur une
erreur (code `2` : serveur Controller injoignable, jeton refusé...). Sans lui, les scans bloquent
d'eux-mêmes, ce qui suffit pour un premier essai.

Installez le client à la version du serveur Controller (`X.Y.Z` ci-dessous). Le nom du projet est
[normalisé](../../reference/prompts-tools.md#nom-du-projet) : le nom du dépôt fourni par la plateforme
convient tel quel.

### Gate New Code tenant compte du diff

Le mode facultatif `gate --new-only --diff-aware` classe les findings de code à partir du chemin
de taint OpenGrep et des lignes modifiées entre le merge-base et le commit extrait. Contrairement
au mode historique `--new-only`, qui compare les empreintes, il exige des **scans de code complets
et enregistrés pour ces deux commits exacts**. Un scan de la dernière tête de la branche cible ne
remplace pas celui du merge-base lorsque cette tête est plus récente que le point de divergence de
la pull request.

Si le merge-base lui-même n'a pas de scan enregistré, la gate envoie ses 200 premiers ancêtres
(premier parent) au serveur Controller (`POST /api/v1/ci/gate/new-code/base`) et compare avec le
plus proche scanné sur la branche cible, en le signalant sur stderr ; l'évaluation garde les deux
commits (`base_commit`, `merge_base_commit`) et indique `base_fallback`. Le diff part alors de cet
ancêtre : les changements de la branche cible postérieurs comptent comme du code modifié, si bien
que la gate peut juger plus de findings nouveaux, jamais moins. Enregistrer un scan de chaque
commit de la branche cible l'évite :
`scan-codebase --save --skip-if-saved` avec un SHA complet dans `--commit` sort avec le code `0`
sans scanner quand le serveur Controller a déjà un scan enregistré de ce commit sur la branche.

Le job de pull request doit donc :

1. Extraire le dépôt avec suffisamment d'historique pour calculer le merge-base (GitHub Actions :
   `actions/checkout` avec `fetch-depth: 0` ; GitLab CI : `GIT_DEPTH: 0`).
2. Récupérer la branche cible et calculer `git merge-base HEAD origin/<cible>`.
3. Enregistrer un rapport `scan-codebase` complet pour ce commit merge-base, associé à la
   branche cible et à son SHA exact.
4. Enregistrer un rapport complet pour le `HEAD` extrait, associé à la branche source et à son
   SHA exact.
5. Exécuter la gate avec `--new-only --diff-aware`.

Exemple pour GitHub Actions (la même séquence shell s'applique aux autres CI après adaptation des
variables de branche source et cible) :

```bash
TARGET_BRANCH="$GITHUB_BASE_REF"
SOURCE_BRANCH="$GITHUB_HEAD_REF"
git fetch --no-tags origin "$TARGET_BRANCH"

BASE_COMMIT="$(git merge-base HEAD "origin/$TARGET_BRANCH")"
HEAD_COMMIT="$(git rev-parse HEAD)"
BASE_WORKTREE="$(mktemp -d)/base"
git worktree add --detach "$BASE_WORKTREE" "$BASE_COMMIT"

# Enregistrer le snapshot exact de base sous le nom de la branche cible (sauté s'il existe déjà).
security-review-ci scan-codebase "$BASE_WORKTREE" --project portal --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

# Enregistrer le snapshot exact de tête sous le nom de la branche source.
security-review-ci scan-codebase . --project portal --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]

security-review-ci gate --project portal --new-only --diff-aware
```

Le motif `|| [ $? -eq 1 ]` permet d'enregistrer un scan qui a trouvé des correspondances
bloquantes, puis de laisser la gate prendre la décision finale ; une erreur opérationnelle
(code `2`) arrête toujours le job. Ne négligez pas le `scope` du scan : si un fichier du diff a été
ignoré (trop gros...), la gate diff-aware échoue de manière fermée et le cite dans
`skipped_changed_files` ; un fichier ignoré hors du diff ne compte pas.

La gate calcule elle-même le merge-base et les plages de lignes modifiées. Elle résout la branche
cible depuis une référence locale ou `origin`, et la récupère si nécessaire ; le runner doit donc
disposer d'un checkout Git et d'un accès au remote `origin`. `--diff-aware` exige `--new-only`
et une branche cible (détectée dans les variables de pull request ou donnée avec
`--base-branch`), et ne peut pas encore être combiné avec `--require-review`. Sans
`--diff-aware`, le comportement historique de `--new-only` par empreintes reste inchangé.

### Branche autonome : New Code et Overall Code

Dans le pipeline d'une branche autonome, enregistrez un scan complet pour chaque commit, puis
exécutez :

```bash
security-review-ci gate --project portal --new-only --diff-aware --branch-mode
```

La comparaison porte sur `HEAD` et `HEAD^` de la même branche. Le serveur Controller évalue New
Code sur le diff ; ajoutez `--overall` pour évaluer aussi Overall Code, tous les findings ouverts
du snapshot de tête : l'échec de l'un des deux bloque alors la gate. Le snapshot exact du commit précédent doit déjà être enregistré sur cette branche. Le checkout
doit conserver tout l'historique (GitHub Actions : `fetch-depth: 0` ; GitLab CI : `GIT_DEPTH: 0`). La référence est par défaut le premier parent. Choisissez-en une autre avec une seule de ces
options :

- `--base-branch main` : une branche de référence explicite ;
- `--base-commit <sha>` : un commit donné (SHA complet), par exemple celui que le remote a déjà
  dans un hook pre-push ; il doit avoir un scan complet enregistré ;
- `--new-code-period previous-version` ou `days:N` : le dernier tag de version avant `HEAD`, ou
  la branche telle qu'elle était il y a `N` jours (le checkout doit avoir les tags et l'historique
  de la période) ; son ancêtre scanné le plus proche est utilisé s'il n'a pas de scan enregistré.

### Branche du rapport

Sans `--branch`, `scan-codebase`, `scan-deps` et `report` (ce dernier seulement si la revue JSON n'a
pas de `branch`) lisent la branche dans les variables CI/CD, la première trouvée l'emportant, et
affichent `note: --branch not given, branch <b> read from <VAR>` sur stderr :

| Ordre | Variable | Plateforme |
|---|---|---|
| 1 | `GITHUB_HEAD_REF` | GitHub, pull request |
| 2 | `CI_MERGE_REQUEST_SOURCE_BRANCH_NAME` | GitLab, merge request |
| 3 | `CHANGE_BRANCH` | Jenkins, pull request |
| 4 | `SYSTEM_PULLREQUEST_SOURCEBRANCH` | Azure, pull request |
| 5 | `BITBUCKET_BRANCH` | Bitbucket |
| 6 | `CI_COMMIT_BRANCH` | GitLab |
| 7 | `GITHUB_REF` | GitHub (`refs/heads/<branche>`) |
| 8 | `BUILD_SOURCEBRANCH` | Azure (`refs/heads/<branche>`) |
| 9 | `BRANCH_NAME` | Jenkins multibranche |
| 10 | `CIRCLE_BRANCH` | CircleCI |

Une valeur qui commence par `refs/` ne compte que sous `refs/heads/` : un tag ou une référence de
pull request ne nomme aucune branche. Sans aucune de ces variables (sur un poste, hors pipeline),
ils lisent la branche extraite dans le dépôt git du répertoire analysé (du répertoire courant pour
`report`) et affichent `read from git` ; `--no-git` désactive cette lecture, et un HEAD détaché ne
nomme aucune branche. `scan-codebase` et `scan-deps --save` échouent sans branche (option,
variable ou git). Un rapport sans branche est affiché dans les
[éditeurs](../ide.md#findings-affiches) avec chaque branche. Un `--branch` explicite, comme dans
les exemples ci-dessous, reste valide.

### Projet du rapport

`--project` est facultatif : sans lui, chaque commande nomme le projet d'après le dépôt et affiche
`note: --project not given, project <p> read from <source>` sur stderr. La première variable
trouvée l'emporte, et le projet est son dernier segment (`acme/shop-api` donne `shop-api`) :

| Ordre | Variable | Plateforme |
|---|---|---|
| 1 | `GITHUB_REPOSITORY` | GitHub (`propriétaire/dépôt`) |
| 2 | `CI_PROJECT_PATH` | GitLab (`groupe/dépôt`) |
| 3 | `BITBUCKET_REPO_SLUG` | Bitbucket |
| 4 | `BUILD_REPOSITORY_NAME` | Azure |
| 5 | `CIRCLE_PROJECT_REPONAME` | CircleCI |

Sans aucune de ces variables (Jenkins, un poste), le client lit le remote `origin` du dépôt git du
répertoire analysé, sinon du répertoire courant (une copie faite par `git archive`, comme celle que
scanne le hook pre-push, n'a pas de remote) ; `--no-git` ne change que la façon de lister les
fichiers. Seul le nom du dépôt est gardé : les identifiants que peut porter l'URL d'un remote ne
sont jamais affichés ni envoyés. La commande échoue avec le code `2` si rien ne nomme le dépôt. Le
serveur Controller [normalise le nom](../../usage/projects.md) comme pour tout client ; donnez
`--project` quand le projet ne porte pas le nom du dépôt.

## Exemples par plateforme

Chaque exemple garde le jeton dans un secret de la plateforme, jamais dans le fichier, et
exécute le [pipeline type](#pipeline-type).

=== "GitHub Actions"

    ```yaml
    # .github/workflows/security-review.yml
    name: Security review
    on: [push, pull_request]
    permissions:
      contents: read
      security-events: write   # envoi du journal SARIF
    jobs:
      security-review:
        runs-on: ubuntu-latest
        env:
          SECREVIEW_CONTROLLER_URL: https://secreview.example.com
          SECREVIEW_CI_TOKEN: ${{ secrets.SECREVIEW_CI_TOKEN }}
          PROJECT: ${{ github.event.repository.name }}
        steps:
          - uses: actions/checkout@v5
          - uses: actions/setup-python@v5
            with:
              python-version: "3.14"
          - run: pip install security-review-ci==X.Y.Z
          - run: |
              security-review-ci scan-codebase . --project "$PROJECT" --save \
                --branch "$GITHUB_REF_NAME" --commit "$GITHUB_SHA" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --project "$PROJECT" --save --require-database \
                --branch "$GITHUB_REF_NAME" --commit "$GITHUB_SHA" || [ $? -eq 1 ]
              security-review-ci sarif --project "$PROJECT" -o security.sarif
          - uses: github/codeql-action/upload-sarif@v4
            with:
              sarif_file: security.sarif
          - run: security-review-ci gate --project "$PROJECT" --fail-on high
    ```

    En production, épinglez chaque action sur le SHA d'un commit.

    L'envoi d'un journal SARIF exige GitHub Advanced Security sur un dépôt privé. Sans lui,
    `security-review-ci scan-codebase . --project "$PROJECT" --branch "$GITHUB_REF_NAME" --format github` affiche des
    annotations que GitHub montre sur les lignes de la pull request (écrites sur la sortie
    standard de l'étape, lancée depuis la racine du dépôt).

=== "GitLab CI"

    ```yaml
    # .gitlab-ci.yml
    security-review:
      stage: test
      image: python:3.14-slim
      variables:
        SECREVIEW_CONTROLLER_URL: https://secreview.example.com
        # SECREVIEW_CI_TOKEN : variable CI/CD masquée et protégée (jeton ci)
      script:
        - pip install security-review-ci==X.Y.Z
        - security-review-ci scan-codebase . --project "$CI_PROJECT_NAME" --save
            --branch "$CI_COMMIT_REF_NAME" --commit "$CI_COMMIT_SHA"
            --format gitlab -o gl-code-quality-report.json || [ $? -eq 1 ]
        - security-review-ci scan-deps uv.lock --project "$CI_PROJECT_NAME" --save --require-database
            --branch "$CI_COMMIT_REF_NAME" --commit "$CI_COMMIT_SHA" || [ $? -eq 1 ]
        - security-review-ci sarif --project "$CI_PROJECT_NAME" -o security.sarif
        - security-review-ci gate --project "$CI_PROJECT_NAME" --fail-on high
      artifacts:
        when: always
        paths: [security.sarif]
        reports:
          codequality: gl-code-quality-report.json
    ```

    GitLab ne lit pas le SARIF nativement : le journal est conservé comme artefact. Le rapport
    Code Quality de `--format gitlab` affiche les correspondances de `scan-codebase` dans la merge
    request.

=== "Jenkins"

    ```groovy
    // Jenkinsfile : le jeton ci est un identifiant « Secret text » ; security-review-ci est
    // installé sur l'agent (uv tool install security-review-ci==X.Y.Z)
    pipeline {
      agent any
      environment {
        SECREVIEW_CONTROLLER_URL = 'https://secreview.example.com'
        PROJECT = 'portal'
      }
      stages {
        stage('Security review') {
          steps {
            withCredentials([string(credentialsId: 'secreview-ci', variable: 'SECREVIEW_CI_TOKEN')]) {
              sh '''
                security-review-ci scan-codebase . --project "$PROJECT" --save \
                  --branch "$BRANCH_NAME" --commit "$GIT_COMMIT" || [ $? -eq 1 ]
                security-review-ci scan-deps uv.lock --project "$PROJECT" --save --require-database \
                  --branch "$BRANCH_NAME" --commit "$GIT_COMMIT" || [ $? -eq 1 ]
                security-review-ci sarif --project "$PROJECT" -o security.sarif
                security-review-ci gate --project "$PROJECT" --fail-on high
              '''
            }
          }
        }
      }
      post {
        always {
          // Plugin Warnings Next Generation
          recordIssues tool: sarif(pattern: 'security.sarif')
        }
      }
    }
    ```

=== "Azure Pipelines"

    ```yaml
    # azure-pipelines.yml : SECREVIEW_CI_TOKEN est une variable secrète du pipeline
    trigger: [main]
    pool:
      vmImage: ubuntu-latest
    variables:
      SECREVIEW_CONTROLLER_URL: https://secreview.example.com
    steps:
      - task: UsePythonVersion@0
        inputs:
          versionSpec: "3.14"
      - script: pip install security-review-ci==X.Y.Z
      - script: |
          security-review-ci scan-codebase . --project "$(Build.Repository.Name)" --save \
            --branch "$(Build.SourceBranchName)" --commit "$(Build.SourceVersion)" || [ $? -eq 1 ]
          security-review-ci scan-deps uv.lock --project "$(Build.Repository.Name)" --save --require-database \
            --branch "$(Build.SourceBranchName)" --commit "$(Build.SourceVersion)" || [ $? -eq 1 ]
          security-review-ci sarif --project "$(Build.Repository.Name)" -o security.sarif
          security-review-ci gate --project "$(Build.Repository.Name)" --fail-on high
        env:
          SECREVIEW_CI_TOKEN: $(SECREVIEW_CI_TOKEN)   # une variable secrète n'est jamais transmise implicitement
      - publish: security.sarif
        artifact: CodeAnalysisLogs
        condition: always()
    ```

    L'extension **SARIF SAST Scans Tab** affiche l'artefact `CodeAnalysisLogs` dans le build.

=== "Bitbucket Pipelines"

    ```yaml
    # bitbucket-pipelines.yml : SECREVIEW_CI_TOKEN est une variable sécurisée du dépôt
    image: python:3.14-slim
    pipelines:
      default:
        - step:
            name: Security review
            script:
              - export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
              - pip install security-review-ci==X.Y.Z
              - security-review-ci scan-codebase . --project "$BITBUCKET_REPO_SLUG" --save
                  --branch "$BITBUCKET_BRANCH" --commit "$BITBUCKET_COMMIT" || [ $? -eq 1 ]
              - security-review-ci scan-deps uv.lock --project "$BITBUCKET_REPO_SLUG" --save --require-database
                  --branch "$BITBUCKET_BRANCH" --commit "$BITBUCKET_COMMIT" || [ $? -eq 1 ]
              - security-review-ci sarif --project "$BITBUCKET_REPO_SLUG" -o security.sarif
              - security-review-ci gate --project "$BITBUCKET_REPO_SLUG" --fail-on high
            artifacts:
              - security.sarif
    ```

=== "CircleCI"

    ```yaml
    # .circleci/config.yml : SECREVIEW_CI_TOKEN est une variable d'environnement du projet (ou d'un contexte)
    version: 2.1
    jobs:
      security-review:
        docker:
          - image: cimg/python:3.14
        environment:
          SECREVIEW_CONTROLLER_URL: https://secreview.example.com
        steps:
          - checkout
          - run: pip install security-review-ci==X.Y.Z
          - run: |
              security-review-ci scan-codebase . --project "$CIRCLE_PROJECT_REPONAME" --save \
                --branch "$CIRCLE_BRANCH" --commit "$CIRCLE_SHA1" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --project "$CIRCLE_PROJECT_REPONAME" --save --require-database \
                --branch "$CIRCLE_BRANCH" --commit "$CIRCLE_SHA1" || [ $? -eq 1 ]
              security-review-ci sarif --project "$CIRCLE_PROJECT_REPONAME" -o security.sarif
              security-review-ci gate --project "$CIRCLE_PROJECT_REPONAME" --fail-on high
          - store_artifacts:
              path: security.sarif
    workflows:
      security:
        jobs: [security-review]
    ```

Remplacez `uv.lock` par les manifestes et lockfiles du dépôt
([fichiers pris en charge](../../review/analysis/dependencies.md#fichiers-pris-en-charge)).

## Rapport de tendance

```bash
security-review-ci trend --project mon-projet --days 90 --granularity week --format markdown
```

Options : `--granularity day|week|month` (défaut `week`), `--format markdown|json`
(défaut `markdown`), `--days` (défaut 90).

Pour chaque période :

- findings nouveaux et corrigés ;
- backlog ouvert ;
- score de risque (critical 10, high 5, medium 2, low 1) et direction (marge de ±10 % sur les
  deux dernières périodes).

Sur l'ensemble : délai moyen de correction (MTTR) par sévérité, plus ancien finding ouvert, CWE
les plus fréquentes.

Le même rapport est disponible côté MCP avec l'outil `get_trend_report`.
