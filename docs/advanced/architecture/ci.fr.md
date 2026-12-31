# Client de pipeline (CI/CD)

`security-review-ci` tourne dans vos jobs CI/CD et sur les postes des développeurs. Il envoie les
fichiers du dépôt au [serveur Controller](controller.md), qui les scanne. Il lit aussi la gate, le
journal SARIF et la tendance d'un projet.

Pour commencer, [installez-le](#installation), [préparez le projet](#initialiser-un-projet), puis
copiez l'[exemple de votre plateforme](#exemples-par-plateforme).

Le client est léger :

- il n'utilise que la bibliothèque standard de Python (Python 3.14) ;
- il n'ouvre aucune base ;
- il est publié seul sur PyPI sous le nom `security-review-ci`, à la version du serveur, sans ses
  dépendances.

Il appelle ces routes de pipeline de l'API REST :

| Usage | Routes |
|---|---|
| Gate, SARIF, tendance | `/api/v1/ci/gate`, `/api/v1/ci/sarif`, `/api/v1/ci/trend` |
| Scans | `/api/v1/ci/scan/code`, `/api/v1/ci/scan/deps` |
| [Gate New Code](#gate-new-code-tenant-compte-du-diff) | `/api/v1/ci/gate/new-code`, `/api/v1/ci/gate/new-code/base` |
| `report` | `/api/v1/ci/reports` |

## Installation

| Machine | Commande |
|---|---|
| Poste sans Python (Linux, macOS, Windows) | [uv](https://docs.astral.sh/uv/getting-started/installation/), puis `uv tool install security-review-ci` |
| Agent de build ou poste avec Python ≥ 3.14 | `uv pip install security-review-ci` dans l'environnement virtuel du job (`--system` sans environnement) |
| Sans PyPI, depuis le serveur Controller | `uvx --no-index --find-links https://secreview.example.com/api/ci-client/ security-review-ci@latest …` |
| Agent sans accès à PyPI | Copiez `security_review/ci_client/` et lancez `python3 -m ci_client` |
| Docker | `docker run --rm -v "$PWD:/src:ro" -w /src -e SECREVIEW_CONTROLLER_URL -e SECREVIEW_CI_TOKEN --entrypoint security-review-ci ghcr.io/sec-review/security-review …` |

- Avec uv, un Python est téléchargé quand aucun n'est installé.
- Sans accès à PyPI, vous pouvez aussi utiliser le wheel `security_review_ci` joint à la release
  GitHub.
- Le paquet `security-review` installe aussi `security-review-ci` : n'installez pas les deux paquets
  dans le même environnement.
- Installez la version de votre serveur Controller (`uv tool install security-review-ci==X.Y.Z`).
  `uv tool upgrade security-review-ci` le met à jour.

### Depuis le serveur Controller

Le serveur Controller sert son propre client sur `/api/ci-client/`, à sa version. Les développeurs
et les agents de build n'ont alors besoin ni de PyPI ni d'une version à tenir à jour :

```bash
uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
  security-review-ci@latest scan-deps uv.lock --project shop-api
```

- `--no-index` tient uv à l'écart de PyPI : aucun autre paquet du même nom ne peut être installé.
- `@latest` fait relire la page à chaque exécution, pour suivre la version du serveur Controller.
- La route sert une page de liens pour `uv --find-links` et le wheel
  `security_review_ci-<version>-py3-none-any.whl`, construit depuis le code du serveur.
- Les deux routes sont publiques (uv n'envoie pas de jeton) et en lecture seule. Comme la
  documentation de l'API, elles révèlent la version du serveur Controller :
  `SECREVIEW_CI_CLIENT_DOWNLOAD_ENABLED=false` les masque.

!!! warning "Servez le serveur Controller en HTTPS"
    uv vérifie le SHA-256 donné par la page. uv accepte aussi une URL en HTTP simple, mais la page et
    le wheel peuvent alors être remplacés en chemin, SHA-256 compris, et les développeurs
    exécuteraient ce code (voir
    [Serveur Controller en HTTP sans TLS](../commit-hooks.md#serveur-controller-en-http-sans-tls)).

## Commandes

| Sous-commande | Rôle |
|---|---|
| `gate` | [Gate](../../review/gate.md) du projet |
| `sarif` | [Export SARIF](../reports/sarif.md) du projet, ou d'une branche avec `--branch` |
| `trend` | [Rapport de tendance](#rapport-de-tendance) du projet |
| `scan-codebase` | [Scanne le code](../../review/analysis/scan-codebase.md) sur le serveur Controller ; `--with-deps` lance aussi `scan-deps` |
| `scan-deps` | [Compare manifestes et lockfiles](../../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps) aux avis du serveur Controller |
| `report` | Enregistre une revue écrite en JSON par un agent sans MCP, comme l'[Agent Skill](../agent-skill.md#enregistrer-la-revue) |
| `lsp` | Serveur de langage des [éditeurs](../ide.md) |
| `guard` | [Garde de lecture](../../review/analysis/read-guard.md) : hook de l'agent de code |

`lsp` fonctionne en stdio et se connecte par OAuth depuis l'éditeur, ou avec un jeton `ci`
personnel dans `SECREVIEW_CI_TOKEN`. `guard` fonctionne hors ligne : il cherche dans les fichiers que
l'agent va lire du texte caché ou des instructions qui lui sont adressées.

Toutes leurs options : [Ligne de commande](../../reference/cli.md#security-review-ci).

Options communes (sauf `guard` et `lsp`) :

| Option | Effet | Par défaut |
|---|---|---|
| `--url` | URL du serveur Controller | `SECREVIEW_CONTROLLER_URL` |
| `--token-stdin` | Lit le jeton sur l'entrée standard | `SECREVIEW_CI_TOKEN` est utilisé |
| `--cafile` | Autorité du certificat du serveur Controller | Celles du système |
| `--allow-http` | Autorise HTTP sans TLS | Refusé, sauf vers `localhost` |
| `--timeout` | Secondes sans réponse | 900 pour les deux scans, 60 pour les autres |
| `--busy-retries` | Nouvelles tentatives si le serveur est occupé | 3 |

Sécurité de la connexion :

- Le jeton n'est jamais accepté en ligne de commande (liste des processus, journal du job) ni écrit
  dans un message d'erreur.
- Des identifiants dans l'URL sont refusés, comme le HTTP sans TLS. Les redirections ne sont pas
  suivies : le jeton ne part que vers le serveur Controller donné.
- Les deux variables sont lues dans l'environnement seulement (le fichier `.env` est ignoré).
- Les réponses sont bornées (64 Mio) et les caractères de contrôle retirés de la sortie texte.

### File d'attente des scans de code

`scan-codebase` prend une place dans la file du serveur Controller avant d'envoyer le moindre
fichier. Il attend son tour, puis envoie les fichiers une seule fois. Quand une place est libre, son
tour vient immédiatement.

- Les scans sont servis par ordre d'arrivée, un par projet à tour de rôle : un projet qui lance
  beaucoup de scans ne les fait pas tous passer avant les autres.
- `--queue-wait` (secondes, défaut 900) borne l'attente. Au-delà, la commande échoue avec le code de
  sortie `2`. `0` saute la file.
- Donnez au job une limite de temps supérieure à cette attente plus la durée du scan.
- Un client qui s'arrête perd sa place en moins de 2 minutes.
- Un ticket de scan de `scan_codebase` reste valide pendant que son scan attend, une heure au plus.
- `scan-deps` n'attend pas dans la file : il ne prend aucune place OpenGrep.
- Mettez à jour `security-review-ci` dans tous les pipelines : les clients antérieurs, et les scans
  des éditeurs, ne prennent une place que lorsque personne n'attend.

Avec plusieurs serveurs Controller derrière un répartiteur et sans moteur de scan, le scan peut
atteindre un serveur dont les places sont toutes prises. Le client garde alors sa place et renvoie
les fichiers, après 5 à 15 secondes, dans la même limite. Avec des
[moteurs de scan](scan-engine.md), tout serveur Controller atteint n'importe quel moteur libre.

**Refus sans place.** Le serveur Controller répond `503` avec `Retry-After` à un scan sans place
libre et sans place dans la file. Cela arrive avec :

- un client antérieur, ou `--queue-wait 0` ;
- plus de 500 scans dans la file, ou 100 pour un même jeton ;
- aucun moteur de scan actif.

Le client renvoie alors le scan jusqu'à `--busy-retries` fois, après le délai demandé (60 secondes
au plus). Un ticket de scan de `scan_codebase` reste valide pour ces tentatives.

Un `503` sans `Retry-After` n'est pas réessayé : le serveur Controller est arrêté, injoignable
derrière le reverse proxy ou sans authentification configurée.

## Jeton `ci` et projets visibles

Un jeton `ci` n'atteint que les routes de pipeline : ni `/mcp`, ni le reste de l'API REST, ni
l'interface web.

Il est **toujours limité à des projets**. Il voit la gate, le journal SARIF et la tendance des seuls
projets choisis, et n'enregistre des rapports de scan que pour eux. Un autre projet répond `404`,
comme un projet inexistant.

`--project` est [normalisé](../../reference/prompts-tools.md#nom-du-projet) comme le projet d'une
revue : donnez le nom du dépôt.

Créez le jeton :

- dans l'interface web, page **Jetons** : **Usage** **Pipeline CI/CD**, puis cochez les **Projets
  autorisés** (le secret est affiché une seule fois) ;
- ou depuis la CLI :

```bash
security-review-controller token create --label jenkins-portal --role ci \
  --project portal --project portal-api
```

Sur son poste, un développeur utilise plutôt un
[jeton `ci` personnel](../../usage/tokens.md#jetons-mcp-et-ci-personnels), créé dans **Mon compte**.
Il atteint les projets que le développeur peut lire, et n'enregistre des scans que sur ceux de
`reports.write`.

Qui d'autre peut appeler ces routes :

| Appelant | Gate, SARIF, tendance | Scans (ils enregistrent des rapports) |
|---|---|---|
| Jeton `ci` ou `admin` | Oui | Oui |
| Session web, jeton `api` (dans les projets qu'il lit) | Oui | Non (`403`) |
| Jeton `mcp`, personnels compris | Non | Non |

## Initialiser un projet

Préparez chaque projet une fois, avant sa première exécution :

1. **Jeton** : créez un [jeton `ci`](#jeton-ci-et-projets-visibles) autorisé sur ce seul projet.
   Cela crée aussi le projet s'il n'existe pas. Donnez-lui le nom du dépôt, sinon chaque commande a
   besoin de `--project`.
2. **Variables de la CI/CD** : rangez le jeton dans un secret de la plateforme
   (`SECREVIEW_CI_TOKEN`) et définissez `SECREVIEW_CONTROLLER_URL`.
3. **Pipeline** : copiez l'[exemple de votre plateforme](#exemples-par-plateforme). Adaptez la
   version du client, la branche principale, les fichiers de dépendances et les options `--exclude`.
4. **Gate obligatoire** : une fois qu'un push sur la branche principale est passé, rendez le job
   obligatoire sur les pull requests.

Une fois pour tout le serveur Controller, un administrateur :

- importe aussi la [base d'avis](../../review/analysis/dependencies.md#base-de-vulnerabilites-hors-ligne-format-osv)
  (sans elle, la gate New Code bloque toute modification d'un fichier de dépendances) ;
- règle la [politique de sécurité](../../review/policies.md), qui décide de ce qui bloque.

La gate New Code compare chaque modification à un scan antérieur, qu'un projet neuf n'a pas. Il n'y
a rien à lancer à la main : `--with-base`, dans tous les exemples, enregistre d'abord le scan
manquant ([première exécution et base manquante](#premiere-execution-et-base-manquante)). Les
findings déjà présents dans le code forment l'existant : vous pouvez les trier dans l'interface web,
et ils ne bloquent pas les modifications suivantes.

## Pipeline type

Jugez chaque modification sur le code qu'elle apporte (**New Code**). L'existant ne bloque alors
jamais un développeur qui ne l'a pas écrit, et chaque scan reste enregistré pour l'historique, le
journal SARIF et la tendance.

Un job tourne sur chaque pull request et sur chaque push de la branche principale. Il lui faut :

- le jeton `ci` du projet dans `SECREVIEW_CI_TOKEN` ;
- l'URL du serveur Controller dans `SECREVIEW_CONTROLLER_URL` ;
- un checkout avec tout l'historique (GitHub Actions : `fetch-depth: 0` ; GitLab CI :
  `GIT_DEPTH: 0`).

```bash
COMMIT="$(git rev-parse HEAD)"
security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
    --with-base --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate --new-only --diff-aware
```

1. **Scanner.** `scan-codebase --with-deps` trouve les fichiers de dépendances, puis les envoie avec
   le code au serveur Controller, qui enregistre un rapport `scan-codebase` et un rapport
   `dependency-scan`
   ([Analyse du code complet](../../review/analysis/scan-codebase.md),
   [Analyse des dépendances](../../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps)).
2. **Exporter.** `sarif` télécharge les findings ouverts du projet, pour le code scanning de la
   plateforme ([Export SARIF](../reports/sarif.md)).
3. **Juger.** `gate` juge le code et les dépendances qu'apporte la modification.

À propos des scans :

- Sans `--branch`, ils lisent la branche dans les variables de la CI/CD : la branche source d'une
  pull request, sinon la branche construite ([Branche du rapport](#branche-du-rapport)).
- `--commit "$(git rev-parse HEAD)"` nomme le commit que la gate compare (sur une plateforme qui
  construit le commit de fusion d'une pull request, ce commit de fusion).
- `--skip-if-saved` ne rescanne pas un commit déjà enregistré sur la branche (job relancé).
- Aucun des deux scans ne fait échouer le job quand il trouve quelque chose : la gate décide.

Lancez `scan-deps` à part, à côté de `scan-codebase`, quand il vous faut :

- un SBOM généré par le build : `--with-deps` saute les répertoires de build et les fichiers
  ignorés par git ;
- `--require-database`, pour arrêter le job aussitôt quand la base d'avis est absente ;
- une autre sortie que `text` ou `summary` pour le scan du code, comme `--format gitlab`.

À propos de la gate :

- Sur une pull request, elle lit la branche cible dans les variables de la plateforme. Elle compare
  au scan enregistré du merge-base, ou de son ancêtre scanné le plus proche, fourni par les jobs de
  push de la branche principale.
- Sur un push, elle juge la branche seule (mode branche) : elle compare au commit qu'avait la
  branche avant le push, scanné par le job du push précédent
  ([Branche autonome](#branche-autonome-new-code-et-overall-code)).
- La même ligne de commande convient donc aux deux jobs.

Le pipeline ne donne pas de `--fail-on` : la gate et les scans suivent la
[politique de sécurité](../../review/policies.md) du projet, que les administrateurs changent dans
l'interface web sans toucher aux pipelines. `--fail-on` ajoute seulement un seuil plus strict, pour
un pipeline.

**Code de sortie d'un scan.** Il compte les correspondances qui enfreignent la politique de sécurité
du projet ou atteignent ses findings à corriger (`fix_min_severity`). Sans politique, celles qui
atteignent les findings à corriger des projets sans politique (interface web ou
`SECREVIEW_FIX_MIN_SEVERITY`), sinon `high`.

Un `--fail-on` ne peut que le rendre plus strict. Les correspondances d'un problème qu'une personne a
accepté ou marqué faux positif sont écartées jusqu'à l'expiration de la décision.

`|| [ $? -eq 1 ]` laisse un scan qui a trouvé quelque chose (code `1`) continuer vers la gate. Une
erreur (code `2` : serveur Controller injoignable, jeton refusé...) arrête toujours le job.

Installez le client à la version du serveur Controller (`X.Y.Z` dans les
[exemples](#exemples-par-plateforme)). Sans `--project`, chaque commande nomme le projet d'après le
dépôt ([Projet du rapport](#projet-du-rapport)) : le même pipeline convient à tous les dépôts.

### Ce qui bloque

| Finding | Jugé par |
|---|---|
| Apporté par la modification, dans le code | `gate --diff-aware` : la politique de sécurité, ou `--fail-on` en plus |
| Déjà dans le code (existant) | Rien par défaut ; `--overall` le juge avec la politique |
| Dépendance vulnérable apportée par la modification | `gate --diff-aware` : la dimension `dependencies` de la politique, ou `--fail-on` en plus |
| Avis publié depuis, contre une dépendance inchangée ou mise à jour | Rien par défaut ; `--overall` le juge avec la politique (`max_age_days`) |
| Scan absent ou incomplet, fichier du diff ignoré ou non vérifié | La gate bloque (fail closed) |
| Scan de code où OpenGrep a abandonné des règles | Un avertissement ; bloque si la politique [bloque les scans incomplets](../../review/policies.md#scans-de-code-incomplets) |
| Revue d'agent manquante | `--require-review`, avec la [gate de tout le projet](#gate-de-tout-le-projet) seulement |

- Une dépendance vulnérable est apportée par la modification quand elle est ajoutée, ou reçoit une
  nouvelle version qu'un avis touche.
- Avec `--overall`, donnez à la politique des délais (`max_age_days`) que l'existant peut tenir,
  sinon toute modification bloque.
- `--require-review` ne se combine pas encore avec `--diff-aware`.

### Mise en place et limites

- Le premier job d'un projet scanne deux commits, celui d'avant la modification et `HEAD`. Les
  suivants ne scannent que `HEAD`
  ([première exécution et base manquante](#premiere-execution-et-base-manquante)).
- Sur un push, le mode branche compare au commit d'avant le push, sans repli. GitHub et GitLab le
  donnent (événement de push, `CI_COMMIT_BEFORE_SHA`) : un push de plusieurs commits (rebase merge,
  push direct) est alors jugé en entier.
- Les autres plateformes comparent à `HEAD^`. Un push d'un seul commit (commit de fusion ou squash
  d'une pull request) le garde scanné, un push de plusieurs commits non.
- Un job annulé laisse aussi la référence sans scan. `--with-base` enregistre le scan manquant dans
  tous ces cas. Sans elle, la gate bloque : passez `--base-commit`, ou un `--new-code-period`, qui
  se replie sur l'ancêtre scanné le plus proche.
- Un clone superficiel peut ne pas avoir le commit d'avant le push : la gate et `--with-base`
  utilisent alors `HEAD^`, et sans aucun commit antérieur il n'y a rien à comparer. Récupérez tout
  l'historique.
- La gate a besoin de `git` dans l'image du job, et peut récupérer la branche cible depuis `origin`
  quand le checkout ne l'a pas.

### Gate de tout le projet

Cette gate juge tous les findings ouverts du projet, existant compris. Utilisez-la :

- pour un job sans l'historique Git ;
- avec `--require-review` ;
- pour un projet dont l'existant doit aussi bloquer.

Elle n'est pas nécessaire pour [initialiser un projet](#initialiser-un-projet).

Ici, `scan-deps` est lancé à part avec `--require-database` : sans base d'avis, cette gate passerait
sans avoir vérifié les dépendances.

```bash
security-review-ci scan-codebase . --save --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --save --require-database \
    --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate
```

`gate` échoue (code `1`) tant que des findings ouverts enfreignent la
[politique de sécurité](../../review/policies.md), ou atteignent `--fail-on` s'il est donné. Sans
politique, le seuil est celui des findings à corriger des projets sans politique, sinon `high`. Sans
`|| [ $? -eq 1 ]`, les scans bloquent d'eux-mêmes.

Sur une pull request :

- `--new-only` la fait échouer seulement sur les findings qu'apporte la pull request, comparés par
  empreinte
  ([nouveaux findings seulement](../../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement)) ;
- `--require-review` la fait aussi échouer sans
  [revue de l'agent](../../review/gate.md#exiger-une-revue-de-lagent) de la modification.

### Gate New Code tenant compte du diff

`gate --new-only --diff-aware` compare deux scans enregistrés :

- celui du merge-base (le point où la pull request a divergé de la branche cible) ;
- celui du commit extrait.

Elle classe chaque finding comme nouveau, existant ou indéterminé. Les règles exactes sont dans
[Gate en détail](../gate.md#gate-new-code-tenant-compte-du-diff).

Les deux scans doivent être complets et couvrir chacun le commit exact. Un scan de la tête actuelle
de la branche cible ne remplace pas celui du merge-base quand cette branche a avancé.

**Merge-base sans scan.** La gate envoie ses 200 premiers ancêtres en premier parent au serveur
Controller (`POST /api/v1/ci/gate/new-code/base`). Elle compare au plus proche déjà scanné sur la
branche cible, et le dit sur stderr.

L'évaluation garde les deux commits (`base_commit`, `merge_base_commit`) et met `base_fallback`. Le
diff part alors de cet ancêtre : les modifications ultérieures de la branche cible comptent comme du
code modifié. La gate peut juger plus de findings comme nouveaux, jamais moins.

Pour l'éviter, enregistrez un scan de chaque commit de la branche cible.
`scan-codebase --save --skip-if-saved` avec un SHA `--commit` complet sort avec `0` sans scanner
quand le serveur Controller a déjà ce scan.

La gate résout elle-même le merge-base et les lignes modifiées. Elle lit la branche cible dans la
référence locale ou dans `origin`, en la récupérant si nécessaire : l'agent doit disposer d'un
checkout Git et d'un accès à `origin`. `--diff-aware` exige `--new-only` et une branche cible
(détectée dans les variables de pull request ou donnée avec `--base-branch`).

#### Première exécution et base manquante

Avec `--with-base` (et `--save --commit`), `scan-codebase` et `scan-deps` cherchent le commit auquel
la gate compare `HEAD` :

1. le merge-base avec la cible de la pull request, ou son ancêtre scanné le plus proche ;
2. sinon le commit d'avant le push ;
3. sinon `HEAD^`.

Quand le serveur Controller n'en a aucun scan exploitable, le client l'extrait dans un worktree git
temporaire, le scanne avec les mêmes options et l'enregistre sur sa branche **avant** le scan de
`HEAD`. Il le dit sur stderr
(`note: <sha> of <branch> had no scan to compare with: saved as report #N`).

La gate n'est jamais
sautée, et les findings de la base ne changent jamais le code de sortie du scan.

- La branche cible est lue dans les variables de la CI/CD, ou donnée par `--base-branch`
  (CircleCI) : donnez la même à la gate.
- L'option ne suit pas les `--base-commit` et `--new-code-period` de la gate.
- Une base scannée avec d'autres options `--exclude` est rescannée.
- Le tout premier commit d'un dépôt n'a pas de base.
- Une base sans aucun fichier de dépendances n'a pas de scan de dépendances non plus : la gate bloque
  la modification qui ajoute le premier manifeste, sauf avec `--no-dependencies` pour celle-ci.
- Quand la branche principale n'a jamais été scannée, le job d'une pull request y enregistre un commit
  ancien : le push suivant sur la branche principale remet ses findings à jour.

#### Snapshots exacts

Un snapshot est le dernier rapport `scan-codebase` enregistré (`scan-deps` pour les dépendances) du
projet, de la branche et du commit qui n'est pas marqué inexact.

Avec `--save`, un `--commit` et des fichiers listés par git, les deux commandes notent si
l'arborescence scannée est **exactement** ce commit. C'est le cas quand :

- `HEAD` est le commit ;
- `git status --porcelain` ne montre aucune modification sous le répertoire scanné (fichier modifié,
  indexé ou non suivi et non ignoré).

Sinon le rapport est marqué non exact, et le client dit pourquoi sur stderr. La gate et
`--skip-if-saved` l'ignorent, et prennent à la place le scan exact du commit (ou bloquent s'il n'y en
a pas).

- Un rapport sans cette marque (client plus ancien, `--no-git`, ou fichiers parcourus hors d'un dépôt
  git) reste accepté.
- Un fichier donné à `scan-deps` par son nom doit seulement ne pas être modifié : un fichier non
  suivi, comme un SBOM généré par le pipeline, est accepté.
- Le checkout d'un pipeline est propre : scannez-le avant toute étape qui écrit des fichiers que git
  n'ignore pas (build, code généré).
- Pour scanner un autre commit, extrayez-le dans un worktree détaché (`git worktree add --detach`),
  jamais une copie de l'arbre de travail.

Le rapport note aussi les motifs `--exclude` du scan (`tests/` et `./tests` sont identiques). Quand la
base et la tête ont noté des motifs différents, la gate ne les compare pas :

- tous les findings sont indéterminés (`exclusions_mismatch`) ;
- le résultat indique `exclusions_match: false`, avec les deux listes (`base_excludes`,
  `head_excludes`) ;
- la gate bloque.

`--skip-if-saved` rescanne un commit dont le scan enregistré excluait d'autres chemins. Donnez les
mêmes options `--exclude` à tous les `scan-codebase` d'un projet.

**Enregistrer la base dans le job de pull request.** Dans le [pipeline type](#pipeline-type), les
jobs de push de la branche cible enregistrent ces scans. Quand ses commits ne sont pas tous scannés,
le job peut enregistrer lui-même le merge-base exact au lieu de compter sur le repli (variables
GitHub Actions ; adaptez les variables de branche pour les autres plateformes) :

```bash
TARGET_BRANCH="$GITHUB_BASE_REF"
SOURCE_BRANCH="$GITHUB_HEAD_REF"
git fetch --no-tags origin "$TARGET_BRANCH"

BASE_COMMIT="$(git merge-base HEAD "origin/$TARGET_BRANCH")"
HEAD_COMMIT="$(git rev-parse HEAD)"
BASE_WORKTREE="$(mktemp -d)/base"
git worktree add --detach "$BASE_WORKTREE" "$BASE_COMMIT"

# Enregistrer le snapshot exact de base sous le nom de la branche cible (sauté s'il existe déjà).
security-review-ci scan-codebase "$BASE_WORKTREE" --with-deps --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

# Enregistrer le snapshot exact de tête sous le nom de la branche source.
security-review-ci scan-codebase . --with-deps --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]

security-review-ci gate --new-only --diff-aware
```

N'ignorez pas le `scope` d'un scan : si un fichier du diff a été ignoré (trop grand...), la gate
échoue en mode fermé et le cite dans `skipped_changed_files`. Un fichier ignoré hors du diff ne
compte pas.

### Dépendances dans la gate New Code

Quand le checkout contient un manifeste, un lockfile ou un SBOM, `gate --diff-aware` compare aussi
les scans de dépendances enregistrés par `scan-deps --save` pour les deux mêmes commits.

- Un avis n'est nouveau que si la modification ajoute la dépendance, ou une version qu'il touche.
- Un avis publié depuis contre une dépendance inchangée est existant.
- Un scan de dépendances absent ou incomplet bloque.
- `--no-dependencies` laisse les dépendances de côté.

Les règles exactes sont dans [Gate en détail](../gate.md#classement-des-dependances).

### Branche autonome : New Code et Overall Code

Pour un pipeline de branche sans pull request, enregistrez un scan complet du code pour chaque
commit, et un scan des dépendances quand le checkout a un manifeste, un lockfile ou un SBOM. Puis
lancez :

```bash
security-review-ci gate --new-only --diff-aware
```

La gate compare `HEAD` au commit qu'avait la branche avant le push, sinon à `HEAD^`. Ce snapshot
précédent doit déjà être enregistré sur la branche, et le checkout doit garder tout l'historique.

Ajoutez `--overall` pour évaluer aussi tous les findings ouverts du snapshot de tête. L'un ou l'autre
échec bloque alors la gate. Pour choisir une autre référence, voir
[Références du New Code](../gate.md#references-du-new-code).

### Branche du rapport

Sans `--branch`, `scan-codebase`, `scan-deps` et `report` lisent la branche dans les variables de la
CI/CD. `report` ne le fait que si la revue JSON n'a pas de `branch`. La première variable trouvée
l'emporte, et la commande affiche `note: --branch not given, branch <b> read from <VAR>` sur stderr.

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

- Une valeur qui commence par `refs/` ne compte que sous `refs/heads/` : la référence d'un tag ou
  d'une pull request ne nomme pas de branche.
- Sans aucune de ces variables, ils lisent la branche extraite dans le dépôt git du répertoire scanné
  (le répertoire courant pour `report`) et affichent `read from git`.
- `--no-git` désactive ce repli, et un HEAD détaché ne nomme aucune branche.
- `scan-codebase` et `scan-deps --save` échouent sans branche (option, variable ou git).
- Un rapport sans branche est affiché dans les
  [éditeurs](../ide.md#findings-affiches) à côté de toutes les branches.
- Un `--branch` explicite reste valable.

### Projet du rapport

`--project` est facultatif. Sans lui, chaque commande nomme le projet d'après le dépôt, et affiche
`note: --project not given, project <p> read from <source>` sur stderr. La première variable trouvée
l'emporte, et le projet est son dernier segment (`acme/shop-api` donne `shop-api`) :

| Ordre | Variable | Plateforme |
|---|---|---|
| 1 | `GITHUB_REPOSITORY` | GitHub (`propriétaire/dépôt`) |
| 2 | `CI_PROJECT_PATH` | GitLab (`groupe/dépôt`) |
| 3 | `BITBUCKET_REPO_SLUG` | Bitbucket |
| 4 | `BUILD_REPOSITORY_NAME` | Azure |
| 5 | `CIRCLE_PROJECT_REPONAME` | CircleCI |

Sans aucune de ces variables (Jenkins, un poste), le client lit le remote `origin` de git :

- du répertoire analysé, sinon du répertoire courant ;
- une copie faite par `git archive` n'a pas de remote ;
- un worktree, comme ceux que scanne le hook pre-push, partage les remotes de son dépôt ;
- `--no-git` ne change que la façon de lister les fichiers.

Seul le nom du dépôt est gardé : les identifiants que peut porter l'URL d'un remote ne sont jamais
affichés ni envoyés. La commande échoue avec le code `2` si rien ne nomme le dépôt.

Le serveur Controller [normalise le nom](../../usage/projects.md) comme pour tout client. Donnez
`--project` quand le projet ne porte pas le nom du dépôt.

## Exemples par plateforme

Chaque exemple range le jeton dans un secret de la plateforme, jamais dans le fichier, et lance le
[pipeline type](#pipeline-type) sur les pull requests et sur les pushs de la branche principale.
[Initialisez d'abord le projet](#initialiser-un-projet).

=== "GitHub Actions"

    ```yaml
    # .github/workflows/security-review.yml
    name: Security review
    on:
      push:
        branches: [main]
      pull_request:
    permissions:
      contents: read
      security-events: write   # envoi du journal SARIF
    jobs:
      security-review:
        runs-on: ubuntu-latest
        env:
          SECREVIEW_CONTROLLER_URL: https://secreview.example.com
          SECREVIEW_CI_TOKEN: ${{ secrets.SECREVIEW_CI_TOKEN }}
        steps:
          - uses: actions/checkout@v5
            with:
              fetch-depth: 0   # historique de la gate New Code
          - uses: actions/setup-python@v5
            with:
              python-version: "3.14"
          - run: pip install security-review-ci==X.Y.Z
          - run: |
              COMMIT="$(git rev-parse HEAD)"
              security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
                --with-base --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci sarif -o security.sarif
          - uses: github/codeql-action/upload-sarif@v4
            with:
              sarif_file: security.sarif
          - run: |
              security-review-ci gate --new-only --diff-aware
    ```

    En production, épinglez chaque action sur le SHA d'un commit. Les secrets n'atteignent pas
    les pull requests d'un fork.

    L'envoi d'un journal SARIF exige GitHub Advanced Security sur un dépôt privé. Sans lui,
    `security-review-ci scan-codebase . --format github` affiche des
    annotations que GitHub montre sur les lignes de la pull request (écrites sur la sortie
    standard de l'étape, lancée depuis la racine du dépôt).

=== "GitLab CI"

    ```yaml
    # .gitlab-ci.yml
    workflow:
      rules:
        - if: $CI_PIPELINE_SOURCE == "merge_request_event"
        - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH

    security-review:
      stage: test
      image: python:3.14-slim
      variables:
        SECREVIEW_CONTROLLER_URL: https://secreview.example.com
        GIT_DEPTH: 0   # historique de la gate New Code
        # SECREVIEW_CI_TOKEN : variable CI/CD masquée (jeton ci)
      script:
        - apt-get update && apt-get install -y --no-install-recommends git
        - pip install security-review-ci==X.Y.Z
        - COMMIT="$(git rev-parse HEAD)"
        - security-review-ci scan-codebase . --save --skip-if-saved --with-base
            --commit "$COMMIT" --format gitlab -o gl-code-quality-report.json || [ $? -eq 1 ]
        - security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base
            --require-database --commit "$COMMIT" || [ $? -eq 1 ]
        - security-review-ci sarif -o security.sarif
        - security-review-ci gate --new-only --diff-aware
      artifacts:
        when: always
        paths: [security.sarif]
        reports:
          codequality: gl-code-quality-report.json
    ```

    `scan-deps` est lancé à part ici : `--with-deps` est incompatible avec `--format gitlab`.
    Remplacez `uv.lock` par les
    [fichiers de dépendances](../../review/analysis/dependencies.md#fichiers-pris-en-charge) du dépôt.

    GitLab ne lit pas le SARIF nativement : le journal est conservé comme artefact. Le rapport
    Code Quality de `--format gitlab` affiche les correspondances de `scan-codebase` dans la
    merge request. Une variable protégée n'atteint pas les pipelines de merge request des
    branches non protégées : laissez le jeton `ci` masqué mais non protégé, ou lancez ces
    pipelines sur des branches protégées.

=== "Jenkins"

    ```groovy
    // Jenkinsfile (multibranch) : le jeton ci est un identifiant « Secret text » ; security-review-ci
    // est installé sur l'agent (uv tool install security-review-ci==X.Y.Z)
    pipeline {
      agent any
      environment {
        SECREVIEW_CONTROLLER_URL = 'https://secreview.example.com'
      }
      stages {
        stage('Security review') {
          when { anyOf { branch 'main'; changeRequest() } }
          steps {
            withCredentials([string(credentialsId: 'secreview-ci', variable: 'SECREVIEW_CI_TOKEN')]) {
              sh '''
                COMMIT="$(git rev-parse HEAD)"
                security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
                  --with-base --commit "$COMMIT" || [ $? -eq 1 ]
                security-review-ci sarif -o security.sarif
                security-review-ci gate --new-only --diff-aware
              '''
            }
          }
        }
      }
      post {
        always {
          // plugin Warnings Next Generation
          recordIssues tool: sarif(pattern: 'security.sarif')
        }
      }
    }
    ```

    Le git de `sh` n'a pas les identifiants du checkout : clonez sans l'option shallow, et
    récupérez la branche cible dans le checkout (ref spec
    `+refs/heads/main:refs/remotes/origin/main`) pour que la gate n'ait pas à la récupérer.

=== "Azure Pipelines"

    ```yaml
    # azure-pipelines.yml : SECREVIEW_CI_TOKEN est une variable secrète du pipeline
    trigger: [main]
    pr: [main]   # dépôt GitHub ; Azure Repos : stratégie de validation de build de la branche principale
    pool:
      vmImage: ubuntu-latest
    variables:
      SECREVIEW_CONTROLLER_URL: https://secreview.example.com
    steps:
      - checkout: self
        fetchDepth: 0   # historique de la gate New Code
      - task: UsePythonVersion@0
        inputs:
          versionSpec: "3.14"
      - script: pip install security-review-ci==X.Y.Z
      - script: |
          set -e
          COMMIT="$(git rev-parse HEAD)"
          security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
            --with-base --commit "$COMMIT" || [ $? -eq 1 ]
          security-review-ci sarif -o security.sarif
          security-review-ci gate --new-only --diff-aware
        env:
          SECREVIEW_CI_TOKEN: $(SECREVIEW_CI_TOKEN)   # une variable secrète n'est jamais transmise implicitement
      - publish: security.sarif
        artifact: CodeAnalysisLogs
        condition: always()
    ```

    L'extension **SARIF SAST Scans Tab** affiche l'artefact `CodeAnalysisLogs` dans le build.
    `set -e` arrête le script à la première erreur : sans lui, seule la dernière commande compte.

=== "Bitbucket Pipelines"

    ```yaml
    # bitbucket-pipelines.yml : SECREVIEW_CI_TOKEN est une variable sécurisée du dépôt
    image: python:3.14-slim
    clone:
      depth: full   # historique de la gate New Code
    definitions:
      steps:
        - step: &security-review
            name: Security review
            script:
              - apt-get update && apt-get install -y --no-install-recommends git
              - export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
              - pip install security-review-ci==X.Y.Z
              - COMMIT="$(git rev-parse HEAD)"
              - security-review-ci scan-codebase . --with-deps --save --skip-if-saved
                  --with-base --commit "$COMMIT" || [ $? -eq 1 ]
              - security-review-ci sarif -o security.sarif
              - security-review-ci gate --new-only --diff-aware
            artifacts:
              - security.sarif
    pipelines:
      branches:
        main:
          - step: *security-review
      pull-requests:
        '**':
          - step: *security-review
    ```

=== "CircleCI"

    ```yaml
    # .circleci/config.yml : SECREVIEW_CI_TOKEN est une variable d'environnement du projet (ou d'un
    # contexte) ; réglage du projet « Only build pull requests » (la branche principale est toujours construite)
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
              COMMIT="$(git rev-parse HEAD)"
              # CircleCI ne donne pas la branche cible : nommez-la
              if [ -n "$CIRCLE_PULL_REQUEST" ]; then BASE="--base-branch main"; fi
              security-review-ci scan-codebase . --with-deps --save --skip-if-saved \
                --with-base $BASE --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci sarif -o security.sarif
              security-review-ci gate --new-only --diff-aware $BASE
          - store_artifacts:
              path: security.sarif
    workflows:
      security:
        jobs: [security-review]
    ```

Remplacez `main` par la branche principale du dépôt.

## Rapport de tendance

```bash
security-review-ci trend --project mon-projet --days 90 --granularity week --format markdown
```

Options :

- `--granularity day|week|month` (défaut `week`) ;
- `--format markdown|json` (défaut `markdown`) ;
- `--days` (défaut 90).

Pour chaque période, le rapport donne :

- les findings apparus et corrigés ;
- le stock restant ouvert ;
- un score de risque (critical 10, high 5, medium 2, low 1) et son évolution (marge de ±10 % sur
  les deux dernières périodes).

Sur l'ensemble, il donne le délai moyen de correction (MTTR) par sévérité, le plus ancien finding
ouvert et les CWE les plus fréquentes. L'outil MCP `get_trend_report` donne le même rapport.
