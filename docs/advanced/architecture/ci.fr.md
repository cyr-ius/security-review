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
| Docker | `docker run --rm -v "$PWD:/src:ro" -w /src -e SECREVIEW_CONTROLLER_URL -e SECREVIEW_CI_TOKEN --entrypoint security-review-ci ghcr.io/sec-review/security-review …` |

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
| `scan-codebase` | Envoie les fichiers du dépôt au serveur Controller, qui les scanne avec ses règles ([Analyse du code complet](../../review/analysis/scan-codebase.md)) ; `--with-deps` lance aussi `scan-deps` |
| `scan-deps` | Envoie manifestes et lockfiles au serveur Controller, qui les compare à ses avis ([Dépendances](../../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps)) |
| `report` | Enregistre une revue complète écrite en JSON par un agent sans MCP, comme l'[Agent Skill](../agent-skill.md#enregistrer-la-revue) |
| `lsp` | Serveur de langage des [éditeurs](../ide.md) (stdio ; connexion OAuth depuis l'éditeur, ou jeton `ci` personnel dans `SECREVIEW_CI_TOKEN`) |
| `guard` | Vérifie, hors ligne, que les fichiers que l'agent de code va lire ne cachent pas de texte et ne s'adressent pas à un assistant (hook de l'agent, [Garde de lecture](../../review/analysis/read-guard.md)) |

Toutes leurs options : [Ligne de commande](../../reference/cli.md#security-review-ci).

Options communes (sauf `guard` et `lsp`) : `--url` (par défaut `SECREVIEW_CONTROLLER_URL`), `--token-stdin` (lit le
jeton sur l'entrée standard au lieu de `SECREVIEW_CI_TOKEN`), `--cafile` (CA du certificat du
serveur Controller), `--allow-http`, `--timeout` (secondes sans réponse,
900 par défaut pour `scan-codebase` et `scan-deps`, 60 pour les autres), `--busy-retries`
(3 par défaut).

### File d'attente des scans de code

`scan-codebase` prend une place dans la file du serveur Controller avant d'envoyer le moindre
fichier, attend son tour, puis envoie les fichiers une seule fois. Quand un créneau est libre, son
tour vient aussitôt.

- Les scans sont servis dans l'ordre d'arrivée, un par projet à tour de rôle : un projet qui lance
  beaucoup de scans ne fait pas attendre les autres jusqu'au dernier.
- `--queue-wait` (secondes, 900 par défaut) borne l'attente : au-delà, la commande échoue avec le
  code de sortie `2`. `0` évite la file. Donnez au job une durée limite supérieure à cette attente
  et au scan lui-même.
- Avec plusieurs serveurs Controller derrière un répartiteur de charge et sans moteur de scan, le
  scan peut arriver sur un serveur dont tous les créneaux sont pris : le client garde sa place et
  renvoie les fichiers, après 5 à 15 secondes, dans la même limite. Avec des
  [moteurs de scan](scan-engine.md), chaque serveur Controller atteint tout moteur libre.
- Un client qui s'arrête perd sa place en moins de 2 minutes. Un ticket de scan de `scan_codebase`
  reste valable pendant que son scan attend, une heure au plus.
- Les clients d'une version antérieure et les scans des éditeurs ne prennent un créneau que si
  personne n'attend : mettez à jour `security-review-ci` dans tous les pipelines.
- `scan-deps` ne passe pas par la file : il ne prend aucun créneau OpenGrep.

Sans place (client antérieur, `--queue-wait 0`, plus de 500 scans dans la file ou 100 pour un même
jeton, aucun moteur de scan actif), le serveur Controller refuse avec `503` et `Retry-After` un
scan qui ne trouve aucun créneau libre : le client le renvoie jusqu'à `--busy-retries` fois,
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

## Initialiser un projet

Les exemples plus bas font tourner le pipeline ; préparez chaque projet une fois avant sa première
exécution :

1. **Jeton** : créez un [jeton `ci`](#jeton-ci-et-projets-visibles) autorisé sur ce seul projet.
   Cela crée aussi le projet s'il n'existe pas. Donnez-lui le nom du dépôt, sinon chaque commande a
   besoin de `--project`.
2. **Variables CI/CD** : rangez le jeton dans un secret de la plateforme (`SECREVIEW_CI_TOKEN`) et
   renseignez `SECREVIEW_CONTROLLER_URL`.
3. **Pipeline** : copiez l'[exemple de votre plateforme](#exemples-par-plateforme) et adaptez la
   version du client, la branche principale, les fichiers de dépendances et les options `--exclude`.
4. **Gate obligatoire** : quand un push sur la branche principale est passé, rendez le job
   obligatoire sur les pull requests.

Une fois pour tout le serveur Controller, un administrateur importe aussi la
[base de vulnérabilités](../../review/analysis/dependencies.md#base-de-vulnerabilites-hors-ligne-format-osv)
(sans elle, `--require-database` arrête le job avec le code `2`) et définit la
[politique de sécurité](../../review/policies.md), qui décide de ce qui bloque.

La gate New Code compare chaque modification avec un scan antérieur, qu'un nouveau projet n'a pas.
Rien à lancer à la main : l'option `--with-base` des scans, présente dans tous les exemples,
enregistre d'abord le scan manquant ([première exécution et base manquante](#premiere-execution-et-base-manquante)).
Les findings déjà présents dans le code forment alors l'existant : ils s'affichent dans l'interface
web, où vous pouvez les trier, et ne bloquent pas les modifications suivantes.

## Pipeline type

Avec de nombreux développeurs et un existant, jugez chaque modification sur le code qu'elle
apporte (**New Code**) : l'existant ne bloque alors jamais un développeur qui ne l'a pas écrit,
et chaque scan reste enregistré pour l'historique, le journal SARIF et la tendance. Un même job
tourne sur chaque pull request et sur chaque push de la branche principale, avec le jeton `ci`
du projet dans `SECREVIEW_CI_TOKEN`, l'URL du serveur Controller dans `SECREVIEW_CONTROLLER_URL`
et un checkout avec tout l'historique (GitHub Actions : `fetch-depth: 0` ; GitLab CI :
`GIT_DEPTH: 0`) :

```bash
COMMIT="$(git rev-parse HEAD)"
security-review-ci scan-codebase . --save --skip-if-saved --with-base \
    --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --save --skip-if-saved --with-base \
    --require-database --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate --new-only --diff-aware
```

1. `scan-codebase` et `scan-deps` envoient les fichiers au serveur Controller, qui les scanne et
   enregistre un rapport `scan-codebase` et un rapport `dependency-scan` du projet
   ([Scan de tout le dépôt](../../review/analysis/scan-codebase.md), [Analyse des dépendances](../../review/analysis/dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps)).
   Sans `--branch`, ils lisent la branche dans les variables CI/CD : la branche source d'une pull
   request, sinon la branche construite ([Branche du rapport](#branche-du-rapport)).
   `--commit "$(git rev-parse HEAD)"` nomme le commit que compare la gate (sur une plateforme qui
   construit le commit de fusion d'une pull request, ce commit de fusion) ; `--skip-if-saved` ne
   rescanne pas un commit déjà enregistré sur la branche (job relancé). Les deux scans sont les
   snapshots que compare la gate : aucun ne fait échouer le job quand il trouve quelque chose,
   la gate décide.
2. `sarif` télécharge les findings ouverts du projet, pour le code scanning de la plateforme
   ([Export SARIF](../reports/sarif.md)).
3. `gate` juge le code et les dépendances qu'apporte la modification
   ([gate New Code tenant compte du diff](#gate-new-code-tenant-compte-du-diff), [dépendances](#dependances-dans-la-gate-new-code)). Sur une pull
   request, elle lit la branche cible dans les variables de la plateforme et compare avec le scan
   enregistré du merge-base, ou de son ancêtre scanné le plus proche : les jobs de push de la
   branche principale fournissent ces scans. Sur un push, sans cible de pull request, elle juge
   la branche seule (mode branche) : elle compare avec le commit qu'avait la branche avant le
   push, scanné par le job de push précédent
   ([Branche autonome](#branche-autonome-new-code-et-overall-code)). La même ligne de commande
   convient donc aux deux jobs.

Le pipeline ne donne pas de `--fail-on` : la gate et les scans suivent alors la
[politique de sécurité](../../review/policies.md) du projet, que les administrateurs fixent et
modifient dans l'interface web pour tous les projets à la fois, sans toucher aux pipelines.
`--fail-on` ne fait qu'ajouter un seuil plus strict à la politique, pour un pipeline.

Le code de sortie d'un scan compte les correspondances qui enfreignent la politique de sécurité
du projet ou atteignent ses findings à corriger (`fix_min_severity`) ; sans politique, celles qui
atteignent les findings à corriger des projets sans politique (interface web ou
`SECREVIEW_FIX_MIN_SEVERITY`), sinon `high`. Un `--fail-on` ne peut que durcir ce seuil. Il
laisse de côté les correspondances d'un problème qu'une personne a accepté ou marqué comme faux
positif dans le projet, jusqu'à l'expiration de cette décision. `|| [ $? -eq 1 ]` laisse un scan qui a trouvé quelque
chose (code `1`) continuer jusqu'à la gate, qui décide ; une erreur (code `2` : serveur Controller
injoignable, jeton refusé...) arrête toujours le job.

Installez le client à la version du serveur Controller (`X.Y.Z` dans les
[exemples](#exemples-par-plateforme)). Sans `--project`, chaque commande nomme le projet
d'après le dépôt, à partir des variables CI/CD ou du remote `origin` de git
([Projet du rapport](#projet-du-rapport)) : le même pipeline convient alors à tous les dépôts.
Ne donnez `--project` que si le projet du serveur Controller ne porte pas le nom du dépôt.

### Ce qui bloque

| Finding | Jugé par |
|---|---|
| Apporté par la modification, dans le code | `gate --diff-aware` : la politique de sécurité du projet, ou `--fail-on` ajouté à celle-ci |
| Déjà présent dans le code (existant) | Rien par défaut ; `--overall` le juge avec la politique : donnez à la politique des délais (`max_age_days`) que l'existant peut tenir, sinon chaque modification bloque |
| Dépendance vulnérable apportée par la modification (dépendance ajoutée, nouvelle version touchée par un avis) | `gate --diff-aware` : la dimension `dependencies` de la politique de sécurité, ou `--fail-on` ajouté à celle-ci |
| Avis publié depuis contre une dépendance inchangée, ou touchant encore une dépendance mise à jour | Rien par défaut, comme l'existant ; `--overall` le juge avec la politique (`max_age_days`) |
| Scan de code ou de dépendances absent ou incomplet, fichier du diff ignoré ou non vérifié par le scan | La gate bloque (échec fermé) |
| Scan de code où OpenGrep a abandonné des règles | Un avertissement par défaut ; la gate bloque avec une politique qui [bloque les scans incomplets](../../review/policies.md#scans-de-code-incomplets) |
| Revue de l'agent absente | `--require-review`, avec la [gate de tout le projet](#gate-de-tout-le-projet) uniquement : il ne se combine pas encore avec `--diff-aware` |

### Mise en place et limites

- Le premier job d'un projet scanne deux commits, celui d'avant la modification et `HEAD` ; les
  suivants ne scannent que `HEAD` ([première exécution et base manquante](#premiere-execution-et-base-manquante)).
- Sur un push, le mode branche compare avec le commit qu'avait la branche avant le push, sans
  repli. GitHub et GitLab le donnent (événement de push, `CI_COMMIT_BEFORE_SHA`) : un push de
  plusieurs commits (fusion par rebase, push direct) est alors jugé d'un bloc. Les autres
  plateformes comparent avec `HEAD^` : un push d'un seul commit (commit de fusion ou squash d'une
  pull request) le garde scanné, pas un push de plusieurs commits. Un job annulé
  laisse aussi la référence sans scan : `--with-base` enregistre celui qui manque dans tous ces cas.
  Sans cette option, la gate bloque ; passez `--base-commit`, ou une `--new-code-period`, qui se
  replie sur l'ancêtre scanné le plus proche.
- Un clone superficiel peut ne pas avoir le commit d'avant le push : la gate et `--with-base`
  utilisent alors `HEAD^`, et sans aucun commit antérieur il n'y a rien à comparer. Faites un
  checkout avec tout l'historique.
- La gate a besoin de `git` dans l'image du job, et peut récupérer la branche cible depuis
  `origin` quand le checkout ne l'a pas.

### Gate de tout le projet

Cette gate juge tous les findings ouverts du projet, existant compris. Utilisez-la pour un job sans
l'historique Git, avec `--require-review`, ou pour un projet dont l'existant doit aussi bloquer ;
elle n'est pas nécessaire pour [initialiser un projet](#initialiser-un-projet) :

```bash
security-review-ci scan-codebase . --save --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps uv.lock package-lock.json --save --require-database \
    --branch "$BRANCH" --commit "$COMMIT" || [ $? -eq 1 ]
security-review-ci sarif -o security.sarif
security-review-ci gate
```

`gate` échoue (code `1`) tant que des findings ouverts enfreignent la
[politique de sécurité](../../review/policies.md) du projet ou atteignent `--fail-on`, facultatif
et ajouté à la politique (sans politique : les findings à corriger des projets sans politique,
sinon `high`), existant compris. Sur une pull request, `--new-only` ne la fait échouer que sur les
findings qu'apporte la pull request, comparés par empreinte
([nouveaux findings seulement](../../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement)),
et `--require-review` la fait aussi échouer sans
[revue de l'agent](../../review/gate.md#exiger-une-revue-de-lagent) sur la modification. Sans
`|| [ $? -eq 1 ]`, les scans bloquent d'eux-mêmes.

### Gate New Code tenant compte du diff

La gate New Code (`gate --new-only --diff-aware`) ne juge que ce qu'apporte une modification. Elle
compare deux scans enregistrés, celui du merge-base (le point où la pull request a divergé de la
branche cible) et celui du commit extrait, et classe chaque finding de code comme nouveau,
existant ou indéterminé, d'après les lignes modifiées et le chemin de taint OpenGrep. Les
[dépendances](#dependances-dans-la-gate-new-code) sont aussi comparées, d'après leurs versions.

Les deux scans doivent être complets et porter chacun sur le commit exact : un scan de la dernière
tête de la branche cible ne remplace pas celui du merge-base quand cette branche a avancé depuis.

Si le merge-base lui-même n'a pas de scan enregistré, la gate envoie ses 200 premiers ancêtres
(premier parent) au serveur Controller (`POST /api/v1/ci/gate/new-code/base`) et compare avec le
plus proche scanné sur la branche cible, en le signalant sur stderr ; l'évaluation garde les deux
commits (`base_commit`, `merge_base_commit`) et indique `base_fallback`. Le diff part alors de cet
ancêtre : les changements de la branche cible postérieurs comptent comme du code modifié, si bien
que la gate peut juger plus de findings nouveaux, jamais moins. Enregistrer un scan de chaque
commit de la branche cible l'évite :
`scan-codebase --save --skip-if-saved` avec un SHA complet dans `--commit` sort avec le code `0`
sans scanner quand le serveur Controller a déjà un scan enregistré de ce commit sur la branche.

#### Première exécution et base manquante

Avec `--with-base` (et `--save --commit`), `scan-codebase` et `scan-deps` cherchent le commit avec
lequel la gate compare `HEAD` : le merge-base avec la cible de la pull request ou son ancêtre scanné
le plus proche, sinon le commit d'avant le push, sinon `HEAD^`. Si le serveur Controller n'en a pas
de scan utilisable, le client extrait ce commit dans un worktree git temporaire, le scanne avec les
mêmes options et l'enregistre sur sa branche **avant** le scan de `HEAD`. Il le dit sur stderr
(`note: <sha> of <branch> had no scan to compare with: saved as report #N`). La gate elle-même n'est
jamais sautée, et les findings de la base ne changent jamais le code de sortie du scan.

- La branche cible est lue dans les variables CI/CD, ou donnée avec `--base-branch` (CircleCI) :
  donnez la même à la gate. L'option ne suit pas les `--base-commit` et `--new-code-period` de la
  gate.
- Une base scannée avec d'autres options `--exclude` est scannée de nouveau.
- Le tout premier commit d'un dépôt n'a pas de base. Une base sans aucun fichier de dépendances n'a
  pas non plus de scan de dépendances : la gate bloque la modification qui ajoute le premier
  manifeste, sauf avec `--no-dependencies` pour cette modification.
- Si la branche principale n'a jamais été scannée, le job d'une pull request y enregistre un commit
  plus ancien : le push suivant sur la branche principale met ses findings à jour.

#### Snapshots exacts

Un snapshot est le dernier rapport `scan-codebase` (`scan-deps` pour les dépendances) enregistré
du projet, de la branche et du commit qui n'est pas marqué non exact. Avec `--save`, un
`--commit` et des fichiers listés par git, les deux commandes enregistrent dans le rapport si l'arbre scanné est **exactement** ce commit :
`HEAD` est ce commit et `git status --porcelain` ne montre aucun changement sous le répertoire
scanné (fichier modifié, indexé, ou non suivi et non ignoré). Sinon le rapport est marqué non
exact et le client dit pourquoi sur stderr : la gate et `--skip-if-saved` l'ignorent et
prennent le scan exact du commit (ou bloquent s'il n'y en a pas). Un rapport sans marque (client
plus ancien, `--no-git`, ou fichiers parcourus hors d'un dépôt git) reste accepté. Un fichier
donné par son nom à `scan-deps` doit seulement ne pas être modifié : un fichier non suivi, comme
un SBOM généré par le pipeline, est accepté.

Le checkout d'un pipeline est propre : scannez-le avant toute étape qui écrit des fichiers que
git n'ignore pas (sortie de build, code généré). Pour scanner un autre commit, extrayez-le dans
un worktree détaché (`git worktree add --detach`, comme dans l'exemple ci-dessous), jamais une
copie de l'arbre de travail.

Le rapport enregistre aussi les motifs `--exclude` du scan (`tests/` et `./tests` sont
identiques). Quand les snapshots de base et de tête ont enregistré des motifs différents, la
gate ne les compare pas : tous les findings sont indéterminés (`exclusions_mismatch`), le
résultat indique `exclusions_match: false` avec les deux listes (`base_excludes`,
`head_excludes`) et la gate bloque. `--skip-if-saved` scanne de nouveau un commit dont le scan
enregistré excluait d'autres chemins. Donnez les mêmes options `--exclude` à tous les
`scan-codebase` d'un projet.

Dans le [pipeline type](#pipeline-type), les jobs de push de la branche cible enregistrent ces
scans. Quand ses commits ne sont pas tous scannés, le job de pull request peut enregistrer
lui-même le merge-base exact au lieu de compter sur le repli, avant le scan de `HEAD` et la gate
(variables de GitHub Actions ; adaptez les variables de branche source et cible des autres
plateformes) :

```bash
TARGET_BRANCH="$GITHUB_BASE_REF"
SOURCE_BRANCH="$GITHUB_HEAD_REF"
git fetch --no-tags origin "$TARGET_BRANCH"

BASE_COMMIT="$(git merge-base HEAD "origin/$TARGET_BRANCH")"
HEAD_COMMIT="$(git rev-parse HEAD)"
BASE_WORKTREE="$(mktemp -d)/base"
git worktree add --detach "$BASE_WORKTREE" "$BASE_COMMIT"

# Enregistrer le snapshot exact de base sous le nom de la branche cible (sauté s'il existe déjà).
security-review-ci scan-codebase "$BASE_WORKTREE" --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

security-review-ci scan-deps "$BASE_WORKTREE" --save --skip-if-saved \
  --branch "$TARGET_BRANCH" --commit "$BASE_COMMIT" || [ $? -eq 1 ]

# Enregistrer le snapshot exact de tête sous le nom de la branche source.
security-review-ci scan-codebase . --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]
security-review-ci scan-deps . --save \
  --branch "$SOURCE_BRANCH" --commit "$HEAD_COMMIT" || [ $? -eq 1 ]

security-review-ci gate --new-only --diff-aware
```

Ne négligez pas le `scope` du scan : si un fichier du diff a été
ignoré (trop gros...), la gate diff-aware échoue de manière fermée et le cite dans
`skipped_changed_files` ; un fichier ignoré hors du diff ne compte pas.

La gate calcule elle-même le merge-base et les plages de lignes modifiées. Elle résout la branche
cible depuis une référence locale ou `origin`, et la récupère si nécessaire ; le runner doit donc
disposer d'un checkout Git et d'un accès au remote `origin`. `--diff-aware` exige `--new-only`
et une branche cible (détectée dans les variables de pull request ou donnée avec
`--base-branch`), et ne peut pas encore être combiné avec `--require-review`. Sans
`--diff-aware`, `--new-only` compare seulement les empreintes des findings, sans tenir compte du
diff ([nouveaux findings seulement](../../review/gate.md#juger-une-pull-request-nouveaux-findings-seulement)).

### Dépendances dans la gate New Code

Quand le checkout contient un manifeste, un lockfile ou un SBOM, `gate --diff-aware` compare
aussi les scans de dépendances enregistrés par `scan-deps --save` pour les deux mêmes commits.
Un rapport `dependency-scan` garde les versions résolues de chaque composant de ses fichiers (au
plus `SECREVIEW_MAX_DEPENDENCY_INVENTORY`) : le serveur Controller sait ce que contenait la base,
même sans avis. Un avis de la tête est identifié par son écosystème, son paquet, son fichier et
son identifiant, sans la version :

| Dans la base, le paquet du même fichier... | Classement |
|---|---|
| est absent | **nouveau** (`dependency_added`) |
| a la même version | existant (`dependency_unchanged`) : un avis publié depuis ne bloque pas la modification |
| a une autre version, que la base de vulnérabilités actuelle trouve aussi touchée | existant (`version_changed_still_affected`) |
| a une autre version, non touchée | **nouveau** (`version_changed_introduces_advisory`) : une montée ou une descente de version qui l'apporte |
| la base de vulnérabilités ne connaît plus l'avis | existant si la base le signalait, sinon indéterminé (`advisory_unknown`) |

Les findings nouveaux et indéterminés sont jugés par la dimension `dependencies` de la
[politique de sécurité](../../review/policies.md) ; les existants seulement avec `--overall`. Un
changement de version qui n'apporte aucun avis n'est jamais jugé : l'évaluation compte seulement
les composants ajoutés, retirés ou modifiés (`dependency_changes`) et les avis que la
modification résout (`resolved_advisories`). Les problèmes d'hygiène (`DEP-*`) sont classés selon
leur ligne de manifeste, comme les findings de code.

La gate bloque (échec fermé) quand le scan de dépendances de l'un des commits est absent, a été
enregistré par un serveur Controller plus ancien (sans inventaire), contient trop de composants,
ou quand un fichier de dépendances du diff en est absent ou n'a pas été vérifié
(`vulnerability_check` autre que `performed`). Un fichier non vérifié hors du diff ne compte pas :
ses dépendances n'ont pas changé. Le repli sur un ancêtre cherche un commit qui a les deux scans
enregistrés, le code et les dépendances : `scan-deps --save --skip-if-saved` avec un `--commit`
complet sort en `0` sans scanner quand le serveur Controller a déjà le scan de dépendances de ce
commit sur la branche.

`--no-dependencies` laisse les dépendances de côté (le résultat indique `dependencies_evaluated:
false`). Un serveur Controller antérieur à cette comparaison refuse le champ : le client ne juge
alors que le code et prévient sur stderr (`warning: the controller does not compare dependencies
(older version)`), sans échouer.

!!! note "Mise à niveau"
    Un pipeline diff-aware doit désormais enregistrer le scan de dépendances des deux commits
    (`scan-deps --save`, comme dans le [pipeline type](#pipeline-type)), ou passer
    `--no-dependencies` : sinon la gate bloque, faute de snapshots de dépendances.

### Branche autonome : New Code et Overall Code

Dans le pipeline d'une branche autonome, enregistrez un scan complet du code pour chaque
commit, ainsi qu'un scan des dépendances si le checkout contient un manifeste, un lockfile ou un
SBOM ([dépendances](#dependances-dans-la-gate-new-code)), puis exécutez :

```bash
security-review-ci gate --new-only --diff-aware
```

Sans cible de pull request (aucune variable de cible, ou une cible égale à la branche), la gate
juge la branche seule, comme `--branch-mode`, et le dit sur stderr
(`note: no pull request target: the New Code of branch <b> is judged against an earlier commit
of the branch (--branch-mode)`) ; `--branch-mode` l'impose, et est refusé quand une cible de pull
request est détectée. Elle compare `HEAD` avec le commit qu'avait la branche avant le push :
`CI_COMMIT_BEFORE_SHA` de GitLab, sinon le champ `before` de l'événement de push GitHub (un SHA de
commit complet ; les zéros d'une nouvelle branche sont ignorés), et le dit sur stderr
(`note: --base-commit not given, commit <sha> read from <source>`). Sans eux, ou si le checkout
n'a pas ce commit, elle compare avec `HEAD^`. Le serveur Controller évalue New
Code sur le diff ; ajoutez `--overall` pour évaluer aussi Overall Code, tous les findings ouverts
du snapshot de tête : l'échec de l'un des deux bloque alors la gate. Le snapshot exact du commit précédent doit déjà être enregistré sur cette branche. Le checkout
doit conserver tout l'historique (GitHub Actions : `fetch-depth: 0` ; GitLab CI : `GIT_DEPTH: 0`). Choisissez une autre référence avec une seule de ces options :

- `--base-branch main` : une branche de référence explicite ;
- `--base-commit <sha>` : un commit donné (SHA complet), par exemple celui que le remote a déjà
  dans un hook pre-push ; il doit avoir les mêmes scans enregistrés, code et
  dépendances ;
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
[éditeurs](../ide.md#findings-affiches) avec chaque branche. Un `--branch` explicite
reste valide.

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
répertoire analysé, sinon du répertoire courant (une copie faite par `git archive` n'a pas de
remote ; un worktree, comme ceux que scanne le hook pre-push, partage les remotes de son dépôt) ; `--no-git` ne change que la façon de lister les
fichiers. Seul le nom du dépôt est gardé : les identifiants que peut porter l'URL d'un remote ne
sont jamais affichés ni envoyés. La commande échoue avec le code `2` si rien ne nomme le dépôt. Le
serveur Controller [normalise le nom](../../usage/projects.md) comme pour tout client ; donnez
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
              security-review-ci scan-codebase . --save --skip-if-saved --with-base \
                --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base \
                --require-database --commit "$COMMIT" || [ $? -eq 1 ]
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
                security-review-ci scan-codebase . --save --skip-if-saved --with-base \
                  --commit "$COMMIT" || [ $? -eq 1 ]
                security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base \
                  --require-database --commit "$COMMIT" || [ $? -eq 1 ]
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
          security-review-ci scan-codebase . --save --skip-if-saved --with-base \
            --commit "$COMMIT" || [ $? -eq 1 ]
          security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base \
            --require-database --commit "$COMMIT" || [ $? -eq 1 ]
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
              - security-review-ci scan-codebase . --save --skip-if-saved --with-base
                  --commit "$COMMIT" || [ $? -eq 1 ]
              - security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base
                  --require-database --commit "$COMMIT" || [ $? -eq 1 ]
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
              security-review-ci scan-codebase . --save --skip-if-saved --with-base $BASE \
                --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci scan-deps uv.lock --save --skip-if-saved --with-base $BASE \
                --require-database --commit "$COMMIT" || [ $? -eq 1 ]
              security-review-ci sarif -o security.sarif
              security-review-ci gate --new-only --diff-aware $BASE
          - store_artifacts:
              path: security.sarif
    workflows:
      security:
        jobs: [security-review]
    ```

Remplacez `uv.lock` par les manifestes et lockfiles du dépôt
([fichiers pris en charge](../../review/analysis/dependencies.md#fichiers-pris-en-charge)), et `main`
par la branche principale du dépôt.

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
