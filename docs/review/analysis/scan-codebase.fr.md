# Analyse du code complet

Les prompts de revue travaillent sur ce que l'agent leur donne, souvent le diff d'une MR, et
`scan_code` est limité à `SECREVIEW_MAX_CONTENT_CHARS` par appel. Pour couvrir **tout** le
dépôt, il existe deux modes, indépendants et complémentaires :

| | [Scan automatique](#mode-1-scan-automatique-security-review-ci-scan-codebase) | [Revue par l'agent](#mode-2-revue-par-lagent-prompt-codebase-review) |
|---|---|---|
| Lancé par | la commande `security-review-ci scan-codebase` (pipeline CI/CD ou poste de travail) | l'utilisateur, avec le prompt `codebase-review` dans son hôte (Claude, Copilot, Codex…) |
| Qui analyse | le serveur Controller, sans IA | l'agent IA, qui lit le code |
| Ce qui est appliqué | les [règles](../rules.md) de la base, seulement | les règles (par le scan), les [checklists](../checklists.md) et le raisonnement de l'agent (flux entre fichiers, logique métier) |
| Fichiers | tous les fichiers éligibles du dépôt | ceux que l'agent choisit de lire (pistes du scan, zones sensibles) |
| Résultat | des **pistes** (correspondances de motifs), rapport `scan-codebase` avec `--save` | des **findings confirmés**, rapport `codebase-review` |
| Coût | rapide, déterministe, aucun token | lent, consomme beaucoup de tokens |
| Usage type | à chaque commit ou MR, avec une [gate](../gate.md) | première revue d'un dépôt, audit périodique |

Les deux se combinent : la sortie JSON du scan automatique sert de point de départ à la revue
par l'agent (argument `scan_results`), qui confirme ou écarte chaque piste.

## Mode 1 : scan automatique (`security-review-ci scan-codebase`)

Le [client de pipeline](../../advanced/architecture/ci.md) `security-review-ci scan-codebase` lit
les fichiers du dépôt et envoie leur contenu au serveur Controller, qui les scanne avec les
[règles](../rules.md) de sa base. Aucun agent IA n'intervient : c'est un scan par motifs, comme
`scan_code`, appliqué à tout le dépôt.

```bash
export SECREVIEW_CONTROLLER_URL=https://secreview.example.com
export SECREVIEW_CI_TOKEN=...   # jeton ci limité au projet (ou jeton admin)

security-review-ci scan-codebase . --project portal --branch "$BRANCH"                               # résumé texte, code de sortie 0/1/2
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format json -o scan.json    # pour le prompt codebase-review
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format sarif -o code.sarif  # GitHub code scanning, Jenkins...
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format github             # annotations d'une pull request GitHub
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --format gitlab -o gl-code-quality-report.json  # Code Quality GitLab (merge request)
security-review-ci scan-codebase . --project portal --branch "$BRANCH" --save --commit "$CI_COMMIT_SHA"
```

Le pipeline n'a besoin ni de la base ni du paquet : seulement de Python et du
[jeton `ci`](../../advanced/architecture/ci.md#jeton-ci-et-projets-visibles) du projet. Sur un poste de travail,
utilisez un [jeton `ci` personnel](../../usage/tokens.md#jetons-mcp-et-ci-personnels).

### Sélection des fichiers

Le client choisit les fichiers ; le serveur Controller ne lit jamais son propre disque.

- Les fichiers viennent de `git ls-files` (suivis + non suivis non ignorés : `.gitignore` est
  respecté). Hors dépôt git, ou avec `--no-git`, l'arborescence est parcourue en ignorant
  `node_modules`, `.venv`, `dist`, `build`, `target`, `obj`, etc.
- Le langage est déduit du nom : `.py`, `.java`, `.go`, `.cs`/`.cshtml`/`.razor`, `.rs`, `.php`, `.rb`/`.erb`/`.rake`,
  `.kt`/`.kts`, `AndroidManifest.xml` et `network_security_config*.xml`, `.tf`/`.tfvars`, `.ts`, `.js`, `.html` (templates), `.vue`, `.twig`, `.jinja`/`.jinja2`,
  `.yml`/`.yaml`, `.properties`, `.toml`, `.env*`, `Dockerfile*`, `Jenkinsfile`,
  `.gitlab-ci.yml`, et les fichiers qui pilotent un assistant IA (`AGENTS.md`, `CLAUDE.md`,
  `GEMINI.md`, `copilot-instructions.md`, `.cursorrules`, `.windsurfrules`, `.clinerules`,
  `*.mdc`, `*.instructions.md`, `*.prompt.md`, `*.md` sous `.claude/`, `.cursor/`, `.windsurf/`
  ou `.clinerules/`), analysés pour y trouver du texte caché et des instructions injectées
  (règles `AI-*`). Les lockfiles, `*.min.js` et `*.d.ts` sont ignorés. Seuls ces fichiers sont
  envoyés.
- Fichiers ignorés : `--exclude GLOB` (répétable, ex. `--exclude tests/`, seulement comptés),
  et, signalés, les fichiers au-delà de `--max-file-bytes` (1 Mio par défaut), les binaires,
  les liens symboliques et les fichiers atteints par un dossier lié (hors du dossier scanné).
- Avec `--save` et `--commit`, le rapport enregistre les motifs `--exclude` et si l'arbre scanné
  est exactement ce commit (arbre git propre, `HEAD` est ce commit) : le rapport d'un arbre
  modifié est marqué non exact (signalé sur stderr) et la
  [gate diff-aware](../../advanced/architecture/ci.md#snapshots-exacts) l'ignore.

!!! note "Le contenu quitte l'agent de build"
    Le code source est envoyé au serveur Controller (HTTPS, ou HTTP simple vers une adresse de bouclage
    ou avec `--allow-http`). Excluez avec `--exclude` ce qui ne doit pas quitter l'agent.

### Code et dépendances en une commande

Le scan du code n'envoie ni les lockfiles ni la plupart des manifestes (`package.json`,
`pom.xml`, `requirements.txt`…). Avec `--with-deps`, la même commande lance d'abord
[`scan-deps`](dependencies.md#scan-dans-un-pipeline-security-review-ci-scan-deps) sur le dossier :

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
| `SECREVIEW_MAX_SCAN_REQUEST_MB` | `64` | Taille de la requête : au-delà, le serveur Controller répond `413` (code de sortie `2`) |
| `SECREVIEW_MAX_SCAN_FILES` | `10000` | Fichiers par requête : au-delà, `422` |
| `SECREVIEW_MAX_SCAN_FILE_CHARS` | `1048576` | Un fichier plus grand n'est pas scanné et figure parmi les fichiers ignorés |

### Fichiers déjà scannés

Un pipeline envoie souvent des fichiers inchangés depuis un scan récent : commit de documentation sur
des fichiers exclus, pipeline relancé, fusion. Le serveur Controller reprend alors les correspondances
de ce scan au lieu de relancer les règles et OpenGrep. La réponse, le journal SARIF, le verdict et les
droits sont ceux de n'importe quel scan, et `--save` enregistre toujours un rapport, sur le nouveau
commit.

- **Identiques** veut dire : mêmes chemins, langages et contenus, mêmes règles actives et règles
  OpenGrep, mêmes réglages et même exécutable OpenGrep, même version de Security Review. Un seul fichier
  modifié relance tout le scan.
- Avec des [moteurs de scan](../../advanced/architecture/scan-engine.md#fichiers-deja-scannes), un
  résultat est repris tant que le moteur qui l'a trouvé est actif.
- Seules les correspondances sont gardées, jamais le contenu d'un fichier, dans la mémoire du processus
  du serveur Controller : au plus 256 résultats et 32 Mio, pendant `SECREVIEW_SCAN_CACHE_TTL_SECONDS`
  (un jour par défaut, `0` désactive la reprise). Un redémarrage vide ce cache, et chaque réplica a le
  sien.
- Un scan en échec, ou dans lequel OpenGrep a [abandonné des
  règles](opengrep.md#securite-operationnelle), n'est jamais repris. Un fragment de `scan_code` non plus.
- Seul le scan est évité : le client envoie toujours tous les fichiers et attend son tour dans la
  [file d'attente](../../advanced/architecture/ci.md#file-dattente-des-scans-de-code).

Mesuré sur 200 commits de chaque projet, le temps de scan évité est de 8 % (Gitea), 23 % (Django) et
42 % (Spring Boot).

### Seuil et enregistrement

- `--fail-on` ajoute un seuil de blocage en plus de la [politique de sécurité](../policies.md) du projet (défaut : la politique seule ; sans politique, les findings à corriger des projets sans politique, sinon `high`) ; les [règles](../rules.md) de la base et
  les marqueurs `secreview:ignore` s'appliquent comme pour `scan_code`.
- `--save` enregistre les correspondances comme un rapport `scan-codebase` (au plus
  `SECREVIEW_MAX_FINDINGS_PER_REPORT` findings, les plus sévères d'abord), avec la liste des
  fichiers non analysés dans `scope` et le libellé du jeton comme appareil qui l'a enregistré ;
  l'utilisateur d'un jeton `ci` personnel en est l'auteur, sinon `--author` ajoute le nom
  d'utilisateur du développeur (voir
  [auteur d'un rapport](../../reference/prompts-tools.md#auteur-dun-rapport)), `--repository`,
  `--branch` et `--commit` le contexte. La page **Rapport** liste les fichiers du scan dans une
  section dépliable **Fichiers scannés** : langage, lignes et nombre de pistes de chaque fichier
  scanné, et motif de chaque fichier non scanné (cette liste n'est pas renvoyée par
  `get_security_report`).
- Avec `--save --format sarif`, le journal SARIF porte les identifiants des findings
  enregistrés.

!!! warning "Triez avant de bloquer"
    Les correspondances sont des **pistes**. Triez-les (prompt `triage-report`) avant de faire
    dépendre une [gate](../gate.md) de ce rapport, sinon les faux positifs la bloqueront.

## Mode 2 : revue par l'agent (prompt `codebase-review`)

Le prompt `codebase-review` du serveur MCP fait relire tout le dépôt par l'agent IA de
l'utilisateur, comme le ferait un auditeur : il ne se limite pas aux règles, il suit les données
d'un fichier à l'autre et parcourt les checklists. Il ne dépend pas du mode 1, mais s'appuie sur
lui quand il est disponible.

### Lancer la revue

Quand la revue répond à une [demande](../../usage/projects.md#revue-complete-du-code), lancez-la sur
la [branche par défaut](../../usage/projects.md#branche-par-defaut) du projet, à jour avec son remote.

Dans l'hôte, lancez le prompt `codebase-review`, avec au choix :

- **les résultats du scan automatique** dans `scan_results` (le JSON de
  `security-review-ci scan-codebase . --project portal --format json`, éventuellement filtré) :
  l'agent part de ces pistes ;
- **sans `scan_results`** : un agent qui peut lancer des commandes appelle
  [`scan_codebase`](#scan-lance-par-lagent-scan_codebase) et exécute les commandes
  qu'il donne, sans jeton ni installation sur le poste. Sinon, il lance lui-même
  `security-review-ci scan-codebase` (avec un jeton `ci` personnel), ou demande à l'utilisateur de le
  lancer et de coller la sortie. Les fichiers arrivent ainsi au serveur Controller tels quels, au
  lieu d'être recopiés par le modèle dans des appels à `scan_code`.

`languages` choisit les checklists, `focus` et `context` orientent la revue (voir
[prompts et outils](../../reference/prompts-tools.md#prompts)). Le prompt `dependency-review` fait de même
pour les dépendances : `scan_codebase` avec `scope` `deps`, sinon `security-review-ci scan-deps`
([analyse des dépendances](dependencies.md#scan-lance-par-lagent)).

### Scan lancé par l'agent (`scan_codebase`)

Cet outil est réservé à une revue de tout le dépôt ou de toutes ses dépendances. Pour relire un
changement, y compris avant un push, voir
[Scan d'un changement](#scan-dun-changement-scan_changes-scan_diff).

Avec le serveur MCP HTTP et la [délégation de `scan_code`](opengrep.md#scans-de-fragments-scan_code)
activée (`SECREVIEW_SCANCODE_DELEGATED`, ou l'interrupteur de la page
[**Activité**](../../usage/activity.md), qui couvre les deux outils), l'agent fait scanner tout le dépôt par le serveur Controller **sans lire les fichiers**,
sans que le développeur installe quoi que ce soit ni crée de jeton `ci` :

1. l'agent appelle `scan_codebase` avec le projet et le nom de la branche pour tous les
   scopes ; le serveur MCP relaie son jeton (accès OAuth ou jeton `mcp` personnel) au
   serveur Controller, qui émet un **ticket à usage unique** valable quelques minutes
   (`SECREVIEW_SCAN_TICKET_TTL_SECONDS`, 600 secondes par défaut) ;
2. l'outil renvoie une commande, qui scanne le code et les dépendances (l'un des deux seulement
   avec `scope` `code` ou `deps`) et que l'agent exécute à la racine du dépôt :

    ```bash
    echo 'secreview_scan_…' | uvx --no-index --find-links https://secreview.example.com/api/ci-client/ \
        security-review-ci@X.Y.Z scan-codebase . --format summary --with-deps \
        --url https://secreview.example.com --project portal --save --token-stdin --branch main
    ```

    `uvx` exécute le [client servi par le serveur Controller](../../advanced/architecture/ci.md#depuis-le-serveur-controller)
    sans l'installer (seul `uv` est nécessaire), à la version du serveur MCP (`X.Y.Z`) ; le
    ticket passe par l'entrée standard, jamais par la ligne de commande ; `branch` est obligatoire
    pour tous les scopes du scan du dépôt (`all`, `code` ou `deps`) et est ajouté à la commande
    renvoyée. L'agent n'ajoute `--commit` que si l'arbre de travail est propre
    (`git status --porcelain` n'affiche rien) : le scan d'un arbre modifié est enregistré comme
    [non exact](../../advanced/architecture/ci.md#snapshots-exacts), et la gate diff-aware
    l'ignore.
3. le serveur Controller scanne les fichiers et enregistre un rapport `scan-codebase` (et un
    rapport `dependency-scan` avec [`--with-deps`](#code-et-dependances-en-une-commande), qui
    trouve lui-même les manifestes, lockfiles et SBOM) ; `--format summary` n'affiche que
    les compteurs et les fichiers et règles qui ont le plus de correspondances, pour que l'agent
    sache quoi lire en premier sans charger chaque correspondance dans son contexte.

Le ticket n'atteint que le scan du code et le scan des dépendances de son projet, **une fois
chacun** (seulement le scan de `scope` quand l'agent demande `code` ou `deps`), avec les droits du jeton qui l'a demandé, relus à chaque usage : seul un utilisateur
qui peut enregistrer des rapports sur le projet (`reports.write`) en obtient un. Il passe par le
contexte du modèle, qui le recopie dans la commande : il ne vaut plus rien une fois utilisé ou
expiré ([sécurité](../../reference/security.md#securite-du-serveur-lui-meme)).

L'outil renvoie aussi un `review_group` : l'identifiant du ticket, qui n'est pas un secret. Les
rapports des scans enregistrés avec le ticket le portent, et l'agent le passe à
`save_security_report` pour sa propre revue : la page **Rapport** de chacun affiche alors les
autres sous **Rapports liés** (par exemple le `scan-codebase`, le `dependency-scan` et le
`codebase-review` d'une même revue). Le serveur ne garde un `review_group` déclaré par l'agent
que si un ticket ou un rapport du même projet le porte ; sinon il enregistre le rapport sans
lui, avec un avertissement.

### Scan d'un changement (`scan_changes`, `scan_diff`)

Pour relire un changement, l'agent ne scanne jamais tout le dépôt. Il prend l'outil le plus léger
qui convient :

| Outil | Quand | Ce qui quitte le poste | Flux de données entre fichiers |
|---|---|---|---|
| `scan_code` | un seul fichier modifié, de 300 lignes au plus | le fichier, recopié par le modèle dans l'appel | non |
| `scan_changes` | plusieurs fichiers ou un fichier plus long, avant un push | les fichiers modifiés et ceux qui les entourent, envoyés par `security-review-ci` | oui |
| `scan_diff` | `security-review-ci` ne peut pas s'exécuter (pas de shell, pas de `uvx`) | la sortie de `git diff`, en un seul appel | non |

La taille compte les lignes du fichier entier, et non les lignes modifiées : le modèle recopie le
fichier dans l'appel. Elle se règle dans la page
[**Activité**](../../usage/activity.md#reglages-des-agents) ou avec
[`SECREVIEW_SCAN_CODE_MAX_LINES`](../../reference/configuration.md) (`0` : l'agent préfère toujours
`scan_changes`, sinon `scan_diff`). C'est une consigne donnée à l'agent : `scan_code` scanne quand
même un contenu plus long, avec un rappel dans sa réponse. Dès deux fichiers, `scan_changes` est
préféré quelle que soit leur taille, car il suit les données de l'un à l'autre.

**`scan_changes`** a les mêmes prérequis que `scan_codebase` (serveur MCP HTTP, délégation de
`scan_code`) et renvoie une commande à exécuter à la racine du dépôt, avec un ticket à usage
unique. Elle lance `security-review-ci scan-codebase . --changed`, que vous pouvez aussi lancer
vous-même avec un jeton `ci` :

```bash
security-review-ci scan-codebase . --changed                  # depuis l'upstream de la branche
security-review-ci scan-codebase . --changed --since main     # depuis la base commune avec main
```

- Elle prend les fichiers modifiés depuis la base commune avec l'upstream de la branche (sinon la
  branche par défaut d'`origin`, sinon `HEAD`) : fichiers commités, modifiés et nouveaux.
- Elle lit les imports sur le poste et ajoute les fichiers les plus proches que les fichiers
  modifiés importent ou qui les importent (deux niveaux, au plus 30 fichiers et 300 000
  caractères, tests exclus). Ils ne servent qu'à suivre les données : une piste dans un fichier
  non modifié n'est signalée que si les données passent par un fichier modifié. Les étapes du flux
  sont affichées sous la piste.
- Le résultat n'est jamais enregistré (`--save` est refusé) : ce n'est pas un snapshot du dépôt
  pour la gate. Seul le rapport de l'agent l'est.
- Les imports sont reconnus par leur nom en Python, TypeScript/JavaScript, Java, Kotlin, Go, C#,
  PHP, Ruby et Rust. Un lien qu'ils ne montrent pas (injection de dépendance par une chaîne,
  réflexion) ou au-delà des plafonds est manqué : le scan de tout le dépôt par le pipeline le
  couvre.

**`scan_diff`** prend la sortie de `git diff -W <base>` (`-W` montre les fonctions entières). Le
serveur reconstruit les nouvelles lignes de chaque fichier, les scanne comme un fragment et donne
les numéros de ligne du fichier ; `added` dit si une piste est sur une ligne ajoutée par le
changement. Il fonctionne dans tous les modes, y compris local (stdio), sur au plus 50 fichiers et
`SECREVIEW_MAX_CONTENT_CHARS` caractères. Les nouveaux fichiers pas encore ajoutés à git ne sont
pas dans le diff : l'agent appelle `scan_code` sur eux.

### Postes sans `security-review-ci`

`scan_changes` et `scan_codebase` ont besoin de `uvx` sur le poste. Quand il ne peut pas
s'exécuter, l'agent se rabat de lui-même sur `scan_diff`. Si aucun poste ne peut l'exécuter (pas
d'`uv`, une politique qui interdit les paquets téléchargés, un serveur Controller injoignable),
désactivez **Les agents peuvent exécuter security-review-ci sur les postes** dans la page
[**Activité**](../../usage/activity.md#reglages-des-agents), ou définissez
`SECREVIEW_AGENT_CI_CLIENT_ENABLED=false` :

- les deux outils sont retirés, et les instructions et les prompts n'y envoient plus l'agent ;
- un changement est scanné avec `scan_code` (un seul petit fichier) ou `scan_diff`, qui n'a besoin
  que de `git` : le scan ne suit plus les données d'un fichier à l'autre ;
- `codebase-review` scanne les fichiers qu'il lit avec `scan_code`, et `dependency-review` appelle
  `scan_dependencies` sur chaque fichier : aucun scan du dépôt n'est enregistré ;
- `request_project` ne rappelle plus à l'agent une
  [revue complète du code](../../usage/projects.md#revue-complete-du-code), que seul un scan de
  `scan_codebase` peut satisfaire : l'interface web continue d'afficher la revue comme due. N'en
  demandez pas dans ce mode.

Les pipelines ne sont pas concernés : gardez-y `security-review-ci scan-codebase` (mode 1), qui
scanne tout le dépôt et suit les données entre fichiers. Ce paramètre guide les agents, ce n'est
pas un contrôle d'accès : les routes du serveur Controller ne changent pas.

### Ce que fait `codebase-review`

Le prompt ne lit lui-même aucun fichier : il donne une **méthode** à l'agent, et c'est l'agent
qui lit le code dans son espace de travail.

1. **Inventaire.** L'agent liste les fichiers du dépôt, en respectant `.gitignore`, sans le
   code généré, les dépendances embarquées ni les sorties de build. Il repère les langages, les
   points d'entrée (routes HTTP, CLI, consommateurs de messages, tâches planifiées) et les
   fichiers de configuration et de CI/CD.
2. **Pistes.** Il part des résultats du scan (`scan_results`, `scan_codebase` ou
   `security-review-ci scan-codebase` lancé par lui-même), sinon, en dernier recours, appelle
   `scan_code` sur chaque fichier lu.
3. **Priorisation.** Il lit d'abord ce qu'un attaquant peut atteindre : points d'entrée,
   authentification, validation des entrées, base de données, fichiers et processus,
   désérialisation, requêtes sortantes, cryptographie et secrets, puis configuration et
   pipelines.
4. **Traçage.** Il suit les données non fiables de chaque point d'entrée jusqu'aux appels
   sensibles, d'un fichier à l'autre : ce qu'une revue de diff ne voit pas.
5. **Checklists**, puis **rapport** enregistré une fois (`review_type` : `codebase-review`),
   avec dans `scope` les fichiers relus et **ceux qui ne l'ont pas été**, et les fichiers lus
   dans `files_reviewed` : avec le `review_group` des scans, le rapport liste les fichiers avec
   des pistes que l'agent n'a pas lus
   ([couverture de la revue](../../reference/prompts-tools.md#couverture-de-la-revue)).

**Prend-il tous les fichiers du dépôt ?** Pas tous d'un coup. Le *scan* couvre tous les fichiers
éligibles ([sélection des fichiers](#selection-des-fichiers)) ; la *lecture* par l'agent cible
les fichiers qui comptent (pistes du scan, points d'entrée, zones sensibles). Sur un gros dépôt,
l'agent ne lit pas tout en une session : le prompt lui demande de dire ce qui reste au lieu de
prétendre l'avoir couvert.

**Utilise-t-il les règles et les checklists ?**

- **Règles** : oui, par le scan. `security-review-ci scan-codebase` applique toutes les règles
  actives de la base (intégrées et internes) ; `scan_code` fait de même fichier par fichier.
  Leurs correspondances sont des pistes que l'agent confirme ou écarte en lisant le code.
- **Checklists** : oui, incluses dans le prompt : celles des langages donnés dans `languages`,
  puis `api`, `config` et `cicd`, les checklists `*` (tous langages) et `company` ; les autres
  checklists disponibles sont citées, pour que l'agent les récupère avec `get_review_checklist`
  quand elles s'appliquent ([détails](../checklists.md#checklists-des-prompts-de-revue)).

**La consommation de tokens peut-elle être importante ?** Oui, c'est le prompt le plus coûteux :
l'agent lit une grande partie du dépôt, et chaque fichier lu compte dans son contexte. Pour la
maîtriser :

- fournissez `scan_results`, ou laissez l'agent lancer `scan_codebase` (ou
  `security-review-ci scan-codebase`) : les
  fichiers arrivent au serveur Controller sans passer par le modèle, qui ne lit ensuite que les
  pistes et les zones sensibles. Sans cela, l'agent recopie chaque fichier dans un appel à
  `scan_code`, ce qui coûte le plus ;
- filtrez le scan (`--exclude tests/`, `--exclude docs/`, `--fail-on`) : `scan_results` est
  limité à `SECREVIEW_MAX_CONTENT_CHARS` (200 000 caractères par défaut) ;
- resserrez la revue avec `focus` (par exemple `authentification, upload de fichiers`) ou
  `context`, ou relisez une partie du dépôt à la fois ;
- pour une merge request, utilisez plutôt `security-review` sur le diff : `codebase-review` sert
  à une première revue ou à un audit périodique.
